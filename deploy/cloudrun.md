# Deploy to Google Cloud Run (asia-south1, Mumbai)

One container serves the website, the `/v1` API and the WhatsApp webhook (`/webhook`).
Settings are listed in `ENV.md`. The commands below are meant to be run in order from the repository root.

## 0. What you do by hand first

* Create the Google Cloud project and attach billing yourself. Nothing here creates a project or a billing account.
* Install the `gcloud` CLI and sign in: `gcloud auth login`.
* Have the four WhatsApp values from the Meta developer dashboard (verify token you invent, app secret,
  access token, phone number ID), and an Anthropic API key if you want AI review.
* Have a domain name, if you want a custom address.

```bash
export PROJECT_ID=your-project-id        # the project you created
export REGION=asia-south1
export SERVICE=scamlens
export REPO=scamlens
export IMAGE=$REGION-docker.pkg.dev/$PROJECT_ID/$REPO/$SERVICE

gcloud config set project $PROJECT_ID
```

## 1. Turn on the services

```bash
gcloud services enable run.googleapis.com artifactregistry.googleapis.com \
  cloudbuild.googleapis.com secretmanager.googleapis.com
```

## 2. Create the image repository

```bash
gcloud artifacts repositories create $REPO \
  --repository-format=docker --location=$REGION \
  --description="Family Guard images"
```

## 3. Build and push the image

With Cloud Build (no local Docker needed):

```bash
export TAG=$(git rev-parse --short HEAD)
gcloud builds submit --config deploy/cloudbuild.yaml \
  --substitutions=_REGION=$REGION,_REPO=$REPO,_IMAGE=$SERVICE,_TAG=$TAG .
```

Or with local Docker:

```bash
gcloud auth configure-docker $REGION-docker.pkg.dev
docker build -t $IMAGE:$TAG .
docker push $IMAGE:$TAG
```

## 4. Store the secrets in Secret Manager

Secrets never go in the image or in `--set-env-vars`. The loop below asks for each value at a hidden prompt, so
nothing is left in your shell history.

```bash
for NAME in whatsapp-verify-token whatsapp-app-secret whatsapp-access-token anthropic-api-key; do
  read -s -p "$NAME: " VALUE; echo
  printf '%s' "$VALUE" | gcloud secrets create $NAME --data-file=- --replication-policy=automatic
done
unset VALUE
```

(Skip `anthropic-api-key` to run without AI review. To change a value later:
`printf '%s' "$VALUE" | gcloud secrets versions add NAME --data-file=-`.)

Let the service's identity read them. By default Cloud Run uses the project's Compute Engine service account;
a dedicated one is tidier:

```bash
gcloud iam service-accounts create scamlens-run --display-name="Family Guard on Cloud Run"
SA=scamlens-run@$PROJECT_ID.iam.gserviceaccount.com
for NAME in whatsapp-verify-token whatsapp-app-secret whatsapp-access-token anthropic-api-key; do
  gcloud secrets add-iam-policy-binding $NAME \
    --member=serviceAccount:$SA --role=roles/secretmanager.secretAccessor
done
```

## 5. Deploy

### Scale to zero (cheapest)

```bash
export WHATSAPP_PHONE_NUMBER_ID=your-number-id

gcloud run deploy $SERVICE \
  --image=$IMAGE:$TAG --region=$REGION --platform=managed \
  --service-account=$SA \
  --allow-unauthenticated \
  --port=8080 --memory=1Gi --cpu=1 --concurrency=20 --timeout=120 \
  --min-instances=0 --max-instances=1 \
  --no-cpu-throttling \
  --set-env-vars=WHATSAPP_PHONE_NUMBER_ID=$WHATSAPP_PHONE_NUMBER_ID,SCAMGUARD_AI_DAILY_CAP=100 \
  --set-secrets=WHATSAPP_VERIFY_TOKEN=whatsapp-verify-token:latest,WHATSAPP_APP_SECRET=whatsapp-app-secret:latest,WHATSAPP_ACCESS_TOKEN=whatsapp-access-token:latest,ANTHROPIC_API_KEY=anthropic-api-key:latest
```

Notes on those flags:

* `--allow-unauthenticated`: the site, the API and Meta's webhook must be reachable by anyone. The webhook is protected by
  Meta's signature, the API by rate limits (and optional keys).
* `--no-cpu-throttling`: the WhatsApp webhook answers 200 at once and finishes the check afterwards. With the default
  setting Cloud Run slows the CPU once the response is sent, which can stall replies. With scale-to-zero this only
  costs while the instance is awake (it is billed for the whole time it stays up after a request, a few minutes).
* `--max-instances=1`: rate limits, the AI daily cap and WhatsApp duplicate detection live in memory in each instance.
  One instance keeps them correct. Raise it only if you accept per-instance limits (ENV.md).
* Without the Anthropic secret, drop `ANTHROPIC_API_KEY=...` from `--set-secrets`. AI review is also off on the
  website and on WhatsApp unless you set `SCAMGUARD_AI_ON_WEB=true` / `SCAMGUARD_AI_ON_WHATSAPP=true`.
* Without WhatsApp yet, add `FG_WHATSAPP=false` to `--set-env-vars` and drop the WhatsApp secrets.
* Cold start: with `--min-instances=0` the first visit after a quiet spell takes a few seconds. Meta retries webhooks,
  and the server ignores repeats of the same message, so a cold start does not double-reply.

### Always on (`--min-instances=1`)

```bash
gcloud run services update $SERVICE --region=$REGION --min-instances=1
```

Cost note: an instance that is always on is billed around the clock for its CPU and memory (with `--no-cpu-throttling`
it is billed at the instance rate, not per request). For 1 vCPU and 1 GiB this is roughly tens of US dollars a month
rather than near zero. Check the current figures on the Cloud Run pricing page for asia-south1 before you commit. Go back
with `--min-instances=0`. Worth it once visitors notice the cold start or Meta's webhook retries become common.

The AI daily cap resets when the process restarts, so a container that keeps scaling to zero can spend more than the cap
over a day. Set a monthly spend limit in the Anthropic console as the real ceiling.

### Check it

```bash
URL=$(gcloud run services describe $SERVICE --region=$REGION --format='value(status.url)')
curl -s $URL/healthz            # {"ok":true}
curl -s $URL/v1/health          # {"status":"ok","version":"..."}
curl -sI $URL/privacy | head -1
```

If the service fails to start, `gcloud run services logs read $SERVICE --region=$REGION --limit=20` shows the message
naming the missing setting.

## 6. Custom domain

Verify the domain with Google first (Search Console, `gcloud domains verify your-domain.example`), then:

```bash
gcloud beta run domain-mappings create --service=$SERVICE \
  --domain=scamlens.example.org --region=$REGION
gcloud beta run domain-mappings describe --domain=scamlens.example.org --region=$REGION
```

The second command prints the DNS records to add at your domain registrar. The certificate is issued by Google once
DNS answers, which can take up to an hour. Domain mappings are a preview feature and are not offered in every region.
If the command says asia-south1 is unsupported, use a global external Application Load Balancer with a serverless
network endpoint group for the service instead, and then set `TRUSTED_PROXY_HOPS=2` (see ENV.md; test it).

When the domain works:

```bash
gcloud run services update $SERVICE --region=$REGION \
  --update-env-vars=WEB_ORIGIN=https://scamlens.example.org
```

## 7. Point WhatsApp at it

In the Meta developer dashboard, for your app: WhatsApp > Configuration > Webhook > Edit.

* Callback URL: `https://scamlens.example.org/webhook` (or `$URL/webhook` before the domain is ready)
* Verify token: the same string you stored as `whatsapp-verify-token`
* Click Verify and save. Meta sends a GET to `/webhook`; the server answers with Meta's challenge only if the token matches.
* Under Webhook fields, subscribe to `messages`.

If Verify fails: confirm the service is deployed with the WhatsApp secrets (`gcloud run services describe $SERVICE
--region=$REGION`), that `curl "$URL/webhook?hub.mode=subscribe&hub.verify_token=WRONG"` gives 403 (the route exists),
and that you typed the same token in both places.

## 8. Optional: keep request logs out

Cloud Run's own request log records client addresses and paths. The app does not log message content, but /privacy
says the host may keep standard request logs. To stop keeping them:

```bash
gcloud logging sinks update _Default \
  --add-exclusion=name=exclude-run-requests,filter='logName:"run.googleapis.com%2Frequests"'
```

If you do this, you can drop the words about host request logs from `scamguard/web/templates/privacy.html`.

## Updating

Rebuild (step 3, new `TAG`), then:

```bash
gcloud run deploy $SERVICE --image=$IMAGE:$TAG --region=$REGION
```

Settings and secrets stay as they were. Roll back by deploying an earlier tag.
