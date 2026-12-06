# Deploy on an Oracle Cloud Always Free VM

The beta runs on one small ARM virtual machine (Ampere A1) at Oracle Cloud, using the same container as
Cloud Run. Caddy sits in front and handles HTTPS by itself. Settings are in `ENV.md`. The Cloud Run guide
(`cloudrun.md`) stays as the fallback and the way to scale up.

Files for this setup are in `deploy/oracle/`: `docker-compose.yml`, `Caddyfile`, `setup.sh`, `backup.sh`.

What you pick, on purpose: **1 OCPU and 6 GB of memory**. Oracle's free allowance is larger (2 OCPU / 12 GB in total since 2026;
2 OCPU / 12 GB in total since 2026; check in the console), and staying at half of it leaves room so the
account is never over the limit.

## What you do by hand

1. Create the Oracle account (card needed at sign-up, you do this yourself).
2. Choose the home region and create the VM.
3. Open ports 80 and 443 in the cloud network.
4. Point your domain at the VM.
5. Create the settings file, run `setup.sh`.
6. Enter the webhook address in Meta and add an uptime monitor.

## 1. Oracle account and home region

1. Go to cloud.oracle.com and choose **Sign up**. Use your real name and address. A card is required to prove
   identity. Always Free resources are not charged, but keep the account on the free tier and do not click
   "Upgrade to a paid account" unless you want to.
2. **Home region**: pick **India South (Mumbai)** if it is in the list. You cannot change the home region
   later, and Always Free VMs can only be created in the home region. Capacity for the A1 shape is
   sometimes unavailable in a region ("Out of host capacity"). If that happens, try again at another
   time of day, or try a different availability domain (Mumbai has one; some regions have several).
   Check in the console what regions are offered to you.

## 2. Create the VM

In the console: **menu (three lines, top left) > Compute > Instances > Create instance**.

* Name: `familyguard`.
* **Image and shape > Edit**:
  * Image: **Canonical Ubuntu 24.04** (22.04 also works). Choose the **aarch64 / ARM** build.
  * Shape: **Ampere > VM.Standard.A1.Flex**, set **1 OCPU** and **6 GB** memory. The page should show the
    shape as "Always Free-eligible"; check in the console.
* **Networking**: keep the default new virtual cloud network (VCN) and public subnet. Make sure
  **Assign a public IPv4 address** is on.
* **Add SSH keys**: choose **Generate a key pair for me** and **Save private key** (and public key). Keep that file
  safe; it is the only way in. On your computer: `chmod 600 ~/Downloads/ssh-key-*.key`.
* **Boot volume**: the default (about 47 GB) is fine; Always Free allows up to 200 GB across all volumes.
* Click **Create**. Wait until the state says **Running** and note the **Public IP address**.

Make the IP address permanent so DNS keeps working: **Instance > Attached VNICs > the VNIC > IPv4 addresses**,
edit the public address and choose **Reserved public IP**. (Check in the console that a reserved IP is free
for you; one reserved IP per account is normally included.)

## 3. Open ports 80 and 443 in the cloud network

The VM has two firewalls: the cloud network (this step) and the one inside Ubuntu (`setup.sh` does that).

1. Instance page > under **Primary VNIC** click the **Subnet** link (`subnet-...`).
2. Click the **Security** tab, then the security list (`Default Security List for vcn-...`).
3. **Security rules > Add Ingress Rules**, and add two rules (**Add another rule** for the second):
   * Source type **CIDR**, source CIDR `0.0.0.0/0`, IP protocol **TCP**, destination port range `80`.
   * Same, destination port range `443`.
4. Click **Add Ingress Rules**.

Leave port 22 as it is. Do not open 8080: the app is only reachable through Caddy.

## 4. DNS

At your domain provider, create an **A record**: name `check` (or whatever you chose, for example
`check.example.org`), value = the VM's public IP. Wait a few minutes. Test: `nslookup check.example.org`
should print the IP. Caddy cannot get a certificate until this works.

## 5. Connect

```bash
ssh -i ~/Downloads/ssh-key-XXXX.key ubuntu@PUBLIC_IP
```

(The user is `ubuntu` on Ubuntu images.) Then get the code:

```bash
git clone https://github.com/meet74/scamlens.git
cd scamlens
```

If the repository is private, GitHub will ask for sign-in; use a personal access token with read access, or make the
repository public. Check which applies to you.

## 6. Create the settings file

Still on the VM, create `~/familyguard.env` (it stays outside the repository and `setup.sh` copies it with owner-only
permissions):

```bash
nano ~/familyguard.env
chmod 600 ~/familyguard.env
```

Contents (see `ENV.md` for every option):

```
DOMAIN=check.example.org
WHATSAPP_VERIFY_TOKEN=a-long-random-string-you-invent
WHATSAPP_APP_SECRET=from Meta: App settings > Basic
WHATSAPP_ACCESS_TOKEN=from Meta: WhatsApp > API setup
WHATSAPP_PHONE_NUMBER_ID=from Meta: WhatsApp > API setup
FG_CONTACT_EMAIL=you@example.org
FG_WA_MEDIA_CONCURRENCY=1
ANTHROPIC_API_KEY=optional, turns on AI review
SCAMGUARD_AI_DAILY_CAP=100
```

Required: `DOMAIN` and the four `WHATSAPP_*` values (or `FG_WHATSAPP=false` for a web-only first run). Everything else is
optional. Do not set `PORT`, `TRUSTED_PROXY_HOPS` or `WEB_ORIGIN`; the compose file sets them correctly for Caddy.
A key in `ANTHROPIC_API_KEY` needs a spend limit in the Anthropic console as the real ceiling.

## 7. Run the setup

```bash
bash deploy/oracle/setup.sh
```

It installs Docker from Docker's own repository, turns on automatic security updates (the server may restart itself
at 21:00 UTC when an update needs it), opens ports 80 and 443 in Ubuntu's firewall and saves that so it survives a reboot,
adds fail2ban, switches off SSH password login (only when your SSH key is in place), creates a 2 GB swap file,
builds and starts the containers, and installs the nightly backup. It is safe to run again; run it again to
update to the newest code. The first build takes several minutes on one core and downloads the speech model.

## 8. Check it

* Open `https://check.example.org/healthz`. You should see `{"ok":true}`. The first visit can take up to a minute
  while Caddy gets the certificate.
* If it does not work: `sudo docker compose --env-file .env -f deploy/oracle/docker-compose.yml logs --tail=50`.
  Usual causes: DNS not pointing at the IP yet, or port 80/443 not open in step 3.

## 9. WhatsApp webhook in Meta

In the Meta developer dashboard: **WhatsApp > Configuration > Webhook > Edit**.

* Callback URL: `https://check.example.org/webhook`
* Verify token: the same `WHATSAPP_VERIFY_TOKEN` as in the settings file.
* **Verify and save**, then subscribe to the **messages** field.

## 10. Uptime monitor (free)

Create a free account at UptimeRobot (or Better Stack) and add an HTTPS monitor on
`https://check.example.org/healthz` every 5 minutes, with an email alert to you. This also tells you if Oracle
stops the machine.

## Voice notes

The Oracle image is built with speech-to-text on (`WITH_VOICE=1`, model `base`, multilingual, int8, on the CPU).
Audio is processed on the VM and is not sent anywhere. Smaller is the `tiny` model, but it is clearly worse on
Hindi and Gujarati, so `base` is the smallest one worth using. To change it, set `WHISPER_MODEL` under `build.args`
in `docker-compose.yml` and re-run `setup.sh`.

These numbers are **estimates, not measured**: the model adds roughly 300 to 500 MB of memory while it is loaded,
and one 30 second voice note takes about 10 to 25 seconds on one Ampere core. Timing should be measured on the real
VM with a few real voice notes. Voice jobs are queued, `FG_WA_MEDIA_CONCURRENCY=1` keeps them from competing for the single core.
The app container is limited to 4 GB; the VM has 6 GB plus 2 GB of swap.

## Backups

`setup.sh` installs a cron job (03:15 server time) that runs `deploy/oracle/backup.sh`: it copies the tenant database and the feedback database
with `sqlite3 .backup` (safe while the app runs) into `/var/backups/familyguard/`, checks it, compresses it and keeps
7 days. The tenant database holds only usage counts and hashed API keys, and the feedback database only the "Was this right?" answers, never message content. The copies are on the same
VM, so they protect against mistakes, not against losing the VM; if you want more, copy that folder somewhere else
now and then (`scp`). Restore: stop the app, gunzip a copy, and put it at `tenants.db` (or `feedback.db`) in the `familyguard_data` volume
(`sudo docker volume inspect familyguard_data` shows where).

## Updating

```bash
cd ~/scamlens && bash deploy/oracle/setup.sh
```

## Risks

* **Oracle changed the free limits in 2026.** This plan was written on the basis that the free A1 allowance was cut
  to 2 OCPU / 12 GB in total, and that instances above the limit were disabled (from August 18, 2026). I could not verify
  the exact current numbers: check in the console (Governance > Limits, Quotas and Usage) and Oracle's Always Free page.
  This setup uses 1 OCPU / 6 GB, half of that, and one boot volume. Do not create more A1 instances.
* **Idle reclamation.** Oracle has been reported to reclaim Always Free instances that sit idle (low CPU, network and
  memory use for a period, 7 days in the reports I know of; check Oracle's current terms). A quiet beta can look idle.
  Mitigations: keep the account verified, watch for mail from Oracle, and consider converting the account to
  Pay As You Go (still free up to the free limits, but reclamation rules for paid accounts differ; check in the
  console and Oracle's terms). Keep the monitor from step 10 on: its checks produce a little traffic and alert you if the machine goes away.
* **Capacity.** The A1 shape can be unavailable when you create it, and an instance that is stopped may not start again if
  the region is out of capacity. Prefer rebooting over stop-and-start.
* **One machine.** No redundancy. If the VM is lost you rebuild in minutes with `setup.sh` and the settings file; only the tenant
  database needs the backup.
* **Staying under the limits.** One A1 VM at 1 OCPU / 6 GB; one boot volume; no extra block volumes, load balancers or paid shapes;
  outbound traffic stays far below the free monthly allowance for a text-checking service (check the figure in the console).

## Moving to Cloud Run

The container is the same, so moving is a build and a deploy: follow `cloudrun.md`, then change the DNS record and the Meta
webhook URL to the new address. Build the Cloud Run image without `WITH_VOICE` (the default). Set `TRUSTED_PROXY_HOPS`
as that guide says (Cloud Run is `1`, the same as Caddy here). Copy the backup of the tenant database only if you use tenant keys; Cloud Run needs a
volume or another place for it.
