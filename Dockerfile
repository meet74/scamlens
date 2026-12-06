FROM python:3.12-slim

# OpenCV (QR codes) needs libglib; ffmpeg reads video frames and voice notes.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libglib2.0-0 ffmpeg \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . /app
RUN pip install --no-cache-dir ".[web]"

# Optional voice transcription (local speech-to-text, runs on CPU, audio never leaves the machine).
# Off by default, so the Cloud Run image is unchanged. The Oracle build turns it on:
#   docker build --build-arg WITH_VOICE=1 .
# The model is fetched at build time and kept in the image, so the container needs no
# download at run time and can keep a read-only filesystem.
ARG WITH_VOICE=0
ARG WHISPER_MODEL=base
ENV HF_HOME=/opt/models
RUN if [ "$WITH_VOICE" = "1" ]; then \
      pip install --no-cache-dir ".[media]" \
      && python -c "from faster_whisper.utils import download_model; download_model('$WHISPER_MODEL')" \
      && chmod -R a+rX /opt/models; \
    fi
ENV FG_WHISPER_MODEL=$WHISPER_MODEL

# Run as an ordinary user. /data holds the small state files of the optional
# inbox and emailin services (two numbers each; nothing about any message).
RUN useradd -r guard && mkdir /data && chown guard /data
USER guard

# One process serves the web app, the /v1 API and the WhatsApp webhook on $PORT
# (Cloud Run sets it; 8080 otherwise). Settings: deploy/ENV.md.
ENV WEB_HOST=0.0.0.0 PORT=8080 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["python", "-m", "scamguard.serve"]
