FROM python:3.12-slim

# OpenCV (QR codes) needs libglib; ffmpeg reads video frames and voice notes.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libglib2.0-0 ffmpeg \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . /app
RUN pip install --no-cache-dir ".[web]"

# Run as an ordinary user. /data holds the small state files of the optional
# inbox and emailin services (two numbers each; nothing about any message).
RUN useradd -r guard && mkdir /data && chown guard /data
USER guard

ENV WEB_HOST=0.0.0.0 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8080
CMD ["python", "-m", "scamguard.web"]
