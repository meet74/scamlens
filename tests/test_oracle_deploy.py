"""The Oracle deploy files must stay consistent with how the app reads X-Forwarded-For."""
from pathlib import Path

ROOT = Path(__file__).parent.parent


def test_caddy_is_exactly_one_proxy_hop():
    compose = (ROOT / "deploy/oracle/docker-compose.yml").read_text()
    caddy = (ROOT / "deploy/oracle/Caddyfile").read_text()
    assert 'TRUSTED_PROXY_HOPS: "1"' in compose
    # Caddy replaces the header, so the last entry is the visitor and a forged left side is ignored.
    assert "header_up X-Forwarded-For {remote_host}" in caddy
    assert "restart: unless-stopped" in compose and "mem_limit: 4g" in compose and "max-size" in compose


def test_voice_is_off_in_the_default_image_and_on_for_oracle():
    dockerfile = (ROOT / "Dockerfile").read_text()
    assert "ARG WITH_VOICE=0" in dockerfile
    assert 'WITH_VOICE: "1"' in (ROOT / "deploy/oracle/docker-compose.yml").read_text()
