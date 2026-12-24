"""Environment-backed configuration with conservative network defaults."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import os
from urllib.parse import urlsplit, urlunsplit


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class Settings:
    bind_host: str = "127.0.0.1"
    port: int = 8090
    upstream_base_url: str = "http://127.0.0.1:8000/v1"
    upstream_api_key: str | None = None
    api_key: str | None = None
    timeout_seconds: float = 60.0
    max_request_bytes: int = 1_048_576
    max_response_bytes: int = 8_388_608

    @classmethod
    def from_env(cls) -> "Settings":
        bind_host = os.getenv("CRYPTNODE_BIND_HOST", "127.0.0.1").strip()
        port = int(os.getenv("CRYPTNODE_PORT", "8090"))
        upstream = os.getenv("CRYPTNODE_LLM_BASE_URL", "http://127.0.0.1:8000/v1").strip()
        allow_remote = os.getenv("CRYPTNODE_LLM_ALLOW_REMOTE", "false").lower() == "true"
        settings = cls(
            bind_host=bind_host,
            port=port,
            upstream_base_url=upstream.rstrip("/"),
            upstream_api_key=os.getenv("CRYPTNODE_LLM_API_KEY") or None,
            api_key=os.getenv("CRYPTNODE_API_KEY") or None,
            timeout_seconds=float(os.getenv("CRYPTNODE_LLM_TIMEOUT_SECONDS", "60")),
            max_request_bytes=int(os.getenv("CRYPTNODE_MAX_REQUEST_BYTES", "1048576")),
            max_response_bytes=int(os.getenv("CRYPTNODE_MAX_RESPONSE_BYTES", "8388608")),
        )
        settings.validate(allow_remote=allow_remote)
        return settings

    def validate(self, *, allow_remote: bool = False) -> None:
        if not self.bind_host or not 1 <= self.port <= 65535:
            raise ValueError("Invalid bind host or port")
        if not _is_loopback(self.bind_host) and not self.api_key:
            raise ValueError("CRYPTNODE_API_KEY is required when binding beyond loopback")
        if self.timeout_seconds <= 0 or self.max_request_bytes < 1 or self.max_response_bytes < 1:
            raise ValueError("Timeout and byte limits must be positive")

        parsed = urlsplit(self.upstream_base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Upstream must be an absolute HTTP(S) URL")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("Upstream URL must not contain credentials, query, or fragment")
        if parsed.path.rstrip("/") == "":
            raise ValueError("Upstream URL must include an API path such as /v1")
        if not _is_loopback(parsed.hostname):
            if not allow_remote or parsed.scheme != "https":
                raise ValueError("Remote upstream requires HTTPS and CRYPTNODE_LLM_ALLOW_REMOTE=true")

    @property
    def upstream_is_loopback(self) -> bool:
        return _is_loopback(urlsplit(self.upstream_base_url).hostname or "")
