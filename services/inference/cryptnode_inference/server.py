"""Small, dependency-free OpenAI-compatible inference gateway.

The gateway forwards only the explicitly supported API routes. It does not
execute tools, select models, or treat model output as verified evidence.
"""

from __future__ import annotations

import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .config import Settings
from .hardware import detect_host


class CryptnodeHandler(BaseHTTPRequestHandler):
    server_version = "CryptnodeInference/0.1"

    @property
    def settings(self) -> Settings:
        return self.server.settings  # type: ignore[attr-defined]

    def log_message(self, _format: str, *_args: object) -> None:
        # Do not log prompts, response bodies, or authorization headers.
        return

    def _send(self, status: int, payload: bytes, content_type: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def _json(self, status: int, value: dict[str, object]) -> None:
        self._send(status, json.dumps(value, separators=(",", ":")).encode("utf-8"))

    def _authorized(self) -> bool:
        expected = self.settings.api_key
        if expected is None:
            return True
        supplied = self.headers.get("Authorization", "")
        return hmac.compare_digest(supplied, "Bearer " + expected)

    def _proxy(self, route: str, body: bytes | None = None) -> None:
        if not self._authorized():
            self._json(401, {"error": {"message": "Unauthorized", "type": "authentication_error"}})
            return
        url = self.settings.upstream_base_url + route
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if self.settings.upstream_api_key:
            headers["Authorization"] = "Bearer " + self.settings.upstream_api_key
        request = Request(url, data=body, headers=headers, method="POST" if body is not None else "GET")
        try:
            with urlopen(request, timeout=self.settings.timeout_seconds) as response:
                payload = response.read(self.settings.max_response_bytes + 1)
                status = response.status
                content_type = response.headers.get("Content-Type", "application/json")
        except HTTPError as error:
            payload = error.read(self.settings.max_response_bytes + 1)
            status = error.code
            content_type = error.headers.get("Content-Type", "application/json")
        except (URLError, TimeoutError, OSError):
            self._json(502, {"error": {"message": "Inference upstream unavailable", "type": "upstream_error"}})
            return
        if len(payload) > self.settings.max_response_bytes:
            self._json(502, {"error": {"message": "Inference upstream response exceeded configured limit", "type": "upstream_error"}})
            return
        self._send(status, payload, content_type)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._json(200, {"status": "ok", "service": "cryptnode-inference", "upstream_configured": True})
        elif self.path == "/host-capabilities":
            if not self._authorized():
                self._json(401, {"error": {"message": "Unauthorized", "type": "authentication_error"}})
            else:
                self._json(200, detect_host())
        elif self.path == "/v1/models":
            self._proxy("/models")
        else:
            self._json(404, {"error": {"message": "Route not found", "type": "not_found"}})

    def do_POST(self) -> None:
        if self.path != "/v1/chat/completions":
            self._json(404, {"error": {"message": "Route not found", "type": "not_found"}})
            return
        if not self._authorized():
            self._json(401, {"error": {"message": "Unauthorized", "type": "authentication_error"}})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._json(400, {"error": {"message": "Invalid Content-Length", "type": "invalid_request_error"}})
            return
        if length < 1 or length > self.settings.max_request_bytes:
            self._json(413, {"error": {"message": "Request body missing or too large", "type": "invalid_request_error"}})
            return
        raw = self.rfile.read(length)
        try:
            request_body = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"error": {"message": "Request must be valid JSON", "type": "invalid_request_error"}})
            return
        if not isinstance(request_body, dict):
            self._json(400, {"error": {"message": "Request JSON must be an object", "type": "invalid_request_error"}})
            return
        if request_body.get("stream") is True:
            self._json(501, {"error": {"message": "Streaming is not implemented in this gateway version", "type": "unsupported_feature"}})
            return
        self._proxy("/chat/completions", raw)


def serve(settings: Settings | None = None) -> None:
    configured = settings or Settings.from_env()
    server = ThreadingHTTPServer((configured.bind_host, configured.port), CryptnodeHandler)
    server.daemon_threads = True
    server.settings = configured  # type: ignore[attr-defined]
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
