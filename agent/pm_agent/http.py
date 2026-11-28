"""Minimal HTTPS JSON client (urllib). Redirects are refused so the token never goes elsewhere."""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.parse
import urllib.request

from . import __version__

TIMEOUT_SECONDS = 20
MAX_RESPONSE_BYTES = 2_000_000


class ApiError(Exception):
    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


class Unauthorized(ApiError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        raise ApiError(f"Server tried to redirect to {newurl}; refusing", code)


def normalize_server_url(url: str, *, allow_insecure_http: bool = False) -> str:
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise ApiError(f"Invalid server URL: {url!r}")
    if parsed.scheme == "http" and not allow_insecure_http:
        raise ApiError("The server URL must use https:// (allow_insecure_http is for development only)")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ApiError("The server URL must not contain credentials, a query or a fragment")
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))


class ApiClient:
    def __init__(
        self,
        server_url: str,
        token: str | None = None,
        *,
        allow_insecure_http: bool = False,
        ca_file: str | None = None,
    ):
        self.base = normalize_server_url(server_url, allow_insecure_http=allow_insecure_http)
        self.token = token
        context = ssl.create_default_context()
        if ca_file:
            context.load_verify_locations(cafile=ca_file)
        self._opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), _NoRedirect())

    def request(
        self, method: str, path: str, body: dict | None = None, headers: dict[str, str] | None = None
    ) -> tuple[int, dict | None]:
        headers = {"Accept": "application/json", "User-Agent": f"pm-agent/{__version__}", **(headers or {})}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=TIMEOUT_SECONDS) as resp:
                status, raw = resp.status, resp.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            status, raw = exc.code, exc.read(MAX_RESPONSE_BYTES + 1)
        except (urllib.error.URLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise ApiError(f"Cannot reach {self.base}: {reason}") from exc

        if len(raw) > MAX_RESPONSE_BYTES:
            raise ApiError("Response too large", status)
        payload = None
        if raw:
            try:
                payload = json.loads(raw)
            except ValueError:
                payload = None
        if status == 401:
            raise Unauthorized(_detail(payload) or "Unauthorized", status)
        if status >= 400:
            raise ApiError(_detail(payload) or f"HTTP {status}", status)
        return status, payload if isinstance(payload, dict) else None


def _detail(payload) -> str | None:
    if isinstance(payload, dict) and isinstance(payload.get("detail"), str):
        return payload["detail"]
    return None
