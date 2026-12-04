from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    elapsed_ms: float

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class HttpTransport:
    def __init__(self, timeout_seconds: float, verify_tls: bool, ca_file=None):
        self.timeout_seconds = timeout_seconds
        self.verify_tls = verify_tls
        if verify_tls:
            self.ssl_context = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
        else:
            self.ssl_context = ssl._create_unverified_context()

    def request(
        self,
        method: str,
        url: str,
        *,
        json_body: Any | None = None,
        headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        request_headers = {"Accept": "application/json", "User-Agent": "d015-acceptance/1"}
        if headers:
            request_headers.update(headers)
        data = None
        if json_body is not None:
            data = json.dumps(json_body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            request_headers.setdefault("Content-Type", "application/json")
        request = urllib.request.Request(url, data=data, headers=request_headers, method=method)
        started = time.perf_counter()
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds, context=self.ssl_context) as response:
                body = response.read()
                status = response.status
                response_headers = {key.lower(): value for key, value in response.headers.items()}
        except urllib.error.HTTPError as exc:
            body = exc.read()
            status = exc.code
            response_headers = {key.lower(): value for key, value in exc.headers.items()}
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return HttpResponse(status=status, headers=response_headers, body=body, elapsed_ms=elapsed_ms)