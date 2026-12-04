from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass
from typing import Any, Iterator

from .go_adapter import GoCoreClient


@dataclass(frozen=True)
class VirtualKey:
    key_id: str
    secret: str

    def headers(self) -> dict[str, str]:
        return {
            "X-VKey-Id": self.key_id,
            "Authorization": f"Bearer {self.secret}",
        }


class SecureGatewayClient:
    """Thin OpenAI-compatible client showing the stable protected request headers.

    HTTP transport is injected by the caller so the SDK remains independent of
    requests/urllib choices and acceptance assertions stay in tests.
    """

    def __init__(
        self,
        transport: Any,
        base_url: str,
        crypto: GoCoreClient,
        client_id: str,
        server_public_key: bytes,
        key_mode: str = "sm2_pubencrypt",
    ):
        self.transport = transport
        self.base_url = base_url.rstrip("/")
        self.crypto = crypto
        self.client_id = client_id
        self.server_public_key = server_public_key
        self.key_mode = key_mode
        self.session_id = ""

    def handshake(self) -> dict[str, Any]:
        started = self.crypto.call(
            "handshake_start",
            client_id=self.client_id,
            server_pub=base64.b64encode(self.server_public_key).decode("ascii"),
            key_mode=self.key_mode,
        )
        response = self.transport.request(
            "POST",
            f"{self.base_url}/gm/handshake",
            json_body=started["hello"],
            headers={"X-Trace-Id": f"trc_sdk_{int(time.time()*1000)}"},
        )
        if response.status != 200:
            raise RuntimeError(f"handshake failed: HTTP {response.status}")
        session = self.crypto.call(
            "handshake_finish",
            handshake_id=started["handshake_id"],
            server_hello=response.json(),
        )
        self.session_id = str(session["session_id"])
        return session

    def chat(self, plaintext: bytes, vkey: VirtualKey, trace_id: str, stream: bool = False) -> Any:
        response, _ = self.request_chat(plaintext, vkey, trace_id, legacy_identity_headers=True)
        return response

    def request_chat(
        self, plaintext: bytes, vkey: VirtualKey, trace_id: str, *, legacy_identity_headers: bool = False
    ) -> tuple[Any, dict[str, Any]]:
        """Send an encrypted request and return the context needed to open its response."""
        if not self.session_id:
            raise RuntimeError("handshake is required")
        ts = int(time.time() * 1000)
        context = {
            "session_id": self.session_id,
            "trace_id": trace_id,
            "ts": ts,
            "method": "POST",
            "path": "/v1/chat/completions",
        }
        sealed = self.crypto.call(
            "seal",
            session_id=self.session_id,
            plaintext=base64.b64encode(plaintext).decode("ascii"),
            context=context,
        )
        context["seq"] = int(sealed["x_seq"])
        headers = {
            "X-Session-Id": self.session_id,
            "X-Trace-Id": trace_id,
            "X-Seq": str(sealed["x_seq"]),
            "X-Ts": str(ts),
            "X-Auth": sealed["x_auth"],
            **vkey.headers(),
        }
        if legacy_identity_headers:
            headers.update({"X-App": "sdk", "X-User": "sdk-user"})
        response = self.transport.request(
            "POST",
            f"{self.base_url}/v1/chat/completions",
            json_body=sealed["envelope"],
            headers=headers,
        )
        return response, context
