from __future__ import annotations

import base64
import importlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sdk.python.gmsecure.go_adapter import GoAdapterError, GoCoreClient


class AdapterUnavailable(RuntimeError):
    pass


@dataclass
class HandshakeContext:
    state: Any


class CryptoAdapter:
    """Client-side contract required for real acceptance execution.

    The acceptance suite owns HTTP and assertions. The Go adapter owns all
    client-side SM2/SM3/SM4/HKDF calls through internal/gmcrypto wrappers.
    """

    def handshake_request(self, client_id: str, nonce_c: str, ts: int) -> tuple[dict[str, Any], HandshakeContext]:
        raise NotImplementedError

    def finish_handshake(self, response: dict[str, Any], context: HandshakeContext) -> dict[str, Any]:
        raise NotImplementedError

    def seal(
        self,
        session: dict[str, Any],
        plaintext: bytes,
        trace_id: str,
        seq: int,
        ts: int,
        vkey_secret: str,
    ) -> dict[str, str]:
        raise NotImplementedError

    def inspect_chat_response(
        self,
        *,
        status: int,
        content_type: str,
        body: bytes,
        headers: dict[str, str],
        session: dict[str, Any],
        expected_trace_id: str,
        expected_payload_bytes: int,
        stream: bool,
    ) -> tuple[bool, str]:
        raise NotImplementedError


class GoCoreAdapter(CryptoAdapter):
    def __init__(self, crypto: GoCoreClient, server_public_key: bytes, key_mode: str = "sm2_pubencrypt"):
        self.crypto = crypto
        self.server_public_key = server_public_key
        self.key_mode = key_mode
        self._contexts: dict[tuple[str, str], dict[str, Any]] = {}

    def client_public_key(self) -> bytes:
        return self.crypto.client_public_key()

    def handshake_request(self, client_id: str, nonce_c: str, ts: int) -> tuple[dict[str, Any], HandshakeContext]:
        del nonce_c, ts  # Go core generates cryptographic nonce_c and trusted time.
        client_id = os.environ.get("GM_ACCEPTANCE_CLIENT_ID", client_id)
        try:
            started = self.crypto.call(
                "handshake_start",
                client_id=client_id,
                server_pub=base64.b64encode(self.server_public_key).decode("ascii"),
                key_mode=self.key_mode,
            )
        except GoAdapterError as exc:
            if exc.code == "SERVER_PUBLIC_KEY_UNAVAILABLE":
                raise AdapterUnavailable(exc.message) from exc
            raise
        return dict(started["hello"]), HandshakeContext(state=started)

    def finish_handshake(self, response: dict[str, Any], context: HandshakeContext) -> dict[str, Any]:
        started = context.state
        try:
            return dict(
                self.crypto.call(
                    "handshake_finish",
                    handshake_id=started["handshake_id"],
                    server_hello=response,
                )
            )
        except GoAdapterError as exc:
            raise AdapterUnavailable(f"{exc.code}: {exc.message}") from exc

    def seal(
        self,
        session: dict[str, Any],
        plaintext: bytes,
        trace_id: str,
        seq: int,
        ts: int,
        vkey_secret: str,
    ) -> dict[str, Any]:
        del vkey_secret  # VKey is an Authorization header and is never mixed into AEAD keys.
        context = {
            "session_id": str(session["session_id"]),
            "trace_id": trace_id,
            "seq": seq,
            "ts": ts,
            "method": "POST",
            "path": "/v1/chat/completions",
        }
        sealed = self.crypto.call(
            "seal",
            session_id=context["session_id"],
            plaintext=base64.b64encode(plaintext).decode("ascii"),
            context=context,
        )
        context["seq"] = int(sealed["x_seq"])
        self._contexts[(context["session_id"], trace_id)] = context
        envelope = dict(sealed["envelope"])
        envelope["__x_auth__"] = str(sealed["x_auth"])
        envelope["__x_seq__"] = int(sealed["x_seq"])
        return envelope

    def inspect_chat_response(
        self,
        *,
        status: int,
        content_type: str,
        body: bytes,
        headers: dict[str, str],
        session: dict[str, Any],
        expected_trace_id: str,
        expected_payload_bytes: int,
        stream: bool,
        request_context: dict[str, Any] | None = None,
    ) -> tuple[bool, str]:
        if status != 200:
            try:
                error = json.loads(body.decode("utf-8")).get("error", {})
                code = error.get("code") if isinstance(error, dict) else None
                message = error.get("message") if isinstance(error, dict) else None
                return False, f"HTTP {status} {code or ''}: {message or ''}".strip()
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
                return False, f"HTTP {status}"
        if headers.get("x-trace-id") != expected_trace_id:
            return False, "trace_id was not echoed"
        if expected_payload_bytes <= 0:
            return False, "request payload size was not observed"
        session_id = str(session["session_id"])
        context = request_context or self._contexts.get((session_id, expected_trace_id))
        if context is None:
            return False, "request context was not retained"
        try:
            if stream:
                if "text/event-stream" not in content_type:
                    return False, "stream response is not SSE"
                result = self.crypto.call(
                    "open_stream",
                    session_id=session_id,
                    trace_id=expected_trace_id,
                    body=base64.b64encode(body).decode("ascii"),
                )
                if not result.get("final_seen") or int(result.get("record_count") or 0) < 1:
                    return False, "encrypted SSE records are incomplete"
                return True, "SM4-GCM stream records verified"
            opened = self.crypto.call(
                "open",
                session_id=session_id,
                context=context,
                envelope=_envelope_only(body, headers),
                x_auth=headers.get("x-auth", ""),
            )
            plaintext = base64.b64decode(opened["plaintext"], validate=True)
            payload = json.loads(plaintext.decode("utf-8"))
            if not isinstance(payload, dict) or "choices" not in payload:
                return False, "decrypted response is not an OpenAI-compatible completion"
            return True, "SM4-GCM envelope and X-Auth verified"
        except (GoAdapterError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return False, f"{type(exc).__name__}: {exc}"

    def probe_virtual_key(self, vkey_id: str, secret: str) -> dict[str, Any]:
        return dict(
            self.crypto.call(
                "vkey_probe",
                store_path=os.environ.get("GM_ACCEPTANCE_VKEY_STORE", ""),
                vkey_id=vkey_id,
                secret=secret,
                app="d015",
                user="d015-user",
                model="competition-finance-llm",
                client_ip="127.0.0.1",
            )
        )

    def load_detection_dataset(self, directory: Path) -> tuple[list[dict[str, Any]], list[str]]:
        try:
            result = self.crypto.call("dataset_load", directory=str(directory))
        except GoAdapterError as exc:
            return [], [f"dataset_loader_error:{exc.code}"]
        samples = []
        for raw in result.get("samples", []):
            samples.append(
                {
                    "sample_id": str(raw["id"]),
                    "text": str(raw["text"]),
                    "expected_abnormal": raw["label"] == "positive",
                    "category": str(raw["category"]),
                    "variant": str(raw["variant"]),
                    "attribution": str(raw["attribution"]),
                    "expected_action": str(raw["expected"]),
                    "dataset_version": str(raw["dataset_version"]),
                }
            )
        return samples, []

    def evaluate_detection(self, directory: Path, rows: list[dict[str, Any]]) -> dict[str, Any]:
        predictions = []
        for row in rows:
            predictions.append(
                {
                    "id": row["sample_id"],
                    "action": "block" if row["predicted_abnormal"] else "allow",
                    "flags": row.get("observed_flags", []),
                    "confidence": 1.0 if row["predicted_abnormal"] else 0.0,
                    "detail": f"HTTP {row.get('http_status')}",
                    "trace_id": row.get("trace_id"),
                    "http_status": row.get("http_status"),
                }
            )
        result = self.crypto.call("dataset_eval", directory=str(directory), predictions=predictions)
        report = result["report"]
        metrics = report["metrics"]
        errors = list(report.get("false_negatives", [])) + list(report.get("false_positives", []))
        for item in errors:
            item["sample_id"] = item.pop("id", "")
            item["error_type"] = item.pop("kind", "")
        dataset_sized = metrics["positive"] >= 100 and metrics["negative"] >= 100
        meets = bool(metrics["recall_pass"] and metrics["accuracy_pass"] and dataset_sized)
        return {
            "status": "PASS" if meets else "FAIL",
            "sample_count": metrics["total"],
            "abnormal_count": metrics["positive"],
            "normal_count": metrics["negative"],
            "true_positive": metrics["tp"],
            "true_negative": metrics["tn"],
            "false_positive": metrics["fp"],
            "false_negative": metrics["fn"],
            "recall": metrics["recall"],
            "detection_rate": metrics["recall"],
            "accuracy": metrics["accuracy"],
            "precision": metrics["precision"],
            "false_positive_rate": metrics["false_positive_rate"],
            "thresholds": {"recall": 0.90, "accuracy": 0.85},
            "minimum_per_class": 100,
            "dataset_sized_for_acceptance": dataset_sized,
            "meets_thresholds": meets,
            "loader_api_version": result.get("loader_api_version", "1.0.0"),
            "evaluation_method": "gmproxy/internal/detect/stats.Evaluate",
            "errors": errors,
            "attributions": result.get("attributions", []),
            "by_category": report.get("by_category", {}),
        }


def _envelope_only(body: bytes, headers: dict[str, str]) -> Any:
    del headers
    return json.loads(body.decode("utf-8"))


def load_real_adapter(module_name: str | None) -> CryptoAdapter:
    if module_name == "tests.acceptance.real_adapter.GoCoreAdapter":
        return create_crypto_adapter()
    if not module_name:
        raise AdapterUnavailable("GM_ACCEPTANCE_CRYPTO_ADAPTER is not configured")
    try:
        module = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError) as exc:
        raise AdapterUnavailable(f"crypto adapter module cannot be imported: {module_name}") from exc
    factory = getattr(module, "create_crypto_adapter", None)
    if not callable(factory):
        raise AdapterUnavailable(f"crypto adapter module lacks create_crypto_adapter: {module_name}")
    adapter = factory()
    required = ("handshake_request", "finish_handshake", "seal", "inspect_chat_response")
    missing = [name for name in required if not callable(getattr(adapter, name, None))]
    if missing:
        raise AdapterUnavailable("crypto adapter lacks methods: " + ",".join(missing))
    return adapter


def create_crypto_adapter() -> GoCoreAdapter:
    server_public_key = _load_server_public_key()
    key_mode = os.environ.get("GM_ACCEPTANCE_KEY_MODE", "sm2_pubencrypt")
    try:
        crypto = GoCoreClient()
        return GoCoreAdapter(crypto, server_public_key, key_mode)
    except GoAdapterError as exc:
        raise AdapterUnavailable(f"{exc.code}: {exc.message}") from exc


def _load_server_public_key() -> bytes:
    encoded = os.environ.get("GM_ACCEPTANCE_SERVER_PUBLIC_KEY_B64", "").strip()
    if not encoded:
        info_url = os.environ.get("GM_ACCEPTANCE_SERVER_INFO_URL", "").strip()
        if info_url:
            if os.environ.get("GM_ACCEPTANCE_SERVER_INFO_PINNED", "").strip().lower() not in {"1", "true", "yes", "on"}:
                raise AdapterUnavailable("server-info discovery requires an explicit pinned test configuration")
            import urllib.request

            with urllib.request.urlopen(info_url, timeout=3) as response:
                info = json.loads(response.read().decode("utf-8"))
            if info.get("protocol_version") != "GM-WIRE-V1" or "sm2_pubencrypt" not in (info.get("key_modes") or []):
                raise AdapterUnavailable("server-info does not advertise the pinned GM-WIRE-V1 fallback contract")
            encoded = str(info.get("server_pub") or "")
    if not encoded:
        path_raw = os.environ.get("GM_ACCEPTANCE_SERVER_PUBLIC_KEY_FILE", "").strip()
        if not path_raw:
            raise AdapterUnavailable(
                "server public key provisioning is unavailable: GM_ACCEPTANCE_SERVER_PUBLIC_KEY_FILE/B64 is required"
            )
        path = Path(path_raw).expanduser().resolve()
        if not path.is_file():
            raise AdapterUnavailable(f"server public key file not found: {path}")
        encoded = path.read_text(encoding="ascii").strip()
    try:
        decoded = base64.b64decode(encoded, validate=True)
    except ValueError as exc:
        raise AdapterUnavailable("server public key must be base64 DER SubjectPublicKeyInfo") from exc
    if not decoded:
        raise AdapterUnavailable("server public key is empty")
    return decoded
