from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def _bool_env(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class AcceptanceConfig:
    mode: str
    data_base_url: str
    admin_base_url: str
    output_dir: Path
    timeout_seconds: float
    verify_tls: bool
    ca_file: Path | None
    crypto_adapter_module: str | None
    detection_dataset_dir: Path
    mock_dataset: Path
    auth_header: str
    auth_scheme: str
    admin_user: str | None
    admin_password: str | None

    @classmethod
    def from_args(cls, mode: str, output_dir: str | None) -> "AcceptanceConfig":
        root = ROOT
        ca_raw = os.environ.get("GM_ACCEPTANCE_CA_FILE")
        output = Path(output_dir) if output_dir else root / "docs" / "testing" / "reports"
        return cls(
            mode=mode,
            data_base_url=os.environ.get("GM_ACCEPTANCE_DATA_URL", "https://127.0.0.1:8443").rstrip("/"),
            admin_base_url=os.environ.get("GM_ACCEPTANCE_ADMIN_URL", "https://127.0.0.1:9090").rstrip("/"),
            output_dir=output,
            timeout_seconds=float(os.environ.get("GM_ACCEPTANCE_TIMEOUT_SECONDS", "5")),
            verify_tls=not _bool_env("GM_ACCEPTANCE_INSECURE_TLS", False),
            ca_file=Path(ca_raw).expanduser().resolve() if ca_raw else None,
            crypto_adapter_module=os.environ.get("GM_ACCEPTANCE_CRYPTO_ADAPTER") or None,
            detection_dataset_dir=Path(
                os.environ.get("GM_ACCEPTANCE_DETECTION_DIR", str(root / "testdata" / "detection"))
            ).expanduser().resolve(),
            mock_dataset=root / "tests" / "fixtures" / "detection" / "mock-detection-samples.jsonl",
            auth_header=os.environ.get("GM_ACCEPTANCE_AUTH_HEADER", "Authorization"),
            auth_scheme=os.environ.get("GM_ACCEPTANCE_AUTH_SCHEME", "Bearer"),
            admin_user=os.environ.get("GM_ACCEPTANCE_ADMIN_USER"),
            admin_password=os.environ.get("GM_ACCEPTANCE_ADMIN_PASSWORD"),
        )

    def target_dict(self) -> dict[str, object]:
        return {
            "data_base_url": self.data_base_url,
            "admin_base_url": self.admin_base_url,
            "timeout_seconds": self.timeout_seconds,
            "tls_verification": self.verify_tls,
            "ca_file_configured": bool(self.ca_file),
            "crypto_adapter_module": self.crypto_adapter_module or "",
            "detection_dataset_dir": str(self.detection_dataset_dir),
            "mock_dataset": str(self.mock_dataset),
            "auth_header": self.auth_header,
            "auth_scheme": self.auth_scheme,
            "admin_credentials_configured": bool(self.admin_user and self.admin_password),
        }