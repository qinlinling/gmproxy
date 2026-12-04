from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sdk.python.gmsecure.go_adapter import GoCoreClient  # noqa: E402
from sdk.python.gmsecure.http_client import SecureGatewayClient, VirtualKey  # noqa: E402
from tests.acceptance.config import AcceptanceConfig  # noqa: E402
from tests.acceptance.http_transport import HttpTransport  # noqa: E402
from tests.acceptance.real_adapter import GoCoreAdapter  # noqa: E402

DATA_PORT = 18443
ADMIN_PORT = 19090
MOCK_PORT = 19001
CLIENT_ID = "m10-real-client"
CAPTURE_MODEL = "m10-mask-capture"
TEST_PHONE = "13800138000"


class CaptureHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.observed.append(
            (
                self.headers.get("X-Trace-Id"),
                body.get("messages") == [{"role": "user", "content": "Contact [PII_PHONE]"}],
                not any(header in self.headers for header in ("Authorization", "X-Auth", "X-VKey-Id")),
            )
        )
        response = b'{"choices":[{"message":{"role":"assistant","content":"ok"}}]}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, *args) -> None:
        pass


def native_env() -> dict[str, str]:
    env = os.environ.copy()
    if os.name == "nt":
        tongsuo = env.get("TONGSUO_ROOT", r"C:\msys64\opt\tongsuo")
        mingw = env.get("MINGW64_BIN", r"C:\msys64\mingw64\bin")
        env.update(
            {
                "TONGSUO_ROOT": tongsuo,
                "MINGW64_BIN": mingw,
                "PATH": f"{mingw};{tongsuo}\\bin;{env.get('PATH', '')}",
                "CGO_ENABLED": "1",
                "CC": "gcc",
                "CGO_CFLAGS": f"-I{tongsuo.replace(chr(92), '/')}/include",
                "CGO_LDFLAGS": f"-L{tongsuo.replace(chr(92), '/')}/lib -lcrypto",
            }
        )
        return env

    tongsuo = env.get("TONGSUO_ROOT", str(Path.home() / ".local" / "tongsuo"))
    go_bin = env.get("GO_BIN_DIR", str(Path.home() / ".local" / "go" / "bin"))
    gcc = shutil.which("gcc") or "/usr/bin/gcc"
    mingw = env.get("MINGW64_BIN", str(Path(gcc).parent))
    env.update(
        {
            "TONGSUO_ROOT": tongsuo,
            "MINGW64_BIN": mingw,
            "PATH": f"{go_bin}:{mingw}:{tongsuo}/bin:{env.get('PATH', '/usr/bin:/bin')}",
            "LD_LIBRARY_PATH": f"{tongsuo}/lib:{env.get('LD_LIBRARY_PATH', '')}",
            "CGO_ENABLED": "1",
            "CC": gcc,
            "CGO_CFLAGS": f"-I{tongsuo}/include -Wno-deprecated-declarations",
            "CGO_LDFLAGS": f"-L{tongsuo}/lib -lcrypto",
        }
    )
    return env

def build(run_dir: Path, env: dict[str, str], *, smoke_only: bool = False) -> dict[str, str]:
    bin_dir = run_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    targets = {
        "gateway": "cmd/gateway",
        "admin": "cmd/admin",
        "mockllm": "cmd/mockllm",
        "gm-client-adapter": "tests/acceptance/go-adapter",
    }
    if smoke_only:
        targets["auditverify"] = "cmd/auditverify"
    commands = []
    binaries = {}
    for name, package in targets.items():
        output = bin_dir / f"{name}.exe"
        command = ["go", "build", "-o", str(output), f"./{package}"]
        commands.append(" ".join(command))
        completed = subprocess.run(command, cwd=ROOT, env=env, text=True, capture_output=True)
        if completed.returncode != 0:
            raise RuntimeError(f"build failed for {package}: {completed.stderr[-2000:]}")
        binaries[name] = str(output)
    (run_dir / "commands.json").write_text(json.dumps(commands, ensure_ascii=False, indent=2), encoding="utf-8")
    return binaries


def write_policy(run_dir: Path, capture_port: int | None = None) -> Path:
    capture_route = ""
    if capture_port is not None:
        capture_route = f"""  - name: mask-capture
    endpoint: http://127.0.0.1:{capture_port}
    models: [{CAPTURE_MODEL}]
    timeout_ms: 30000
"""
    policy = f"""version: 1
upstreams:
  - name: mock-real
    endpoint: http://127.0.0.1:{MOCK_PORT}
    models: [competition-finance-llm]
    timeout_ms: 30000
{capture_route}detection:
  l1_sync:
    pii_patterns: [idcard, phone, bankcard, aksk]
    prompt_injection: true
    max_input_bytes: 65536
    regex_timeout_ms: 5
  l2_async:
    entropy_check: true
    entropy_threshold: 4.5
    auto_fuse_on_inject: true
masking:
  prompt_preview_len: 80
  store_vault: false
audit:
  queue_size: 8192
  batch_size: 64
  flush_interval_ms: 200
  overflow: local_fallback
session:
  ttl_minutes: 30
  replay_window_sec: 300
  nonce_cache_max: 1000000
ratelimit:
  default_qps: 10
  burst: 20
"""
    path = run_dir / "policy.yaml"
    path.write_text(policy, encoding="utf-8")
    return path


def server_key_provisioning_probe(server_pub_file: Path) -> dict[str, object]:
    import urllib.request

    with urllib.request.urlopen(f"http://127.0.0.1:{DATA_PORT}/gm/server-info", timeout=3) as response:
        info = json.loads(response.read().decode("utf-8"))
    pinned = server_pub_file.read_text(encoding="ascii").strip()
    return {
        "protocol_version": info.get("protocol_version"),
        "key_modes": info.get("key_modes"),
        "pinned_file_matches_server_info": pinned == info.get("server_pub"),
        "pinned_source": "GM_SERVER_PUBLIC_KEY_FILE local test provisioning",
    }


def admin_vkey_contract_probe(env: dict[str, str]) -> dict[str, object]:
    import base64 as b64
    import urllib.error
    import urllib.request

    admin_url = f"http://127.0.0.1:{ADMIN_PORT}"
    auth = "Basic " + b64.b64encode(f"admin:{env['GM_ADMIN_BASIC_PASSWORD']}".encode()).decode("ascii")
    body = json.dumps(
        {
            "scope": {"app": "d015", "user": "d015-user", "models": ["competition-finance-llm"]},
            "rate_limit_qps": 1000,
            "quota_tokens_day": 1000000,
            "labels": {"purpose": "contract-probe"},
        },
        separators=(",", ":"),
    ).encode()
    request = urllib.request.Request(
        admin_url + "/admin/v1/vkeys",
        data=body,
        method="POST",
        headers={"Authorization": auth, "Content-Type": "application/json", "X-Trace-Id": "trc_contract_probe"},
    )
    result: dict[str, object] = {"expected_data_headers": ["X-VKey-Id", "Authorization: Bearer <secret>"]}
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            payload = json.loads(response.read().decode("utf-8"))
            result["issue_status"] = response.status
    except urllib.error.HTTPError as exc:
        payload = json.loads(exc.read().decode("utf-8"))
        result["issue_status"] = exc.code
    except Exception as exc:
        result["issue_error"] = f"{type(exc).__name__}: {exc}"
        return result
    record = payload.get("vkey") if isinstance(payload.get("vkey"), dict) else payload
    key_id = str(record.get("vkey_id") or record.get("id") or "")
    secret = str(payload.get("secret") or "")
    result["response_contract"] = {"vkey_id": key_id, "secret_present": bool(secret), "nested_vkey": "vkey" in payload}
    if key_id and secret:
        result["data_request_headers"] = {"X-VKey-Id": key_id, "Authorization": "Bearer <redacted>"}
        revoke = urllib.request.Request(
            admin_url + f"/admin/v1/vkeys/{key_id}:revoke",
            data=b"{}",
            method="POST",
            headers={"Authorization": auth, "Content-Type": "application/json", "X-Trace-Id": "trc_contract_revoke"},
        )
        try:
            with urllib.request.urlopen(revoke, timeout=3) as response:
                result["revoke_status"] = response.status
        except urllib.error.HTTPError as exc:
            result["revoke_status"] = exc.code
        except Exception as exc:
            result["revoke_error"] = f"{type(exc).__name__}: {exc}"
    return result


def wait_http(url: str, timeout: float = 10.0) -> bool:
    import urllib.error
    import urllib.request

    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                if response.status == 200:
                    return True
        except urllib.error.HTTPError as exc:
            if exc.code in {401, 403}:
                return True
        except Exception:
            pass
        time.sleep(0.1)
    return False


def issue_smoke_key(
    config: AcceptanceConfig,
    transport: HttpTransport,
    label: str,
    model: str,
    quota: int = 1_000_000,
) -> VirtualKey | None:
    credentials = base64.b64encode(f"{config.admin_user}:{config.admin_password}".encode()).decode()
    response = transport.request(
        "POST",
        f"{config.admin_base_url}/admin/v1/vkeys",
        json_body={
            "scope": {"app": "d015", "user": "d015-user", "models": [model]},
            "rate_limit_qps": 1000,
            "quota_tokens_day": quota,
            "labels": {"purpose": label},
        },
        headers={"Authorization": f"Basic {credentials}"},
    )
    print(f"issue virtual key ({label}) HTTP {response.status}")
    if response.status not in (200, 201):
        return None
    issued = response.json()
    key = issued.get("vkey", issued)
    key_id = key.get("vkey_id") or key.get("id")
    secret = issued.get("secret")
    return VirtualKey(key_id, secret) if key_id and secret else None


def run_smoke(
    config: AcceptanceConfig, adapter: GoCoreAdapter, capture: HTTPServer
) -> tuple[int, dict[str, tuple[int, str]]]:
    transport = HttpTransport(config.timeout_seconds, config.verify_tls, config.ca_file)
    client = SecureGatewayClient(
        transport, config.data_base_url, adapter.crypto, CLIENT_ID, adapter.server_public_key
    )
    session = client.handshake()
    print("handshake HTTP 200")
    model = "competition-finance-llm"
    key = issue_smoke_key(config, transport, "smoke", model)
    if key is None:
        return 1, {}
    passed = True
    traces = {}
    for label, stream in (("json", False), ("sse", True)):
        trace_id = "trc_smoke_" + secrets.token_hex(8)
        payload = json.dumps(
            {"model": model, "stream": stream, "messages": [{"role": "user", "content": "ping"}]}
        ).encode()
        response, context = client.request_chat(payload, key, trace_id)
        valid, _ = adapter.inspect_chat_response(
            status=response.status,
            content_type=response.headers.get("content-type", ""),
            body=response.body,
            headers=response.headers,
            session=session,
            expected_trace_id=trace_id,
            expected_payload_bytes=len(payload),
            stream=stream,
            request_context=context,
        )
        print(f"{label} HTTP {response.status}, verified={valid}")
        traces[trace_id] = (200, "allow")
        passed = passed and valid
    mask_payload = json.dumps(
        {"model": CAPTURE_MODEL, "messages": [{"role": "user", "content": "Contact " + TEST_PHONE}]}
    ).encode("utf-8")
    trace_id = "trc_smoke_" + secrets.token_hex(8)
    response, _ = client.request_chat(mask_payload, key, trace_id)
    denied = response.status == 403 and not capture.observed
    print(f"outside virtual key scope HTTP {response.status}, verified={denied}")
    traces[trace_id] = (403, "block")
    passed = passed and denied
    key = issue_smoke_key(config, transport, "mask", CAPTURE_MODEL)
    if key is None:
        return 1, traces
    trace_id = "trc_smoke_" + secrets.token_hex(8)
    response, _ = client.request_chat(mask_payload, key, trace_id)
    masked = response.status == 200 and capture.observed == [(trace_id, True, True)]
    print(f"mask HTTP {response.status}, verified={masked}")
    traces[trace_id] = (200, "mask")
    passed = passed and masked
    key = issue_smoke_key(config, transport, "quota", model, quota=1)
    if key is None:
        return 1, traces
    quota_payload = json.dumps(
        {"model": model, "messages": [{"role": "user", "content": "quota probe"}]}
    ).encode()
    trace_id = "trc_smoke_" + secrets.token_hex(8)
    response, _ = client.request_chat(quota_payload, key, trace_id)
    limited = response.status == 429 and bool(response.json().get("error", {}).get("reason_code"))
    print(f"quota HTTP {response.status}, verified={limited}")
    traces[trace_id] = (429, "block")
    passed = passed and limited
    return int(not passed), traces


def verify_smoke_audit(
    executable: str,
    audit_file: Path,
    env: dict[str, str],
    *,
    expected_traces: dict[str, tuple[int, str]] | None = None,
) -> bool:
    deadline = time.monotonic() + 5
    entries = 0
    while time.monotonic() < deadline:
        if audit_file.is_file():
            verified = subprocess.run(
                [executable, "-file", str(audit_file), "-json"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
            )
            if verified.stdout and verified.returncode == 0:
                entries = json.loads(verified.stdout)["entries"]
                if entries and expected_traces is None:
                    break
                if expected_traces:
                    try:
                        records = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()]
                    except json.JSONDecodeError:
                        pass
                    else:
                        observed = {
                            entry["trace_id"]: (entry.get("status"), entry.get("action")) for entry in records
                        }
                        if expected_traces.items() <= observed.items() and all(
                            not entry.get("prompt_preview") for entry in records
                        ):
                            break
        time.sleep(0.1)
    else:
        print(f"auditverify {audit_file.name}: verified=False, entries={entries}")
        return False
    print(f"auditverify {audit_file.name}: verified=True, entries={entries}")
    return True


def run_stack(smoke_dir: Path | None = None) -> int:
    run_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + secrets.token_hex(3)
    run_dir = smoke_dir or ROOT / "tests" / ".tmp" / "real-stack" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    env = native_env()
    commands = []
    processes = []
    adapter = None
    capture = None
    capture_thread = None
    report = {
        "run_id": run_id,
        "execution_mode": "real",
        "real_acceptance": False,
        "processes": {},
        "commands": commands,
    }
    try:
        env["GOGC"] = "off"
        os.environ.update(env)
        binaries = build(run_dir, env, smoke_only=smoke_dir is not None)
        commands.extend(json.loads((run_dir / "commands.json").read_text(encoding="utf-8")))
        commands.append("python -B tests/acceptance/run_real_stack.py")
        commands.append("python -B tests/acceptance/run_d015_acceptance.py --mode real")
        if smoke_dir is not None:
            capture = HTTPServer(("127.0.0.1", 0), CaptureHandler)
            capture.observed = []
            capture_thread = threading.Thread(target=capture.serve_forever, daemon=True)
            capture_thread.start()
        policy = write_policy(run_dir, capture.server_port if capture is not None else None)
        adapter = GoCoreClient(binaries["gm-client-adapter"])
        client_pub = adapter.client_public_key()
        server_pub_file = run_dir / "server-public-key.b64"
        client_keys = run_dir / "client-keys.json"
        client_keys.write_text(json.dumps({CLIENT_ID: base64.b64encode(client_pub).decode("ascii")}), encoding="utf-8")
        client_identities = run_dir / "client-identities.json"
        client_identities.write_text(
            json.dumps({CLIENT_ID: {"app": "d015", "user": "d015-user"}}), encoding="utf-8"
        )
        admin_password = secrets.token_urlsafe(24)
        runtime_env = env.copy()
        runtime_env["GOGC"] = "off"
        runtime_env.update(
            {
                "GM_POLICY": str(policy),
                "GM_CLIENT_KEYS_FILE": str(client_keys),
                "GM_CLIENT_IDENTITIES_FILE": str(client_identities),
                "GM_SERVER_PUBLIC_KEY_FILE": str(server_pub_file),
                "GM_VKEY_STORE": str(run_dir / "vkeys.sqlite"),
                "GM_VKEY_INVALIDATION_FILE": str(run_dir / "vkey-invalidation.jsonl"),
                "GM_AUDIT_DIR": str(run_dir / "audit"),
                "GM_DATA_ADDR": f"127.0.0.1:{DATA_PORT}",
                "GM_ADMIN_ADDR": f"127.0.0.1:{ADMIN_PORT}",
                "GM_UPSTREAM_URL": f"http://127.0.0.1:{MOCK_PORT}",
                "GM_ADMIN_BASIC_USER": "admin",
                "GM_ADMIN_BASIC_PASSWORD": admin_password,
                "GM_AUDIT_USER_SALT": secrets.token_urlsafe(24),
                "GM_MASTER_KEK": secrets.token_hex(16),
            }
        )
        if smoke_dir is not None:
            runtime_env["GM_PII_ACTION"] = "mask"
        logs = run_dir / "logs"
        logs.mkdir(exist_ok=True)
        for name in ("mockllm", "admin", "gateway"):
            stdout = (logs / f"{name}.out").open("w", encoding="utf-8")
            stderr = (logs / f"{name}.err").open("w", encoding="utf-8")
            args = [binaries[name]]
            if name == "mockllm":
                args += ["-addr", f"127.0.0.1:{MOCK_PORT}"]
            proc = subprocess.Popen(
                args,
                cwd=ROOT,
                env=runtime_env,
                stdout=stdout,
                stderr=stderr,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            processes.append((name, proc, stdout, stderr))
            report["processes"][name] = {"pid": proc.pid, "args": args}
        if not wait_http(f"http://127.0.0.1:{MOCK_PORT}/healthz"):
            raise RuntimeError("mockllm did not become ready")
        if not wait_http(f"http://127.0.0.1:{ADMIN_PORT}/admin/v1/vkeys"):
            raise RuntimeError("admin did not become ready")
        if not wait_http(f"http://127.0.0.1:{DATA_PORT}/healthz"):
            raise RuntimeError("gateway did not become ready")

        os.environ["GM_ACCEPTANCE_DATA_URL"] = f"http://127.0.0.1:{DATA_PORT}"
        os.environ["GM_ACCEPTANCE_ADMIN_URL"] = f"http://127.0.0.1:{ADMIN_PORT}"
        os.environ["GM_ACCEPTANCE_INSECURE_TLS"] = "1"
        os.environ["GM_ACCEPTANCE_CLIENT_ID"] = CLIENT_ID
        os.environ["GM_ACCEPTANCE_ADMIN_USER"] = "admin"
        os.environ["GM_ACCEPTANCE_ADMIN_PASSWORD"] = admin_password
        os.environ["GM_ACCEPTANCE_SERVER_PUBLIC_KEY_FILE"] = str(server_pub_file)
        os.environ["GM_ACCEPTANCE_VKEY_STORE"] = str(run_dir / "vkeys.sqlite")
        os.environ["GM_ACCEPTANCE_SERVER_INFO_URL"] = f"http://127.0.0.1:{DATA_PORT}/gm/server-info"
        os.environ["GM_ACCEPTANCE_SERVER_INFO_PINNED"] = "1"
        os.environ["GM_ACCEPTANCE_CRYPTO_ADAPTER"] = "tests.acceptance.real_adapter.GoCoreAdapter"
        os.environ["GM_ACCEPTANCE_DETECTION_DIR"] = str(ROOT / "testdata" / "detection")
        crypto_adapter = GoCoreAdapter(
            adapter,
            base64.b64decode(server_pub_file.read_text(encoding="ascii").strip(), validate=True),
            "sm2_pubencrypt",
        )
        if smoke_dir is not None:
            config = AcceptanceConfig.from_args("real", str(smoke_dir))
            smoke_status, traces = run_smoke(config, crypto_adapter, capture)
            if smoke_status:
                return smoke_status
            audit_dir = run_dir / "audit"
            admin_verified = verify_smoke_audit(binaries["auditverify"], audit_dir / "audit.jsonl", env)
            data_verified = verify_smoke_audit(
                binaries["auditverify"], audit_dir / "data.jsonl", env, expected_traces=traces
            )
            return smoke_status or int(not (admin_verified and data_verified))
        from tests.acceptance import runner

        os.environ["GM_ACCEPTANCE_COMMIT"] = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        os.environ["GM_ACCEPTANCE_COMMANDS_JSON"] = json.dumps(commands, ensure_ascii=False)
        try:
            report["server_key_provisioning"] = server_key_provisioning_probe(server_pub_file)
        except Exception as exc:
            report["server_key_provisioning"] = {"error": f"{type(exc).__name__}: {exc}"}
        try:
            report["admin_vkey_contract"] = admin_vkey_contract_probe(runtime_env)
        except Exception as exc:
            report["admin_vkey_contract"] = {"error": f"{type(exc).__name__}: {exc}"}
        config = AcceptanceConfig.from_args("real", str(ROOT / "docs" / "testing" / "reports"))
        runner.ACTIVE_CRYPTO_ADAPTER = crypto_adapter
        result = runner.run(config)
        json_path, markdown_path = runner.write_report(result, config.output_dir)
        report.update(
            {
                "overall_status": result.overall_status,
                "execution_mode": result.execution_mode,
                "real_acceptance": result.real_acceptance,
                "json_report": str(json_path),
                "markdown_report": str(markdown_path),
                "summary": result.to_dict()["summary"],
                "blockers": result.blockers,
            }
        )
        (ROOT / "docs" / "testing" / "reports" / f"real-stack-{run_id}.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        print(json.dumps({k: report[k] for k in ("run_id", "overall_status", "execution_mode", "real_acceptance", "json_report", "markdown_report")}, ensure_ascii=False))
        return 0 if result.overall_status == "PASS" else 2 if result.overall_status == "UNAVAILABLE" else 1
    except Exception as exc:
        if smoke_dir is not None:
            print(f"real stack unavailable ({type(exc).__name__})", file=sys.stderr)
            return 2
        report["error"] = f"{type(exc).__name__}: {exc}"
        report["traceback"] = traceback.format_exc()
        report["overall_status"] = "UNAVAILABLE"
        report["execution_mode"] = "real"
        (ROOT / "docs" / "testing" / "reports" / f"real-stack-{run_id}.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        print(json.dumps(report, ensure_ascii=False))
        return 2
    finally:
        if smoke_dir is None and "runner" in locals():
            runner.ACTIVE_CRYPTO_ADAPTER = None
        if adapter is not None:
            adapter.close()
        for _, proc, stdout, stderr in reversed(processes):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            stdout.close()
            stderr.close()
        if capture_thread is not None:
            capture.shutdown()
            capture_thread.join()
        if capture is not None:
            capture.server_close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--smoke-only", action="store_true", help="verify one JSON and one SSE response")
    args = parser.parse_args()
    if args.smoke_only or not (Path(__file__).parent / "runner.py").is_file():
        with tempfile.TemporaryDirectory(prefix="gmproxy-smoke-") as run_dir:
            return run_stack(Path(run_dir))
    return run_stack()


if __name__ == "__main__":
    raise SystemExit(main())
