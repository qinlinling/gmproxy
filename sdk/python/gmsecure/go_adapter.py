from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
DEFAULT_BINARY = ROOT / "tests" / "acceptance" / "go-adapter" / "gm-client-adapter.exe"


class GoAdapterError(RuntimeError):
    """Structured adapter error with operation and child return code context."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        operation: str | None = None,
        returncode: int | None = None,
    ) -> None:
        self.code = code
        self.message = message
        self.operation = operation
        self.returncode = returncode
        detail = message
        if operation is not None:
            detail += f"; operation={operation}"
        returncode_text = "running" if returncode is None else str(returncode)
        detail += f"; adapter_returncode={returncode_text}"
        super().__init__(f"{code}: {detail}")


class _PendingOperation:
    def __init__(self, op: str, kind: str) -> None:
        self.op = op
        self.kind = kind
        self.lines: list[str] = []
        self.expected_lines: int | None = None if kind == "batch" else 1
        self.received_lines = 0
        self.batch_header = ""
        self.batch_count: int | None = None
        self.batch_items: list[dict[str, Any] | None] = []
        self.batch_json_line: str | None = None
        self.parse_error: GoAdapterError | None = None
        self.started_ns = 0
        self.write_ns = 0
        self.wait_ns = 0
        self.parse_ns = 0
        self.parse_started_ns: int | None = None
        self.event = threading.Event()
        self.error: GoAdapterError | None = None

    @property
    def complete(self) -> bool:
        return self.event.is_set()


class GoCoreClient:
    """Synchronous JSON-lines client for the in-memory Go crypto adapter.

    Lifecycle order is deterministic: start, serialized calls, drain, graceful
    shutdown, stream close. close() rejects new calls, waits for every admitted
    call and any timed-out child operation to drain, and only then shuts down
    the child.
    """

    def __init__(
        self,
        binary: str | os.PathLike[str] | None = None,
        *,
        call_timeout: float | None = None,
        diagnostics: bool = False,
        shutdown_timeout: float = 5.0,
        terminate_timeout: float = 2.0,
    ) -> None:
        if call_timeout is not None and call_timeout <= 0:
            raise ValueError("call_timeout must be positive or None")
        if shutdown_timeout <= 0 or terminate_timeout <= 0:
            raise ValueError("shutdown_timeout and terminate_timeout must be positive")
        configured = binary or os.environ.get("GM_GO_ADAPTER_BIN") or DEFAULT_BINARY
        self.binary = Path(configured).expanduser().resolve()
        self.call_timeout = call_timeout
        self.diagnostics_enabled = diagnostics
        self.shutdown_timeout = shutdown_timeout
        self.terminate_timeout = terminate_timeout
        if not self.binary.is_file():
            raise self._make_error(
                "ADAPTER_BINARY_UNAVAILABLE",
                str(self.binary),
                operation="start",
                returncode=None,
            )
        try:
            self._process = subprocess.Popen(
                [str(self.binary), "-stdio"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                bufsize=1,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except OSError as exc:
            raise self._make_error(
                "ADAPTER_START_FAILED",
                str(exc),
                operation="start",
                returncode=None,
            ) from exc

        self._lock = threading.Lock()
        self._close_lock = threading.Lock()
        self._state_cond = threading.Condition(threading.RLock())
        self._accepting_calls = True
        self._closing = False
        self._closed = False
        self._active_calls = 0
        self._pending: _PendingOperation | None = None
        self._reader_error: GoAdapterError | None = None
        self._timed_out = False
        self._current_lock_wait_ns = 0
        self._last_call_stats: dict[str, Any] = {}
        self._stdout_thread = threading.Thread(
            target=self._stdout_reader,
            name=f"go-adapter-stdout-{self._process.pid}",
            daemon=True,
        )
        self._stdout_thread.start()

    @staticmethod
    def _make_error(
        code: str,
        message: str,
        *,
        operation: str | None,
        returncode: int | None,
    ) -> GoAdapterError:
        return GoAdapterError(
            code,
            message,
            operation=operation,
            returncode=returncode,
        )

    def _error(
        self,
        code: str,
        message: str,
        operation: str | None,
        *,
        completed: bool = False,
    ) -> GoAdapterError:
        returncode = self._process.poll()
        if completed and returncode is None:
            returncode = 0
        return self._make_error(code, message, operation=operation, returncode=returncode)

    def _stdout_reader(self) -> None:
        assert self._process.stdout is not None
        try:
            while True:
                line = self._process.stdout.readline()
                if line == "":
                    self._on_reader_eof()
                    return
                self._feed_line(line)
        except (OSError, ValueError) as exc:
            failure = self._error(
                "ADAPTER_PROTOCOL_ERROR",
                f"adapter stdout reader failed: {exc}",
                operation="read",
            )
            self._fail_pending(failure)
            with self._state_cond:
                if self._reader_error is None:
                    self._reader_error = failure
                self._state_cond.notify_all()

    def _on_reader_eof(self) -> None:
        returncode = self._process.poll()
        if returncode is None:
            try:
                self._process.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                pass
            returncode = self._process.poll()
        stderr = ""
        if returncode is not None:
            stderr = self._stderr_snapshot()
        lowered = stderr.lower()
        if "panic:" in lowered or "fatal error:" in lowered:
            failure = self._error(
                "ADAPTER_PANIC",
                "Go adapter panicked" + (f": {stderr.strip()[:500]}" if stderr.strip() else ""),
                operation="read",
            )
        elif returncode is not None and returncode != 0:
            failure = self._error(
                "ADAPTER_CHILD_EXIT",
                "Go adapter exited before returning a response",
                operation="read",
            )
        else:
            failure = self._error(
                "ADAPTER_PROTOCOL_EOF",
                "Go adapter closed stdout before returning a response",
                operation="read",
            )
        self._fail_pending(failure)
        with self._state_cond:
            if self._reader_error is None:
                self._reader_error = failure
            self._state_cond.notify_all()

    def _stderr_snapshot(self) -> str:
        stream = self._process.stderr
        if stream is None or stream.closed:
            return ""
        try:
            return stream.read(4000) or ""
        except (OSError, ValueError):
            return ""

    def _feed_line(self, line: str) -> None:
        with self._state_cond:
            pending = self._pending
            if pending is None:
                failure = self._error(
                    "ADAPTER_PROTOCOL_ERROR",
                    "unsolicited adapter response",
                    operation="read",
                    completed=True,
                )
                if self._reader_error is None:
                    self._reader_error = failure
                self._state_cond.notify_all()
                return
            pending.received_lines += 1
            if pending.kind == "batch":
                if self.diagnostics_enabled:
                    pending.parse_started_ns = time.perf_counter_ns()
                self._feed_batch_line_locked(pending, line)
                if pending.parse_started_ns is not None and not pending.complete:
                    pending.parse_ns += time.perf_counter_ns() - pending.parse_started_ns
                    pending.parse_started_ns = None
                return
            pending.lines.append(line)
            if pending.expected_lines is not None and pending.received_lines >= pending.expected_lines:
                self._finish_pending_locked(pending, lines=list(pending.lines))

    def _feed_batch_line_locked(self, pending: _PendingOperation, line: str) -> None:
        if pending.received_lines == 1:
            if line.startswith("SEAL_GENERATED_BATCH\t"):
                try:
                    count = int(line.rstrip("\n").split("\t", 1)[1])
                except (ValueError, IndexError):
                    self._finish_pending_locked(
                        pending,
                        error=self._error(
                            "ADAPTER_PROTOCOL_ERROR",
                            "invalid seal_generated_batch count",
                            operation=pending.op,
                            completed=True,
                        ),
                    )
                    return
                if count < 0:
                    self._finish_pending_locked(
                        pending,
                        error=self._error(
                            "ADAPTER_PROTOCOL_ERROR",
                            "negative seal_generated_batch count",
                            operation=pending.op,
                            completed=True,
                        ),
                    )
                    return
                pending.batch_header = line
                pending.batch_count = count
                pending.batch_items = [None for _ in range(count)]
                pending.expected_lines = 1 + count
                if count == 0:
                    self._finish_pending_locked(pending)
                return
            pending.batch_json_line = line
            pending.expected_lines = 1
            self._finish_pending_locked(pending)
            return

        parts = line.rstrip("\n").split("\t", 4)
        if len(parts) != 5 or parts[0] != "SEAL_GENERATED_BATCH_ITEM":
            if pending.parse_error is None:
                pending.parse_error = self._error(
                    "ADAPTER_PROTOCOL_ERROR",
                    "invalid seal_generated_batch item",
                    operation=pending.op,
                    completed=True,
                )
        else:
            try:
                index = int(parts[1])
                x_seq = int(parts[2])
            except ValueError:
                if pending.parse_error is None:
                    pending.parse_error = self._error(
                        "ADAPTER_PROTOCOL_ERROR",
                        "invalid seal_generated_batch index/X-Seq",
                        operation=pending.op,
                        completed=True,
                    )
                index = -1
                x_seq = 0
            if x_seq <= 0 and pending.parse_error is None:
                pending.parse_error = self._error(
                    "ADAPTER_PROTOCOL_ERROR",
                    "invalid seal_generated_batch X-Seq",
                    operation=pending.op,
                    completed=True,
                )
            if index >= 0 and index < len(pending.batch_items) and pending.batch_items[index] is None:
                pending.batch_items[index] = {
                    "index": index,
                    "x_seq": x_seq,
                    "x_auth": parts[3],
                    "wire_body": parts[4],
                }
            elif pending.parse_error is None:
                pending.parse_error = self._error(
                    "ADAPTER_PROTOCOL_ERROR",
                    "duplicate or out-of-range seal_generated_batch index",
                    operation=pending.op,
                    completed=True,
                )
        if pending.expected_lines is not None and pending.received_lines >= pending.expected_lines:
            self._finish_pending_locked(pending, error=pending.parse_error)

    def _finish_pending_locked(
        self,
        pending: _PendingOperation,
        *,
        lines: list[str] | None = None,
        error: GoAdapterError | None = None,
    ) -> None:
        if pending.complete:
            return
        if pending.parse_started_ns is not None:
            pending.parse_ns += time.perf_counter_ns() - pending.parse_started_ns
            pending.parse_started_ns = None
        if lines is not None:
            pending.lines = lines
        pending.error = error
        pending.event.set()
        if self._pending is pending:
            self._pending = None
        self._state_cond.notify_all()

    def _fail_pending(self, failure: GoAdapterError) -> None:
        with self._state_cond:
            if self._pending is not None:
                pending_failure = self._make_error(
                    failure.code,
                    failure.message,
                    operation=self._pending.op,
                    returncode=failure.returncode,
                )
                self._finish_pending_locked(self._pending, error=pending_failure)
            self._state_cond.notify_all()

    @property
    def last_call_stats(self) -> dict[str, Any]:
        return dict(self._last_call_stats)

    def _begin_call(self, op: str) -> None:
        with self._state_cond:
            if self._closed or not self._accepting_calls:
                raise self._error(
                    "ADAPTER_CLOSED",
                    "Go crypto adapter is not accepting calls",
                    operation=op,
                )
            if self._reader_error is not None:
                raise self._error(
                    self._reader_error.code,
                    self._reader_error.message,
                    operation=op,
                )
            self._active_calls += 1
        lock_started = time.perf_counter_ns()
        try:
            self._lock.acquire()
        except BaseException:
            with self._state_cond:
                self._active_calls -= 1
                self._state_cond.notify_all()
            raise
        self._current_lock_wait_ns = time.perf_counter_ns() - lock_started
        with self._state_cond:
            if self._timed_out or self._reader_error is not None:
                self._lock.release()
                self._active_calls -= 1
                self._state_cond.notify_all()
                if self._reader_error is not None:
                    raise self._error(
                        self._reader_error.code,
                        self._reader_error.message,
                        operation=op,
                    )
                raise self._error(
                    "ADAPTER_CLOSED",
                    "adapter is draining after an operation timeout",
                    operation=op,
                )

    def _end_call(self) -> None:
        self._lock.release()
        with self._state_cond:
            self._active_calls -= 1
            self._state_cond.notify_all()

    def _write_request(self, request: dict[str, Any], op: str) -> None:
        assert self._process.stdin is not None
        payload = json.dumps(request, ensure_ascii=False, separators=(",", ":")) + "\n"
        try:
            self._process.stdin.write(payload)
            self._process.stdin.flush()
        except BrokenPipeError as exc:
            raise self._error(
                "ADAPTER_BROKEN_PIPE",
                "Go adapter stdin closed while writing a request",
                operation=op,
            ) from exc
        except (OSError, ValueError) as exc:
            raise self._error(
                "ADAPTER_BROKEN_PIPE",
                f"Go adapter request write failed: {exc}",
                operation=op,
            ) from exc

    def _register_pending(self, pending: _PendingOperation) -> None:
        with self._state_cond:
            if self._pending is not None:
                raise self._error(
                    "ADAPTER_PROTOCOL_ERROR",
                    "another adapter response is already pending",
                    operation=pending.op,
                )
            self._pending = pending
            self._state_cond.notify_all()

    def _exchange_pending(
        self,
        op: str,
        request: dict[str, Any],
        *,
        kind: str,
        timeout: float | None = None,
    ) -> _PendingOperation:
        pending = _PendingOperation(op, kind)
        pending.started_ns = time.perf_counter_ns()
        self._register_pending(pending)
        write_started = time.perf_counter_ns()
        try:
            self._write_request(request, op)
            pending.write_ns = time.perf_counter_ns() - write_started
        except GoAdapterError:
            with self._state_cond:
                if self._pending is pending:
                    self._pending = None
                self._state_cond.notify_all()
            raise
        effective_timeout = self.call_timeout if timeout is None else timeout
        wait_started = time.perf_counter_ns()
        completed = pending.event.wait(effective_timeout)
        pending.wait_ns = time.perf_counter_ns() - wait_started
        if not completed:
            with self._state_cond:
                self._timed_out = True
                self._accepting_calls = False
                self._state_cond.notify_all()
            raise self._error(
                "ADAPTER_CALL_TIMEOUT",
                f"operation exceeded timeout {effective_timeout:.3f}s",
                operation=op,
            )
        if self.diagnostics_enabled:
            self._last_call_stats = {
                "operation": op,
                "frames": pending.batch_count if pending.kind == "batch" else 1,
                "lock_wait_ms": self._current_lock_wait_ns / 1_000_000,
                "request_write_ms": pending.write_ns / 1_000_000,
                "response_wait_ms": pending.wait_ns / 1_000_000,
                "python_parse_ms": pending.parse_ns / 1_000_000,
                "stdout_lines": pending.received_lines,
            }
        if pending.error is not None:
            raise pending.error
        return pending

    def _parse_json_response(self, line: str, op: str) -> Any:
        try:
            response = json.loads(line)
        except json.JSONDecodeError as exc:
            raise self._error(
                "ADAPTER_PROTOCOL_ERROR",
                f"invalid adapter JSON: {exc}",
                operation=op,
                completed=True,
            ) from exc
        if not isinstance(response, dict):
            raise self._error(
                "ADAPTER_PROTOCOL_ERROR",
                "adapter response is not an object",
                operation=op,
                completed=True,
            )
        if not response.get("ok"):
            error = response.get("error") or {}
            code = str(error.get("code") or "ADAPTER_ERROR")
            message = str(error.get("message") or "")
            raise self._error(code, message, operation=op, completed=True)
        return response.get("result")

    def call(self, op: str, **params: Any) -> Any:
        op = str(op)
        self._begin_call(op)
        try:
            pending = self._exchange_pending(
                op,
                {"op": op, "params": params},
                kind="json",
            )
            if len(pending.lines) != 1:
                raise self._error(
                    "ADAPTER_PROTOCOL_ERROR",
                    f"expected one response line, received {len(pending.lines)}",
                    operation=op,
                    completed=True,
                )
            return self._parse_json_response(pending.lines[0], op)
        finally:
            self._end_call()

    def call_seal_generated(self, **params: Any) -> dict[str, Any]:
        op = "seal_generated"
        self._begin_call(op)
        try:
            pending = self._exchange_pending(
                op,
                {"op": op, "params": params},
                kind="raw",
            )
            if len(pending.lines) != 1:
                raise self._error(
                    "ADAPTER_PROTOCOL_ERROR",
                    f"expected one response line, received {len(pending.lines)}",
                    operation=op,
                    completed=True,
                )
            line = pending.lines[0]
            if line.startswith("SEAL_GENERATED\t"):
                parts = line.rstrip("\n").split("\t", 3)
                if len(parts) != 4 or not parts[1] or not parts[2] or not parts[3]:
                    raise self._error(
                        "ADAPTER_PROTOCOL_ERROR",
                        "invalid seal_generated raw response",
                        operation=op,
                        completed=True,
                    )
                try:
                    x_seq = int(parts[1])
                except ValueError as exc:
                    raise self._error(
                        "ADAPTER_PROTOCOL_ERROR",
                        "invalid seal_generated X-Seq",
                        operation=op,
                        completed=True,
                    ) from exc
                if x_seq <= 0:
                    raise self._error(
                        "ADAPTER_PROTOCOL_ERROR",
                        "invalid seal_generated X-Seq",
                        operation=op,
                        completed=True,
                    )
                return {"x_seq": x_seq, "x_auth": parts[2], "wire_body": parts[3]}
            result = self._parse_json_response(line, op)
            if (
                not isinstance(result, dict)
                or "wire_body" not in result
                or "x_auth" not in result
                or "x_seq" not in result
            ):
                raise self._error(
                    "ADAPTER_PROTOCOL_ERROR",
                    "seal_generated result missing wire_body/x_auth/x_seq",
                    operation=op,
                    completed=True,
                )
            return result
        finally:
            self._end_call()

    def call_allocate_sequences(self, *, session_id: str, count: int) -> list[int]:
        if count < 1 or count > 1024:
            raise ValueError("count must be in 1..1024")
        result = self.call("allocate_sequences", session_id=session_id, count=count)
        sequences = result.get("sequences") if isinstance(result, dict) else None
        if not isinstance(sequences, list) or len(sequences) != count:
            raise self._error(
                "ADAPTER_PROTOCOL_ERROR",
                "allocate_sequences returned invalid sequence count",
                operation="allocate_sequences",
                completed=True,
            )
        normalized: list[int] = []
        seen: set[int] = set()
        for value in sequences:
            try:
                seq = int(value)
            except (TypeError, ValueError) as exc:
                raise self._error(
                    "ADAPTER_PROTOCOL_ERROR",
                    "allocate_sequences returned non-integer X-Seq",
                    operation="allocate_sequences",
                    completed=True,
                ) from exc
            if seq <= 0 or seq in seen:
                raise self._error(
                    "ADAPTER_PROTOCOL_ERROR",
                    "allocate_sequences returned duplicate or invalid X-Seq",
                    operation="allocate_sequences",
                    completed=True,
                )
            seen.add(seq)
            normalized.append(seq)
        return normalized

    def call_seal_generated_batch(
        self,
        *,
        session_id: str,
        items: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        op = "seal_generated_batch"
        if not items:
            return []
        self._begin_call(op)
        try:
            pending = self._exchange_pending(
                op,
                {
                    "op": op,
                    "params": {"session_id": session_id, "items": items},
                },
                kind="batch",
            )
            if pending.batch_json_line is not None:
                result = self._parse_json_response(pending.batch_json_line, op)
                raise self._error(
                    "ADAPTER_PROTOCOL_ERROR",
                    f"unexpected JSON result for seal_generated_batch: {type(result).__name__}",
                    operation=op,
                    completed=True,
                )
            if pending.parse_error is not None:
                raise pending.parse_error
            if pending.batch_count != len(items):
                raise self._error(
                    "ADAPTER_PROTOCOL_ERROR",
                    "seal_generated_batch count mismatch",
                    operation=op,
                    completed=True,
                )
            if any(item is None for item in pending.batch_items):
                raise self._error(
                    "ADAPTER_PROTOCOL_ERROR",
                    "seal_generated_batch response is incomplete",
                    operation=op,
                    completed=True,
                )
            return [item for item in pending.batch_items if item is not None]
        finally:
            self._end_call()

    def ping(self) -> dict[str, Any]:
        return self.call("ping")

    def client_public_key(self) -> bytes:
        import base64

        result = self.call("identity")
        return base64.b64decode(result["client_pub"], validate=True)

    def _wait_for_drain(self, timeout: float | None) -> bool:
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._state_cond:
            while self._active_calls > 0 or self._pending is not None:
                if deadline is None:
                    self._state_cond.wait()
                    continue
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._state_cond.wait(remaining)
            return True

    def _close_stream(self, stream: Any) -> None:
        if stream is not None and not stream.closed:
            try:
                stream.close()
            except (OSError, ValueError):
                pass

    def close(self, *, timeout: float | None = None) -> None:
        with self._close_lock:
            with self._state_cond:
                if self._closed:
                    return
                self._accepting_calls = False
                self._closing = True
            if not self._wait_for_drain(timeout):
                raise self._error(
                    "ADAPTER_CLOSE_TIMEOUT",
                    "outstanding calls did not drain before close timeout",
                    operation="close",
                )
            if timeout is None:
                self._lock.acquire()
                lock_acquired = True
            else:
                lock_acquired = self._lock.acquire(timeout=timeout)
            if not lock_acquired:
                raise self._error(
                    "ADAPTER_CLOSE_TIMEOUT",
                    "adapter call lock did not drain before close timeout",
                    operation="close",
                )
            close_error: GoAdapterError | None = None
            try:
                if self._process.poll() is None and self._reader_error is None:
                    shutdown = _PendingOperation("shutdown", "json")
                    try:
                        self._register_pending(shutdown)
                        self._write_request({"op": "shutdown", "params": {}}, "shutdown")
                        if not shutdown.event.wait(self.shutdown_timeout):
                            close_error = self._error(
                                "ADAPTER_CLOSE_TIMEOUT",
                                "shutdown response timed out after calls drained",
                                operation="shutdown",
                            )
                        elif shutdown.error is not None:
                            close_error = shutdown.error
                    except GoAdapterError as exc:
                        close_error = exc
                try:
                    if self._process.stdin is not None and not self._process.stdin.closed:
                        self._process.stdin.close()
                except (OSError, ValueError):
                    pass
                if self._process.poll() is None:
                    try:
                        self._process.wait(timeout=self.shutdown_timeout)
                    except subprocess.TimeoutExpired:
                        self._process.terminate()
                        try:
                            self._process.wait(timeout=self.terminate_timeout)
                        except subprocess.TimeoutExpired:
                            # This is only reachable after all calls and the
                            # timed-out child operation have drained and SIGTERM
                            # failed. Normal and timeout shutdown never take this path.
                            self._process.kill()
                            self._process.wait(timeout=self.terminate_timeout)
                self._stdout_thread.join(timeout=self.terminate_timeout)
                self._close_stream(self._process.stdin)
                self._close_stream(self._process.stdout)
                self._close_stream(self._process.stderr)
                with self._state_cond:
                    self._closed = True
                    self._closing = False
                    self._state_cond.notify_all()
            finally:
                self._lock.release()
            if close_error is not None and self._process.poll() not in (None, 0):
                raise close_error

    def __enter__(self) -> "GoCoreClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
