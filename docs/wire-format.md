# Wire Format v0.2（CD1 路线执行草案，CD3 终审）

Status: implementation contract for current real integration. CD3 may tighten encoding, but any semantic change requires a decision and version bump.

## 1. Protocol versions and key modes

- Domain prefix: `GM-WIRE-V1`.
- `key_mode` values:
  - `sm2_derive`：SM2 ephemeral shared secret + HKDF-SM3.
  - `sm2_pubencrypt`：approved fallback; SM2 public-key encryption of a random 32-byte session secret + HKDF-SM3. This is not standard SM2 key exchange.
- Never claim `sm2_pubencrypt` is standard SM2 key exchange.
- All SM2/SM3/SM4 operations are called only through `internal/gmcrypto`; no handwritten primitives.

## 1.1 Server public-key provisioning (D-021)\n\n`GET /gm/server-info` returns:\n\n```json\n{\n  "protocol_version": "GM-WIRE-V1",\n  "key_modes": ["sm2_derive", "sm2_pubencrypt"],\n  "server_pub": "<base64 DER SubjectPublicKeyInfo>"\n}\n```\n\nThe gateway may also write the same `server_pub` to `GM_SERVER_PUBLIC_KEY_FILE` for a pinned local test client. Production clients must pin this value through trusted configuration or authenticated TLS. The response contains no private key and is not a trust anchor by itself.\n\n## 2. Handshake JSON

`POST /gm/handshake`

Request:

```json
{
  "client_id": "app_credit",
  "client_pub": "<base64 DER SubjectPublicKeyInfo>",
  "nonce_c": "<base64 32 bytes>",
  "ts": 1760000000000,
  "key_mode": "sm2_derive",
  "sig": "<base64 DER SM2 signature>"
}
```

Response:

```json
{
  "session_id": "ses_...",
  "server_pub": "<base64 DER SubjectPublicKeyInfo>",
  "nonce_s": "<base64 32 bytes>",
  "session_ttl": 1800,
  "key_mode": "sm2_derive",
  "sig": "<base64 DER SM2 signature>"
}
```

Errors use the shared envelope and `AUTH_BAD_SIG`, `AUTH_CLOCK_SKEW`, `KEY_MODE_UNSUPPORTED`, or `AUTH_REQUIRED`.

## 3. Signed transcripts

All integers are unsigned big-endian. Each variable field is encoded as `u32_be(length) || bytes`.

```text
client_transcript =
  "GM-WIRE-V1" || label("client") ||
  field(client_id) || field(client_pub_der) || nonce_c || u64_be(ts_ms) || field(key_mode)

server_transcript =
  client_transcript || field(client_sig_der) ||
  label("server") || field(server_pub_der) || nonce_s || u64_be(session_ttl_seconds) || field(key_mode)
```

- Client signs `client_transcript`; server signs `server_transcript`.
- Signatures are SM2 DER `SEQUENCE(r,s)`.
- Tongsuo adapter accepts empty/default UID only; custom UID/ZA is out of D-015 scope.
- Timestamp skew is ±300 seconds.

## 4. Session key derivation

For `sm2_derive`:

```text
shared = DeriveSharedSecret(client_ephemeral_private, server_public)
session_secret = HKDF-SM3(
  ikm=shared,
  salt=nonce_c || nonce_s,
  info="GM-SESSION-V1" || field(session_id) || field(key_mode),
  length=48
)
enc_key = session_secret[0:16]
mac_key = session_secret[16:48]
```

For `sm2_pubencrypt`:

```text
random_secret = 32 random bytes
encrypted_secret = SM2-Encrypt(random_secret, server_public)
shared_input = random_secret
session_secret = HKDF-SM3(... same salt/info ...)
```

Keys exist only in memory and are never logged. `key_mode` is mandatory and included in HKDF info and transcripts.

## 5. Request authentication and SM4-GCM envelope

Headers:

```text
X-Session-Id: ses_...
X-Trace-Id: trc_...
X-Seq: 42
X-Ts: 1760000000123
X-Auth: hex(HMAC-SM3(mac_key, auth_input))
```

```text
auth_input =
  "GM-AUTH-V1" || field(method) || field(path) ||
  field(session_id) || field(trace_id) || u64_be(seq) || u64_be(ts_ms) ||
  field(sm3(body_bytes))
```

Body:

```json
{"iv":"<base64 12 bytes>","ciphertext":"<base64>","tag":"<base64 16 bytes>"}
```

AAD:

```text
"GM-AAD-V1" || field(session_id) || field(trace_id) || u64_be(seq) || u64_be(ts_ms)
```

The plaintext body is the OpenAI-compatible request/response JSON. Each request uses a fresh random 12-byte IV. `seq` must be unique within a session; replay window is ±300 seconds.

## 6. SSE record mode

For `stream:true`, each upstream chunk is independently protected and flushed immediately:

```json
{
  "stream_seq": 7,
  "final": false,
  "iv": "<base64 12 bytes>",
  "ciphertext": "<base64>",
  "tag": "<base64 16 bytes>"
}
```

AAD:

```text
"GM-SSE-V1" || field(session_id) || field(trace_id) || u64_be(stream_seq) || final_byte
```

`final_byte` is `0x00` or `0x01`. One `final:true` record terminates the stream. A tag error terminates the stream and records an audit event. Records must never be buffered to completion.

## 7. Replay and failure semantics

- Reject `abs(now-ts) > 300s`.
- Reject repeated `(session_id,seq)` and repeated `(session_id,stream_seq)`.
- A failed signature or outer MAC returns 403. The gateway registers sequence numbers only after authenticating the encrypted message. A duplicate or stale signed packet returns 403 and leaves the existing session active. A malformed envelope or failed AEAD authentication after a valid outer MAC invalidates that session.
- Scope/revocation failures return 403 but follow the source contract for session retention.
- No response body may disclose secrets or upstream internals.
