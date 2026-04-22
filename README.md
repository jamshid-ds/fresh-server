# fresh-server

HTTP backend for a fleet of Android devices running a modified Magisk boot
image. Each device runs an ECDH ceremony with this server to derive a shared
32-byte seed; afterwards the server delivers a per-device signed binary,
AES-256-GCM encrypted module bundles, and signed Lua scripts, and accepts
HMAC-authenticated telemetry.

The protocol is specified in `docs/fresh-backend-specification.md` (not
committed). This README is the full operator/engineer reference for the
code in this repository.

---

## 1. Prerequisites

| Tool    | Minimum | Notes                                          |
|---------|---------|------------------------------------------------|
| rustc   | 1.80    | Tested on 1.86. `time` crate pinned to 0.3.43. |
| sqlite3 | 3.x     | CLI is optional; sqlx bundles the lib.         |
| curl, jq| any     | Required only for `scripts/final_test.sh`.     |

No external services required for dev. For production, an HSM (AWS KMS,
YubiHSM, etc.) should replace the dev signer — see §10.

---

## 2. Build

```bash
cargo build --release                    # main binary
cargo build --release --example device_sim  # device-side simulator
```

Output:
- `target/release/fresh-server` — CLI + HTTP server
- `target/release/examples/device_sim` — client-side ceremony simulator

---

## 3. Configuration

All configuration is via environment variables. Defaults live in
`src/config.rs`.

| Variable                  | Default                              | Purpose                                                              |
|---------------------------|--------------------------------------|----------------------------------------------------------------------|
| `DATABASE_URL`            | `sqlite://data/fresh.db?mode=rwc`    | sqlx connection string. Swap to `postgres://...` for Postgres.       |
| `BIND_ADDR`               | `0.0.0.0:8080`                       | HTTP listen address.                                                 |
| `SERVER_KEYS_PATH`        | `data/server-keys.json`              | Dev-only key file (generated on first run). Unused with HSM signer.  |
| `REGISTRATION_THRESHOLD`  | `10`                                 | Registrations per `device_token` before state → `requires_review`.   |
| `RUST_LOG`                | `fresh_server=info,tower_http=info`  | `tracing_subscriber::EnvFilter` directive.                           |
| `LOG_FORMAT`              | (compact)                            | Set to `json` for structured logs.                                   |
| `ENABLE_DEV_ENDPOINTS`    | `0`                                  | When `1`/`true`/`yes`, mounts `/dev/*` helper routes (see §16).      |

`.env.example` is the canonical list. SQLite file is auto-created with WAL
journaling and `foreign_keys=ON`. Migrations in `migrations/` run on every
startup (idempotent via sqlx checksums).

---

## 4. CLI

All subcommands share the env config above. Exit code is 0 on success,
non-zero on error.

### `serve`
Starts the HTTP server on `BIND_ADDR`. Logs each request via
`tower_http::trace` and appends to the `audit_log` table (see §7).

### `keys`
Loads (or generates) the dev server keys and prints them:
```
SERVER_X25519_PUBLIC = <base64 32 bytes>
ED25519_VERIFY_KEY   = <base64 32 bytes>
```
These are the values that must be baked into the device boot image as
`SERVER_PUB` and `ED25519_VERIFY_KEY`.

### `provision`
Arguments:
- `--serial <string>` (optional) — pins `device_serial` immediately.
  Otherwise pinned on first successful `/api/register`.
- `--hw-hash-hex <64 hex chars>` (optional) — SHA-256 of the device's
  hardware parameters. If omitted, a placeholder is stored (**dev only**).
- `--hw-params <json>` (optional) — free-form JSON, stored verbatim in
  `devices.hw_params`.

Generates a random 32-byte `device_token`, derives `device_id = "dev_" +
first_4_bytes_hex`, inserts a `devices` row with `seed=NULL`, and prints:
```
device_id     : dev_adf65793
device_token  : <base64> (base64)
device_token  : <hex>    (hex)
hw_hash       : <hex>
DEVICE_TOKEN  = <hex>     ← bake into boot image
HW_HASH       = <hex>     ← bake into boot image
```

### `approve --device-id <id>`
Resets `registration_count = 0`, sets `approval_state = 'auto'`. Use after
manually reviewing a device that hit the rate limit.

### `block --device-id <id>`
Sets `approval_state = 'blocked'`. All endpoints that scope by this device
will return **403** until unblocked.

### `unblock --device-id <id>`
Sets `approval_state = 'auto'` only if currently `blocked`. Does not reset
the counter.

### `upload-fresh --version <str> --file <path> [--activate]`
Reads the file, computes `SHA256(bytes)`, upserts into `fresh_binaries`.
With `--activate`, demotes the current active row and marks this one
active. `/api/fresh` serves whatever is currently active.

### `upload-payload --device-id <id> --version <N> --file <path>`
Requires the device to have completed `/api/register` (seed present and
serial pinned). Server-side steps:
1. Load `seed` and `device_serial` for the device.
2. Derive `key = HKDF-SHA256(ikm=seed, salt=NULL, info=serial ‖ "payload-key", len=32)`.
3. Generate 12-byte nonce via `OsRng`.
4. `ciphertext = AES-256-GCM.encrypt(key, nonce, plaintext)` (tag appended).
5. `sig = Ed25519.sign("FRESH-PAYLOAD-V1:" ‖ serial ‖ nonce ‖ ciphertext)`.
6. `INSERT INTO payloads (device_token, version, nonce, ciphertext, signature, created_at)`.

The derived key is wrapped in `Zeroizing<[u8;32]>` and wiped when it goes
out of scope.

### `upload-script --device-id <id> --version <N> --file <path>`
Like `upload-payload` but without encryption. Signs
`"FRESH-SCRIPT-V1:" ‖ serial ‖ script_bytes` and stores in `scripts`.

---

## 5. HTTP API

Content type is `application/json` unless noted. All binary fields are
base64 (standard alphabet, with padding). TLS termination is handled by an
upstream proxy (see §11); the server itself listens on HTTP.

Error bodies are always `{"error":"<short message>"}` with an opaque
message — HMAC/signature failures never reveal which check tripped.

### `GET /api/info`
Returns server public keys. Intended for bring-up; production devices have
these compiled in.

Response 200:
```json
{"server_pub": "<b64 32B>", "ed25519_verify": "<b64 32B>"}
```

### `POST /api/register`
ECDH ceremony. Called once per device (or after factory reset).

Request:
```json
{
  "device_token":  "<b64 32B>",
  "eph_public":    "<b64 32B X25519 public>",
  "hmac":          "<b64 HMAC-SHA256(device_token, eph_public)>",
  "device_serial": "edf9aa8e"
}
```

Handler (`src/routes/register.rs`):
1. Parse + length-check all base64 fields (`400` on failure).
2. `SELECT` device by `device_token`. Not found → **401**.
3. If `approval_state = 'blocked'` → **403**.
4. `hmac::verify_slice` against `HMAC(device_token, eph_public)`. Fail → **401**.
5. Server generates ephemeral X25519 pair. `shared = DH(server_eph_priv, client_eph_pub)`.
6. `seed = HKDF-SHA256(ikm=shared, salt="magisk-seed-v4-salt", info="magisk-seed-v4-info", len=32)`.
7. Transaction: `UPDATE devices SET seed=?, seed_derived_at=?, registration_count=registration_count+1, last_registration=?, device_serial=COALESCE(device_serial, ?), approval_state=?`. If the new count exceeds `REGISTRATION_THRESHOLD`, `approval_state` flips to `requires_review` and the handler returns **429**.
8. If an existing `device_serial` doesn't match the request → **401**.
9. Compute `seed_hash = SHA256(seed)`.
10. Build a small JSON receipt (device_id, seed_hash, timestamp, version), sign with `Ed25519("FRESH-PAYLOAD-V1:" ‖ serial ‖ 12 zero bytes ‖ receipt_bytes)`. The 12 zero bytes occupy the nonce slot so the signed layout matches `/api/payload`.

Response 200:
```json
{
  "server_eph_public": "<b64 32B>",
  "seed_hash":         "<b64 32B SHA256(seed)>",
  "device_id":         "dev_adf65793",
  "payload":           "<b64 JSON receipt>",
  "payload_signature": "<b64 64B Ed25519>"
}
```

`shared` is zeroized immediately after HKDF; `seed` is wrapped in
`Zeroizing` and wiped when the handler returns.

### `GET /api/fresh?serial=<string>`
Handler:
1. `SELECT` device by `device_serial`. Unknown → **401**. Blocked → **403**.
2. `SELECT` the row in `fresh_binaries` with `is_active = 1`. None → **404**.
3. Compose `msg = serial_bytes ‖ sha256_from_DB`, sign with Ed25519.

Response 200:
```json
{"binary": "<b64 bytes>", "signature": "<b64 64B>", "version": "0.2.0"}
```

Client verification: `Ed25519.verify(ed25519_verify, serial ‖ SHA256(binary), signature)`.

### `GET /api/payload?serial=<string>&version=<N>`
`version` is interpreted as "the version the client already has". If
supplied and it matches the latest available, server returns **304 Not
Modified** (empty body). Otherwise returns the latest stored ciphertext.

Response 200:
```json
{
  "nonce":      "<b64 12B>",
  "ciphertext": "<b64 bytes + 16B GCM tag>",
  "signature":  "<b64 64B Ed25519>",
  "version":    7
}
```

Signed message: `"FRESH-PAYLOAD-V1:" ‖ serial ‖ nonce ‖ ciphertext`.

### `GET /api/script?serial=<string>&version=<N>`
Same 304 semantics as `/api/payload`. Scripts are not encrypted; only
signed. Response:
```json
{"script": "<utf-8 Lua source>", "signature": "<b64 64B>", "version": 3}
```

Signed message: `"FRESH-SCRIPT-V1:" ‖ serial ‖ script_bytes`.
(If the stored bytes aren't valid UTF-8, the `script` field is base64 —
this is a compatibility escape hatch, production scripts should be UTF-8.)

### `POST /api/report`
Telemetry from the device, authenticated by HMAC over the raw body.

Headers:
- `X-Fresh-Device: <device_serial>`
- `X-Fresh-MAC: <b64 HMAC-SHA256(seed, raw_body)>`

Body: arbitrary bytes (usually JSON). The server MACs the bytes **exactly
as received** — no canonicalization. The client must do the same.

Handler:
1. Read headers. Missing → **400**.
2. Look up device by serial. Unknown → **401**. Blocked → **403**.
3. Device has no seed yet (ceremony not completed) → **401**.
4. `hmac::verify_slice` constant-time compare. Fail → **401**.
5. `INSERT INTO telemetry (device_token, body, received_at)`.

Response: **204 No Content**.

### `GET /metrics`
Prometheus text exposition. Three metric families:
- `fresh_requests_total{endpoint,status}` — counter.
- `fresh_request_duration_ms_sum{endpoint}` — sum of durations in ms.
- `fresh_request_duration_ms_count{endpoint}` — request count per endpoint.

Label `endpoint` is one of the known paths or `other` (for unmatched
requests); this keeps cardinality bounded.

---

## 6. HTTP status code reference

| Code | Returned by                                          | Cause                                                      |
|------|------------------------------------------------------|------------------------------------------------------------|
| 200  | all                                                  | Success.                                                   |
| 204  | `/api/report`                                        | Telemetry recorded.                                        |
| 304  | `/api/payload`, `/api/script`                        | Client's `version` query param equals the stored version.  |
| 400  | any                                                  | Malformed JSON, bad base64, missing required header.       |
| 401  | `/api/register`, `/api/fresh`, `/api/payload`, `/api/script`, `/api/report` | Unknown device, bad HMAC, bad signature, serial mismatch. |
| 403  | device-scoped endpoints                              | `approval_state = 'blocked'`.                              |
| 404  | `/api/fresh`, `/api/payload`, `/api/script`          | No active/stored artifact for this device.                 |
| 429  | `/api/register`                                      | Registration count exceeded threshold.                     |
| 500  | any                                                  | DB error, HSM error, unrecoverable internal failure.       |

---

## 7. Database schema

SQLite, four tables in `migrations/0001_init.sql` + two in
`migrations/0002_artifacts.sql`:

```
devices
  device_token        BLOB PRIMARY KEY       -- 32 bytes
  device_id           TEXT UNIQUE NOT NULL   -- "dev_xxxxxxxx"
  device_serial       TEXT                   -- pinned on first ceremony
  hw_hash             BLOB                   -- 32 bytes, from provision
  hw_params           TEXT                   -- free-form JSON
  seed                BLOB                   -- 32 bytes, NULL until ceremony
  seed_derived_at     INTEGER                -- unix seconds
  registration_count  INTEGER NOT NULL
  last_registration   INTEGER
  approval_state      TEXT NOT NULL          -- 'auto'|'requires_review'|'blocked'
  created_at          INTEGER NOT NULL

fresh_binaries
  version    TEXT PRIMARY KEY
  bytes      BLOB NOT NULL
  sha256     BLOB NOT NULL                   -- 32 bytes
  created_at INTEGER NOT NULL
  is_active  INTEGER NOT NULL DEFAULT 0      -- at most one row = 1

payloads
  (device_token, version)  PRIMARY KEY
  nonce       BLOB NOT NULL                  -- 12 bytes
  ciphertext  BLOB NOT NULL                  -- ct + 16B GCM tag
  signature   BLOB NOT NULL                  -- 64 bytes
  created_at  INTEGER NOT NULL

scripts
  (device_token, version)  PRIMARY KEY
  script      BLOB NOT NULL
  signature   BLOB NOT NULL                  -- 64 bytes
  created_at  INTEGER NOT NULL

audit_log
  id            INTEGER PRIMARY KEY AUTOINCREMENT
  device_token  BLOB                         -- NULL for unknown-device requests
  endpoint      TEXT NOT NULL
  remote_ip     TEXT NOT NULL
  status        INTEGER NOT NULL             -- HTTP status code
  created_at    INTEGER NOT NULL
  detail        TEXT

telemetry
  id            INTEGER PRIMARY KEY AUTOINCREMENT
  device_token  BLOB NOT NULL
  body          BLOB NOT NULL                -- raw request body from /api/report
  received_at   INTEGER NOT NULL
```

The audit writer (`src/metrics.rs::track_request`) runs as axum middleware,
spawns the insert on a separate task, and never blocks the response — audit
failures log a warning and are dropped.

---

## 8. Cryptographic constants (exact)

Defined in `src/crypto/mod.rs`:

```
PAYLOAD_SIG_TAG            = b"FRESH-PAYLOAD-V1:"   (17 bytes)
SCRIPT_SIG_TAG             = b"FRESH-SCRIPT-V1:"    (16 bytes)
SEED_HKDF_SALT             = b"magisk-seed-v4-salt" (19 bytes)
SEED_HKDF_INFO             = b"magisk-seed-v4-info" (19 bytes)
PAYLOAD_KEY_INFO_SUFFIX    = b"payload-key"         (11 bytes)
```

Derivation formulas:

```
# Ceremony:
shared    = X25519(server_eph_priv, client_eph_pub)
seed      = HKDF-SHA256(ikm=shared, salt=SEED_HKDF_SALT, info=SEED_HKDF_INFO, len=32)
seed_hash = SHA256(seed)

# Per-device payload key:
payload_key = HKDF-SHA256(ikm=seed, salt=NULL, info=serial ‖ PAYLOAD_KEY_INFO_SUFFIX, len=32)

# Payload encryption:
nonce      = OsRng.fill(12)
ciphertext = AES-256-GCM.encrypt(payload_key, nonce, plaintext)   # tag appended

# Signatures:
sig_fresh_binary = Ed25519.sign(                 serial ‖ SHA256(binary))
sig_payload      = Ed25519.sign(PAYLOAD_SIG_TAG ‖ serial ‖ nonce ‖ ciphertext)
sig_script       = Ed25519.sign(SCRIPT_SIG_TAG  ‖ serial ‖ script_bytes)

# Telemetry:
x_fresh_mac = HMAC-SHA256(seed, raw_body)
```

All MAC/signature comparisons use constant-time primitives (`hmac::Mac::verify_slice`, `ed25519_dalek::VerifyingKey::verify_strict`).

---

## 9. Project layout

```
Cargo.toml                  # deps, MSRV, bin + example declarations
migrations/
  0001_init.sql             # devices, payloads, scripts, audit_log
  0002_artifacts.sql        # fresh_binaries, telemetry
src/
  main.rs                   # CLI entry + subcommand dispatch
  config.rs                 # env → Config
  state.rs                  # AppState = { db, signer, config }
  error.rs                  # ApiError → (status, JSON body)
  metrics.rs                # Prometheus counters + audit middleware
  crypto/
    mod.rs                  # domain tags, HKDF constants
    ceremony.rs             # run_ceremony, verify_registration_hmac, hmac_sign/verify
    payload.rs              # derive_payload_key, encrypt, decrypt
    signer.rs               # ServerSigner trait + InMemorySigner (dev)
  db/
    mod.rs                  # pool setup, migrations, now_unix()
    devices.rs              # get/insert/approve/block/unblock + complete_registration txn
    artifacts.rs            # fresh_binaries, payloads, scripts, telemetry CRUD
    audit.rs                # audit::record()
  routes/
    mod.rs                  # Router::new() with all endpoints + middleware
    info.rs                 # GET /api/info
    register.rs             # POST /api/register
    fresh.rs                # GET /api/fresh
    payload.rs              # GET /api/payload
    script.rs               # GET /api/script
    report.rs               # POST /api/report
    dev.rs                  # DEV-ONLY /dev/* helper endpoints (§15)
examples/
  device_sim.rs             # client-side simulator (register/fetch/report)
dev.md                      # colleague-facing reference for /dev/*
tests/
  ceremony.rs               # happy path + unknown-token rejection
  endpoints.rs              # full lifecycle + approve/block CLI
scripts/
  final_test.sh             # end-to-end manual test driver
```

---

## 10. `ServerSigner` trait (HSM integration point)

All signing and static-X25519 operations go through
`src/crypto/signer.rs::ServerSigner`:

```rust
pub trait ServerSigner: Send + Sync {
    fn ed25519_sign(&self, msg: &[u8]) -> [u8; 64];
    fn x25519_dh_static(&self, peer_public: &[u8; 32]) -> [u8; 32];
    fn ed25519_verify_key(&self) -> [u8; 32];
    fn x25519_public(&self) -> [u8; 32];
}
```

The default impl `InMemorySigner` persists keys to
`SERVER_KEYS_PATH` and logs a warning on first boot. **Do not use in
production.**

To wire an HSM:
1. Add a new module (e.g. `src/crypto/signer_kms.rs`).
2. Implement `ServerSigner` for your struct, calling the HSM API in
   `ed25519_sign`. The static X25519 key can stay local if your HSM
   doesn't support Curve25519 — see the note below.
3. In `src/main.rs::serve()`, pick the implementation based on an env
   variable (e.g. `SIGNER=kms` vs. `SIGNER=local`) and box it as
   `Arc<dyn ServerSigner>`.

Note: `/api/register` uses an **ephemeral** server X25519 keypair
generated per request, not the static key — the static key is exposed via
`/api/info` but not currently used by any handler. The trait method
`x25519_dh_static` is reserved for future endpoints (e.g. server-to-server
attestation).

---

## 11. Testing

### Automated

```bash
cargo test
```

- 5 unit tests in `src/`: ceremony round-trip, HMAC verify, payload
  encryption round-trip, serial-bound payload key, wrong-key decrypt fail.
- 2 integration tests in `tests/ceremony.rs`: happy-path ceremony,
  unknown-token rejection.
- 2 integration tests in `tests/endpoints.rs`: full lifecycle (provision →
  register → upload all three artifact types → device fetch + verify +
  decrypt → `/api/report` ± forged MAC → `/metrics`), approve/block CLI.

Each integration test spawns the real `target/debug/fresh-server` binary
against a tempfile SQLite DB.

### Manual end-to-end

```bash
bash scripts/final_test.sh
```

Steps executed (listed in the script):
1. Build binary + `device_sim` example.
2. Start server on 127.0.0.1:18080.
3. `GET /api/info`.
4. `provision` a device, capture `device_token` hex + `device_id`.
5. `device_sim register` — runs the ECDH ceremony, prints the derived seed
   hex. Script compares against the value in the DB.
6. `upload-fresh --activate`, `upload-payload`, `upload-script`.
7. `device_sim fetch` — downloads all three, verifies Ed25519 signatures,
   decrypts payload, compares to the original plaintext.
8. `device_sim report` (valid MAC → 204) and `curl` with a forged MAC
   (→ 401).
9. Edge cases: 304 on re-fetch, unknown serial → 401, unknown token → 401,
   block → 403, unblock → 200.
10. Rate limit: confirms `approval_state = 'requires_review'` after the
    threshold, `approve` resets count to 0.
11. `/metrics` format check, `audit_log` row count, `telemetry` row count.

### Device simulator (manual use)

```bash
export FRESH_SERVER=http://127.0.0.1:8080
./target/debug/examples/device_sim register --token-hex <HEX> --serial S
./target/debug/examples/device_sim fetch    --serial S --seed-hex <HEX> \
                                            --verify-key <B64> --out-dir /tmp/out
./target/debug/examples/device_sim report   --serial S --seed-hex <HEX> \
                                            --body '{"status":"ok"}'
```

---

## 12. Operations

### TLS termination

Server listens on HTTP. Put it behind a reverse proxy:

```nginx
server {
    listen 443 ssl http2;
    server_name fresh.example.com;
    ssl_certificate     /etc/letsencrypt/live/fresh.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/fresh.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
```

### systemd unit

```ini
[Unit]
Description=fresh-server
After=network.target

[Service]
Type=simple
User=fresh
WorkingDirectory=/var/lib/fresh-server
EnvironmentFile=/etc/fresh-server/env
ExecStart=/usr/local/bin/fresh-server serve
Restart=always
RestartSec=5
ProtectSystem=strict
ReadWritePaths=/var/lib/fresh-server
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

### Backups

Hourly snapshot of the SQLite file. `devices.seed` is the authentication
secret — losing it forces every device to re-run the ceremony, which will
trip the rate limiter and require manual approval for each device.

### Scaling to Postgres

When device count approaches ~10k, or multiple server instances are
needed:
1. Change `sqlx` feature in `Cargo.toml` from `sqlite` to `postgres`.
2. Set `DATABASE_URL=postgres://user:pass@host/fresh`.
3. The existing migrations are SQL-92 compatible; no changes required.

### Monitoring

Scrape `/metrics`. Key alerts:
- `fresh_requests_total{endpoint="/api/register",status="429"}` spiking →
  devices looping or attack.
- `fresh_requests_total{status="500"}` > 0 → DB/HSM problem.
- `fresh_request_duration_ms_sum / fresh_request_duration_ms_count` per
  endpoint → latency regressions.

Structured JSON logs: `LOG_FORMAT=json`.

---

## 13. Extending

### Adding a new endpoint
1. New file in `src/routes/` with a handler that takes `State<AppState>`
   and whatever extractors it needs.
2. Add it to `src/routes/mod.rs` in the `router()` function.
3. Add its path to `src/metrics.rs::label_for_path` so metrics get a
   stable label.
4. Add an integration test in `tests/`.

### Rotating the Ed25519 key
1. Generate new keypair offline.
2. Flash new firmware with the new `ED25519_VERIFY_KEY` to the fleet
   incrementally.
3. During transition, run two instances: one signing with the old key (for
   unflashed devices) and one with the new key, routed by an upstream
   gate. This requires a signer impl that can hold both keys; the current
   trait only exposes one.

### Migrating a fielded device to a new serial
Not supported. The serial is pinned on first ceremony; mismatch returns
401. To replace a serial, delete the `devices` row and re-provision.

---

## 14. Known gaps (not implemented)

- **HSM signer** — only the trait exists; production must provide an
  implementation.
- **Dual-key rotation** — `ServerSigner` exposes exactly one Ed25519
  key. Concrete rotation logic (serve under old + new keys during fleet
  update) is left to the HSM integration layer.
- **Postgres** — code works because `sqlx` is DB-agnostic, but the
  `sqlite` feature is hard-coded in `Cargo.toml`. Swap is trivial.
- **Payload build pipeline** — operators must produce the TAR bundle out
  of band before `upload-payload`. No pipeline is included.
- **Device-binding negative test** — automated tests don't cross-inject a
  payload intended for device A into device B's request path. The crypto
  layer makes this pointless (signature checks `serial`), but an explicit
  test would catch regressions.
- **HSM outage behaviour** — spec says "fail closed". Current code
  returns 500; it does not distinguish HSM unavailability from other
  internal errors.

---

## 15. `/dev/*` LAN helper endpoints

Gated behind `ENABLE_DEV_ENDPOINTS=1`. These routes move the crypto that
the real device performs to the server, so a human with only `curl` can
drive the full flow over a LAN. **Never enable in production** — anyone
with network access can extract seeds and decrypted payloads.

| Route                            | Replaces                                          |
|----------------------------------|---------------------------------------------------|
| `POST /dev/ceremony`             | Device-side ECDH + HKDF. Idempotent.              |
| `GET  /dev/fetch?serial=X`       | `/api/fresh` + `/api/payload` + `/api/script`, with signatures pre-verified and payload pre-decrypted. |
| `POST /dev/report?serial=X`      | `/api/report` with the HMAC computed server-side. |
| `GET  /dev/device?device_id=X`   | Raw inspection of the `devices` row.              |

When the flag is off, all four routes return `404`. When on, a `WARN`
line is logged at startup. See `dev.md` for the colleague-facing
reference with worked examples.

---

## 16. License

Proprietary. All rights reserved.
