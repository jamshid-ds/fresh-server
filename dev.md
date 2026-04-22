# fresh-server — LAN dev API

This document is everything you need to drive the fresh-server over the
LAN with **only `curl`**. All cryptography (ECDH, signing, AES-GCM,
HMAC) is performed on the server side, so you do not need any binary,
SDK, or build environment.

> The `/dev/*` routes documented here are LAN-demo helpers. They bypass
> the device-side crypto that real devices perform against `/api/*`.
> Never enable them in production.

---

## Connection

| Field         | Value                                              |
|---------------|----------------------------------------------------|
| Base URL      | `http://192.168.100.217:18080`                     |
| device_id     | `dev_f2cbaf11`                                     |
| device_serial | `edf9aa8e`                                         |
| Ed25519 pub   | `Nyc/dggVJSmc3nRc3eWr2Berr1kvPvXuUZ2t2Wl7CDk=`     |

Sanity check:

```bash
curl -s http://192.168.100.217:18080/api/info
```

Expected:
```json
{"server_pub":"DqHVNl4+bAPasYnoiC6mHsiwsrdA9RELebS8IVJ/8wU=",
 "ed25519_verify":"Nyc/dggVJSmc3nRc3eWr2Berr1kvPvXuUZ2t2Wl7CDk="}
```

If you get a different response (HTML login page, connection refused,
timeout): the server moved or the IP changed. Ping me.

---

## Conventions

- All requests/responses are JSON unless noted.
- Binary fields are **base64** (standard alphabet, with `=` padding).
- Hex fields use lowercase, no `0x` prefix.
- All endpoints are unauthenticated (this is a dev box). Be polite.
- HTTP status meanings:
  - `200 OK` / `204 No Content` — success
  - `304 Not Modified` — you already have the requested version
  - `400 Bad Request` — malformed input
  - `404 Not Found` — device or artifact unknown
  - `500 Internal Server Error` — bug; ping me with the request

---

## Endpoint reference

### `GET /api/info`

Returns the server's public keys. Useful for confirming the box is up.

**Response 200:**
```json
{
  "server_pub":     "<base64 32B X25519 public>",
  "ed25519_verify": "<base64 32B Ed25519 public>"
}
```

---

### `POST /dev/ceremony` — initialize a device

Establishes the shared seed between the server and the named device by
running the ECDH ceremony entirely on the server. **Idempotent**: if the
device already has a seed, the existing one is returned and no state is
mutated. Run this once before fetching artifacts or sending telemetry.

**Request body:**
```json
{
  "device_id": "dev_f2cbaf11",
  "serial":    "edf9aa8e"        // optional; pinned on first call
}
```

**Response 200:**
```json
{
  "device_id":          "dev_f2cbaf11",
  "serial":             "edf9aa8e",
  "seed_hex":           "c95115ad...50b8bd1",       // 64 hex chars
  "seed_hash_b64":      "Yu6p/OTEfVXV92F0l3WFt...", // SHA256(seed)
  "registration_count": 1
}
```

**Errors:**
- `404` — `device_id` not provisioned
- `400` — body missing or malformed

**Example:**
```bash
curl -s -X POST http://192.168.100.217:18080/dev/ceremony \
  -H 'content-type: application/json' \
  -d '{"device_id":"dev_f2cbaf11","serial":"edf9aa8e"}' | jq .
```

---

### `GET /dev/fetch` — pull every artifact for a device

Fetches the active fresh binary, the latest payload, and the latest
script. Signatures are verified server-side; the payload ciphertext is
decrypted using the device's seed.

**Query string:**
- `serial` (required) — the device serial pinned during ceremony

**Response 200:**
```json
{
  "fresh": {
    "version":         "0.2.0",
    "bytes_len":       491616,
    "sha256_hex":      "3b02ec94...a147a12",
    "signature_valid": true
  },
  "payload": {
    "version":              1,
    "nonce_b64":            "...",
    "ciphertext_len":       54,
    "signature_valid":      true,
    "plaintext":            "INITIAL MODULE BUNDLE — fresh device",
    "plaintext_is_base64":  false
  },
  "script": {
    "version":         1,
    "signature_valid": true,
    "script":          "-- Boshlang'ich konfiguratsiya\nfresh.log(...)\n..."
  }
}
```

Notes:
- Any of `fresh`, `payload`, `script` may be `null` if nothing is
  uploaded for that artifact yet — message me to upload.
- `plaintext_is_base64 = true` means the payload bytes are not valid
  UTF-8 (binary blob) and have been base64-encoded for transport.
- All three `signature_valid` fields **must be `true`**. If you ever see
  `false`, that's a server bug — please ping with the response.

**Errors:**
- `404` — unknown serial or device has no seed yet (run `/dev/ceremony`)
- `400` — missing `serial` query parameter

**Example:**
```bash
curl -s 'http://192.168.100.217:18080/dev/fetch?serial=edf9aa8e' | jq .
```

---

### `POST /dev/report` — submit telemetry

Send arbitrary bytes (typically a JSON status report) attributed to a
device. The server computes the HMAC itself and stores the body in the
`telemetry` table.

**Query string:**
- `serial` (required)

**Body:** arbitrary bytes. Content-type can be anything; the server
records the raw bytes verbatim.

**Response 200:**
```json
{
  "stored":  true,
  "mac_b64": "8TWnNhGBa7oGVUKKZ7iesch/Bph+UodrOlOR2AFv/68="
}
```

`mac_b64` is the HMAC-SHA256 the server computed over the body using
the device's seed — included for debugging only.

**Errors:**
- `404` — unknown serial or no seed
- `400` — missing `serial`

**Example:**
```bash
curl -s -X POST 'http://192.168.100.217:18080/dev/report?serial=edf9aa8e' \
  -H 'content-type: application/json' \
  -d '{"status":"ok","boot_time":42,"modules":3}' | jq .
```

---

### `GET /dev/device` — inspect a device row

Returns the full DB record for a device, including the seed (hex). Use
either query parameter; if both are supplied, `device_id` wins.

**Query string (one of):**
- `device_id` — operator-facing identifier
- `serial`    — pinned device serial

**Response 200:**
```json
{
  "device_id":         "dev_f2cbaf11",
  "device_token_hex":  "f2cbaf1185d9a17767754559514609b6db81f26e7d443cba33a4676132851581",
  "device_serial":     "edf9aa8e",
  "seed_hex":          "c95115ad...50b8bd1",   // null until ceremony runs
  "registration_count": 1,
  "approval_state":    "auto"                  // "auto" | "requires_review" | "blocked"
}
```

**Errors:**
- `404` — no such device
- `400` — neither parameter supplied

---

### `GET /metrics` — Prometheus exposition

Plain-text metrics for scraping or quick eyeball:

```bash
curl -s http://192.168.100.217:18080/metrics
```

Sample lines:
```
fresh_requests_total{endpoint="/dev/fetch",status="200"} 4
fresh_request_duration_ms_sum{endpoint="/dev/ceremony"} 12
fresh_request_duration_ms_count{endpoint="/dev/ceremony"} 1
```

---

## End-to-end script

A complete, copy-pasteable session:

```bash
BASE=http://192.168.100.217:18080
DEV=dev_f2cbaf11
SERIAL=edf9aa8e

# 1. Confirm the server is reachable
curl -s $BASE/api/info | jq .

# 2. One-time ceremony (idempotent)
curl -s -X POST $BASE/dev/ceremony \
  -H 'content-type: application/json' \
  -d "{\"device_id\":\"$DEV\",\"serial\":\"$SERIAL\"}" | jq .

# 3. Pull every artifact + verify signatures + decrypt payload
curl -s "$BASE/dev/fetch?serial=$SERIAL" | jq .

# 4. Send a status report
curl -s -X POST "$BASE/dev/report?serial=$SERIAL" \
  -H 'content-type: application/json' \
  -d '{"status":"ok","modules":1}' | jq .

# 5. Inspect device row
curl -s "$BASE/dev/device?serial=$SERIAL" | jq .
```

---

## What the production endpoints look like

For reference — devices in the field will not hit `/dev/*`. They use
`/api/*` and perform their own crypto:

| Production endpoint           | Purpose                                          | Crypto required by client          |
|-------------------------------|--------------------------------------------------|------------------------------------|
| `POST /api/register`          | Run ECDH ceremony                                | Generate X25519 key, compute HMAC  |
| `GET  /api/fresh?serial=X`    | Download signed daemon binary                    | Verify Ed25519 signature           |
| `GET  /api/payload?serial=X`  | Download AES-GCM-encrypted module bundle         | Verify Ed25519 + AES-GCM decrypt   |
| `GET  /api/script?serial=X`   | Download signed Lua script                       | Verify Ed25519 signature           |
| `POST /api/report`            | Submit HMAC-authenticated telemetry              | Compute HMAC over body             |

`/dev/*` is exactly the same data flow with the crypto moved to the
server, so you can reach the system with curl alone.

---

## Troubleshooting

| Symptom                                    | Cause                                          | Fix                                         |
|--------------------------------------------|------------------------------------------------|---------------------------------------------|
| `connection refused`                       | Server is down or moved off this IP            | Ping me                                     |
| HTML page about login                      | Wrong port — Jenkins is on 8080 by default     | Use port `18080`, not `8080`                |
| `404` on `/dev/fetch`                      | Ceremony not run for this serial               | Call `/dev/ceremony` first                  |
| `payload: null` or `script: null`          | Operator hasn't uploaded that artifact yet     | Ping me to upload                           |
| `signature_valid: false`                   | Server bug — should not happen                 | Send me the response                        |
| `429 Too Many Requests` on `/api/register` | Rate limit on real ceremony (10 attempts)      | Doesn't apply to `/dev/ceremony`            |

---

## Operational notes

- The IP **will change** if I switch wifi networks. I'll send a new dev.md
  if that happens.
- The server preserves state across restarts (SQLite file). Your seed
  and uploaded artifacts survive a restart.
- The server runs on a Mac laptop. If the laptop sleeps, the server
  pauses; requests will time out.
- `/dev/*` are gated on the server config (`ENABLE_DEV_ENDPOINTS=1`) and
  will be stripped from any production deployment.
