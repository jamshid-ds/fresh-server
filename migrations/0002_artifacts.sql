-- Fresh binary blob storage. Exactly one row is marked active at a time;
-- the server signs that version per-request for each device.
CREATE TABLE fresh_binaries (
    version     TEXT PRIMARY KEY,
    bytes       BLOB NOT NULL,
    sha256      BLOB NOT NULL,
    created_at  INTEGER NOT NULL,
    is_active   INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_fresh_binaries_active ON fresh_binaries(is_active) WHERE is_active = 1;

-- Telemetry reported by devices via /api/report. Kept separate from
-- audit_log so high-volume telemetry doesn't bloat the audit trail.
CREATE TABLE telemetry (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    device_token    BLOB NOT NULL,
    body            BLOB NOT NULL,
    received_at     INTEGER NOT NULL,
    FOREIGN KEY (device_token) REFERENCES devices(device_token)
);

CREATE INDEX idx_telemetry_device ON telemetry(device_token, received_at);
