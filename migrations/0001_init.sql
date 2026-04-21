-- Fresh server initial schema. See docs/fresh-backend-specification.md §4.

CREATE TABLE devices (
    device_token        BLOB PRIMARY KEY,
    device_id           TEXT UNIQUE NOT NULL,
    device_serial       TEXT,
    hw_hash             BLOB,
    hw_params           TEXT,
    seed                BLOB,
    seed_derived_at     INTEGER,
    registration_count  INTEGER NOT NULL DEFAULT 0,
    last_registration   INTEGER,
    approval_state      TEXT NOT NULL DEFAULT 'auto'
        CHECK (approval_state IN ('auto','requires_review','blocked')),
    created_at          INTEGER NOT NULL
);

CREATE UNIQUE INDEX idx_devices_serial ON devices(device_serial) WHERE device_serial IS NOT NULL;

CREATE TABLE payloads (
    device_token    BLOB NOT NULL,
    version         INTEGER NOT NULL,
    nonce           BLOB NOT NULL,
    ciphertext      BLOB NOT NULL,
    signature       BLOB NOT NULL,
    created_at      INTEGER NOT NULL,
    PRIMARY KEY (device_token, version),
    FOREIGN KEY (device_token) REFERENCES devices(device_token)
);

CREATE TABLE scripts (
    device_token    BLOB NOT NULL,
    version         INTEGER NOT NULL,
    script          BLOB NOT NULL,
    signature       BLOB NOT NULL,
    created_at      INTEGER NOT NULL,
    PRIMARY KEY (device_token, version),
    FOREIGN KEY (device_token) REFERENCES devices(device_token)
);

CREATE TABLE audit_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    device_token    BLOB,
    endpoint        TEXT NOT NULL,
    remote_ip       TEXT NOT NULL,
    status          INTEGER NOT NULL,
    created_at      INTEGER NOT NULL,
    detail          TEXT
);

CREATE INDEX idx_audit_device ON audit_log(device_token, created_at);
CREATE INDEX idx_audit_endpoint ON audit_log(endpoint, created_at);
