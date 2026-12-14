-- Statement-only migration: no triggers. The Host owns the encompassing transaction.
-- A workspace profile is editable. The immutable endpoint-to-SPKI trust store
-- remains independent: closing a profile must not silently forget its pin.
CREATE TABLE device_pins (
    endpoint TEXT PRIMARY KEY NOT NULL,
    cert_fingerprint BLOB NOT NULL CHECK(length(cert_fingerprint)=32));

CREATE TABLE devices (
    id INTEGER PRIMARY KEY, device_id TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
    hostname TEXT, group_id INTEGER, cert_fingerprint TEXT, last_connected_ms INTEGER,
    created_ms INTEGER, updated_ms INTEGER, position INTEGER NOT NULL);

CREATE TABLE connection_profiles (
    id INTEGER PRIMARY KEY, device_id TEXT UNIQUE NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    address TEXT, control_port INTEGER DEFAULT 19000, data_port INTEGER DEFAULT 19001,
    auth_mode TEXT DEFAULT 'token', username TEXT, credential_ref TEXT, tls_verify INTEGER DEFAULT 1,
    cert_pin TEXT, timeout_ms INTEGER DEFAULT 5000, preferred_mode TEXT DEFAULT 'dual', ca_pem BLOB);

CREATE TABLE task_history (
    id INTEGER PRIMARY KEY, task_id TEXT, device_id TEXT NOT NULL, idempotency_key TEXT UNIQUE,
    module INTEGER, operation TEXT, params TEXT, status INTEGER, rev INTEGER, error_code INTEGER,
    error_message TEXT, create_ms INTEGER, finish_ms INTEGER, retry_safe INTEGER DEFAULT 0);

CREATE TABLE command_templates (
    id INTEGER PRIMARY KEY, name TEXT, category TEXT, executable TEXT,
    arguments TEXT, fields TEXT, favorite INTEGER DEFAULT 0, sort INTEGER);

CREATE TABLE managed_process_profiles (
    id INTEGER PRIMARY KEY, device_id TEXT NOT NULL, profile_id TEXT,
    json TEXT, synced_ms INTEGER, UNIQUE(device_id, profile_id));

CREATE TABLE audit_events (
    id INTEGER PRIMARY KEY, device_id TEXT, event_id TEXT, ts_ms INTEGER,
    module TEXT, operation TEXT, target TEXT, result TEXT,
    error_code INTEGER, duration_ms INTEGER, detail TEXT);

CREATE TABLE file_bookmarks (
    id INTEGER PRIMARY KEY, device_id TEXT NOT NULL, path TEXT, label TEXT, sort INTEGER);

CREATE TABLE workspace_layouts (
    id INTEGER PRIMARY KEY, name TEXT, data BLOB, updated_ms INTEGER);

CREATE TABLE device_groups (id INTEGER PRIMARY KEY, name TEXT, sort INTEGER);
CREATE INDEX idx_task_device_status ON task_history(device_id, status);
CREATE INDEX idx_audit_ts ON audit_events(ts_ms);
