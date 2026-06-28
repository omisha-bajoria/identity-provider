-- V1__create_users_table.sql
-- Initial schema: users and their sessions.
-- Run automatically by Flyway on startup.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";  -- for gen_random_uuid()

-- -------------------------------------------------------------------------
-- Users
-- -------------------------------------------------------------------------
CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username        VARCHAR(50)  NOT NULL UNIQUE,

    -- email stored encrypted (AES-256-GCM via DataEncryptionService).
    -- The _hash column stores HMAC-SHA256(email) for lookup without decrypting.
    email_encrypted TEXT         NOT NULL,
    email_hash      VARCHAR(64)  NOT NULL UNIQUE,

    password_hash   VARCHAR(72)  NOT NULL,  -- bcrypt output is always 60 chars; 72 for safety

    -- Roles + permissions stored as text arrays; sync'd to cloud IAM in Phase 4
    roles           TEXT[]       NOT NULL DEFAULT '{}',
    permissions     TEXT[]       NOT NULL DEFAULT '{}',

    mfa_enabled     BOOLEAN      NOT NULL DEFAULT FALSE,
    -- TOTP secret encrypted with DataEncryptionService (AES-256-GCM)
    mfa_totp_secret TEXT,

    status          VARCHAR(30)  NOT NULL DEFAULT 'PENDING_VERIFICATION',

    -- key_version tracks which DEK was used to encrypt sensitive columns.
    -- Increment when you rotate the DEK so you know which rows to re-encrypt.
    key_version     INTEGER      NOT NULL DEFAULT 1,

    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    last_login_at   TIMESTAMPTZ
);

CREATE INDEX idx_users_email_hash ON users(email_hash);
CREATE INDEX idx_users_status     ON users(status);

-- -------------------------------------------------------------------------
-- Audit log (append-only — no UPDATE or DELETE allowed via row-level security)
-- -------------------------------------------------------------------------
CREATE TABLE audit_events (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    event_type      VARCHAR(50) NOT NULL,   -- e.g. LOGIN_SUCCESS, LOGIN_FAILURE, PERMISSION_CHANGED
    user_id         UUID        REFERENCES users(id) ON DELETE SET NULL,
    actor_id        UUID,                   -- who performed the action (may differ from user_id)
    ip_address      INET,
    user_agent      TEXT,
    payload         JSONB,                  -- additional context (cloud provider, resource, etc.)

    -- ML-DSA signature of (event_type||user_id||timestamp) for tamper detection (Phase 3)
    signature       BYTEA,
    signature_alg   VARCHAR(30) DEFAULT 'NONE',

    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_user_id    ON audit_events(user_id);
CREATE INDEX idx_audit_event_type ON audit_events(event_type);
CREATE INDEX idx_audit_occurred   ON audit_events(occurred_at DESC);

-- Prevent any modification after insert (append-only)
ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY audit_insert_only ON audit_events FOR INSERT WITH CHECK (true);
CREATE POLICY audit_select_all  ON audit_events FOR SELECT USING (true);
-- No UPDATE or DELETE policy — they are implicitly denied

-- -------------------------------------------------------------------------
-- PQC key store (Phase 3)
-- -------------------------------------------------------------------------
CREATE TABLE crypto_keys (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    key_alias       VARCHAR(100) NOT NULL UNIQUE,   -- e.g. "signing-v1", "kem-v2"
    algorithm       VARCHAR(50)  NOT NULL,           -- e.g. "ML-DSA-65", "ML-KEM-768"
    public_key      BYTEA        NOT NULL,
    -- private key encrypted with the master KEK (itself wrapped by HSM or cloud KMS)
    private_key_enc TEXT         NOT NULL,
    key_version     INTEGER      NOT NULL DEFAULT 1,
    status          VARCHAR(20)  NOT NULL DEFAULT 'ACTIVE',  -- ACTIVE, ROTATING, RETIRED
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ
);

CREATE INDEX idx_crypto_keys_alias  ON crypto_keys(key_alias);
CREATE INDEX idx_crypto_keys_status ON crypto_keys(status);
