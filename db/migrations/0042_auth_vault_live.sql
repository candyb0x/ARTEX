-- Real credential ingestion from operator-forwarded proxy traffic, verification
-- contracts, on-demand task acquisition and per-task auto-bind policy.
--
-- Existing offline rows keep their synthetic source kind and fixed origin.
-- Real material lives only inside auth_vault_versions.sealed_ref, sealed with
-- the row-bound credential envelope (db/auth_vault_secrets.go); no plaintext
-- credential ever enters these columns.

ALTER TABLE auth_vault_entries
    ADD COLUMN source_kind text NOT NULL DEFAULT 'synthetic'
        CHECK (source_kind IN ('synthetic','proxy','manual')),
    ADD COLUMN origin text NOT NULL DEFAULT 'https://app.example.test',
    ADD COLUMN host text NOT NULL DEFAULT 'app.example.test',
    ADD COLUMN auth_kind text NOT NULL DEFAULT 'cookie'
        CHECK (auth_kind IN ('cookie','bearer','jwt','header','composite')),
    ADD COLUMN actor_ref text NOT NULL DEFAULT '',
    ADD COLUMN source_ref text NOT NULL DEFAULT '',
    ADD COLUMN identity_key text NOT NULL DEFAULT '',
    ADD COLUMN fingerprint text NOT NULL DEFAULT '',
    ADD COLUMN extracted_at timestamptz,
    ADD COLUMN last_seen_at timestamptz,
    ADD COLUMN label text NOT NULL DEFAULT '';

CREATE INDEX auth_vault_fingerprint_lookup
    ON auth_vault_entries(owner_user_id, origin, fingerprint)
    WHERE source_kind IN ('proxy','manual') AND fingerprint <> '';
CREATE INDEX auth_vault_identity_lookup
    ON auth_vault_entries(owner_user_id, origin, identity_key)
    WHERE source_kind IN ('proxy','manual') AND identity_key <> '';
CREATE INDEX auth_vault_origin_host
    ON auth_vault_entries(owner_user_id, host);

-- One row is the operator's allowlist entry and verification contract for an
-- exact normalized origin. `auth_headers` and `ignore_cookies` are comma
-- separated operator choices; `verify_url` is optional until verification.
CREATE TABLE auth_vault_origins (
    id uuid PRIMARY KEY,
    owner_user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    origin text NOT NULL,
    host text NOT NULL,
    host_only boolean NOT NULL DEFAULT false,
    auth_headers text NOT NULL DEFAULT '',
    ignore_cookies text NOT NULL DEFAULT '',
    verify_url text NOT NULL DEFAULT '',
    verify_method text NOT NULL DEFAULT 'GET' CHECK (verify_method IN ('GET','HEAD')),
    verify_status integer NOT NULL DEFAULT 200 CHECK (verify_status BETWEEN 100 AND 599),
    verify_body_path text NOT NULL DEFAULT '',
    verify_expected text NOT NULL DEFAULT '',
    verify_ttl_seconds integer NOT NULL DEFAULT 300 CHECK (verify_ttl_seconds BETWEEN 30 AND 3600),
    auto_verify boolean NOT NULL DEFAULT false,
    revision bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (owner_user_id, origin)
);
CREATE INDEX auth_vault_origins_host ON auth_vault_origins(host);

-- Pending or decided requests raised by the Agent acquire_auth_session tool
-- when the task does not allow automatic binding.
CREATE TABLE auth_vault_acquisitions (
    id uuid PRIMARY KEY,
    task_id bigint NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    entry_id uuid NOT NULL REFERENCES auth_vault_entries(id) ON DELETE CASCADE,
    material_version bigint NOT NULL,
    session_key text NOT NULL CHECK (session_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$' AND session_key NOT IN ('none','auto','anonymous')),
    host text NOT NULL DEFAULT '',
    origin text NOT NULL DEFAULT '',
    requested_by_run uuid,
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','approved','denied','expired','cancelled')),
    binding_id uuid,
    decided_by bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    decided_at timestamptz,
    expires_at timestamptz NOT NULL DEFAULT now() + interval '24 hours',
    FOREIGN KEY (entry_id, material_version)
        REFERENCES auth_vault_versions(entry_id, version) ON DELETE CASCADE
);
CREATE UNIQUE INDEX auth_vault_acq_pending
    ON auth_vault_acquisitions(task_id, entry_id) WHERE status = 'pending';
CREATE INDEX auth_vault_acq_task ON auth_vault_acquisitions(task_id, created_at DESC);

-- Per-task policy. Kept apart from tasks so older schema snapshots and the
-- ordinary task update projections remain unchanged.
CREATE TABLE task_auth_policies (
    task_id bigint PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    auto_bind_vault_scope boolean NOT NULL DEFAULT false,
    updated_by bigint REFERENCES users(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Pending acquisition requests expire with the task lifecycle.
CREATE OR REPLACE FUNCTION vault_task_acquisition_closed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE auth_vault_acquisitions SET status='cancelled', decided_at=now()
    WHERE task_id=OLD.id AND status='pending';
    RETURN OLD;
END;
$$;
CREATE TRIGGER auth_vault_task_acquisition_close
AFTER UPDATE ON tasks FOR EACH ROW
WHEN (OLD.auth_epoch <> NEW.auth_epoch OR OLD.deleted_at IS DISTINCT FROM NEW.deleted_at)
EXECUTE FUNCTION vault_task_acquisition_closed();
