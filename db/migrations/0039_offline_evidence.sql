-- Never infer a direction for observations made before this migration.
ALTER TABLE auth_observations
    DROP CONSTRAINT auth_observations_auth_kind_check,
    ADD COLUMN sets_cookie boolean,
    ADD CONSTRAINT auth_observations_direction CHECK (
        auth_kind IN ('cookie','authorization','composite')
        OR (sets_cookie IS TRUE AND auth_kind='response_only')
    );

-- Independent authority state for the in-process test issuer only.
CREATE TABLE auth_synthetic_sessions (
    version_id uuid PRIMARY KEY REFERENCES auth_vault_versions(id) ON DELETE CASCADE,
    session_digest bytea NOT NULL CHECK (octet_length(session_digest)=32),
    authenticated boolean NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz
);

-- Pre-existing fixtures have no authority record. Preserve their metadata,
-- invalidate outstanding leases and require fresh enrollment.
UPDATE auth_vault_versions SET state='suspended', epoch=epoch+1
 WHERE revoked_at IS NULL AND state<>'suspended';

CREATE FUNCTION purge_synthetic_session() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM auth_synthetic_sessions WHERE version_id=NEW.id;
    RETURN NEW;
END;
$$;
CREATE TRIGGER purge_synthetic_session_on_revoke AFTER UPDATE OF revoked_at ON auth_vault_versions
    FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
    EXECUTE FUNCTION purge_synthetic_session();
