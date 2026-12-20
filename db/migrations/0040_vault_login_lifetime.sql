-- Only a one-way revocation link. No login credential or session ID is
-- copied into the vault. A new login, even by the same user, has a new link.
ALTER TABLE user_sessions ADD COLUMN vault_lifetime uuid UNIQUE;
ALTER TABLE auth_vault_versions
    ADD COLUMN login_ref uuid REFERENCES user_sessions(vault_lifetime) ON DELETE SET NULL,
    ADD COLUMN login_until timestamptz,
    ADD CONSTRAINT vault_login_link_complete CHECK (
        revoked_at IS NOT NULL OR ((login_ref IS NULL) = (login_until IS NULL))
    );
CREATE INDEX vault_login_ref ON auth_vault_versions(login_ref) WHERE login_ref IS NOT NULL;
CREATE INDEX vault_login_expiry ON auth_vault_versions(login_until)
    WHERE login_until IS NOT NULL AND revoked_at IS NULL;

-- Close the version in the issuer's transaction. The existing epoch trigger
-- closes all task bindings, leases and the local synthetic issuer record.
-- A failed logout or rolled-back deletion must not have lasting effects.
CREATE FUNCTION end_vault_login_lifetime() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    cutoff timestamptz := OLD.expires_at;
    stopped_at timestamptz := clock_timestamp();
BEGIN
    IF TG_OP = 'UPDATE' THEN
        cutoff := LEAST(cutoff, NEW.expires_at);
        IF NEW.revoked_at IS NULL AND NEW.user_id = OLD.user_id AND cutoff > stopped_at THEN
            -- Shortening a login also invalidates any earlier lease. Extending
            -- one must never renew an existing vault grant.
            UPDATE auth_vault_versions
               SET login_until=cutoff, epoch=epoch+1
             WHERE login_ref=OLD.vault_lifetime AND revoked_at IS NULL AND login_until>cutoff;
            RETURN NEW;
        END IF;
    END IF;
    UPDATE auth_vault_versions
       SET state=CASE WHEN LEAST(cutoff,login_until)<=stopped_at THEN 'expired' ELSE 'revoked' END,
           revoked_at=stopped_at, sealed_ref=NULL, epoch=epoch+1
     WHERE login_ref=OLD.vault_lifetime AND revoked_at IS NULL;
    RETURN OLD;
END;
$$;
CREATE TRIGGER vault_login_end
AFTER UPDATE OF expires_at,revoked_at,user_id ON user_sessions
FOR EACH ROW WHEN (OLD.vault_lifetime IS NOT NULL AND
    (OLD.expires_at,OLD.revoked_at,OLD.user_id) IS DISTINCT FROM
    (NEW.expires_at,NEW.revoked_at,NEW.user_id))
EXECUTE FUNCTION end_vault_login_lifetime();
CREATE TRIGGER vault_login_delete
BEFORE DELETE ON user_sessions FOR EACH ROW WHEN (OLD.vault_lifetime IS NOT NULL)
EXECUTE FUNCTION end_vault_login_lifetime();
