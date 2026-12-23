-- Keep the cause of a first-party login ending alongside the generic purge
-- receipt. Only versions changed by this transaction receive an event.
CREATE OR REPLACE FUNCTION end_vault_login_lifetime() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    cutoff timestamptz := OLD.expires_at;
    stopped_at timestamptz := clock_timestamp();
BEGIN
    IF TG_OP = 'UPDATE' THEN
        cutoff := LEAST(cutoff, NEW.expires_at);
        IF NEW.revoked_at IS NULL AND NEW.user_id = OLD.user_id AND cutoff > stopped_at THEN
            WITH shortened AS (
                UPDATE auth_vault_versions
                   SET login_until=cutoff, epoch=epoch+1
                 WHERE login_ref=OLD.vault_lifetime AND revoked_at IS NULL AND login_until>cutoff
                 RETURNING entry_id
            )
            INSERT INTO auth_session_events(entry_id,action,reason)
                SELECT entry_id,'login_changed','LOGIN_SHORTENED' FROM shortened;
            RETURN NEW;
        END IF;
    END IF;
    WITH closed AS (
        UPDATE auth_vault_versions
           SET state=CASE WHEN LEAST(cutoff,login_until)<=stopped_at THEN 'expired' ELSE 'revoked' END,
               revoked_at=stopped_at, sealed_ref=NULL, verification_due_at=NULL, epoch=epoch+1
         WHERE login_ref=OLD.vault_lifetime AND revoked_at IS NULL
         RETURNING entry_id,state
    )
    INSERT INTO auth_session_events(entry_id,action,reason)
        SELECT entry_id,'login_ended',CASE
            WHEN state='expired' THEN 'LOGIN_EXPIRED'
            WHEN TG_OP='DELETE' THEN 'LOGIN_DELETED'
            ELSE 'LOGIN_REVOKED' END
        FROM closed;
    RETURN OLD;
END;
$$;

CREATE INDEX auth_vault_owner_page ON auth_vault_entries(owner_user_id,id);
CREATE INDEX auth_vault_ended ON auth_vault_versions(revoked_at,entry_id)
    WHERE revoked_at IS NOT NULL;
CREATE INDEX auth_synthetic_expiry ON auth_synthetic_sessions(expires_at);
