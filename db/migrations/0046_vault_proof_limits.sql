-- A tighter proof window takes effect on existing versions. A later increase
-- never extends an existing grant. The epoch trigger retires earlier leases.
CREATE FUNCTION vault_shorten_proof() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    cutoff timestamptz := clock_timestamp();
BEGIN
    WITH reduced AS (
        UPDATE auth_vault_versions v SET
           verification_due_at=CASE WHEN v.verified_at+make_interval(secs=>NEW.verify_ttl_seconds)>cutoff
             THEN v.verified_at+make_interval(secs=>NEW.verify_ttl_seconds) END,
           state=CASE WHEN v.verified_at+make_interval(secs=>NEW.verify_ttl_seconds)>cutoff
             THEN 'verified' ELSE 'stale' END,
           epoch=v.epoch+1
        FROM auth_vault_entries e
        WHERE v.entry_id=e.id AND v.version=e.current_version AND e.source_kind<>'synthetic'
          AND v.state='verified' AND v.revoked_at IS NULL
          AND e.owner_user_id=OLD.owner_user_id
          AND (e.origin=OLD.origin OR (OLD.host_only AND e.host=OLD.host))
          AND v.verification_due_at>v.verified_at+make_interval(secs=>NEW.verify_ttl_seconds)
        RETURNING v.entry_id,v.state
    )
    INSERT INTO auth_session_events(entry_id,action,reason)
      SELECT entry_id,'proof_shortened',CASE WHEN state='stale' THEN 'EVIDENCE_STALE' ELSE 'TTL_SHORTENED' END
      FROM reduced;
    RETURN NEW;
END;
$$;
CREATE TRIGGER vault_shorten_proof AFTER UPDATE OF verify_ttl_seconds ON auth_vault_origins
 FOR EACH ROW WHEN(NEW.verify_ttl_seconds < OLD.verify_ttl_seconds) EXECUTE FUNCTION vault_shorten_proof();

-- A legacy positive may have come from an unauthenticated token claim or
-- free text. Retain ciphertext for review but withdraw the old proof.
WITH changed AS (
 UPDATE auth_vault_versions v SET state='stale',verification_due_at=NULL,epoch=v.epoch+1
 FROM auth_vault_entries e WHERE v.entry_id=e.id AND e.source_kind<>'synthetic'
   AND v.state='verified' AND v.revoked_at IS NULL
 RETURNING v.entry_id
)
INSERT INTO auth_session_events(entry_id,action,reason)
 SELECT entry_id,'proof_review','VERIFICATION_REQUIRED' FROM changed;
