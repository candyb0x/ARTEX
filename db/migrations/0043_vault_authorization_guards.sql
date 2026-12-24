-- A reusable custody label alone is not evidence of delegation. A new
-- material version always needs its own owner decision.
ALTER TABLE auth_vault_entries ADD COLUMN reuse_approved_version bigint;
ALTER TABLE auth_vault_entries ADD CONSTRAINT vault_reuse_version_valid
    CHECK (reuse_approved_version IS NULL OR
           (reuse_approved_version>0 AND reuse_approved_version<=current_version));

CREATE INDEX auth_pending_by_version ON auth_vault_acquisitions(entry_id,material_version)
 WHERE status='pending';
CREATE INDEX auth_pending_by_task_time ON auth_vault_acquisitions(task_id,created_at DESC,id DESC)
 WHERE status='pending';

-- A pending decision cannot survive suspension, stale proof or retirement.
CREATE FUNCTION cancel_closed_vault_requests() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE auth_vault_acquisitions SET status='cancelled',decided_at=clock_timestamp()
     WHERE entry_id=NEW.entry_id AND material_version=NEW.version AND status='pending';
    RETURN NEW;
END;
$$;
CREATE TRIGGER cancel_closed_vault_requests AFTER UPDATE OF state,revoked_at ON auth_vault_versions
 FOR EACH ROW WHEN (NEW.state<>'verified' OR NEW.revoked_at IS NOT NULL)
 EXECUTE FUNCTION cancel_closed_vault_requests();

-- An operator changing or withdrawing an origin invalidates earlier
-- evidence, pending approvals, outstanding leases and task grants atomically.
CREATE FUNCTION withdraw_vault_origin() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE auth_vault_entries SET reuse_approved_version=NULL
     WHERE owner_user_id=OLD.owner_user_id AND source_kind<>'synthetic'
       AND (origin=OLD.origin OR (OLD.host_only AND host=OLD.host));
    WITH affected AS (
        UPDATE auth_vault_versions v SET
          state=CASE WHEN v.state='verified' THEN 'stale' ELSE v.state END,
          verification_due_at=NULL, epoch=v.epoch+1
        FROM auth_vault_entries e
        WHERE v.entry_id=e.id AND v.revoked_at IS NULL AND e.source_kind<>'synthetic'
          AND e.owner_user_id=OLD.owner_user_id
          AND (e.origin=OLD.origin OR (OLD.host_only AND e.host=OLD.host))
        RETURNING v.entry_id
    )
    INSERT INTO auth_session_events(entry_id,action,reason)
        SELECT entry_id,'origin_changed','VERIFICATION_REQUIRED' FROM affected;
    UPDATE task_auth_sessions b SET revoked_at=now()
    FROM auth_vault_entries e WHERE b.entry_id=e.id AND b.revoked_at IS NULL
      AND e.source_kind<>'synthetic' AND e.owner_user_id=OLD.owner_user_id
      AND (e.origin=OLD.origin OR (OLD.host_only AND e.host=OLD.host));
    RETURN OLD;
END;
$$;
CREATE TRIGGER withdraw_vault_origin AFTER UPDATE OR DELETE ON auth_vault_origins
 FOR EACH ROW EXECUTE FUNCTION withdraw_vault_origin();

-- Previous live verification could be based on status alone. Preserve the
-- material and its original expiry, but require fresh evidence and consent.
WITH changed AS (
 UPDATE auth_vault_versions v SET state='stale', verification_due_at=NULL,epoch=v.epoch+1
 FROM auth_vault_entries e WHERE v.entry_id=e.id AND e.source_kind<>'synthetic'
   AND v.state='verified' AND v.revoked_at IS NULL RETURNING v.entry_id
)
INSERT INTO auth_session_events(entry_id,action,reason)
 SELECT entry_id,'review_required','VERIFICATION_REQUIRED' FROM changed;
UPDATE task_auth_sessions b SET revoked_at=now() FROM auth_vault_entries e
 WHERE b.entry_id=e.id AND e.source_kind<>'synthetic' AND b.revoked_at IS NULL;
UPDATE auth_vault_acquisitions SET status='cancelled',decided_at=now() WHERE status='pending';
UPDATE task_auth_policies SET auto_bind_vault_scope=false,updated_at=now() WHERE auto_bind_vault_scope;

-- A successful idempotency response may be replayed only while its version
-- and (for a task check) original binding are still current.
ALTER TABLE auth_request_log
 ADD COLUMN verified_entry uuid,
 ADD COLUMN verified_epoch bigint,
 ADD COLUMN verified_binding uuid;
