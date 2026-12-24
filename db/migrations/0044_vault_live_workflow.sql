-- Refine auth_vault_origins update trigger so non-contract metadata tweaks
-- (ignore_cookies, auth_headers, verify_ttl_seconds, auto_verify) do not
-- tear down active verified sessions and running task bindings. Deleting an
-- origin or modifying its scope/identity verification contract still
-- invalidates earlier evidence, reuse approvals and active bindings atomically.
CREATE OR REPLACE FUNCTION withdraw_vault_origin() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NOT (
        OLD.origin IS DISTINCT FROM NEW.origin OR
        OLD.host IS DISTINCT FROM NEW.host OR
        OLD.host_only IS DISTINCT FROM NEW.host_only OR
        OLD.verify_url IS DISTINCT FROM NEW.verify_url OR
        OLD.verify_method IS DISTINCT FROM NEW.verify_method OR
        OLD.verify_status IS DISTINCT FROM NEW.verify_status OR
        OLD.verify_body_path IS DISTINCT FROM NEW.verify_body_path OR
        OLD.verify_expected IS DISTINCT FROM NEW.verify_expected
    ) THEN
        RETURN NEW;
    END IF;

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
