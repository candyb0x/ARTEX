-- Previous "reuse_confirmed" events do not distinguish a metadata save from
-- a deliberate owner decision. Retain the audit trail, never silently carry
-- ambiguous approvals across the upgrade. No material is deleted or extended.
WITH review AS (
 UPDATE auth_vault_entries SET reuse_approved_version=NULL
 WHERE source_kind <> 'synthetic' AND custody_mode='reusable'
 AND reuse_approved_version IS NOT NULL
 RETURNING id
), withdrawn AS (
 UPDATE task_auth_sessions b SET revoked_at=now()
 FROM review r WHERE b.entry_id=r.id AND b.revoked_at IS NULL
), cancelled AS (
 UPDATE auth_vault_acquisitions a SET status='cancelled',decided_at=now()
 FROM review r WHERE a.entry_id=r.id AND a.status='pending'
), fenced AS (
 UPDATE auth_vault_versions v SET epoch=epoch+1
 FROM review r WHERE v.entry_id=r.id AND v.revoked_at IS NULL
)
INSERT INTO auth_session_events(entry_id,action,reason)
 SELECT id,'reuse_review','APPROVAL_REQUIRED' FROM review;
