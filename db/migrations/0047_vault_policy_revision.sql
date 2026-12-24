-- Persist a per-task policy revision so stale console edits cannot overwrite
-- a newer policy decision. Existing rows start at revision 1.
ALTER TABLE task_auth_policies
    ADD COLUMN IF NOT EXISTS revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0);
