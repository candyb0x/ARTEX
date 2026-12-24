-- Stable unique operation identifier on auth_session_events so commit-outcome
-- reconciliation matches one exact operation instead of fuzzy (entry, task,
-- timestamp) queries, preventing concurrent operations from misidentifying
-- each other's commits.
ALTER TABLE auth_session_events
    ADD COLUMN IF NOT EXISTS operation_id uuid;

CREATE UNIQUE INDEX IF NOT EXISTS auth_session_events_operation_id_uidx
    ON auth_session_events(operation_id)
    WHERE operation_id IS NOT NULL;
