-- Atomic launch claiming for task creation idempotency so a crash between
-- launch scheduling and mark-launched can be recovered safely without
-- duplicating already-bootstrapped tasks or stranding committed tasks.
ALTER TABLE task_create_requests
    DROP CONSTRAINT IF EXISTS task_create_requests_launch_state_check;
ALTER TABLE task_create_requests
    ADD CONSTRAINT task_create_requests_launch_state_check
    CHECK (launch_state IN ('pending','launching','launched'));
ALTER TABLE task_create_requests
    ADD COLUMN IF NOT EXISTS launch_claimed_at timestamptz,
    ADD COLUMN IF NOT EXISTS launch_owner text,
    ADD COLUMN IF NOT EXISTS seed_first_intent boolean NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS task_create_requests_pending
    ON task_create_requests(launch_state, created_at)
    WHERE launch_state <> 'launched';
