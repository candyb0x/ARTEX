-- Fencing tokens, database-clock lease deadlines, and durable single-dispatch
-- deduplication for idempotent task creation launches.
ALTER TABLE task_create_requests
    ADD COLUMN IF NOT EXISTS launch_attempt bigint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS launch_lease_until timestamptz;

-- Backfill any in-flight 0049 claims with a bounded lease so a live peer will
-- not preempt an active claim immediately while a dead claim still expires.
UPDATE task_create_requests
SET launch_attempt = GREATEST(launch_attempt, 1),
    launch_lease_until = COALESCE(launch_lease_until, COALESCE(launch_claimed_at, created_at) + interval '2 minutes')
WHERE launch_state = 'launching';

CREATE INDEX IF NOT EXISTS task_create_requests_lease
    ON task_create_requests(launch_state, launch_lease_until)
    WHERE launch_state <> 'launched';

-- Durable single-dispatch record keyed by task_id and creation intent. Even if
-- a server crashes between scheduler acceptance and MarkTaskCreateLaunched, or
-- an expired owner wakes up after another instance takes over, at most one
-- effective scheduling dispatch can be accepted per creation intent.
CREATE TABLE IF NOT EXISTS task_launch_dispatches (
    task_id        bigint PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    user_id        bigint NOT NULL,
    scope          text NOT NULL,
    request_id     uuid NOT NULL,
    launch_owner   text NOT NULL,
    launch_attempt bigint NOT NULL,
    accepted_at    timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (user_id, scope, request_id)
);
