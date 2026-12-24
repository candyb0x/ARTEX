-- Durable idempotency for task creation intents. The record is written in the
-- same transaction as the task and initial vault policy. Only a request digest
-- is stored, never the submitted body or credentials.
CREATE TABLE IF NOT EXISTS task_create_requests (
    user_id      bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scope        text NOT NULL,
    request_id   uuid NOT NULL,
    digest       bytea NOT NULL,
    task_id      bigint NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    launch_state text NOT NULL DEFAULT 'pending'
                 CHECK (launch_state IN ('pending','launched')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    launched_at  timestamptz,
    PRIMARY KEY (user_id, scope, request_id)
);
CREATE INDEX IF NOT EXISTS task_create_requests_task ON task_create_requests(task_id);
CREATE INDEX IF NOT EXISTS task_create_requests_created ON task_create_requests(created_at);
