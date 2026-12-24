-- A dispatch slot prevents duplicates. It does not certify that the consumer
-- received the task. Leave legacy receipts empty unless admission is known.
ALTER TABLE task_launch_dispatches ADD COLUMN confirmed_at timestamptz;

ALTER TABLE task_create_requests
    DROP CONSTRAINT task_create_requests_launch_state_check,
    ADD CONSTRAINT task_create_requests_launch_state_check
        CHECK (launch_state IN ('pending','launching','launched','unconfirmed'));

-- Preserve the task, the original dispatch reservation and the idempotency
-- key. An unconfirmed result must never be picked up as a pending launch.
UPDATE task_create_requests r
SET launch_state='unconfirmed', launched_at=NULL
FROM tasks t
WHERE r.task_id=t.id AND r.launch_state='launched'
  AND t.status='created' AND NOT t.queued AND t.first_run_at IS NULL
  AND t.archived_at IS NULL AND t.deleted_at IS NULL
  AND EXISTS (SELECT 1 FROM task_launch_dispatches d WHERE d.task_id=t.id);
