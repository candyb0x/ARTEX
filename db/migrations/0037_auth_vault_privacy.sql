-- Opt-in, instance-wide. Never store captured values in an observation.
CREATE TABLE auth_vault_installation (
    singleton boolean PRIMARY KEY CHECK (singleton),
    installed_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE tasks ADD COLUMN auth_epoch bigint NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN auth_observe boolean NOT NULL DEFAULT false;
ALTER TABLE tasks ADD COLUMN auth_observe_since timestamptz;

CREATE TABLE auth_observations (
    task_id bigint NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    event_id uuid NOT NULL,
    auth_kind text NOT NULL CHECK (auth_kind IN ('cookie','authorization','composite')),
    observed_at timestamptz NOT NULL,
    PRIMARY KEY(task_id,event_id)
);
CREATE INDEX auth_obs_by_time ON auth_observations(observed_at);
CREATE INDEX auth_obs_by_task ON auth_observations(task_id,observed_at DESC);

-- An administrator can delegate view/management on an explicit task. Network
-- permissions, inferred company membership and submitted user IDs grant nothing.
CREATE TABLE auth_vault_acl (
    user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    task_id bigint NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    permission text NOT NULL CHECK(permission IN ('view_auth','manage_auth')),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY(user_id,task_id)
);

CREATE FUNCTION auth_task_epoch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (OLD.paused, OLD.queued, OLD.status, OLD.archived_at, OLD.deleted_at,
        OLD.company_id, OLD.target_gate, OLD.target_gate_opt_out)
       IS DISTINCT FROM
       (NEW.paused, NEW.queued, NEW.status, NEW.archived_at, NEW.deleted_at,
        NEW.company_id, NEW.target_gate, NEW.target_gate_opt_out) THEN
        NEW.auth_epoch := OLD.auth_epoch+1;
        IF NEW.status IN ('done','failed','timeout') OR NEW.archived_at IS NOT NULL OR NEW.deleted_at IS NOT NULL THEN
            NEW.auth_observe := false;
            NEW.auth_observe_since := NULL;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER bump_auth_epoch BEFORE UPDATE ON tasks FOR EACH ROW EXECUTE FUNCTION auth_task_epoch();
