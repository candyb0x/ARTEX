-- This provider can only represent the built-in offline profile. No raw
-- session, authentication header, target URL or token payload is accepted.
CREATE TABLE auth_vault_entries (
 id uuid PRIMARY KEY,
 owner_user_id bigint NOT NULL REFERENCES users(id),
 source_task_id bigint REFERENCES tasks(id) ON DELETE SET NULL,
 custody_mode text NOT NULL CHECK(custody_mode IN ('task_only','reusable')),
 current_version bigint NOT NULL DEFAULT 1 CHECK(current_version>0),
 revision bigint NOT NULL DEFAULT 1,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX auth_vault_owner ON auth_vault_entries(owner_user_id,created_at DESC);
CREATE INDEX auth_vault_origin_task ON auth_vault_entries(source_task_id);

CREATE TABLE auth_vault_versions (
 id uuid PRIMARY KEY,
 entry_id uuid NOT NULL REFERENCES auth_vault_entries(id) ON DELETE CASCADE,
 version bigint NOT NULL,
 state text NOT NULL CHECK(state IN ('pending','verified','stale','suspended','expired','retention_ended','revoked','invalid','superseded')),
 sealed_ref text CHECK(sealed_ref LIKE 'enc:v1:%'),
 verified_at timestamptz,
 verification_due_at timestamptz,
 credential_expires_at timestamptz NOT NULL,
 retain_until timestamptz NOT NULL,
 epoch bigint NOT NULL DEFAULT 1,
 revoked_at timestamptz,
 UNIQUE(entry_id,version),
 CHECK(retain_until<=credential_expires_at),
 CHECK(state<>'verified' OR (verified_at IS NOT NULL AND verification_due_at>verified_at AND verification_due_at IS NOT NULL)),
 CHECK((state IN ('pending','verified','stale','suspended')) = (revoked_at IS NULL)),
 CHECK((sealed_ref IS NULL) = (revoked_at IS NOT NULL))
);
ALTER TABLE auth_vault_entries ADD CONSTRAINT vault_current_version_fk
 FOREIGN KEY(id,current_version) REFERENCES auth_vault_versions(entry_id,version) DEFERRABLE INITIALLY DEFERRED;
CREATE INDEX auth_vault_expiry ON auth_vault_versions(retain_until) WHERE revoked_at IS NULL;
CREATE TABLE task_auth_sessions (
 id uuid PRIMARY KEY,
 task_id bigint NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
 entry_id uuid NOT NULL,
 material_version bigint NOT NULL,
 session_key text NOT NULL CHECK(session_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$' AND session_key NOT IN ('none','auto','anonymous')),
 granted_by bigint NOT NULL REFERENCES users(id),
 policy_revision bigint NOT NULL DEFAULT 1 CHECK(policy_revision=1),
 binding_until timestamptz NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 revoked_at timestamptz,
 FOREIGN KEY(entry_id,material_version) REFERENCES auth_vault_versions(entry_id,version) ON DELETE CASCADE,
 UNIQUE(task_id,id)
);
CREATE UNIQUE INDEX auth_binding_alias ON task_auth_sessions(task_id,session_key) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX auth_binding_once ON task_auth_sessions(task_id,entry_id) WHERE revoked_at IS NULL;
CREATE INDEX auth_binding_version ON task_auth_sessions(entry_id,material_version) WHERE revoked_at IS NULL;
CREATE INDEX auth_binding_deadline ON task_auth_sessions(binding_until) WHERE revoked_at IS NULL;

CREATE TABLE auth_run_leases (
 id uuid PRIMARY KEY,
 task_id bigint NOT NULL,
 binding_id uuid NOT NULL,
 run_id uuid NOT NULL,
 intent_id bigint NOT NULL CHECK(intent_id>0),
 task_epoch bigint NOT NULL,
 version_epoch bigint NOT NULL,
 lease_until timestamptz NOT NULL,
 revoked_at timestamptz,
 FOREIGN KEY(task_id,binding_id) REFERENCES task_auth_sessions(task_id,id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX auth_lease_run ON auth_run_leases(run_id,binding_id) WHERE revoked_at IS NULL;
CREATE INDEX auth_lease_expiry ON auth_run_leases(lease_until);
CREATE INDEX auth_lease_binding ON auth_run_leases(binding_id) WHERE revoked_at IS NULL;
-- No cascading references. Audit survives task deletion and contains only enums.
CREATE TABLE auth_session_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 entry_id uuid,
 task_id bigint,
 actor_id bigint,
 action text NOT NULL,
 reason text NOT NULL,
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(action ~ '^[a-z_]{1,32}$' AND reason ~ '^[A-Z_]{1,48}$')
);
CREATE INDEX auth_events_entry ON auth_session_events(entry_id,occurred_at DESC);
CREATE INDEX auth_events_task ON auth_session_events(task_id,occurred_at DESC);
CREATE INDEX auth_events_time ON auth_session_events(occurred_at);
CREATE TABLE auth_request_log (
 user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 request_id uuid NOT NULL,
 digest bytea NOT NULL,
 result jsonb NOT NULL DEFAULT '{}',
 created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(user_id,request_id)
);

-- Keep explicit and implicit revocation paths consistent. Offline cleanup is
-- synchronous: dropping the sealed marker leaves no external copy to delete.
CREATE FUNCTION vault_end_binding() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE auth_run_leases SET revoked_at=now() WHERE binding_id=NEW.id AND revoked_at IS NULL;
 INSERT INTO auth_session_events(entry_id,task_id,action,reason) VALUES(NEW.entry_id,NEW.task_id,'binding_ended','REVOKED');
 RETURN NEW;
END;
$$;
CREATE TRIGGER vault_binding_closed AFTER UPDATE OF revoked_at ON task_auth_sessions
 FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL) EXECUTE FUNCTION vault_end_binding();

CREATE FUNCTION vault_version_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.revoked_at IS NOT NULL THEN
   UPDATE task_auth_sessions SET revoked_at=now() WHERE entry_id=NEW.entry_id AND material_version=NEW.version AND revoked_at IS NULL;
   INSERT INTO auth_session_events(entry_id,action,reason) VALUES(NEW.entry_id,'purged',upper(NEW.state));
 ELSE
   UPDATE auth_run_leases l SET revoked_at=now() FROM task_auth_sessions b
   WHERE b.entry_id=NEW.entry_id AND b.material_version=NEW.version AND b.id=l.binding_id AND l.revoked_at IS NULL;
 END IF;
 UPDATE auth_vault_entries SET revision=revision+1 WHERE id=NEW.entry_id;
 RETURN NEW;
END;
$$;
CREATE TRIGGER vault_version_transition AFTER UPDATE OF epoch ON auth_vault_versions
 FOR EACH ROW WHEN (NEW.epoch<>OLD.epoch) EXECUTE FUNCTION vault_version_changed();

CREATE FUNCTION vault_task_closed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE auth_run_leases SET revoked_at=now() WHERE task_id=OLD.id AND revoked_at IS NULL;
 IF TG_OP='DELETE' OR NEW.status IN ('done','failed','timeout') OR NEW.deleted_at IS NOT NULL OR NEW.archived_at IS NOT NULL THEN
   UPDATE auth_vault_versions v SET state='revoked',revoked_at=now(),sealed_ref=NULL,epoch=v.epoch+1 FROM auth_vault_entries e
    WHERE e.source_task_id=OLD.id AND e.custody_mode='task_only' AND e.id=v.entry_id AND v.revoked_at IS NULL;
   UPDATE task_auth_sessions SET revoked_at=now() WHERE task_id=OLD.id AND revoked_at IS NULL;
   DELETE FROM auth_observations WHERE task_id=OLD.id;
   DELETE FROM auth_vault_acl WHERE task_id=OLD.id;
 END IF;
 RETURN OLD;
END;
$$;
CREATE TRIGGER auth_vault_task_stop AFTER UPDATE ON tasks FOR EACH ROW WHEN (OLD.auth_epoch<>NEW.auth_epoch)
 EXECUTE FUNCTION vault_task_closed();
CREATE TRIGGER auth_vault_task_delete BEFORE DELETE ON tasks FOR EACH ROW EXECUTE FUNCTION vault_task_closed();
