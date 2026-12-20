package server

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestVaultWorkerToolWiring(t *testing.T) {
	f := newVaultFixture(t)
	id := f.enroll("reusable")
	a := f.bind(id, f.a, 200)
	f.send("POST", a+"/verify", "{}", f.entry(id).Revision, 200)
	w := f.worker(f.a)
	m := &Manager{pg: f.v.pg, vault: f.v}
	ctx := m.withVault(w.ctx, fmt.Sprint(f.a), "fixture-claim")
	tools, _, release := agent.AugmentTools(ctx, "worker", nil)
	defer release()
	for _, tool := range tools {
		if tool.Name() != "managed_read" {
			continue
		}
		result, err := tool.Call(ctx, json.RawMessage(`{"session_key":"qa_reader","operation_id":"read_profile"}`), nil)
		var got struct {
			Synthetic bool
			Sent      *bool
			Reason    string
		}
		if err != nil || result.IsError || json.Unmarshal([]byte(result.Flatten()), &got) != nil || got.Sent == nil || *got.Sent || !got.Synthetic || got.Reason != "OK" {
			t.Fatalf("unexpected synthetic receipt %v %s", err, result.Flatten())
		}
		if _, err := f.v.pg.Exec("UPDATE exploration_nodes SET unclaim_token='new-attempt' WHERE id=$1", w.ri.IntentID); err != nil {
			t.Fatal(err)
		}
		w.read(t, "RUN_ENDED")
		return
	}
	t.Fatal("managed_read unavailable in protected worker")
}

func TestVaultPermissionsAndMalformedInput(t *testing.T) {
	f := newVaultFixture(t)
	path := fmt.Sprintf("/api/tasks/%d/auth-enrollments", f.a)
	for _, body := range []string{`{"custody_mode":"task_only","custody_mode":"reusable"}`, `{"CUSTODY_MODE":"reusable"}`, `{"custody_mode":"reusable"}{}`, `null`, `{"custody_mode":null}`} {
		f.send("POST", path, body, 0, 422)
	}
	id := f.enroll("reusable")
	var viewer int64
	if err := f.v.pg.QueryRow("INSERT INTO users(username) VALUES ('test-view-only') RETURNING id").Scan(&viewer); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.pg.Exec("INSERT INTO auth_vault_acl VALUES($1,$2,'view_auth',now()+interval '1 hour')", viewer, f.a); err != nil {
		t.Fatal(err)
	}
	f.actor = viewer
	f.send("GET", taskVaultPath(f.a), "", 0, 200)
	f.send("GET", taskVaultPath(f.b), "", 0, 403)
	f.send("GET", "/api/auth-vault/entries/"+id, "", 0, 404)
	f.send("POST", path, `{"custody_mode":"reusable"}`, 0, 403)
	f.send("DELETE", "/api/auth-vault/entries/"+id, "", 1, 404)
	if _, err := f.v.pg.Exec("UPDATE users SET disabled_at=now() WHERE id=$1", viewer); err != nil {
		t.Fatal(err)
	}
	f.send("GET", taskVaultPath(f.a), "", 0, 403)
}
