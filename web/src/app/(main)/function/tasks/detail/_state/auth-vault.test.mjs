import { createElement as h } from "react";

import { QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";

import {
  taskObservations,
  taskVault,
  updateVault,
  validSessionKey,
  vaultDeadline,
  vaultEntries,
  vaultEvents,
  vaultProtected,
} from "@/lib/auth-vault";
import { createQueryClient } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";

import { CredentialsTab } from "../_tabs/credentials-tab.tsx";
import assert from "node:assert/strict";
import test from "node:test";

const entry = {
  id: "06c10004-8e3e-4c2c-99bf-e602d7f48d9a",
  state: "verified",
  revision: 8,
  material_version: 2,
  retain_until: "2030-10-18T12:00:00Z",
  credential_expires_at: "2030-10-18T12:10:00Z",
  actor_ref: "tester_a",
  origin: "https://app.example.test",
  custody_mode: "reusable",
  can_bind: true,
};
const binding = {
  ...entry,
  binding_id: "55516700-e8e6-4586-92d8-0c06378c04d1",
  session_key: "qa_alias",
  usable: true,
  can_verify: true,
  usable_until: "2030-10-18T11:05:00Z",
  binding_until: entry.retain_until,
};
const vault = { enabled: true, synthetic: true, can_manage: true, sessions: [binding], observations_enabled: false };

test("the login is a cap on a grant, never an extension or client-specified session", async (ctx) => {
  const early = "2030-10-18T11:12:34.123456Z";
  const linked = { ...entry, login_until: early };
  assert.equal(vaultDeadline(entry), entry.retain_until);
  assert.equal(vaultDeadline(linked), early);
  assert.equal(vaultDeadline({ ...entry, login_until: "2031-01-01T00:00:00Z" }), entry.retain_until);
  const req = ctx.mock.method(globalThis, "fetch", async () => new Response(null, { status: 204 }));
  await updateVault("17", { kind: "bind", entry: linked, alias: "reader" });
  const sent = JSON.parse(req.mock.calls[0].arguments[1].body);
  assert.equal(sent.binding_until, early);
  assert.ok(!("session_id" in sent) && !("login_ref" in sent));
  const html = renderTab("17", { ...vault, sessions: [{ ...binding, login_until: early }] });
  assert.match(html, /Login expires at/);
  assert.match(html, /New identities stop working/);
  assert.match(html, /Legacy identity without a login link/);
});

test("new tasks must check instance protection before showing static account fields", async (ctx) => {
  const { signal } = new AbortController();
  let reply;
  const request = ctx.mock.method(globalThis, "fetch", async () => reply);
  for (const mode of [true, false]) {
    reply = Response.json({ protected: mode });
    assert.equal(await vaultProtected(signal), mode);
    assert.equal(request.mock.calls.at(-1).arguments[0], "/api/auth-vault/status");
  }
  reply = Response.json({});
  await assert.rejects(vaultProtected(signal));
  reply = new Response("", { status: 403 });
  await assert.rejects(vaultProtected(signal));
  reply = new Response("", { status: 404 });
  assert.equal(await vaultProtected(signal), false);
});

test("a missing feature can fall back, but denied or unrecognized responses cannot mount password tools", async (ctx) => {
  let reply;
  ctx.mock.method(globalThis, "fetch", async () => reply);
  reply = new Response("", { status: 404 });
  assert.equal(await taskVault("17"), null);
  reply = Response.json({ enabled: false });
  assert.equal(await taskVault("17"), null);
  for (reply of [
    new Response("", { status: 403 }),
    new Response("", { status: 503 }),
    Response.json({}),
    Response.json({ ...vault, synthetic: false }),
  ]) {
    await assert.rejects(taskVault("17"));
  }
  reply = Response.json({ ...vault, sessions: null });
  assert.deepEqual((await taskVault("17")).sessions, []);
});

test("session metadata is scoped to the requested task and never stored in the browser HTTP cache", async (ctx) => {
  const requests = ctx.mock.method(globalThis, "fetch", async () => Response.json(vault));
  const { signal } = new AbortController();
  await Promise.all([
    taskVault("17", signal),
    vaultEntries("17", signal),
    vaultEntries("17", signal, entry.id),
    taskObservations("17", signal),
    vaultEvents(entry.id, signal),
  ]);
  assert.deepEqual(
    requests.mock.calls.map((c) => c.arguments[0]),
    [
      "/api/tasks/17/auth-sessions",
      "/api/auth-vault/entries?task_id=17",
      `/api/auth-vault/entries?task_id=17&after=${entry.id}`,
      "/api/tasks/17/auth-observations",
      `/api/auth-vault/entries/${entry.id}/events`,
    ],
  );
  for (const {
    arguments: [, init],
  } of requests.mock.calls) {
    assert.equal(init.cache, "no-store");
    assert.equal(init.signal, signal);
    assert.equal(init.redirect, "error");
  }
});

test("only a scoped synthetic grant is submitted; enrollment, verification, detaching and global revocation are separate", async (ctx) => {
  const requests = ctx.mock.method(globalThis, "fetch", async () => new Response(null, { status: 204 }));
  const calls = [
    [{ kind: "enroll", mode: "reusable" }, "POST", "/tasks/17/auth-enrollments", { custody_mode: "reusable" }],
    [{ kind: "observe", enabled: true }, "PUT", "/tasks/17/auth-observations", { enabled: true }],
    [
      { kind: "bind", entry: { ...entry, extra: "not-forwarded" }, alias: "qa_1" },
      "POST",
      "/tasks/17/auth-sessions",
      {
        entry_id: entry.id,
        material_version: 2,
        policy_revision: 1,
        session_key: "qa_1",
        allowed_operations: ["read_profile"],
        allowed_tools: ["managed_read"],
        binding_until: entry.retain_until,
      },
    ],
    [{ kind: "verify", entry: binding }, "POST", `/tasks/17/auth-sessions/${binding.binding_id}/verify`, {}],
    [
      { kind: "simulate", entry: binding, scenario: "unauthorized" },
      "POST",
      `/tasks/17/auth-sessions/${binding.binding_id}/simulate`,
      { scenario: "unauthorized" },
    ],
    [{ kind: "detach", entry: binding }, "DELETE", `/tasks/17/auth-sessions/${binding.binding_id}`],
    [{ kind: "suspend", entry }, "POST", `/auth-vault/entries/${entry.id}/suspend`, {}],
    [{ kind: "resume", entry }, "POST", `/auth-vault/entries/${entry.id}/resume`, {}],
    [{ kind: "revoke", entry }, "DELETE", `/auth-vault/entries/${entry.id}`],
  ];
  const ids = new Set();
  for (const [action, method, path, body] of calls) {
    await updateVault("17", action);
    const [url, init] = requests.mock.calls.at(-1).arguments;
    assert.equal(url, `/api${path}`);
    assert.equal(init.method, method);
    assert.deepEqual(init.body && JSON.parse(init.body), body);
    assert.equal(init.headers["If-Match"], action.entry ? "8" : undefined);
    const id = init.headers["Idempotency-Key"];
    assert.match(id, /^[a-f0-9-]{36}$/);
    ids.add(id);
  }
  for (const alias of ["auto", "none", "anonymous", "-q", "A", "x".repeat(65), "a b", ""]) {
    assert.equal(validSessionKey(alias), false);
    await assert.rejects(updateVault("17", { kind: "bind", entry, alias }));
  }
  await assert.rejects(updateVault("17", { kind: "bind", entry: { ...entry, can_bind: false }, alias: "valid" }));
  await assert.rejects(updateVault("17", { kind: "bind", entry: { ...entry, can_bind: null }, alias: "valid" }));
  await assert.rejects(updateVault("../28", { kind: "enroll", mode: "reusable" }));
  await assert.rejects(updateVault("17", { kind: "simulate", entry: binding, scenario: "promote" }));
  await assert.rejects(
    updateVault("17", { kind: "simulate", entry: { ...binding, can_verify: false }, scenario: "forbidden" }),
  );
  assert.ok(validSessionKey("0-._actor"));
  assert.equal(ids.size, calls.length);
  assert.equal(requests.mock.callCount(), calls.length);
});

function renderTab(taskId, status, observations) {
  const client = createQueryClient();
  const key = queryKeys.authVault("17");
  if (status !== undefined) client.setQueryData(key, status);
  if (observations) client.setQueryData([...key, "observations"], observations);
  client.setQueryData([...key, "entries"], { pages: [{ entries: [entry], next: entry.id }], pageParams: [""] });
  const html = renderToStaticMarkup(h(QueryClientProvider, { client }, h(CredentialsTab, { taskId })));
  client.clear();
  return html;
}

test("response cookies are distinct from client authentication and never shown as a verified login", () => {
  const status = { ...vault, observations_enabled: true, sessions: [] };
  const row = { event_id: "local-event", observed_at: entry.verified_at, completeness: "partial", sets_cookie: true };
  const only = renderTab("17", status, [{ ...row, auth_kind: "response_only" }]);
  assert.match(only, /Response · Set-Cookie/);
  assert.match(only, /Unverified/);
  assert.doesNotMatch(only, /Request · Cookie/);
  const both = renderTab("17", status, [{ ...row, auth_kind: "authorization" }]);
  assert.match(both, /Request · Authorization \/ Response · Set-Cookie/);
  assert.doesNotMatch(both, /Cookie \+ Authorization/);
  const legacy = renderTab("17", status, [{ ...row, auth_kind: "legacy_unknown", sets_cookie: null }]);
  assert.match(legacy, /Direction unknown/);
});

test("the credentials UI never flashes legacy fields or a different task when switching tabs", () => {
  const coexist = renderTab("17", { ...vault, protected: false });
  assert.match(coexist, /Test accounts/);
  assert.match(coexist, /Add simulated identity/);
  assert.doesNotMatch(coexist, /Passive observations/);
  assert.match(renderTab("17", null), /Test accounts/);
  for (const html of [renderTab("17", undefined), renderTab("28", vault)]) {
    assert.doesNotMatch(html, /Test accounts|qa_alias|Add simulated identity/);
  }
  const readOnly = renderTab("17", { ...vault, can_manage: false });
  assert.match(readOnly, /Simulation/);
  assert.match(readOnly, /qa_alias/);
  assert.doesNotMatch(
    readOnly,
    /password|Add simulated identity|Revoke for all tasks|Verify identity|Remove from task/,
  );
  const manager = renderTab("17", vault);
  for (const label of [
    "Verify identity",
    "Simulate response",
    "Remove from task",
    "Link to this task",
    "Revoke for all tasks",
    "Passive observations",
    "Load more",
  ])
    assert.ok(manager.includes(label), label);
  assert.doesNotMatch(manager, /Test accounts|password/i);
  const delegated = renderTab("17", { ...vault, sessions: [{ ...binding, can_verify: false }] });
  assert.doesNotMatch(delegated, /Verify identity|Simulate response/);
  assert.match(delegated, /Remove from task/);
});
