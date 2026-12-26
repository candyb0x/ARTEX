import { JSDOM } from "jsdom";

import assert from "node:assert/strict";
import test from "node:test";

const dom = new JSDOM("<!doctype html><html><body></body></html>", { url: "http://localhost/" });
globalThis.window = dom.window;
globalThis.document = dom.window.document;
for (const [name, value] of Object.entries({
  navigator: dom.window.navigator,
  HTMLElement: dom.window.HTMLElement,
  Node: dom.window.Node,
  Event: dom.window.Event,
  CustomEvent: dom.window.CustomEvent,
  StorageEvent: dom.window.StorageEvent,
  MutationObserver: dom.window.MutationObserver,
  getComputedStyle: dom.window.getComputedStyle,
  localStorage: dom.window.localStorage,
})) {
  Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
}
globalThis.IS_REACT_ACT_ENVIRONMENT = true;
if (!dom.window.matchMedia) {
  dom.window.matchMedia = () => ({
    matches: false,
    addEventListener() {
      return undefined;
    },
    removeEventListener() {
      return undefined;
    },
    addListener() {
      return undefined;
    },
    removeListener() {
      return undefined;
    },
    dispatchEvent() {
      return false;
    },
  });
}
globalThis.matchMedia = dom.window.matchMedia;
globalThis.requestAnimationFrame = (cb) => setTimeout(() => cb(0), 0);
globalThis.cancelAnimationFrame = (id) => clearTimeout(id);
dom.window.requestAnimationFrame = globalThis.requestAnimationFrame;
dom.window.cancelAnimationFrame = globalThis.cancelAnimationFrame;
if (!globalThis.ResizeObserver) {
  globalThis.ResizeObserver = class {
    observe() {
      return undefined;
    }
    unobserve() {
      return undefined;
    }
    disconnect() {
      return undefined;
    }
  };
  dom.window.ResizeObserver = globalThis.ResizeObserver;
}
dom.window.HTMLElement.prototype.scrollIntoView = function scrollIntoView() {
  return undefined;
};
if (!dom.window.Element.prototype.hasPointerCapture) {
  dom.window.Element.prototype.hasPointerCapture = () => false;
  dom.window.Element.prototype.setPointerCapture = () => undefined;
  dom.window.Element.prototype.releasePointerCapture = () => undefined;
}

const React = await import("react");
const { act } = React;
const { createRoot } = await import("react-dom/client");
const { QueryClientProvider } = await import("@tanstack/react-query");
const { Toaster } = await import("@/components/ui/sonner");
const { toast: sonnerToast } = await import("sonner");
const { createQueryClient } = await import("@/lib/query/client");
const { AuthSessionsPanel, LiveTaskControls, VaultDenylistCard, VaultOriginsCard } = await import(
  "../_tabs/auth-sessions-panel.tsx"
);
const { AUTH_CHANGE_EVENT_NAME } = await import("@/lib/auth");
const { initialCreateTaskForm } = await import("../../_state/create-task-sheet.reducer.ts");
const { queryKeys } = await import("@/lib/query/keys");
const { vaultMutationNotice } = await import("@/lib/auth-vault");
const SessionVaultPage = (await import("../../../auth-vault/page.tsx")).default;

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });
}

async function flush() {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

async function waitFor(check, label = "condition", attempts = 80) {
  for (let i = 0; i < attempts; i++) {
    await flush();
    try {
      if (check()) return;
    } catch {
      // keep polling
    }
  }
  throw new Error(`Timed out waiting for ${label}`);
}

function setupFetch(handler) {
  const calls = [];
  const fn = async (url, init = {}) => {
    const request = { url: String(url), method: init.method ?? "GET", init };
    calls.push(request);
    return handler(request);
  };
  globalThis.fetch = fn;
  dom.window.fetch = fn;
  return calls;
}

async function mount(node, client = createQueryClient()) {
  localStorage.setItem("artex_token", "ui-fixture-token");
  const container = document.createElement("div");
  document.body.appendChild(container);
  const root = createRoot(container);
  await act(async () => {
    root.render(
      React.createElement(
        QueryClientProvider,
        { client },
        React.createElement(React.Fragment, null, node, React.createElement(Toaster, { position: "top-right" })),
      ),
    );
  });
  return {
    container,
    client,
    async unmount() {
      await act(async () => root.unmount());
      container.remove();
      client.clear();
    },
  };
}

function click(element) {
  element.dispatchEvent(new dom.window.MouseEvent("click", { bubbles: true, cancelable: true }));
}

function text(root) {
  return root.container.textContent ?? "";
}

function findButton(root, label) {
  return [...root.container.querySelectorAll("button")].find((button) => button.textContent?.trim() === label);
}

const exclusion = {
  id: "22222222-2222-4333-8444-555555555555",
  match_kind: "domain",
  pattern: "sample.invalid",
  normalized: "sample.invalid",
  note: "test-only",
  revision: 1,
};

test("task auto-bind defaults on for live tasks and cannot be edited without explicit permission", async () => {
  assert.equal(initialCreateTaskForm.autoBindVaultScope, true);
  const calls = setupFetch(() => json({ acquisitions: [], total: 0 }));
  const vault = { can_manage_task_policy: false, auto_bind_vault_scope: false };
  const m = await mount(React.createElement(LiveTaskControls, { taskId: "17", vault, busy: false }));
  try {
    await waitFor(() => text(m).includes("No pending requests"), "read-only policy");
    const toggle = m.container.querySelector('[role="switch"]');
    assert.ok(!toggle || toggle.disabled);
    assert.ok(calls.every((call) => call.method === "GET"));
  } finally {
    await m.unmount();
  }
});

test("a denied refresh clears rules, controls and drafts without clearing unrelated cache entries", async () => {
  let denied = false;
  const calls = setupFetch(() =>
    denied ? json({ error: "ACCESS_DENIED" }, 403) : json({ live: true, denylist: [exclusion] }),
  );
  const m = await mount(React.createElement(VaultDenylistCard));
  const key = [...queryKeys.authVault("owner"), "denylist"];
  try {
    m.client.setQueryData(["unrelated"], 123);
    await waitFor(() => text(m).includes(exclusion.pattern), "rule");
    await act(async () => click(findButton(m, "Edit")));
    assert.equal(m.container.querySelector("input").value, exclusion.pattern);
    denied = true;
    await act(async () => {
      await m.client.invalidateQueries({ queryKey: key });
    });
    await waitFor(() => m.container.querySelector("[role=alert]"), "permission error");
    assert.equal(m.client.getQueryData(key), undefined);
    assert.ok(!text(m).includes(exclusion.pattern));
    assert.ok(!findButton(m, "Edit") && !findButton(m, "Delete"));
    assert.equal(m.container.querySelector("input"), null);
    denied = false;
    await act(async () => click(findButton(m, "Retry")));
    await waitFor(() => text(m).includes(exclusion.pattern), "reloaded list");
    assert.equal(m.container.querySelector("input").value, "");
    assert.equal(m.client.getQueryData(["unrelated"]), 123);
    assert.ok(calls.every((call) => call.method === "GET"));
  } finally {
    await m.unmount();
  }
});

test("a denied write hides the editor immediately", async () => {
  const calls = setupFetch(({ method }) =>
    method === "GET" ? json({ live: true, denylist: [exclusion] }) : json({ error: "ACCESS_DENIED" }, 403),
  );
  const m = await mount(React.createElement(VaultDenylistCard));
  try {
    await waitFor(() => findButton(m, "Delete"), "editable rule");
    await act(async () => click(findButton(m, "Delete")));
    await waitFor(() => m.container.querySelector("[role=alert]"), "rejected write");
    assert.equal(m.container.querySelector("input"), null);
    assert.ok(!findButton(m, "Edit") && !findButton(m, "Delete"));
    assert.ok(!text(m).includes(exclusion.pattern));
    assert.equal(calls.filter((call) => call.method !== "GET").length, 1);
  } finally {
    await m.unmount();
  }
});

test("only a valid empty list displays the empty state", async () => {
  for (const denylist of [undefined, null, {}, [{}], [{ ...exclusion, revision: 0 }], []]) {
    setupFetch(() => json({ live: true, denylist }));
    const m = await mount(React.createElement(VaultDenylistCard));
    try {
      const empty = () => text(m).includes("No denylist rules");
      await waitFor(() => empty() || m.container.querySelector("[role=alert]"), "list response");
      assert.equal(empty(), Array.isArray(denylist) && denylist.length === 0);
    } finally {
      await m.unmount();
    }
  }
});

test("a 409 delete conflict keeps the rule and editor visible", async () => {
  const calls = setupFetch(({ method }) =>
    method === "GET" ? json({ live: true, denylist: [exclusion] }) : json({ error: "STATE_CONFLICT" }, 409),
  );
  const m = await mount(React.createElement(VaultDenylistCard));
  try {
    await waitFor(() => findButton(m, "Delete"), "editable rule");
    await act(async () => click(findButton(m, "Delete")));
    await waitFor(() => calls.filter((call) => call.method !== "GET").length === 1, "conflict write");
    assert.deepEqual(
      calls.filter((call) => call.method !== "GET").map((call) => call.method),
      ["DELETE"],
    );
    assert.equal(m.container.querySelector("[role=alert]"), null);
    assert.ok(text(m).includes(exclusion.pattern));
    assert.ok(findButton(m, "Delete"));
  } finally {
    await m.unmount();
  }
});

const originRow = {
  id: exclusion.id,
  origin: "https://sample.invalid",
  host: "sample.invalid",
  host_only: false,
  auth_headers: "",
  ignore_cookies: "",
  verify_url: "",
  verify_method: "GET",
  verify_status: 204,
  verify_body_path: "",
  verify_expected: "",
  verify_ttl_seconds: 600,
  auto_verify: false,
  revision: 1,
};

async function press(m, label, index = 0) {
  const button = [...m.container.querySelectorAll("button")].filter((b) => b.textContent.trim() === label)[index];
  assert.ok(button && !button.disabled, label);
  await act(async () => click(button));
  await flush();
}

async function enterText(input, value) {
  // Dispatch the native event so React sees a real change, even when testing a late input event.
  await act(async () => {
    Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value").set.call(input, value);
    input.dispatchEvent(new window.Event("input", { bubbles: true }));
  });
}

function writes(calls) {
  return calls.filter((call) => call.method !== "GET");
}

test("POST 409 leaves the typed rule and the list in add mode", async () => {
  const calls = setupFetch(({ method }) =>
    method === "GET" ? json({ live: true, denylist: [exclusion] }) : json({ error: "STATE_CONFLICT" }, 409),
  );
  const m = await mount(React.createElement(VaultDenylistCard));
  try {
    await waitFor(() => findButton(m, "Add rule"));
    await enterText(m.container.querySelector("input"), exclusion.pattern);
    await press(m, "Add rule");
    await waitFor(() => calls.length >= 3 && !findButton(m, "Add rule").disabled);
    assert.deepEqual(
      writes(calls).map((call) => call.method),
      ["POST"],
    );
    assert.equal(m.container.querySelector("input").value, exclusion.pattern);
    assert.ok(text(m).includes(exclusion.pattern) && !findButton(m, "Save"));
  } finally {
    await m.unmount();
  }
});

const secondID = "33333333-3333-4333-8444-555555555555";
const ruleCards = [
  {
    key: "denylist",
    Card: VaultDenylistCard,
    first: exclusion,
    other: { ...exclusion, id: secondID, pattern: "second.invalid", normalized: "second.invalid" },
    add: "Add rule",
    field: 'input[placeholder="Optional"]',
  },
  {
    key: "origins",
    Card: VaultOriginsCard,
    first: originRow,
    other: { ...originRow, id: secondID, host: "second.invalid", origin: "https://second.invalid" },
    add: "Add origin",
    field: 'input[placeholder="user.email"]',
  },
];

for (const { key, Card: RuleCard, first, other, add, field } of ruleCards) {
  const list = (rows = [first]) => json({ live: true, [key]: rows });
  const draft = (m) => m.container.querySelector(field);
  const cacheKey = [...queryKeys.authVault("owner"), key];
  async function edit(m) {
    await waitFor(() => findButton(m, "Edit"));
    await press(m, "Edit");
    await enterText(draft(m), "draft");
    assert.equal(draft(m).value, "draft");
  }

  test(`${key} only clears a draft after an explicit success acknowledgment`, async () => {
    const responses = [
      json({ ok: false }),
      json({}),
      json({ ok: "true" }),
      json(null),
      new Response(null, { status: 204 }),
      json({ ok: true }),
    ];
    const calls = setupFetch(({ method }) => (method === "GET" ? list() : responses.shift()));
    const m = await mount(React.createElement(RuleCard));
    try {
      await edit(m);
      for (const label of ["Save", "Delete", "Save", "Delete", "Save"]) {
        await press(m, label);
        await waitFor(() => !draft(m).disabled);
        assert.equal(draft(m).value, "draft");
        assert.ok(findButton(m, "Save") && !findButton(m, add));
        assert.equal(calls.filter((call) => call.method === "GET").length, 1);
      }
      await press(m, "Save");
      await waitFor(() => findButton(m, add));
      assert.equal(draft(m).value, "");
      assert.equal(responses.length, 0);
    } finally {
      await m.unmount();
    }
  });

  for (const status of [403, 503]) {
    test(`${key} initial ${status} keeps the editor hidden until a valid response`, async () => {
      let failed = true;
      const calls = setupFetch(() => (failed ? json({ error: "unavailable" }, status) : list()));
      const m = await mount(React.createElement(RuleCard));
      try {
        await waitFor(() => findButton(m, "Retry"));
        assert.ok(!findButton(m, add) && !draft(m));
        assert.ok(!text(m).includes("No origins configured.") && !text(m).includes("No denylist rules"));
        failed = false;
        await press(m, "Retry");
        await waitFor(() => findButton(m, "Edit"));
        assert.equal(calls.length, 2);
      } finally {
        await m.unmount();
      }
    });
  }

  for (const stage of ["initial", "refresh", "save", "delete"]) {
    test(`${key} a 401 on ${stage} clears the editor without starting another request`, async () => {
      const previousUrl = window.location.href;
      // JSDOM does not navigate. Stay at the login path while clearSession runs.
      dom.reconfigure({ url: "http://localhost/login" });
      let blocked = stage === "initial";
      const calls = setupFetch(() => (blocked ? json({ error: "unauthorized" }, 401) : list()));
      const m = await mount(React.createElement(RuleCard));
      try {
        if (!blocked) {
          await edit(m);
          blocked = true;
          if (stage === "refresh") {
            await act(async () => {
              await m.client.invalidateQueries({ queryKey: cacheKey });
            });
          } else {
            await press(m, stage === "save" ? "Save" : "Delete");
          }
        }
        await waitFor(() => findButton(m, "Retry"));
        await flush();
        assert.equal(m.client.getQueryData(cacheKey), undefined);
        assert.ok(!draft(m) && !findButton(m, "Delete") && !text(m).includes("sample.invalid"));
        const expected = { initial: ["GET"], refresh: ["GET", "GET"], save: ["GET", "PUT"], delete: ["GET", "DELETE"] };
        assert.deepEqual(
          calls.map((call) => call.method),
          expected[stage],
        );
      } finally {
        await m.unmount();
        dom.reconfigure({ url: previousUrl });
      }
    });
  }

  test(`${key} denied write cancels a pending refresh and ignores late data`, async () => {
    const gate = deferred();
    let reads = 0;
    const calls = setupFetch(({ method }) => {
      if (method !== "GET") return json({ error: "ACCESS_DENIED" }, 403);
      return ++reads === 1 ? list() : gate.promise;
    });
    const m = await mount(React.createElement(RuleCard));
    try {
      await edit(m);
      await act(async () => {
        void m.client.invalidateQueries({ queryKey: cacheKey });
      });
      await waitFor(() => reads === 2);
      await press(m, "Save");
      await waitFor(() => findButton(m, "Retry"));
      assert.ok(calls[1].init.signal.aborted);
      await act(async () => gate.resolve(list()));
      await flush();
      assert.equal(m.client.getQueryData(cacheKey), undefined);
      assert.ok(!draft(m) && !findButton(m, "Edit"));
    } finally {
      await m.unmount();
    }
  });

  test(`${key} clearing a 412 draft cannot re-enable the rejected revision after a failed refresh`, async () => {
    let reads = 0;
    const calls = setupFetch(({ method }) => {
      if (method !== "GET") return json({ error: "STATE_CONFLICT" }, 412);
      return ++reads === 1 ? list() : json({ error: "TEMPORARY" }, 503);
    });
    const m = await mount(React.createElement(RuleCard));
    try {
      await edit(m);
      await press(m, "Save");
      await waitFor(() => findButton(m, "Retry"));
      assert.ok(findButton(m, "Save")?.disabled);
      assert.equal(draft(m).value, "draft");
      await press(m, "Clear");
      assert.ok(findButton(m, "Edit")?.disabled && findButton(m, "Delete")?.disabled);
      assert.equal(writes(calls).length, 1);
    } finally {
      await m.unmount();
    }
  });

  for (const refreshFails of [false, true]) {
    test(`${key} PUT 409 keeps the edit draft${refreshFails ? " through refresh 503 and retry" : ""}`, async () => {
      let reads = 0;
      const calls = setupFetch(({ method }) => {
        if (method !== "GET") return json({ error: "STATE_CONFLICT" }, 409);
        if (++reads === 2 && refreshFails) return json({ error: "TEMPORARY" }, 503);
        return list();
      });
      const m = await mount(React.createElement(RuleCard));
      try {
        await edit(m);
        await press(m, "Save");
        await waitFor(() => reads === 2);
        if (refreshFails) {
          await waitFor(() => findButton(m, "Retry"));
          assert.equal(draft(m).value, "draft");
          assert.ok(text(m).includes("may be out of date"));
          await press(m, "Retry");
          await waitFor(() => reads === 3 && !findButton(m, "Retry"));
        }
        assert.deepEqual(
          writes(calls).map((call) => call.method),
          ["PUT"],
        );
        assert.ok(findButton(m, "Save") && !findButton(m, add));
        assert.equal(draft(m).value, "draft");
        assert.ok(text(m).includes("sample.invalid"));
      } finally {
        await m.unmount();
      }
    });
  }

  for (const deleted of [false, true]) {
    test(`${key} PUT 412 preserves the draft when the row was ${deleted ? "removed" : "updated"}`, async () => {
      let reads = 0;
      const calls = setupFetch(({ method }) => {
        if (method !== "GET") return json({ error: "STATE_CONFLICT" }, 412);
        if (++reads === 1) return list();
        return list(deleted ? [] : [{ ...first, revision: 2 }]);
      });
      const m = await mount(React.createElement(RuleCard));
      try {
        await edit(m);
        await press(m, "Save");
        await waitFor(() => reads === 2 && m.container.querySelector("[role=alert]"), "version conflict");
        assert.equal(draft(m).value, "draft");
        assert.ok(findButton(m, "Save")?.disabled && !findButton(m, add));
        await act(async () => click(findButton(m, "Save")));
        assert.deepEqual(
          writes(calls).map((call) => call.method),
          ["PUT"],
        );
        if (deleted) {
          assert.ok(text(m).includes("rule was removed"));
          await press(m, "Clear");
          assert.ok(findButton(m, add));
        } else {
          assert.ok(text(m).includes("older version"));
          await press(m, "Discard draft and load latest version");
          assert.notEqual(draft(m).value, "draft");
          await press(m, "Save");
          assert.deepEqual(
            writes(calls).map((c) => [c.method, new Headers(c.init.headers).get("If-Match")]),
            [
              ["PUT", "1"],
              ["PUT", "2"],
            ],
          );
        }
      } finally {
        await m.unmount();
      }
    });
  }

  test(`${key} deleting another row preserves the edit draft, deleting the current one clears it`, async () => {
    let rows = [first, other];
    const calls = setupFetch(({ method, url }) => {
      if (method === "GET") return list(rows);
      rows = rows.filter((row) => !url.endsWith(row.id));
      return json({ ok: true });
    });
    const m = await mount(React.createElement(RuleCard));
    try {
      await edit(m);
      await press(m, "Delete", 1);
      await waitFor(() => !text(m).includes("second.invalid"));
      assert.ok(findButton(m, "Save"));
      assert.equal(draft(m).value, "draft");
      await press(m, "Delete");
      await waitFor(() => findButton(m, add));
      assert.equal(draft(m).value, "");
      assert.deepEqual(
        writes(calls).map((c) => [c.method, c.url.split("/").at(-1)]),
        [
          ["DELETE", other.id],
          ["DELETE", first.id],
        ],
      );
    } finally {
      await m.unmount();
    }
  });

  test(`${key} a slow save disables controls and cannot clear subsequent input`, async () => {
    const gate = deferred();
    const calls = setupFetch(({ method }) => (method === "GET" ? list() : gate.promise));
    const m = await mount(React.createElement(RuleCard));
    try {
      await edit(m);
      await press(m, "Save");
      await waitFor(() => writes(calls).length === 1);
      for (const el of m.container.querySelectorAll('input,select,[role="switch"]')) {
        assert.ok(el.disabled, el.outerHTML.slice(0, 100));
      }
      await enterText(draft(m), "later");
      await act(async () => gate.resolve(json({ ok: true })));
      await waitFor(() => calls.length >= 3 && !draft(m).disabled);
      assert.equal(draft(m).value, "later");
      assert.ok(findButton(m, "Save"));
    } finally {
      await m.unmount();
    }
  });

  for (const operation of ["refresh", "Save", "Delete"]) {
    test(`${key} drops only its own data after a denied ${operation} until manual retry`, async () => {
      let denied = false;
      const calls = setupFetch(() => (denied ? json({ error: "ACCESS_DENIED" }, 403) : list()));
      const m = await mount(React.createElement(RuleCard));
      const neighbor = [...queryKeys.authVault("owner"), "unrelated"];
      try {
        m.client.setQueryData(neighbor, 123);
        await edit(m);
        denied = true;
        if (operation === "refresh") {
          await act(async () => {
            await m.client.invalidateQueries({ queryKey: cacheKey });
          });
        } else {
          await press(m, operation);
        }
        await waitFor(() => findButton(m, "Retry"), "permission rejection");
        assert.equal(m.client.getQueryData(cacheKey), undefined);
        assert.equal(m.client.getQueryData(neighbor), 123);
        assert.ok(!draft(m) && !findButton(m, "Edit") && !findButton(m, "Delete"));
        assert.ok(!text(m).includes("sample.invalid"));
        denied = false;
        const before = calls.length;
        await act(async () => {
          await m.client.invalidateQueries({ queryKey: cacheKey });
        });
        assert.equal(calls.length, before);
        await press(m, "Retry");
        await waitFor(() => findButton(m, add));
        assert.equal(draft(m).value, "");
        if (key === "origins") {
          assert.deepEqual(
            [...m.container.querySelectorAll('input[inputmode="numeric"]')].map((el) => el.value),
            ["200", "300"],
          );
        }
      } finally {
        await m.unmount();
      }
    });
  }

  test(`${key} switching accounts aborts writes and ignores late responses`, async () => {
    const gate = deferred();
    const calls = setupFetch(({ method }) => (method === "GET" ? list() : gate.promise));
    const m = await mount(React.createElement(RuleCard));
    try {
      await edit(m);
      await press(m, "Save");
      await act(async () => {
        localStorage.setItem("artex_token", "different-fixture");
        window.dispatchEvent(
          key === "origins" ? new Event(AUTH_CHANGE_EVENT_NAME) : new StorageEvent("storage", { key: "artex_token" }),
        );
      });
      await waitFor(() => findButton(m, add));
      assert.ok(writes(calls)[0].init.signal?.aborted);
      await enterText(draft(m), "new-draft");
      await act(async () => gate.resolve(json({ error: "ACCESS_DENIED" }, 403)));
      await flush();
      assert.equal(draft(m).value, "new-draft");
      assert.ok(!findButton(m, "Retry"));
    } finally {
      await m.unmount();
    }
  });
}

test("only a valid origins array displays a list or empty state", async () => {
  for (const payload of [
    { live: false, origins: [] },
    { live: true },
    { live: true, origins: null },
    { live: true, origins: {} },
    { live: true, origins: [null] },
    ...[
      { id: " " },
      { origin: "" },
      { host: "" },
      { auto_verify: "false" },
      { host_only: 1 },
      { auth_headers: null },
      { ignore_cookies: 3 },
      { verify_url: false },
      { verify_method: null },
      { verify_body_path: [] },
      { verify_expected: 7 },
      { verify_status: 600 },
      { verify_status: 200.5 },
      { verify_ttl_seconds: 0 },
      { verify_ttl_seconds: 3601 },
      { revision: 0 },
      { revision: 1.5 },
    ].map((patch) => ({ live: true, origins: [originRow, { ...originRow, ...patch }] })),
    { live: true, origins: [] },
  ]) {
    setupFetch(() => json(payload));
    const m = await mount(React.createElement(VaultOriginsCard));
    try {
      const empty = () => text(m).includes("No origins configured.");
      await waitFor(() => empty() || m.container.querySelector("[role=alert]"));
      const valid = payload.live && Array.isArray(payload.origins) && payload.origins.length === 0;
      assert.equal(empty(), valid);
      assert.equal(!!m.container.querySelector("input"), valid);
    } finally {
      await m.unmount();
    }
  }
});

test("live denylist mode shows capture denylist and optional verification rules without requiring an allowlist", async () => {
  setupFetch(({ url }) => {
    if (url === "/api/auth-vault/status") {
      return json({
        configured: true,
        enabled: true,
        ready: true,
        live: true,
        strict: false,
        protected: false,
        can_manage_origins: true,
        can_manage_denylist: true,
        capture_policy: "denylist",
      });
    }
    if (url.endsWith("/denylist")) return json({ live: true, denylist: [] });
    if (url.endsWith("/origins")) return json({ live: true, origins: [] });
    if (url.endsWith("/pending")) return json({ pending: [], total: 0 });
    if (url.endsWith("/entries")) return json({ live: true, synthetic: false, entries: [] });
    throw new Error(`unexpected request: ${url}`);
  });
  const m = await mount(React.createElement(SessionVaultPage));
  try {
    await waitFor(
      () => text(m).includes("All proxied traffic credentials are captured by default."),
      "denylist policy",
    );
    await waitFor(() => text(m).includes("Verification & extraction rules"), "optional origin rules");
    assert.ok(text(m).includes("Default capture-all still applies."));
    assert.ok(!text(m).includes("Allowed origins"));
  } finally {
    await m.unmount();
  }
});

test("strict mode explains the approval requirement even with no exclusions", async () => {
  setupFetch(({ url }) => {
    if (url === "/api/auth-vault/status") {
      return json({
        configured: true,
        enabled: true,
        ready: true,
        live: true,
        strict: true,
        protected: false,
        can_manage_origins: true,
        can_manage_denylist: true,
        capture_policy: "allowlist",
      });
    }
    if (url.endsWith("/denylist")) return json({ live: true, denylist: [] });
    if (url.endsWith("/pending")) return json({ pending: [], total: 0 });
    if (url.endsWith("/origins")) return json({ live: true, origins: [] });
    if (url.endsWith("/entries")) return json({ live: true, synthetic: false, entries: [] });
    throw new Error("unexpected request");
  });
  const m = await mount(React.createElement(SessionVaultPage));
  try {
    await waitFor(() => text(m).includes("No denylist rules"), "strict policy");
    assert.ok(text(m).includes("Only approved sources are eligible."));
    assert.ok(text(m).includes("Allowed origins"));
    assert.ok(!text(m).includes("All proxied traffic credentials are captured by default."));
  } finally {
    await m.unmount();
  }
});

const syntheticBinding = {
  id: "11111111-2222-4333-8444-555555555555",
  revision: 3,
  material_version: 1,
  custody_mode: "reusable",
  state: "verified",
  retain_until: "2030-10-18T12:00:00Z",
  credential_expires_at: "2030-10-18T12:10:00Z",
  actor_ref: "tester_a",
  origin: "https://app.example.test",
  can_bind: true,
  reason: "OK",
  source_kind: "synthetic",
  binding_id: "55516700-e8e6-4586-92d8-0c06378c04d1",
  can_verify: true,
  session_key: "qa_alias",
  usable: true,
  usable_until: "2030-10-18T11:05:00Z",
  binding_until: "2030-10-18T12:00:00Z",
};

const syntheticVault = {
  enabled: true,
  synthetic: true,
  protected: false,
  can_manage: true,
  observations_enabled: false,
  sessions: [syntheticBinding],
};

const verifyContract = {
  synthetic_success: {
    synthetic: true,
    sent: false,
    verification: "verified",
    verification_due_at: "2030-01-01T00:05:00Z",
    state: "verified",
    verified: true,
    reason: "OK",
    verified_at: "2030-01-01T00:00:00Z",
  },
  synthetic_legacy_success: {
    synthetic: true,
    sent: false,
    verification: "verified",
    verification_due_at: "2030-01-01T00:05:00Z",
  },
  version_changed: {
    state: "version_changed",
    verified: false,
    verification: "inconclusive",
    reason: "VERSION_CHANGED",
  },
};
function toastState() {
  return [...document.querySelectorAll("[data-sonner-toast]")].map((el) => ({
    type: el.getAttribute("data-type") ?? "",
    text: el.textContent ?? "",
  }));
}

async function clearToasts() {
  await act(async () => {
    sonnerToast.dismiss();
  });
  await flush();
}

async function clickDialogAction(label) {
  await act(async () => {
    const buttons = [...document.body.querySelectorAll("button")].filter((b) => b.textContent?.trim() === label);
    const action = buttons.at(-1);
    if (!action) throw new Error(`dialog action ${label} not found`);
    click(action);
  });
}

for (const [name, sample] of [
  ["new canonical", verifyContract.synthetic_success],
  ["legacy", verifyContract.synthetic_legacy_success],
]) {
  test(`V1 ${name} synthetic verification response drives the real component to a clear success`, async () => {
    await clearToasts();
    const calls = setupFetch(async ({ url, method }) => {
      if (method === "POST" && url.includes("/verify")) return json(sample, 200);
      if (url.startsWith("/api/auth-vault/entries")) return json({ synthetic: true, entries: [] }, 200);
      return json({ entries: [], synthetic: true }, 200);
    });
    const mounted = await mount(React.createElement(AuthSessionsPanel, { taskId: "17", vault: syntheticVault }));
    try {
      await waitFor(() => findButton(mounted, "Verify identity"), "verify button");
      await act(async () => click(findButton(mounted, "Verify identity")));
      await waitFor(() => document.body.textContent?.includes("simulated identity"), "confirmation dialog");
      await clickDialogAction("Verify identity");
      await waitFor(() => toastState().length > 0, "toast");
      const toasts = toastState();
      assert.ok(
        toasts.some((t) => t.type === "success" && /verification passed/i.test(t.text)),
        JSON.stringify(toasts),
      );
      assert.ok(!toasts.some((t) => /inconclusive/i.test(t.text)), JSON.stringify(toasts));
      assert.equal(calls.filter((c) => c.method === "POST").length, 1);
      assert.ok(calls.filter((c) => c.method === "GET" && c.url.startsWith("/api/auth-vault/entries")).length >= 2);
    } finally {
      await mounted.unmount();
    }
  });
}

function makeVaultStatus(overrides = {}) {
  return {
    enabled: true,
    protected: false,
    configured: true,
    state: "ready",
    starting: false,
    ready: true,
    degraded: false,
    degraded_reasons: [],
    background: "running",
    cleanup_ready: true,
    last_cleanup_success: "2026-12-23T00:00:00Z",
    metrics: { dropped: 0, queue_full: 0, write_errors: 0, cleanup_failures: 0 },
    ...overrides,
  };
}

function findRefreshButton(mounted) {
  return [...mounted.container.querySelectorAll("button")].find((b) =>
    /refresh/i.test(b.getAttribute("aria-label") ?? b.textContent ?? ""),
  );
}

test("H7 manual refresh button refreshes authVaultStatus to degraded and back to ready without page reload", async () => {
  let statusPhase = "ready";
  let statusGets = 0;
  setupFetch(async ({ url }) => {
    if (url === "/api/auth-vault/status") {
      statusGets++;
      if (statusPhase === "degraded") {
        return json(
          makeVaultStatus({
            state: "degraded",
            ready: false,
            degraded: true,
            degraded_reasons: ["cleanup_failed"],
            cleanup_ready: false,
            last_cleanup_error: "disk timeout",
            metrics: { dropped: 0, queue_full: 0, write_errors: 0, cleanup_failures: 2 },
          }),
          200,
        );
      }
      return json(makeVaultStatus(), 200);
    }
    return json({ synthetic: true, entries: [] }, 200);
  });

  const mounted = await mount(React.createElement(SessionVaultPage));
  try {
    await waitFor(() => text(mounted).includes("Cleanup: Ready"), "initial ready status");
    const initialStatusGets = statusGets;
    const refreshBtn = findRefreshButton(mounted);
    assert.ok(refreshBtn, "accessible refresh button must exist");

    // Flip backend to cleanup_failed and click the actual refresh button (NO invalidateQueries!).
    statusPhase = "degraded";
    await act(async () => click(refreshBtn));
    await waitFor(() => statusGets > initialStatusGets, "manual refresh triggered status GET");
    await waitFor(() => text(mounted).includes("The session vault is not ready."), "degraded banner appeared");
    assert.match(text(mounted), /Cleanup failed/);
    assert.match(text(mounted), /Cleanup failures: 2/);

    // Recover backend and click refresh button again -> banner clears without page reload.
    const degradedStatusGets = statusGets;
    statusPhase = "ready";
    await act(async () => click(findRefreshButton(mounted)));
    await waitFor(() => statusGets > degradedStatusGets, "second manual refresh triggered status GET");
    await waitFor(() => !text(mounted).includes("The session vault is not ready."), "degraded banner cleared");
    assert.match(text(mounted), /Cleanup: Ready/);
  } finally {
    await mounted.unmount();
  }
});

test("H8 automatic refresh advances on 15s cadence, pauses while hidden, and resumes on visibility/online", async (ctx) => {
  let statusPhase = "ready";
  let statusGets = 0;
  setupFetch(async ({ url }) => {
    if (url === "/api/auth-vault/status") {
      statusGets++;
      if (statusPhase === "degraded") {
        return json(
          makeVaultStatus({
            state: "degraded",
            ready: false,
            degraded: true,
            degraded_reasons: ["cleanup_failed"],
            cleanup_ready: false,
          }),
          200,
        );
      }
      return json(makeVaultStatus(), 200);
    }
    return json({ synthetic: true, entries: [] }, 200);
  });

  let visState = "visible";
  const origVis = Object.getOwnPropertyDescriptor(document, "visibilityState");
  Object.defineProperty(document, "visibilityState", {
    configurable: true,
    get: () => visState,
  });

  const flushMicro = async () => {
    for (let i = 0; i < 8; i++) {
      await act(async () => {
        ctx.mock.timers.tick(0);
        await Promise.resolve();
      });
    }
  };

  ctx.mock.timers.enable({ apis: ["setTimeout"] });
  const mounted = await mount(React.createElement(SessionVaultPage));
  try {
    await flushMicro();
    assert.ok(text(mounted).includes("Cleanup: Ready"), "initial ready");
    const afterInitial = statusGets;

    // Switch backend to degraded and advance one 15s polling period WITHOUT clicking refresh.
    statusPhase = "degraded";
    await act(async () => {
      ctx.mock.timers.tick(15000);
    });
    await flushMicro();
    assert.ok(
      statusGets > afterInitial,
      `auto-refresh did not poll status after 15s (${afterInitial} -> ${statusGets})`,
    );
    assert.match(text(mounted), /The session vault is not ready\./);

    // Hide tab -> advancing 3 full periods must NOT poll while hidden.
    const beforeHidden = statusGets;
    visState = "hidden";
    await act(async () => {
      document.dispatchEvent(new dom.window.Event("visibilitychange"));
      ctx.mock.timers.tick(45000);
    });
    await flushMicro();
    assert.equal(statusGets, beforeHidden, "hidden tab must pause status polling");

    // Restore visibility with backend recovered -> refreshes immediately without waiting another 15s.
    statusPhase = "ready";
    visState = "visible";
    await act(async () => {
      document.dispatchEvent(new dom.window.Event("visibilitychange"));
    });
    await flushMicro();
    assert.ok(statusGets > beforeHidden, "restoring visibility must immediately refresh status");
    assert.doesNotMatch(text(mounted), /The session vault is not ready\./);

    // Online event triggers immediate status refresh too.
    const beforeOnline = statusGets;
    statusPhase = "degraded";
    await act(async () => {
      window.dispatchEvent(new dom.window.Event("online"));
    });
    await flushMicro();
    assert.ok(statusGets > beforeOnline, "online event must trigger immediate status refresh");
    assert.match(text(mounted), /The session vault is not ready\./);
  } finally {
    ctx.mock.timers.reset();
    if (origVis) Object.defineProperty(document, "visibilityState", origVis);
    else delete document.visibilityState;
    await mounted.unmount();
  }
});

test("H9 late Ready cannot overwrite newer degradation, status errors show unknown instead of stale Ready, and rapid clicks coalesce", async () => {
  // Part A: Rapid clicks coalesce so at most 1 status request is in flight at a time.
  const slowStatus = deferred();
  let statusCalls = 0;
  let inFlight = 0;
  let maxInFlight = 0;
  let failNext = false;
  let nextPayload = makeVaultStatus();

  setupFetch(async ({ url }) => {
    if (url === "/api/auth-vault/status") {
      statusCalls++;
      inFlight++;
      maxInFlight = Math.max(maxInFlight, inFlight);
      try {
        if (statusCalls === 2) return await slowStatus.promise;
        if (failNext) throw new DOMException("timed out", "TimeoutError");
        return json(nextPayload, 200);
      } finally {
        inFlight--;
      }
    }
    return json({ synthetic: true, entries: [] }, 200);
  });

  let mounted = await mount(React.createElement(SessionVaultPage));
  try {
    await waitFor(() => text(mounted).includes("Cleanup: Ready"), "H9 initial ready");
    assert.equal(statusCalls, 1);

    // Rapid triple click while request #2 is pending -> coalesces to 1 in-flight request!
    await act(async () => {
      const btn = findRefreshButton(mounted);
      click(btn);
      click(btn);
      click(btn);
    });
    await flush();
    assert.equal(statusCalls, 2, "rapid clicks must coalesce to one in-flight status fetch");
    assert.equal(maxInFlight, 1, "at most 1 concurrent status request");

    slowStatus.resolve(
      json(
        makeVaultStatus({
          state: "degraded",
          ready: false,
          degraded: true,
          degraded_reasons: ["cleanup_failed"],
          cleanup_ready: false,
        }),
        200,
      ),
    );
    await waitFor(() => text(mounted).includes("The session vault is not ready."), "degraded after slow response");

    // Part B: Subsequent timeout/offline error must show unknown status, NEVER keep claiming Ready!
    nextPayload = makeVaultStatus();
    await act(async () => click(findRefreshButton(mounted)));
    await waitFor(() => text(mounted).includes("Cleanup: Ready"), "back to ready before error");

    failNext = true;
    await act(async () => click(findRefreshButton(mounted)));
    await waitFor(() => /status is unknown/i.test(text(mounted)), "status unknown shown on timeout");
    assert.doesNotMatch(text(mounted), /Cleanup: Ready/, "must not show stale Cleanup: Ready on fetch failure");

    // Retry succeeds -> recovers cleanly.
    failNext = false;
    await act(async () => click(findButton(mounted, "Retry") ?? findRefreshButton(mounted)));
    await waitFor(() => text(mounted).includes("Cleanup: Ready"), "recovered after retry");
    assert.doesNotMatch(text(mounted), /status is unknown/i);
  } finally {
    slowStatus.resolve(json(makeVaultStatus(), 200));
    await mounted.unmount();
  }

  // Part C: Out-of-order earlier Ready resolving AFTER newer degraded response must NOT overwrite degraded!
  const earlyReady = deferred();
  const newerDegraded = deferred();
  let callNum = 0;
  setupFetch(async ({ url }) => {
    if (url === "/api/auth-vault/status") {
      callNum++;
      if (callNum === 1)
        return json(
          makeVaultStatus({
            state: "starting",
            starting: true,
            ready: false,
            cleanup_ready: false,
            last_cleanup_success: null,
          }),
          200,
        );
      if (callNum === 2) return earlyReady.promise;
      return newerDegraded.promise;
    }
    return json({ synthetic: true, entries: [] }, 200);
  });
  mounted = await mount(React.createElement(SessionVaultPage));
  try {
    await waitFor(() => text(mounted).includes("The session vault is starting."), "starting state");
    // While starting (first cleanup incomplete), must NOT mislabel Cleanup as Stopped!
    assert.doesNotMatch(text(mounted), /Cleanup: Stopped/, "incomplete first cleanup must not display as Stopped");

    // Trigger request #2 (earlyReady) via button, then force a newer request #3 via online/visibility.
    await act(async () => click(findRefreshButton(mounted)));
    await waitFor(() => callNum >= 2, "request 2 started");
    await act(async () => {
      // Force newer request #3 via visibilitychange (which starts a newer generation)
      window.dispatchEvent(new dom.window.Event("online"));
    });
    await waitFor(() => callNum >= 3, "request 3 started");

    // Resolve request #3 (newer degraded) FIRST, then resolve request #2 (older Ready) SECOND.
    newerDegraded.resolve(
      json(
        makeVaultStatus({
          state: "degraded",
          ready: false,
          degraded: true,
          degraded_reasons: ["cleanup_failed"],
          cleanup_ready: false,
        }),
        200,
      ),
    );
    await waitFor(() => text(mounted).includes("The session vault is not ready."), "newer degraded displayed");

    earlyReady.resolve(json(makeVaultStatus(), 200));
    await flush();
    await flush();
    assert.match(text(mounted), /The session vault is not ready\./, "stale earlier Ready overwrote newer degradation");
    assert.doesNotMatch(text(mounted), /Cleanup: Ready/);
  } finally {
    earlyReady.resolve(json(makeVaultStatus(), 200));
    newerDegraded.resolve(json(makeVaultStatus(), 200));
    await mounted.unmount();
  }
});

test("verification rejects explicit failure, wrong mode and stale success", () => {
  for (const bad of [
    { ok: false },
    { synthetic: false },
    { sent: true },
    { state: "stale" },
    { verified: false },
    { reason: "VERSION_CHANGED" },
  ]) {
    const result = vaultMutationNotice(
      { kind: "verify", entry: syntheticBinding },
      { ...verifyContract.synthetic_success, ...bad },
    );
    assert.notEqual(result.kind, "success");
  }
});

test("the owner can review an ended identity without controls for changing it", async () => {
  const ended = {
    ...syntheticBinding,
    ended_at: "2026-01-01T00:00:00Z",
    state: "revoked",
    linked_tasks: 0,
    can_bind: null,
  };
  const calls = setupFetch(({ url }) => {
    if (url === "/api/auth-vault/status") return json(makeVaultStatus());
    if (url === "/api/auth-vault/entries?view=ended") return json({ synthetic: true, entries: [ended] });
    if (url.endsWith("/events"))
      return json({ events: [{ action: "login_ended", reason: "LOGIN_REVOKED", occurred_at: ended.ended_at }] });
    return json({ synthetic: true, entries: [] });
  });
  const mounted = await mount(React.createElement(SessionVaultPage));
  try {
    await waitFor(() => findButton(mounted, "Ended"), "ended tab");
    const tab = findButton(mounted, "Ended");
    await act(async () => {
      tab.dispatchEvent(new dom.window.MouseEvent("mousedown", { button: 0, bubbles: true }));
      click(tab);
    });
    await waitFor(() => findButton(mounted, "Audit events"), "ended events");
    assert.match(text(mounted), /Linked tasks/);
    assert.doesNotMatch(text(mounted), /Revoke for all tasks|Resume|Pause|Link to this task/);
    await act(async () => click(findButton(mounted, "Audit events")));
    await waitFor(() => text(mounted).includes("The login used for enrollment was revoked."), "reason");
    assert.ok(calls.every((c) => c.method === "GET"));
  } finally {
    await mounted.unmount();
  }
});

test("ended history shows version and last seen and filters only the loaded pages", async () => {
  const ended = {
    ...syntheticBinding,
    material_version: 12,
    last_seen_at: "2025-12-31T22:00:00Z",
    ended_at: "2026-01-01T00:00:00Z",
    state: "revoked",
    can_bind: null,
  };
  const second = {
    ...ended,
    id: secondID,
    origin: "https://second.example.test",
    host: "archive.invalid",
    material_version: 7,
    last_seen_at: null,
  };
  const calls = setupFetch(({ url }) => {
    if (url === "/api/auth-vault/status") return json(makeVaultStatus());
    if (url === "/api/auth-vault/entries?view=ended") return json({ synthetic: true, entries: [ended], next: "more" });
    if (url === "/api/auth-vault/entries?view=ended&after=more") return json({ synthetic: true, entries: [second] });
    return json({ synthetic: true, entries: [] });
  });
  const m = await mount(React.createElement(SessionVaultPage));
  try {
    await waitFor(() => findButton(m, "Ended"));
    const tab = findButton(m, "Ended");
    await act(async () => {
      tab.dispatchEvent(new dom.window.MouseEvent("mousedown", { button: 0, bubbles: true }));
      click(tab);
    });
    await waitFor(() => findButton(m, "Load more"));
    assert.match(text(m), /v12/);
    assert.match(text(m), /Last seen at/);
    assert.equal(m.container.querySelector("time")?.dateTime, ended.last_seen_at);
    const filter = m.container.querySelector('input[type="search"]');
    assert.ok(filter);
    const count = calls.length;
    await enterText(filter, " ARCHIVE.INVALID ");
    assert.match(text(m), /No results found/);
    assert.equal(calls.length, count);
    await press(m, "Load more");
    await waitFor(() => text(m).includes("v7"));
    assert.doesNotMatch(text(m), /v12|Last seen at|Invalid Date/);
    await enterText(filter, "HTTPS://APP.EXAMPLE");
    assert.match(text(m), /v12/);
    assert.doesNotMatch(text(m), /v7/);
    await enterText(filter, "");
    assert.match(text(m), /v7/);
    assert.equal(calls.length, count + 1);
    assert.ok(calls.every((call) => call.method === "GET"));
  } finally {
    await m.unmount();
  }
});

test("live active entries show version, last seen, filter by origin, and disable Verify without a verification URL", async () => {
  const withoutContract = {
    ...syntheticBinding,
    id: exclusion.id,
    source_kind: "proxy",
    auth_kind: "cookie",
    origin: "https://github.com",
    host: "github.com",
    actor_ref: "proxy:cookie",
    material_version: 3,
    last_seen_at: "2026-12-26T15:50:01Z",
    has_verify_contract: false,
    can_bind: null,
  };
  const withContract = {
    ...withoutContract,
    id: secondID,
    origin: "https://api.example.test",
    host: "api.example.test",
    material_version: 5,
    has_verify_contract: true,
  };
  setupFetch(({ url }) => {
    if (url === "/api/auth-vault/status") {
      return json({
        ...makeVaultStatus(),
        live: true,
        strict: false,
        can_manage_origins: true,
        can_manage_denylist: true,
        capture_policy: "denylist",
      });
    }
    if (url.endsWith("/denylist")) return json({ live: true, denylist: [] });
    if (url.endsWith("/origins")) return json({ live: true, origins: [] });
    if (url.endsWith("/pending")) return json({ pending: [], total: 0 });
    if (url.endsWith("/entries"))
      return json({ live: true, synthetic: false, entries: [withoutContract, withContract] });
    throw new Error(`unexpected request: ${url}`);
  });
  const m = await mount(React.createElement(SessionVaultPage));
  try {
    await waitFor(() => text(m).includes("https://github.com") && text(m).includes("https://api.example.test"));
    assert.match(text(m), /v3/);
    assert.match(text(m), /v5/);
    assert.match(text(m), /Last seen at/);
    assert.match(text(m), /No verification URL/);
    const verifyButtons = [...m.container.querySelectorAll("button")].filter((b) => b.textContent?.trim() === "Verify");
    assert.equal(verifyButtons.length, 2);
    assert.equal(verifyButtons[0].disabled, true);
    assert.equal(verifyButtons[1].disabled, false);
    const filter = m.container.querySelector('input[type="search"]');
    assert.ok(filter);
    await enterText(filter, "github.com");
    assert.ok(text(m).includes("https://github.com"));
    assert.ok(!text(m).includes("https://api.example.test"));
  } finally {
    await m.unmount();
  }
});
