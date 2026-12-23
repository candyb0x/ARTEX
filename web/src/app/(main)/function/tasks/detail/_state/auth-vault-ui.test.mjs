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
const { AuthSessionsPanel } = await import("../_tabs/auth-sessions-panel.tsx");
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
