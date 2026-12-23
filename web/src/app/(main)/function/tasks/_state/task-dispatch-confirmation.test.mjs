import { ApiError, api, TaskLaunchUnconfirmedError } from "@/lib/api";

import assert from "node:assert/strict";
import test from "node:test";

test("an unconfirmed dispatch identifies the existing task without resubmitting", async (ctx) => {
  const mock = ctx.mock.method(globalThis, "fetch", async () =>
    Response.json({ code: "TASK_LAUNCH_UNCONFIRMED", launch_state: "unconfirmed", task_id: "17" }, { status: 409 }),
  );
  await assert.rejects(api.createTask({ description: "fixture", goal: "local fixture" }, "test-id"), (error) => {
    assert.ok(error instanceof TaskLaunchUnconfirmedError);
    assert.equal(error.status, 409);
    assert.equal(error.taskId, "17");
    assert.match(error.message, /17/);
    return true;
  });
  assert.equal(mock.mock.callCount(), 1);
});

test("other create conflicts remain ordinary errors", async (ctx) => {
  ctx.mock.method(globalThis, "fetch", async () => Response.json({ error: "conflict" }, { status: 409 }));
  await assert.rejects(api.createTask({ description: "fixture", goal: "local fixture" }, "test-id"), (error) => {
    assert.ok(error instanceof ApiError);
    assert.ok(!(error instanceof TaskLaunchUnconfirmedError));
    assert.equal(error.message, "conflict");
    return true;
  });
});
