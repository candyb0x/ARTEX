import { t } from "@/i18n";
import { ApiError, http } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";

export type Custody = "task_only" | "reusable";

export type VaultEntry = {
  id: string;
  revision: number;
  material_version: number;
  custody_mode: Custody;
  state: string;
  created_at?: string;
  ended_at?: string;
  linked_tasks?: number;
  verified_at?: string;
  verification_due_at?: string;
  retain_until: string;
  credential_expires_at: string;
  login_until?: string;
  origin: string;
  actor_ref: string;
  can_bind: boolean | null;
  reason: string;
  source_kind?: string;
  auth_kind?: string;
  host?: string;
  source_ref?: string;
  extracted_at?: string;
  last_seen_at?: string;
  reuse_review_required?: boolean;
  has_verify_contract?: boolean;
  label?: string;
  live?: boolean;
};

// Live entries hold material extracted from authorized proxy traffic.
export function isLiveEntry(entry: VaultEntry): boolean {
  return entry.source_kind === "proxy" || entry.source_kind === "manual";
}

export type TaskBinding = VaultEntry & {
  binding_id: string;
  can_verify: boolean;
  session_key: string;
  binding_until: string;
  usable: boolean;
  usable_until: string;
};

// Use the original timestamp, retaining server precision for binding requests.
export function vaultDeadline(entry: VaultEntry): string {
  return entry.login_until && Date.parse(entry.login_until) < Date.parse(entry.retain_until)
    ? entry.login_until
    : entry.retain_until;
}

export type TaskVault = {
  enabled: boolean;
  synthetic: boolean;
  live?: boolean;
  protected?: boolean;
  can_manage: boolean;
  observations_enabled: boolean;
  auto_bind_vault_scope?: boolean;
  can_manage_task_policy?: boolean;
  policy_revision?: number;
  sessions: TaskBinding[];
};

export type Observation = {
  event_id: string;
  auth_kind: string;
  observed_at: string;
  completeness: string;
  sets_cookie: boolean | null;
};
export const simulationCases = [
  "unauthorized",
  "signed_out",
  "login_redirect",
  "forbidden",
  "proxy_failure",
  "throttled",
  "server_error",
  "timeout",
  "cookie_removed",
  "wrong_identity",
  "issuer_revoke",
] as const;
export type SimulationCase = (typeof simulationCases)[number];
type VaultEvent = { action: string; occurred_at: string; reason: string };

export type VaultAction =
  | { kind: "enroll"; mode: Custody }
  | { kind: "observe"; enabled: boolean }
  | { kind: "bind"; entry: VaultEntry; alias: string }
  | { kind: "verify" | "detach"; entry: TaskBinding }
  | { kind: "simulate"; entry: TaskBinding; scenario: SimulationCase }
  | { kind: "suspend" | "resume" | "revoke" | "verify_entry"; entry: VaultEntry }
  | {
      kind: "edit_entry";
      entry: VaultEntry;
      custody_mode?: Custody;
      source_task_id?: number;
      label?: string;
      confirm_reuse?: boolean;
    };

// This helper is intentionally unable to carry a delegation decision.
export function vaultEditFields(entry: VaultEntry, label: string, mode: Custody, task: string) {
  const changedMode = mode !== entry.custody_mode;
  const newTask = mode === "task_only" && (changedMode || task !== "");
  if (newTask && (!/^[1-9]\d*$/.test(task) || !Number.isSafeInteger(Number(task)))) return null;
  const changedLabel = label.trim() !== (entry.label ?? "");
  if (!changedMode && !changedLabel && !newTask) return null;
  return {
    ...(changedMode ? { custody_mode: mode } : {}),
    ...(changedLabel ? { label: label.trim() } : {}),
    ...(newTask ? { source_task_id: Number(task) } : {}),
  };
}

export function validSessionKey(value: string): boolean {
  return /^[a-z0-9][a-z0-9._-]{0,63}$/.test(value) && !["none", "auto", "anonymous"].includes(value);
}

function taskPath(taskId: string): string {
  if (!/^[1-9]\d*$/.test(taskId)) throw new Error(t("Invalid request"));
  return `/tasks/${taskId}`;
}

const entriesPath = "/auth-vault/entries";

export type VaultStatus = {
  enabled: boolean;
  protected: boolean;
  configured?: boolean;
  state?: string;
  starting?: boolean;
  ready?: boolean;
  degraded?: boolean;
  degraded_reasons?: string[];
  live?: boolean;
  strict?: boolean;
  capture_policy?: string;
  can_manage_origins?: boolean;
  can_manage_denylist?: boolean;
  can_manage_task_policy?: boolean;
  listening?: boolean;
  background?: string;
  recorder?: string;
  listener_state?: string;
  cleanup_ready?: boolean;
  last_cleanup_success?: string | null;
  last_cleanup_attempt?: string | null;
  last_cleanup_error?: string;
  metrics?: Record<string, number>;
  proxy_addr?: string;
};

let vaultStatusRequestSeq = 0;
let vaultStatusSettledSeq = 0;

function abortableStatus<T>(signal: AbortSignal, promise: Promise<T>): Promise<T> {
  if (signal.aborted) return Promise.reject(new DOMException("Aborted", "AbortError"));
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      signal.removeEventListener("abort", onAbort);
      reject(new DOMException("Aborted", "AbortError"));
    };
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        if (signal.aborted) reject(new DOMException("Aborted", "AbortError"));
        else resolve(value);
      },
      (error) => {
        signal.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
  });
}

export async function vaultStatus(signal: AbortSignal): Promise<VaultStatus> {
  const absent = { enabled: false, protected: false };
  if (MOCK) return absent;
  const mySeq = ++vaultStatusRequestSeq;
  try {
    const status = await abortableStatus(
      signal,
      http<VaultStatus>("/auth-vault/status", {
        cache: "no-store",
        signal,
      }),
    );
    if (signal.aborted || mySeq < vaultStatusSettledSeq) {
      throw new DOMException("Stale status response discarded", "AbortError");
    }
    if (typeof status?.protected !== "boolean") throw new Error(t("Invalid request"));
    vaultStatusSettledSeq = mySeq;
    return {
      enabled: status.enabled === true,
      protected: status.protected,
      ...(typeof status.configured === "boolean" ? { configured: status.configured } : {}),
      ...(typeof status.state === "string" ? { state: status.state } : {}),
      ...(typeof status.starting === "boolean" ? { starting: status.starting } : {}),
      ...(typeof status.ready === "boolean" ? { ready: status.ready } : {}),
      ...(typeof status.degraded === "boolean" ? { degraded: status.degraded } : {}),
      ...(Array.isArray(status.degraded_reasons) && status.degraded_reasons.every((r) => typeof r === "string")
        ? { degraded_reasons: status.degraded_reasons }
        : {}),
      ...(typeof status.live === "boolean" ? { live: status.live } : {}),
      ...(typeof status.strict === "boolean" ? { strict: status.strict } : {}),
      ...(typeof status.capture_policy === "string" ? { capture_policy: status.capture_policy } : {}),
      ...(typeof status.can_manage_origins === "boolean" ? { can_manage_origins: status.can_manage_origins } : {}),
      ...(typeof status.can_manage_denylist === "boolean" ? { can_manage_denylist: status.can_manage_denylist } : {}),
      ...(typeof status.can_manage_task_policy === "boolean"
        ? { can_manage_task_policy: status.can_manage_task_policy }
        : {}),
      ...(typeof status.listening === "boolean" ? { listening: status.listening } : {}),
      ...(typeof status.background === "string" ? { background: status.background } : {}),
      ...(typeof status.recorder === "string" ? { recorder: status.recorder } : {}),
      ...(typeof status.listener_state === "string" ? { listener_state: status.listener_state } : {}),
      ...(typeof status.cleanup_ready === "boolean" ? { cleanup_ready: status.cleanup_ready } : {}),
      ...(status.last_cleanup_success === null || typeof status.last_cleanup_success === "string"
        ? { last_cleanup_success: status.last_cleanup_success }
        : {}),
      ...(status.last_cleanup_attempt === null || typeof status.last_cleanup_attempt === "string"
        ? { last_cleanup_attempt: status.last_cleanup_attempt }
        : {}),
      ...(typeof status.last_cleanup_error === "string" ? { last_cleanup_error: status.last_cleanup_error } : {}),
      ...(status.metrics && typeof status.metrics === "object" ? { metrics: status.metrics } : {}),
      ...(typeof status.proxy_addr === "string" && status.proxy_addr ? { proxy_addr: status.proxy_addr } : {}),
    };
  } catch (error) {
    if (signal.aborted || (error instanceof DOMException && error.name === "AbortError")) {
      throw error;
    }
    if (mySeq >= vaultStatusSettledSeq) {
      vaultStatusSettledSeq = mySeq;
    }
    // Only a missing endpoint may be treated as an absent optional feature.
    // Authorization and transport failures must remain visible to the caller.
    if (error instanceof ApiError && error.status === 404) return absent;
    throw error;
  }
}

export async function vaultProtected(signal: AbortSignal): Promise<boolean> {
  return (await vaultStatus(signal)).protected;
}

// The legacy form must never mount on an authorization or transport failure.
export async function taskVault(taskId: string, signal?: AbortSignal): Promise<TaskVault | null> {
  if (MOCK) return null;
  try {
    const data = await http<TaskVault>(`${taskPath(taskId)}/auth-sessions`, { cache: "no-store", signal });
    if (data?.enabled === false) return null;
    const validMode = data?.synthetic === true || (data?.synthetic === false && data?.live === true);
    if (data?.enabled !== true || !validMode) throw new Error(t("Invalid request"));
    return { ...data, sessions: data.sessions ?? [] };
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) return null;
    throw error;
  }
}

export async function vaultEntries(taskId: string | null, signal: AbortSignal, after = "", ended = false) {
  const search = new URLSearchParams();
  if (taskId !== null) {
    taskPath(taskId);
    if (ended) throw new Error(t("Invalid request"));
    search.set("task_id", taskId);
  }
  if (ended) search.set("view", "ended");
  if (after) search.set("after", after);
  const data = await http<{ synthetic?: boolean; live?: boolean; entries: VaultEntry[]; next?: string }>(
    search.size ? `${entriesPath}?${search}` : entriesPath,
    {
      cache: "no-store",
      signal,
    },
  );
  const validMode = data?.synthetic === true || (data?.synthetic === false && data?.live === true);
  if (taskId === null && (!validMode || !Array.isArray(data.entries))) {
    throw new Error(t("Invalid request"));
  }
  return { entries: data.entries ?? [], next: data.next };
}

export async function taskObservations(taskId: string, signal: AbortSignal) {
  const data = await http<{ observations: Observation[] }>(`${taskPath(taskId)}/auth-observations`, {
    cache: "no-store",
    signal,
  });
  return data.observations ?? [];
}

export async function vaultEvents(entryId: string, signal: AbortSignal) {
  const data = await http<{ events: VaultEvent[] }>(`${entriesPath}/${encodeURIComponent(entryId)}/events`, {
    cache: "no-store",
    signal,
  });
  return data.events ?? [];
}

// randomUUID requires a secure context. getRandomValues is also available on
// panels served over plain HTTP on a LAN.
function idempotencyKey(): string {
  if (globalThis.crypto.randomUUID) return globalThis.crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 15) | 64;
  bytes[8] = (bytes[8] & 63) | 128;
  return Array.from(bytes, (b, i) => ([4, 6, 8, 10].includes(i) ? "-" : "") + b.toString(16).padStart(2, "0")).join("");
}

export async function updateVault(taskId: string | null, action: VaultAction) {
  if (taskId === null && !["suspend", "resume", "revoke", "verify_entry", "edit_entry"].includes(action.kind)) {
    throw new Error(t("Invalid request"));
  }
  const task = taskId === null ? "" : taskPath(taskId);
  const headers: Record<string, string> = { "Idempotency-Key": idempotencyKey() };
  if ("entry" in action) headers["If-Match"] = String(action.entry.revision);
  const write = (path: string, body: unknown, method = "POST") =>
    http<unknown>(path, { method, headers, body: JSON.stringify(body) });

  switch (action.kind) {
    case "observe":
      return write(`${task}/auth-observations`, { enabled: action.enabled }, "PUT");
    case "enroll":
      return write(`${task}/auth-enrollments`, { custody_mode: action.mode });
    case "bind": {
      if (!action.entry.can_bind || !validSessionKey(action.alias)) throw new Error(t("Invalid request"));
      const live = isLiveEntry(action.entry);
      return write(`${task}/auth-sessions`, {
        entry_id: action.entry.id,
        material_version: action.entry.material_version,
        policy_revision: 1,
        session_key: action.alias,
        allowed_operations: [live ? "managed_http" : "read_profile"],
        allowed_tools: [live ? "managed_http_request" : "managed_read"],
        binding_until: vaultDeadline(action.entry),
      });
    }
    case "verify":
    case "detach": {
      const path = `${task}/auth-sessions/${encodeURIComponent(action.entry.binding_id)}`;
      return action.kind === "verify" ? write(`${path}/verify`, {}) : write(path, undefined, "DELETE");
    }
    case "simulate":
      if (!action.entry.can_verify || !action.entry.usable || !simulationCases.includes(action.scenario)) {
        throw new Error(t("Invalid request"));
      }
      return write(`${task}/auth-sessions/${encodeURIComponent(action.entry.binding_id)}/simulate`, {
        scenario: action.scenario,
      });
    case "suspend":
    case "resume":
    case "revoke": {
      const path = `${entriesPath}/${encodeURIComponent(action.entry.id)}`;
      return action.kind === "revoke" ? write(path, undefined, "DELETE") : write(`${path}/${action.kind}`, {});
    }
    case "verify_entry":
      return write(`${entriesPath}/${encodeURIComponent(action.entry.id)}/verify`, {});
    case "edit_entry": {
      const body: Record<string, unknown> = {};
      if (action.custody_mode) body.custody_mode = action.custody_mode;
      if (action.source_task_id !== undefined) body.source_task_id = action.source_task_id;
      if (action.label !== undefined) body.label = action.label;
      if (action.confirm_reuse !== undefined) body.confirm_reuse = action.confirm_reuse;
      if (Object.keys(body).length === 0) throw new Error(t("Invalid request"));
      return write(`${entriesPath}/${encodeURIComponent(action.entry.id)}`, body, "PATCH");
    }
  }
}

export type VaultOrigin = {
  id: string;
  origin: string;
  host: string;
  host_only: boolean;
  auth_headers: string;
  ignore_cookies: string;
  verify_url: string;
  verify_method: string;
  verify_status: number;
  verify_body_path: string;
  verify_expected: string;
  verify_ttl_seconds: number;
  auto_verify: boolean;
  revision: number;
  created_at: string;
  updated_at: string;
};

export type VaultOriginInput = Omit<VaultOrigin, "id" | "host" | "revision" | "created_at" | "updated_at">;

function isOriginEntry(row: unknown): row is VaultOrigin {
  if (!row || typeof row !== "object") return false;
  const item = row as Partial<VaultOrigin>;
  return (
    [item.id, item.origin, item.host].every((value) => typeof value === "string" && value.trim().length > 0) &&
    typeof item.host_only === "boolean" &&
    typeof item.auto_verify === "boolean" &&
    typeof item.auth_headers === "string" &&
    typeof item.ignore_cookies === "string" &&
    typeof item.verify_url === "string" &&
    typeof item.verify_method === "string" &&
    typeof item.verify_body_path === "string" &&
    typeof item.verify_expected === "string" &&
    typeof item.verify_status === "number" &&
    Number.isInteger(item.verify_status) &&
    item.verify_status >= 100 &&
    item.verify_status <= 599 &&
    typeof item.verify_ttl_seconds === "number" &&
    Number.isInteger(item.verify_ttl_seconds) &&
    item.verify_ttl_seconds >= 30 &&
    item.verify_ttl_seconds <= 3600 &&
    typeof item.revision === "number" &&
    Number.isSafeInteger(item.revision) &&
    item.revision > 0
  );
}

export async function vaultOrigins(signal: AbortSignal) {
  const data = await http<{ live?: boolean; origins?: unknown }>("/auth-vault/origins", {
    cache: "no-store",
    signal,
  });
  if (data?.live !== true || !Array.isArray(data.origins) || !data.origins.every(isOriginEntry)) {
    throw new Error(t("Invalid request"));
  }
  return { live: data.live, origins: data.origins };
}

export async function saveVaultOrigin(input: VaultOriginInput, existing?: VaultOrigin, signal?: AbortSignal) {
  const headers: Record<string, string> = { "Idempotency-Key": idempotencyKey() };
  if (existing) headers["If-Match"] = String(existing.revision);
  const path = existing ? `/auth-vault/origins/${encodeURIComponent(existing.id)}` : "/auth-vault/origins";
  // The API rejects unknown fields; send only the fields the backend allows.
  const body: VaultOriginInput = {
    origin: input.origin,
    host_only: input.host_only,
    auth_headers: input.auth_headers,
    ignore_cookies: input.ignore_cookies,
    verify_url: input.verify_url,
    verify_method: input.verify_method,
    verify_status: input.verify_status,
    verify_body_path: input.verify_body_path,
    verify_expected: input.verify_expected,
    verify_ttl_seconds: input.verify_ttl_seconds,
    auto_verify: input.auto_verify,
  };
  return http<{ ok?: boolean; origin?: VaultOrigin }>(path, {
    method: existing ? "PUT" : "POST",
    signal,
    headers,
    body: JSON.stringify(body),
  });
}

export async function deleteVaultOrigin(origin: VaultOrigin, signal?: AbortSignal) {
  return http<{ ok?: boolean }>(`/auth-vault/origins/${encodeURIComponent(origin.id)}`, {
    method: "DELETE",
    signal,
    headers: { "Idempotency-Key": idempotencyKey(), "If-Match": String(origin.revision) },
  });
}

export type VaultDenylistEntry = {
  id: string;
  pattern: string;
  match_kind: "domain" | "subdomain" | "exact_host" | "origin" | "cidr";
  normalized: string;
  note: string;
  revision: number;
  created_at: string;
  updated_at: string;
};

export type VaultDenylistInput = {
  pattern: string;
  exact_host: boolean;
  note: string;
};

function isDenylistEntry(row: unknown): row is VaultDenylistEntry {
  if (!row || typeof row !== "object") return false;
  const item = row as Partial<VaultDenylistEntry>;
  return (
    typeof item.id === "string" &&
    item.id.trim().length > 0 &&
    typeof item.pattern === "string" &&
    item.pattern.trim().length > 0 &&
    typeof item.normalized === "string" &&
    item.normalized.length > 0 &&
    typeof item.match_kind === "string" &&
    ["domain", "subdomain", "exact_host", "origin", "cidr"].includes(item.match_kind) &&
    typeof item.note === "string" &&
    typeof item.revision === "number" &&
    Number.isSafeInteger(item.revision) &&
    item.revision > 0
  );
}

export async function vaultDenylist(signal: AbortSignal) {
  const data = await http<{ live?: boolean; denylist?: VaultDenylistEntry[] }>("/auth-vault/denylist", {
    cache: "no-store",
    signal,
  });
  if (data?.live !== true || !Array.isArray(data.denylist) || !data.denylist.every(isDenylistEntry)) {
    throw new Error(t("Invalid request"));
  }
  return { live: data.live, denylist: data.denylist };
}

export async function saveVaultDenylist(
  input: VaultDenylistInput,
  existing?: VaultDenylistEntry,
  signal?: AbortSignal,
) {
  const headers: Record<string, string> = { "Idempotency-Key": idempotencyKey() };
  if (existing) headers["If-Match"] = String(existing.revision);
  const path = existing ? `/auth-vault/denylist/${encodeURIComponent(existing.id)}` : "/auth-vault/denylist";
  const body: VaultDenylistInput = {
    pattern: input.pattern.trim(),
    exact_host: input.exact_host,
    note: input.note.trim(),
  };
  return http<{ ok?: boolean; entry?: VaultDenylistEntry }>(path, {
    method: existing ? "PUT" : "POST",
    signal,
    headers,
    body: JSON.stringify(body),
  });
}

export async function deleteVaultDenylist(entry: VaultDenylistEntry, signal?: AbortSignal) {
  return http<{ ok?: boolean }>(`/auth-vault/denylist/${encodeURIComponent(entry.id)}`, {
    method: "DELETE",
    signal,
    headers: { "Idempotency-Key": idempotencyKey(), "If-Match": String(entry.revision) },
  });
}

export type VaultAcquisition = {
  id: string;
  task_id: number;
  entry_id: string;
  material_version: number;
  session_key: string;
  host: string;
  origin: string;
  auth_kind?: string;
  actor_ref?: string;
  status: string;
  can_decide?: boolean;
  created_at: string;
  decided_at?: string;
  expires_at: string;
};

export type VaultAcquisitionPage = {
  acquisitions: VaultAcquisition[];
  total: number;
  next?: string;
};

export async function vaultAcquisitions(
  taskId: string,
  signal: AbortSignal,
  options: { pendingOnly?: boolean; cursor?: string } = {},
): Promise<VaultAcquisitionPage> {
  const search = new URLSearchParams();
  if (options.pendingOnly) search.set("pending", "1");
  if (options.cursor) search.set("cursor", options.cursor);
  const query = search.size ? `?${search}` : "";
  const data = await http<{ acquisitions?: VaultAcquisition[]; total?: number; next?: string }>(
    `${taskPath(taskId)}/auth-acquisitions${query}`,
    { cache: "no-store", signal },
  );
  if (!Array.isArray(data?.acquisitions)) throw new Error(t("Invalid request"));
  return {
    acquisitions: data.acquisitions,
    total: typeof data.total === "number" && data.total >= 0 ? data.total : data.acquisitions.length,
    ...(typeof data.next === "string" && data.next ? { next: data.next } : {}),
  };
}

export async function vaultPendingAcquisitions(signal?: AbortSignal, cursor = ""): Promise<VaultAcquisitionPage> {
  if (MOCK) return { acquisitions: [], total: 0 };
  const search = new URLSearchParams();
  if (cursor) search.set("cursor", cursor);
  const query = search.size ? `?${search}` : "";
  const data = await http<{ pending?: VaultAcquisition[]; total?: number; next?: string }>(
    `/auth-vault/acquisitions/pending${query}`,
    { cache: "no-store", signal },
  );
  if (!Array.isArray(data?.pending)) throw new Error(t("Invalid request"));
  return {
    acquisitions: data.pending,
    total: typeof data.total === "number" && data.total >= 0 ? data.total : data.pending.length,
    ...(typeof data.next === "string" && data.next ? { next: data.next } : {}),
  };
}

export async function decideVaultAcquisition(taskId: string, id: string, approve: boolean, sessionKey?: string) {
  const body: Record<string, unknown> = {};
  if (sessionKey) body.session_key = sessionKey;
  return http<{ ok?: boolean; status?: string }>(
    `${taskPath(taskId)}/auth-acquisitions/${encodeURIComponent(id)}/${approve ? "approve" : "deny"}`,
    {
      method: "POST",
      headers: { "Idempotency-Key": idempotencyKey() },
      body: JSON.stringify(body),
    },
  );
}

export async function updateVaultPolicy(taskId: string, autoBind: boolean, revision = 0) {
  return http<{ ok?: boolean; auto_bind_vault_scope?: boolean; revision?: number }>(`${taskPath(taskId)}/auth-policy`, {
    method: "PUT",
    headers: { "Idempotency-Key": idempotencyKey(), "If-Match": String(revision) },
    body: JSON.stringify({ auto_bind_vault_scope: autoBind }),
  });
}

export type VaultMutationNotice = { kind: "success" | "warning" | "error"; message: string };

const VERIFY_INVALID_REASONS = new Set([
  "IDENTITY_MISMATCH",
  "SESSION_CLEARED",
  "INVALID_EVIDENCE",
  "INVALID",
  "SIGNED_OUT",
  "AUTHENTICATION_REQUIRED",
  "LOGIN_REDIRECT",
  "EVIDENCE_UNAVAILABLE",
  "ISSUER_REVOKED",
  "REVOKED",
  "EXPIRED",
  "RETENTION_ENDED",
  "LIFETIME_ENDED",
]);
const VERIFY_REVIEW_REASONS = new Set(["VERIFICATION_REQUIRED", "EVIDENCE_STALE"]);
const VERIFY_INCONCLUSIVE_REASONS = new Set(["INCONCLUSIVE", "OUTCOME_UNKNOWN", "NETWORK_ERROR"]);
const VERIFY_STATES = new Set([
  "verified",
  "stale",
  "invalid",
  "expired",
  "revoked",
  "suspended",
  "retention_ended",
  "version_changed",
]);

function validDueString(value: unknown): boolean {
  if (typeof value !== "string" || !value.trim()) return false;
  const at = Date.parse(value);
  return Number.isFinite(at) && at > 0;
}

type VerifyVaultAction = { kind: "verify" | "verify_entry"; entry: VaultEntry | TaskBinding };

function vaultEntryMode(entry: VaultEntry | TaskBinding | undefined): "live" | "synthetic" | "unknown" {
  if (!entry) return "unknown";
  if (isLiveEntry(entry)) return "live";
  if (entry.source_kind === "synthetic") return "synthetic";
  if (entry.live === true) return "live";
  if (entry.live === false) return "synthetic";
  return "unknown";
}

function verificationNotice(action: VerifyVaultAction, data: Record<string, unknown>): VaultMutationNotice {
  const state = typeof data.state === "string" ? data.state : "";
  const reason = typeof data.reason === "string" ? data.reason : "";
  const verification = typeof data.verification === "string" ? data.verification : "";
  const mode = vaultEntryMode(action.entry);

  // Explicit failures and contradictions always take priority over any success marker.
  // Historical/canonical verify replies may legally omit `ok`; only an explicit
  // non-true `ok` (such as `ok: false`) is treated as an explicit failure.
  if (data.ok !== undefined && data.ok !== true) {
    return { kind: "error", message: t("Could not update the session vault. Check the latest status.") };
  }
  if (
    state === "version_changed" ||
    reason === "VERSION_CHANGED" ||
    (typeof data.material_version === "number" &&
      action.entry !== undefined &&
      data.material_version !== action.entry.material_version)
  ) {
    return { kind: "error", message: t("Version changed") };
  }
  if (typeof data.entry_id === "string" && data.entry_id && action.entry && data.entry_id !== action.entry.id) {
    return { kind: "error", message: t("Could not update the session vault. Check the latest status.") };
  }
  if (
    ["invalid", "expired", "revoked", "suspended", "retention_ended"].includes(state) ||
    verification === "failed" ||
    VERIFY_INVALID_REASONS.has(reason)
  ) {
    return { kind: "error", message: t("Invalid session") };
  }
  if (state === "stale" || verification === "stale" || VERIFY_REVIEW_REASONS.has(reason)) {
    return { kind: "warning", message: t("Verification required") };
  }
  if (VERIFY_INCONCLUSIVE_REASONS.has(reason)) {
    return { kind: "warning", message: t("Verification inconclusive") };
  }
  if (state && !VERIFY_STATES.has(state)) {
    return { kind: "warning", message: t("Verification inconclusive") };
  }
  // Trusted entry mode context is mandatory before accepting any success shape.
  if (mode === "unknown") {
    return { kind: "warning", message: t("Verification inconclusive") };
  }
  const syntheticContext = mode === "synthetic";
  if (syntheticContext) {
    if (data.synthetic !== true || data.sent !== false) {
      return { kind: "warning", message: t("Verification inconclusive") };
    }
  } else {
    if (data.synthetic !== false || data.sent !== true) {
      return { kind: "warning", message: t("Verification inconclusive") };
    }
  }
  if (state === "" || state === "verified") {
    if (data.verified === true && verification === "verified" && reason === "OK" && state === "verified") {
      return {
        kind: "success",
        message: syntheticContext ? t("Synthetic verification passed") : t("Verification passed"),
      };
    }
    // Legacy synthetic responses predate explicit state/verified fields. Only
    // accept that shape in a known synthetic context and with a due timestamp.
    if (
      syntheticContext &&
      data.synthetic === true &&
      data.sent === false &&
      verification === "verified" &&
      data.state === undefined &&
      data.verified === undefined &&
      (data.reason === undefined || data.reason === "OK") &&
      validDueString(data.verification_due_at)
    ) {
      return { kind: "success", message: t("Synthetic verification passed") };
    }
    if (verification === "inconclusive" || state === "verified" || data.verified === false) {
      return { kind: "warning", message: t("Verification inconclusive") };
    }
  }
  return { kind: "warning", message: t("Verification inconclusive") };
}

function simulationNotice(data: Record<string, unknown>): VaultMutationNotice {
  const state = typeof data.state === "string" ? data.state : "";
  const reason = typeof data.reason === "string" ? data.reason : "";
  if (
    (data.ok !== undefined && data.ok !== true) ||
    data.synthetic !== true ||
    data.sent !== false ||
    typeof data.state !== "string" ||
    !reason
  ) {
    return { kind: "error", message: t("Could not update the session vault. Check the latest status.") };
  }
  if (state === "version_changed" || reason === "VERSION_CHANGED") {
    return { kind: "error", message: t("Version changed") };
  }
  if (state === "verified") return { kind: "success", message: t("Simulation applied") };
  if (state === "stale") return { kind: "warning", message: t("Verification required") };
  if (["invalid", "expired", "revoked"].includes(state)) return { kind: "error", message: t("Invalid session") };
  return { kind: "error", message: t("Could not update the session vault. Check the latest status.") };
}

// Map HTTP-200 business outcomes as well as action types. A successful HTTP
// status is not proof that verification or a state change took effect.
export function vaultMutationNotice(action: VaultAction, result: unknown): VaultMutationNotice {
  if (!result || typeof result !== "object" || Array.isArray(result)) {
    return { kind: "error", message: t("Could not update the session vault. Check the latest status.") };
  }
  const data = result as Record<string, unknown>;
  switch (action.kind) {
    case "verify":
    case "verify_entry":
      return verificationNotice(action as VerifyVaultAction, data);
    case "simulate":
      return simulationNotice(data);
    case "edit_entry":
      if (
        data.ok === true &&
        data.entry &&
        typeof data.entry === "object" &&
        typeof (data.entry as { revision?: unknown }).revision === "number"
      ) {
        return { kind: "success", message: t("Saved") };
      }
      return { kind: "error", message: t("Could not update the session vault. Check the latest status.") };
    case "enroll":
      if (typeof data.entry_id === "string" && data.entry_id && data.state === "pending") {
        return { kind: "success", message: t("Saved") };
      }
      return { kind: "error", message: t("Could not update the session vault. Check the latest status.") };
    case "bind":
      if (typeof data.binding_id === "string" && data.binding_id) return { kind: "success", message: t("Saved") };
      return { kind: "error", message: t("Could not update the session vault. Check the latest status.") };
    default:
      if (data.ok === true) return { kind: "success", message: t("Saved") };
      return { kind: "error", message: t("Could not update the session vault. Check the latest status.") };
  }
}

export function vaultDecisionNotice(result: unknown): VaultMutationNotice {
  if (!result || typeof result !== "object" || Array.isArray(result)) {
    return { kind: "error", message: t("Could not update the session vault. Check the latest status.") };
  }
  const data = result as Record<string, unknown>;
  if (data.ok === true && (data.status === "approved" || data.status === "denied")) {
    return { kind: "success", message: t("Saved") };
  }
  return { kind: "error", message: t("Could not update the session vault. Check the latest status.") };
}

export function vaultPolicyNotice(result: unknown): VaultMutationNotice {
  if (!result || typeof result !== "object" || Array.isArray(result)) {
    return { kind: "error", message: t("Could not update the session vault. Check the latest status.") };
  }
  const data = result as Record<string, unknown>;
  if (
    data.ok === true &&
    typeof data.auto_bind_vault_scope === "boolean" &&
    typeof data.revision === "number" &&
    Number.isSafeInteger(data.revision) &&
    data.revision > 0
  ) {
    return { kind: "success", message: t("Saved") };
  }
  return { kind: "error", message: t("Could not update the session vault. Check the latest status.") };
}

export type VaultLoadFailure = { kind: "denied" | "unauthorized" | "unavailable" | "network" | "error" };

export const VAULT_STATUS_POLL_MS = 15000;
export const VAULT_PENDING_INVALIDATE_EVENT = "artex-vault-pending-invalidate";

export function notifyVaultPendingInvalidated(detail: { denied?: boolean; unauthorized?: boolean } = {}) {
  if (typeof window === "undefined") return;
  window.dispatchEvent(new CustomEvent(VAULT_PENDING_INVALIDATE_EVENT, { detail }));
}

export function vaultLoadFailure(error: unknown): VaultLoadFailure {
  if (error instanceof ApiError) {
    if (error.status === 403) return { kind: "denied" };
    if (error.status === 401) return { kind: "unauthorized" };
    if (error.status === 404) return { kind: "unavailable" };
    if (error.status >= 500) return { kind: "error" };
  }
  if (error instanceof Error && error.message === t("Unauthorized")) return { kind: "unauthorized" };
  if (error instanceof TypeError || (error instanceof Error && ["AbortError", "TimeoutError"].includes(error.name))) {
    return { kind: "network" };
  }
  return { kind: "error" };
}

export function isVaultAuthRejection(error: unknown): boolean {
  const kind = vaultLoadFailure(error).kind;
  return kind === "denied" || kind === "unauthorized";
}

export function isVaultConflictError(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 409 || error.status === 412);
}
