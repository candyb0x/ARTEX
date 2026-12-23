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
};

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
  protected?: boolean;
  can_manage: boolean;
  observations_enabled: boolean;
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
  | { kind: "suspend" | "resume" | "revoke"; entry: VaultEntry };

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
  background?: string;
  cleanup_ready?: boolean;
  last_cleanup_success?: string | null;
  last_cleanup_attempt?: string | null;
  last_cleanup_error?: string;
  metrics?: Record<string, number>;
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
      ...(typeof status.background === "string" ? { background: status.background } : {}),
      ...(typeof status.cleanup_ready === "boolean" ? { cleanup_ready: status.cleanup_ready } : {}),
      ...(status.last_cleanup_success === null || typeof status.last_cleanup_success === "string"
        ? { last_cleanup_success: status.last_cleanup_success }
        : {}),
      ...(status.last_cleanup_attempt === null || typeof status.last_cleanup_attempt === "string"
        ? { last_cleanup_attempt: status.last_cleanup_attempt }
        : {}),
      ...(typeof status.last_cleanup_error === "string" ? { last_cleanup_error: status.last_cleanup_error } : {}),
      ...(status.metrics && typeof status.metrics === "object" ? { metrics: status.metrics } : {}),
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
    if (data?.enabled !== true || data.synthetic !== true) throw new Error(t("Invalid request"));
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
  const data = await http<{ synthetic?: boolean; entries: VaultEntry[]; next?: string }>(
    search.size ? `${entriesPath}?${search}` : entriesPath,
    {
      cache: "no-store",
      signal,
    },
  );
  const validMode = data?.synthetic === true;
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
  if (taskId === null && !["suspend", "resume", "revoke"].includes(action.kind)) {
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
    case "bind":
      if (!action.entry.can_bind || !validSessionKey(action.alias)) throw new Error(t("Invalid request"));
      return write(`${task}/auth-sessions`, {
        entry_id: action.entry.id,
        material_version: action.entry.material_version,
        policy_revision: 1,
        session_key: action.alias,
        allowed_operations: ["read_profile"],
        allowed_tools: ["managed_read"],
        binding_until: vaultDeadline(action.entry),
      });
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
  }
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

type VerifyVaultAction = Extract<VaultAction, { kind: "verify" | "detach" }>;

function verificationNotice(action: VerifyVaultAction, data: Record<string, unknown>): VaultMutationNotice {
  const state = typeof data.state === "string" ? data.state : "";
  const reason = typeof data.reason === "string" ? data.reason : "";
  const verification = typeof data.verification === "string" ? data.verification : "";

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
  if (data.synthetic !== true || data.sent !== false) {
    return { kind: "warning", message: t("Verification inconclusive") };
  }
  if (state === "" || state === "verified") {
    if (data.verified === true && verification === "verified" && reason === "OK" && state === "verified") {
      return {
        kind: "success",
        message: t("Synthetic verification passed"),
      };
    }
    // Legacy synthetic responses predate explicit state/verified fields. Only
    // accept that shape in a known synthetic context and with a due timestamp.
    if (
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
      return verificationNotice(action, data);
    case "simulate":
      return simulationNotice(data);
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

export type VaultLoadFailure = { kind: "denied" | "unauthorized" | "unavailable" | "network" | "error" };

export const VAULT_STATUS_POLL_MS = 15000;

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
