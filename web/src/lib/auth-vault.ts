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

export async function vaultProtected(signal: AbortSignal): Promise<boolean> {
  if (MOCK) return false;
  try {
    const status = await http<{ protected: boolean }>("/auth-vault/status", { cache: "no-store", signal });
    if (typeof status?.protected !== "boolean") throw new Error(t("Invalid request"));
    return status.protected;
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) return false;
    throw error;
  }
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

export async function vaultEntries(taskId: string, signal: AbortSignal, after = "") {
  const search = new URLSearchParams({ task_id: taskId });
  if (after) search.set("after", after);
  const data = await http<{ entries: VaultEntry[]; next?: string }>(`${entriesPath}?${search}`, {
    cache: "no-store",
    signal,
  });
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

export async function updateVault(taskId: string, action: VaultAction) {
  const task = taskPath(taskId);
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
