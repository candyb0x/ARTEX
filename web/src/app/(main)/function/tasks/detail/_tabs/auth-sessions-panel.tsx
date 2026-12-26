"use client";

import {
  Fragment,
  type ReactNode,
  type RefObject,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from "react";

import { type QueryClient, useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { HistoryIcon, LinkIcon, PlusIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { AUTH_CHANGE_EVENT_NAME, auth } from "@/lib/auth";
import {
  type Custody,
  decideVaultAcquisition,
  deleteVaultDenylist,
  deleteVaultOrigin,
  isLiveEntry,
  isVaultAuthRejection,
  isVaultConflictError,
  notifyVaultPendingInvalidated,
  type Observation,
  type SimulationCase,
  saveVaultDenylist,
  saveVaultOrigin,
  simulationCases,
  type TaskVault,
  taskObservations,
  updateVault,
  updateVaultPolicy,
  VAULT_PENDING_INVALIDATE_EVENT,
  type VaultAcquisition,
  type VaultAction,
  type VaultDenylistEntry,
  type VaultDenylistInput,
  type VaultEntry,
  type VaultOrigin,
  type VaultOriginInput,
  validSessionKey,
  vaultAcquisitions,
  vaultDeadline,
  vaultDecisionNotice,
  vaultDenylist,
  vaultEditFields,
  vaultEntries,
  vaultEvents,
  vaultLoadFailure,
  vaultMutationNotice,
  vaultOrigins,
  vaultPendingAcquisitions,
  vaultPolicyNotice,
} from "@/lib/auth-vault";
import { formatShortDateTime } from "@/lib/format";
import { POLL, refreshQueries } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";

const poll = { ...POLL, refetchInterval: 15000, gcTime: 0 };
const date = (s?: string) => formatShortDateTime(s, { empty: "–" });

export function vaultErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 403) return t("Access denied");
    if (error.status === 404) return t("This list is unavailable.");
    if (error.status === 429) return t("please retry later");
    if ([409, 412, 422].includes(error.status)) {
      return error.message || t("Could not update the session vault. Check the latest status.");
    }
  } else {
    return t("Network error. Check the connection and retry.");
  }
  return t("Could not update the session vault. Check the latest status.");
}

export function VaultError({ retry, error }: { retry: () => void; error?: unknown }) {
  let message = t("Could not load the session vault.");
  if (error !== undefined) {
    const failure = vaultLoadFailure(error);
    if (failure.kind === "denied") message = t("You do not have permission to view this list.");
    else if (failure.kind === "unauthorized") message = t("Unauthorized");
    else if (failure.kind === "unavailable") message = t("This list is unavailable.");
    else if (failure.kind === "network") message = t("Network error. Check the connection and retry.");
  }
  return (
    <div role="alert" className="flex items-center gap-3 text-destructive text-sm">
      {message}
      <Button size="sm" variant="outline" onClick={retry}>
        {t("Retry")}
      </Button>
    </div>
  );
}

function stateLabel(state: string) {
  switch (state) {
    case "pending":
      return t("Pending");
    case "verified":
      return t("Verified");
    case "stale":
      return t("Verification required");
    case "suspended":
      return t("Paused");
    case "expired":
      return t("Expired");
    case "retention_ended":
      return t("Retention ended");
    case "revoked":
      return t("Revoked");
    case "invalid":
      return t("Invalid session");
    default:
      return t("unknown");
  }
}

function reasonLabel(reason: string) {
  switch (reason) {
    case "LOGIN_EXPIRED":
      return t("The login used for enrollment expired.");
    case "LOGIN_SHORTENED":
      return t("The login deadline moved earlier.");
    case "LOGIN_DELETED":
      return t("The login record was deleted.");
    case "LOGIN_REVOKED":
      return t("The login used for enrollment was revoked.");
    case "ISSUER_REVOKED":
      return t("Revoked by issuer");
    case "SESSION_CLEARED":
      return t("The session cookie was cleared.");
    case "IDENTITY_MISMATCH":
      return t("Identity mismatch");
    case "INVALID":
    case "INVALID_EVIDENCE":
      return t("Invalid session");
    case "LIFETIME_ENDED":
    case "EXPIRED":
      return t("Expired");
    case "RETENTION_ENDED":
      return t("Retention ended");
    case "EVIDENCE_UNAVAILABLE":
      return t("Source unavailable");
    case "EVIDENCE_STALE":
      return t("Verification required");
    case "AUTHENTICATION_REQUIRED":
    case "LOGIN_REDIRECT":
    case "SIGNED_OUT":
      return t("Sign-in required");
    case "ALREADY_BOUND":
      return t("Linked to this task");
    case "TASK_ONLY":
      return t("Restricted to another task");
    case "VERIFICATION_REQUIRED":
      return t("Verification required");
    case "TASK_INACTIVE":
    case "RUN_ENDED":
      return t("Task is inactive");
    case "REVOKED":
      return t("Revoked");
    case "BINDING_EXPIRED":
      return t("Expired");
    case "SCOPE_DENIED":
      return t("Out of scope");
    case "OPERATION_DENIED":
      return t("Access denied");
    case "MATERIAL_UNAVAILABLE":
    case "POLICY_UNAVAILABLE":
      return t("Source unavailable");
    case "BINDING_REQUIRED":
      return t("Unlinked");
    case "BUSY":
      return t("please retry later");
    case "APPROVAL_REQUIRED":
      return t("Waiting for approval");
    case "MATERIAL_ROTATED":
      return t("Credential rotated");
    case "SUPERSEDED":
      return t("Replaced by a newer version");
    case "ASSERTION_MISSING":
      return t("Verification assertion missing");
    case "INCONCLUSIVE":
      return t("Verification inconclusive");
    case "NETWORK_ERROR":
      return t("Network error");
    case "REQUEST_TIMEOUT":
      return t("Request timeout");
    case "NOT_YET_VALID":
      return t("Not yet valid");
    case "VERSION_CHANGED":
      return t("Version changed");
    case "ALIAS_CONFLICT":
      return t("Task alias already in use");
    case "ATTEMPT":
      return t("Verification attempt");
    default:
      return t("unknown");
  }
}

function SessionSummary({ entry }: { entry: VaultEntry }) {
  return (
    <div className="grid min-w-0 gap-1 text-muted-foreground text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <code className="font-medium text-foreground text-sm">{entry.actor_ref || "–"}</code>
        <Badge variant="secondary">{stateLabel(entry.state)}</Badge>
        <Badge variant="outline">{entry.custody_mode === "reusable" ? t("Reusable") : t("Single task")}</Badge>
        {entry.reuse_review_required && <Badge variant="secondary">{t("Reuse approval required")}</Badge>}
        {entry.auth_kind && <Badge variant="outline">{entry.auth_kind}</Badge>}
        {entry.label && <Badge variant="outline">{entry.label}</Badge>}
        {(Boolean(entry.ended_at) || isLiveEntry(entry)) &&
          Number.isSafeInteger(entry.material_version) &&
          entry.material_version > 0 && (
            <Badge variant="outline">
              {t("Version")} · v{entry.material_version}
            </Badge>
          )}
        <span className="break-all">
          {entry.origin} · {entry.id.slice(0, 8)}
          {entry.host ? ` · ${entry.host}` : ""}
        </span>
      </div>
      <div className="flex flex-wrap gap-x-3">
        {entry.source_kind && (
          <span>
            {t("Source")} · {entry.source_kind}
            {entry.source_ref ? ` (${entry.source_ref})` : ""}
          </span>
        )}
        {entry.extracted_at && <span>{t("Extracted at {time}", { time: date(entry.extracted_at) })}</span>}
        {(Boolean(entry.ended_at) || isLiveEntry(entry)) &&
          entry.last_seen_at &&
          Number.isFinite(Date.parse(entry.last_seen_at)) && (
            <time dateTime={entry.last_seen_at}>{t("Last seen at {time}", { time: date(entry.last_seen_at) })}</time>
          )}
        {entry.created_at && (
          <span>
            {t("Created at")} · {date(entry.created_at)}
          </span>
        )}
        {entry.linked_tasks !== undefined && (
          <span>
            {t("Linked tasks")} · {entry.linked_tasks}
          </span>
        )}
        {entry.ended_at && (
          <span>
            {t("Ended")} · {date(entry.ended_at)}
          </span>
        )}
        <span>{t("Verified at {time}", { time: date(entry.verified_at) })}</span>
        {!entry.ended_at && <span>{t("Recheck by {time}", { time: date(entry.verification_due_at) })}</span>}
        <span>{t("Expires at {time}", { time: date(entry.credential_expires_at) })}</span>
        {!entry.ended_at && <span>{t("Keep until {time}", { time: date(vaultDeadline(entry)) })}</span>}
        {!isLiveEntry(entry) && (
          <span>
            {entry.login_until
              ? t("Login expires at {time}", { time: date(entry.login_until) })
              : t("Legacy identity without a login link")}
          </span>
        )}
      </div>
    </div>
  );
}

type Decision = Extract<VaultAction, { entry: VaultEntry }>;

function observationLabel(o: Observation) {
  const fields: string[] = [];
  if (o.auth_kind === "cookie" || o.auth_kind === "composite") fields.push("Cookie");
  if (o.auth_kind === "authorization" || o.auth_kind === "composite") fields.push("Authorization");
  return (
    [
      fields.length ? `${t("Request")} · ${fields.join(" + ")}` : "",
      o.sets_cookie ? `${t("Response")} · Set-Cookie` : "",
    ]
      .filter(Boolean)
      .join(" / ") || t("Direction unknown")
  );
}

export function vaultDecisionCopy(action: Decision, destructive = false): [string, string] {
  switch (action.kind) {
    case "bind":
      return [
        t("Link to this task"),
        isLiveEntry(action.entry)
          ? t("Allow this task to use this vault session until {time}.", {
              time: date(vaultDeadline(action.entry)),
            })
          : t("Allow this task to read the simulated profile until {time}.", {
              time: date(vaultDeadline(action.entry)),
            }),
      ];
    case "verify":
      return [
        t("Verify identity"),
        isLiveEntry(action.entry)
          ? t("Check the stored credential against the operator verification contract.")
          : t("This checks the simulated identity for all linked tasks."),
      ];
    case "simulate":
      return [
        t("Simulate response"),
        destructive
          ? t("All linked tasks will permanently lose access to this identity.")
          : t("This offline event affects all linked tasks. No request will be sent."),
      ];
    case "detach":
      return [t("Remove from this task?"), t("Other tasks keep their access.")];
    case "resume":
      return [t("Resume"), t("Linked tasks need a new identity check.")];
    case "suspend":
      return [t("Pause"), t("All linked tasks will lose access until verification.")];
    case "revoke":
      return [t("Revoke for all tasks"), t("All linked tasks will permanently lose access to this identity.")];
    case "verify_entry":
      return [t("Verify"), t("Check the stored credential against the operator verification contract.")];
    case "edit_entry":
      return action.confirm_reuse
        ? [
            t("Approve reuse"),
            t("Approve version {version} for other tasks? This approval ends when the version changes.", {
              version: String(action.entry.material_version),
            }),
          ]
        : [t("Update entry"), t("Update the entry label or custody scope.")];
  }
}

export function DecisionDialog({
  action,
  close,
  accept,
  busy = false,
}: {
  action: Decision;
  close: () => void;
  accept: (action: Decision) => void;
  busy?: boolean;
}) {
  const [alias, setAlias] = useState("");
  const [scenario, setScenario] = useState<SimulationCase>("unauthorized");
  const destructive =
    action.kind === "simulate" && ["cookie_removed", "wrong_identity", "issuer_revoke"].includes(scenario);
  const scenarios: Record<SimulationCase, string> = {
    unauthorized: "401",
    signed_out: "200 · authenticated=false",
    login_redirect: "302 → /login",
    forbidden: "403",
    proxy_failure: "407",
    throttled: "429",
    server_error: "503",
    timeout: t("Request timeout"),
    cookie_removed: "Set-Cookie · Max-Age=0",
    wrong_identity: t("Identity mismatch"),
    issuer_revoke: t("Revoked by issuer"),
  };
  const aliasInput = useId();
  const [title, description] = vaultDecisionCopy(action, destructive);
  const bindInvalid = action.kind === "bind" && !validSessionKey(alias);
  return (
    <AlertDialog
      open
      onOpenChange={(open) => {
        if (!open) close();
      }}
    >
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>{description}</AlertDialogDescription>
        </AlertDialogHeader>
        <SessionSummary entry={action.entry} />
        {action.kind === "simulate" && (
          <NativeSelect
            aria-label={t("Simulate response")}
            value={scenario}
            onChange={(e) => setScenario(e.target.value as SimulationCase)}
          >
            {simulationCases.map((s) => (
              <NativeSelectOption key={s} value={s}>
                {scenarios[s]}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        )}
        {action.kind === "bind" && (
          <label className="grid gap-1.5 text-sm" htmlFor={aliasInput}>
            {t("Task alias")}
            <Input
              id={aliasInput}
              placeholder="qa_reader"
              maxLength={64}
              autoComplete="off"
              value={alias}
              onChange={(e) => setAlias(e.target.value)}
            />
            <span className="text-muted-foreground text-xs">
              {t(
                "Use lowercase letters, numbers, dots, underscores or hyphens. Start with a letter or number. Avoid auto, none and anonymous.",
              )}
            </span>
          </label>
        )}
        <AlertDialogFooter>
          <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
          <AlertDialogAction
            variant={action.kind === "revoke" || destructive ? "destructive" : "default"}
            disabled={busy ? true : bindInvalid}
            onClick={() => {
              if (action.kind === "simulate") accept({ ...action, scenario });
              else accept(action.kind === "bind" ? { ...action, alias } : action);
            }}
          >
            {action.kind === "detach" ? t("Remove from task") : title}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

function EntryHistory({ taskId, entryId }: { taskId: string; entryId: string }) {
  const events = useQuery({
    queryKey: [...queryKeys.authVault(taskId), "events", entryId],
    queryFn: ({ signal }) => vaultEvents(entryId, signal),
    ...poll,
  });
  if (events.isError) return <VaultError retry={() => void events.refetch()} />;
  if (events.isPending) return <Skeleton className="h-10 w-full" />;
  if (!events.data.length) return <p className="text-muted-foreground text-xs">{t("No data")}</p>;
  return (
    <div className="grid max-h-40 gap-1 overflow-auto rounded bg-muted p-2 text-xs">
      {events.data.map((event) => (
        <div key={`${event.occurred_at}-${event.action}-${event.reason}`}>
          <span className="text-muted-foreground">{date(event.occurred_at)}</span>{" "}
          <code>
            {event.action} {event.reason}
          </code>
          {event.reason !== "OK" && <span> · {reasonLabel(event.reason)}</span>}
        </div>
      ))}
    </div>
  );
}

function useVaultChanges(taskId: string | null) {
  const [decision, setDecision] = useState<Decision | null>(null);
  const client = useQueryClient();
  const refresh = () => refreshQueries(client, { queryKey: ["authVault"] });
  const submitGuard = useRef(false);
  const change = useMutation({
    mutationFn: (action: VaultAction) => updateVault(taskId, action),
    onSuccess: (data, action) => {
      const notice = vaultMutationNotice(action, data);
      if (notice.kind === "success") toast.success(notice.message);
      else if (notice.kind === "warning") toast.warning(notice.message);
      else toast.error(notice.message);
    },
    onError: (error) => toast.error(vaultErrorMessage(error)),
    onSettled: () => {
      submitGuard.current = false;
      return refresh();
    },
    gcTime: 0,
  });
  const submit = (action: VaultAction) => {
    if (submitGuard.current || change.isPending) return;
    submitGuard.current = true;
    change.mutate(action);
  };
  return { change, submit, decision, setDecision, refresh, busy: change.isPending };
}

export function AuthSessionsPanel({ taskId, vault }: { taskId: string; vault: TaskVault }) {
  const { change, submit, decision, setDecision, refresh, busy } = useVaultChanges(taskId);
  const live = vault.live === true || vault.synthetic === false;
  const key = queryKeys.authVault(taskId);
  const observations = useQuery({
    queryKey: [...key, "observations"],
    queryFn: ({ signal }) => taskObservations(taskId, signal),
    enabled: vault.observations_enabled,
    ...poll,
  });
  return (
    <div className="grid min-w-0 gap-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2">
            {t("Authentication sessions")} <Badge variant="outline">{live ? t("Live") : t("Simulation")}</Badge>
          </CardTitle>
          <CardDescription>
            {live
              ? t("Real credentials extracted from authorized proxy traffic. Secret values are never displayed.")
              : t("Only simulated identities are available. No real credentials or external requests are used.")}
          </CardDescription>
          <CardAction>
            <Button
              aria-label={t("Refresh")}
              variant="outline"
              size="icon-sm"
              disabled={busy}
              onClick={() => void refresh()}
            >
              <RefreshCwIcon />
            </Button>
          </CardAction>
        </CardHeader>
        <CardContent className="grid gap-4">
          {vault.sessions.length === 0 && (
            <p className="text-muted-foreground">{t("No identities linked to this task.")}</p>
          )}
          {vault.sessions.map((session) => (
            <div className="grid gap-2 border-b pb-3" key={session.binding_id}>
              <div className="flex flex-wrap items-center gap-2">
                <code className="break-all font-medium">{session.session_key}</code>
                {["pending", "verified", "stale"].includes(session.state) && (
                  <Badge variant={session.usable ? "default" : "secondary"}>
                    {session.usable
                      ? t("Ready until {time}", { time: date(session.usable_until) })
                      : reasonLabel(session.reason)}
                  </Badge>
                )}
                <span className="text-muted-foreground text-xs">
                  {t("Task access until {time}", { time: date(session.binding_until) })}
                </span>
                {vault.can_manage && (
                  <div className="ml-auto flex flex-wrap gap-1">
                    {session.can_verify && (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={busy || !["pending", "stale", "verified"].includes(session.state)}
                        onClick={() => setDecision({ kind: "verify", entry: session })}
                      >
                        {t("Verify identity")}
                      </Button>
                    )}
                    {session.can_verify && session.usable && !live && (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={busy}
                        onClick={() => setDecision({ kind: "simulate", entry: session, scenario: "unauthorized" })}
                      >
                        {t("Simulate response")}
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="ghost"
                      disabled={busy}
                      onClick={() => setDecision({ kind: "detach", entry: session })}
                    >
                      {t("Remove from task")}
                    </Button>
                  </div>
                )}
              </div>
              <SessionSummary entry={session} />
            </div>
          ))}
          {vault.protected === false ? (
            <p className="text-muted-foreground text-xs">
              {live
                ? t(
                    "Live sessions are server-controlled; plaintext credentials are never shown or written to transcripts.",
                  )
                : t(
                    "Normal recording remains separate. Workers with linked simulations cannot read saved accounts or traffic.",
                  )}
            </p>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <Switch
                aria-label={t("Passive observations")}
                checked={vault.observations_enabled}
                disabled={busy || !vault.can_manage}
                onCheckedChange={(enabled) => change.mutate({ kind: "observe", enabled })}
              />
              <span>{t("Passive observations")}</span>
              <span className="text-muted-foreground text-xs">
                {t("Observations cannot grant access or trigger verification.")}
              </span>
            </div>
          )}
          {vault.protected !== false && vault.observations_enabled && (
            <div className="max-h-36 overflow-auto text-muted-foreground text-xs">
              {observations.isError && <VaultError retry={() => void observations.refetch()} />}
              {observations.isPending && <Skeleton className="h-5 w-full" />}
              {observations.isSuccess &&
                (observations.data.length
                  ? observations.data.map((o) => (
                      <div key={o.event_id}>
                        {date(o.observed_at)} · {observationLabel(o)} · {t("Unverified")}
                      </div>
                    ))
                  : t("No data"))}
            </div>
          )}
        </CardContent>
      </Card>

      {live && vault.can_manage && <LiveTaskControls taskId={taskId} vault={vault} busy={busy} />}

      {vault.can_manage && (
        <Card>
          <CardHeader>
            <CardTitle>{t("Session vault")}</CardTitle>
            <CardDescription>
              {live ? (
                t(
                  "Link a vault session separately for each task. It can be used only within the approved origin and task scope.",
                )
              ) : (
                <>
                  {t("Link an identity separately for each task. Tasks can only read the simulated profile.")}{" "}
                  {t("New identities stop working in all linked tasks when this login ends.")}
                </>
              )}
            </CardDescription>
          </CardHeader>
          <VaultInventory
            taskId={taskId}
            busy={busy}
            setDecision={setDecision}
            onEdit={submit}
            enroll={live ? undefined : (mode) => submit({ kind: "enroll", mode })}
          />
        </Card>
      )}
      {vault.can_manage && decision && (
        <DecisionDialog action={decision} close={() => setDecision(null)} accept={submit} busy={busy} />
      )}
    </div>
  );
}

export function OwnerVaultPanel({
  ended,
  live = false,
  strict = false,
  canManageOrigins = false,
  canManageDenylist = false,
  capturePolicy,
  proxyAddr,
  onRefresh,
  refreshLabel,
}: {
  ended: boolean;
  live?: boolean;
  strict?: boolean;
  canManageOrigins?: boolean;
  canManageDenylist?: boolean;
  capturePolicy?: string;
  proxyAddr?: string;
  onRefresh?: () => Promise<void> | void;
  refreshLabel?: string;
}) {
  const { submit, decision, setDecision, refresh, busy } = useVaultChanges(null);
  const handleRefresh = () => {
    if (onRefresh) {
      void onRefresh();
      return;
    }
    void refresh();
  };
  const effectivePolicy = strict ? "allowlist" : (capturePolicy ?? "denylist");
  const allowlistMode = effectivePolicy === "allowlist";
  const canManageCapture = allowlistMode ? canManageOrigins : canManageDenylist;
  return (
    <div className="grid min-w-0 gap-4">
      {live && !ended && canManageCapture && proxyAddr && (
        <VaultProxySetupCard proxyAddr={proxyAddr} allowlist={allowlistMode} />
      )}
      {live && !ended && canManageCapture && <PendingVaultAcquisitionsCard />}
      <Card>
        <CardHeader>
          <CardTitle>{ended ? t("Ended sessions in the last 30 days") : t("Current sessions")}</CardTitle>
          <CardDescription>
            {t("Only identities you registered are shown. Audit events are kept for 30 days.")}
          </CardDescription>
          <CardAction>
            <Button
              aria-label={refreshLabel ?? t("Refresh")}
              variant="outline"
              size="icon-sm"
              disabled={busy}
              onClick={handleRefresh}
            >
              <RefreshCwIcon />
            </Button>
          </CardAction>
        </CardHeader>
        <VaultInventory
          key={String(ended)}
          taskId={null}
          ended={ended}
          busy={busy}
          setDecision={setDecision}
          onEdit={submit}
        />
        {!ended && decision && (
          <DecisionDialog action={decision} close={() => setDecision(null)} accept={submit} busy={busy} />
        )}
      </Card>
      {live && !ended && canManageDenylist && <VaultDenylistCard policy={effectivePolicy} />}
      {live && !ended && canManageOrigins && <VaultOriginsCard policy={effectivePolicy} />}
    </div>
  );
}

function VaultInventory({
  taskId,
  ended = false,
  busy,
  setDecision,
  enroll,
  onEdit,
}: {
  taskId: string | null;
  ended?: boolean;
  busy: boolean;
  setDecision: (action: Decision) => void;
  enroll?: (mode: Custody) => void;
  onEdit?: (action: Decision) => void;
}) {
  const [mode, setMode] = useState<Custody>("task_only");
  const [history, setHistory] = useState("");
  const [historyFilter, setHistoryFilter] = useState("");
  const scope = taskId ?? "owner";
  const entries = useInfiniteQuery({
    queryKey: [...queryKeys.authVault(scope), ended ? "ended" : "entries"],
    queryFn: ({ signal, pageParam }) => vaultEntries(taskId, signal, pageParam, ended),
    initialPageParam: "",
    getNextPageParam: (last) => last.next || undefined,
    ...poll,
  });
  const records = entries.isSuccess ? entries.data.pages.flatMap((page) => page.entries) : [];
  const search = historyFilter.trim().toLowerCase();
  const visibleRecords = search
    ? records.filter((row) => row.origin.toLowerCase().includes(search) || row.host?.toLowerCase().includes(search))
    : records;
  const filterLabel = ended
    ? t("Filter loaded history by origin or host")
    : t("Filter loaded sessions by origin or host");
  return (
    <CardContent className="grid gap-3">
      {entries.isSuccess && (records.length > 0 || historyFilter) && (
        <Input
          type="search"
          aria-label={filterLabel}
          placeholder={filterLabel}
          value={historyFilter}
          onChange={(event) => setHistoryFilter(event.target.value)}
        />
      )}
      {enroll && (
        <div className="flex flex-wrap items-center gap-2">
          <NativeSelect
            aria-label={t("Session scope")}
            value={mode}
            disabled={busy}
            onChange={(e) => setMode(e.target.value as Custody)}
          >
            <NativeSelectOption value="task_only">{t("This task only")}</NativeSelectOption>
            <NativeSelectOption value="reusable">{t("Reusable")}</NativeSelectOption>
          </NativeSelect>
          <Button disabled={busy || !entries.isSuccess} onClick={() => enroll(mode)}>
            <PlusIcon />
            {t("Add simulated identity")}
          </Button>
        </div>
      )}
      {entries.isError && <VaultError retry={() => void entries.refetch()} />}
      {entries.isPending && <Skeleton className="h-16 w-full" />}
      {entries.isSuccess && visibleRecords.length === 0 && (
        <span className="text-muted-foreground">{search ? t("No results found.") : t("No data")}</span>
      )}
      {visibleRecords.map((entry) => (
        <div className="grid gap-2 border-t pt-3" key={entry.id}>
          <SessionSummary entry={entry} />
          <div className="flex flex-wrap items-center gap-1">
            {taskId !== null &&
              (entry.can_bind ? (
                <Button
                  variant="outline"
                  size="sm"
                  disabled={busy}
                  onClick={() => setDecision({ kind: "bind", entry, alias: "" })}
                >
                  <LinkIcon />
                  {t("Link to this task")}
                </Button>
              ) : (
                entry.reason !== "REVOKED" && <Badge variant="outline">{reasonLabel(entry.reason)}</Badge>
              ))}
            {isLiveEntry(entry) &&
              !ended &&
              !entry.ended_at &&
              ["pending", "stale", "verified"].includes(entry.state) && (
                <>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={busy || entry.has_verify_contract === false}
                    title={
                      entry.has_verify_contract === false
                        ? t("Configure a verification URL for this origin first")
                        : undefined
                    }
                    onClick={() => setDecision({ kind: "verify_entry", entry })}
                  >
                    {t("Verify")}
                  </Button>
                  {entry.has_verify_contract === false && <Badge variant="outline">{t("No verification URL")}</Badge>}
                </>
              )}
            {isLiveEntry(entry) &&
              onEdit &&
              entry.reuse_review_required &&
              entry.custody_mode === "reusable" &&
              !ended &&
              !entry.ended_at &&
              entry.state === "verified" && (
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={busy}
                  onClick={() =>
                    setDecision({
                      kind: "edit_entry",
                      entry,
                      custody_mode: "reusable",
                      confirm_reuse: true,
                    })
                  }
                >
                  {t("Approve reuse")}
                </Button>
              )}
            <Button
              variant="ghost"
              size="sm"
              aria-expanded={history === entry.id}
              onClick={() => setHistory(history === entry.id ? "" : entry.id)}
            >
              <HistoryIcon />
              {t("Audit events")}
            </Button>
            {!ended && !entry.ended_at && ["pending", "verified", "stale", "suspended"].includes(entry.state) && (
              <div className="ml-auto flex flex-wrap gap-1">
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={busy}
                  onClick={() => setDecision({ kind: entry.state === "suspended" ? "resume" : "suspend", entry })}
                >
                  {entry.state === "suspended" ? t("Resume") : t("Pause")}
                </Button>
                <Button
                  variant="destructive"
                  size="sm"
                  disabled={busy}
                  onClick={() => setDecision({ kind: "revoke", entry })}
                >
                  {t("Revoke for all tasks")}
                </Button>
              </div>
            )}
          </div>
          {taskId === null &&
            onEdit &&
            isLiveEntry(entry) &&
            !ended &&
            !entry.ended_at &&
            ["pending", "verified", "stale", "suspended"].includes(entry.state) && (
              <LiveCustody entry={entry} busy={busy} onEdit={onEdit} />
            )}
          {history === entry.id && <EntryHistory taskId={scope} entryId={entry.id} />}
        </div>
      ))}
      {entries.hasNextPage && (
        <Button
          size="sm"
          variant="outline"
          disabled={busy || entries.isFetching}
          onClick={() => void entries.fetchNextPage()}
        >
          {t("Load more")}
        </Button>
      )}
    </CardContent>
  );
}

export function LiveCustody({
  entry,
  busy,
  onEdit,
}: {
  entry: VaultEntry;
  busy: boolean;
  onEdit: (action: Decision) => void;
}) {
  const [mode, setMode] = useState<Custody>(entry.custody_mode);
  const [taskId, setTaskId] = useState("");
  const [label, setLabel] = useState(entry.label ?? "");
  useEffect(() => {
    if (entry.revision >= 0) {
      setTaskId("");
      setMode(entry.custody_mode);
      setLabel(entry.label ?? "");
    }
  }, [entry.revision, entry.custody_mode, entry.label]);
  const changes = vaultEditFields(entry, label, mode, taskId);
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs">
      <Input
        className="w-40"
        aria-label={t("Label")}
        placeholder={t("Label")}
        maxLength={128}
        value={label}
        onChange={(e) => setLabel(e.target.value)}
      />
      <span className="text-muted-foreground">{t("Custody")}</span>
      <NativeSelect
        aria-label={t("Custody")}
        value={mode}
        disabled={busy}
        onChange={(e) => setMode(e.target.value as Custody)}
      >
        <NativeSelectOption value="reusable">{t("Reusable")}</NativeSelectOption>
        <NativeSelectOption value="task_only">{t("This task only")}</NativeSelectOption>
      </NativeSelect>
      {mode === "task_only" && (
        <Input
          className="w-28"
          inputMode="numeric"
          placeholder={t("Task ID")}
          value={taskId}
          onChange={(e) => setTaskId(e.target.value)}
        />
      )}
      <Button
        size="sm"
        variant="outline"
        disabled={busy || changes === null}
        onClick={() => {
          if (changes) onEdit({ kind: "edit_entry", entry, ...changes });
        }}
      >
        {t("Apply")}
      </Button>
    </div>
  );
}

function abortable<T>(signal: AbortSignal, promise: Promise<T>): Promise<T> {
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

function clearVaultQueryData(client: QueryClient, queryKey: readonly unknown[]) {
  const query = client.getQueryCache().find({ queryKey, exact: true });
  if (query) query.setState({ data: undefined, dataUpdatedAt: 0, dataUpdateCount: 0 });
}

function useVaultPendingAcquisitions(
  queryKey: readonly unknown[],
  fetchPage: (
    signal: AbortSignal,
    cursor: string,
  ) => Promise<{ acquisitions: VaultAcquisition[]; total: number; next?: string }>,
) {
  const client = useQueryClient();
  const [keys, setKeys] = useState<Record<string, string>>({});
  const [identity, setIdentity] = useState(() => auth.getToken() ?? "");
  const [submitBlockedError, setSubmitBlockedError] = useState<unknown | null>(null);
  const [staleRowIds, setStaleRowIds] = useState<Set<string>>(() => new Set());
  const identityRef = useRef(identity);
  const epochRef = useRef(0);
  const scopeKeyRef = useRef(JSON.stringify(queryKey));

  useEffect(() => {
    const nextScopeKey = JSON.stringify(queryKey);
    if (scopeKeyRef.current !== nextScopeKey) {
      scopeKeyRef.current = nextScopeKey;
      epochRef.current++;
      setSubmitBlockedError(null);
      setStaleRowIds((prev) => (prev.size ? new Set() : prev));
      setKeys((prev) => (Object.keys(prev).length ? {} : prev));
    }
  }, [queryKey]);

  useEffect(() => {
    const sync = () => setIdentity(auth.getToken() ?? "");
    const onStorage = (event: StorageEvent) => {
      if (!event.key || event.key === "artex_token") sync();
    };
    window.addEventListener(AUTH_CHANGE_EVENT_NAME, sync);
    window.addEventListener("storage", onStorage);
    return () => {
      window.removeEventListener(AUTH_CHANGE_EVENT_NAME, sync);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  const list = useInfiniteQuery({
    queryKey,
    queryFn: async ({ signal, pageParam }) => {
      const fetchEpoch = epochRef.current;
      const fetchIdentity = identityRef.current;
      const page = await abortable(signal, fetchPage(signal, pageParam));
      if (signal.aborted || fetchEpoch !== epochRef.current || fetchIdentity !== identityRef.current) {
        throw new DOMException("Stale pending acquisition response discarded", "AbortError");
      }
      setSubmitBlockedError(null);
      setStaleRowIds((prev) => (prev.size ? new Set() : prev));
      return page;
    },
    initialPageParam: "",
    getNextPageParam: (last) => last.next || undefined,
    ...poll,
  });

  useEffect(() => {
    if (!list.isError) return;
    setKeys((prev) => (Object.keys(prev).length ? {} : prev));
    setStaleRowIds((prev) => (prev.size ? new Set() : prev));
    void client.cancelQueries({ queryKey, exact: true }, { revert: false });
    clearVaultQueryData(client, queryKey);
  }, [list.isError, client, queryKey]);

  useEffect(() => {
    if (identityRef.current === identity) return;
    identityRef.current = identity;
    epochRef.current++;
    setSubmitBlockedError(null);
    setStaleRowIds((prev) => (prev.size ? new Set() : prev));
    setKeys((prev) => (Object.keys(prev).length ? {} : prev));
    void client.cancelQueries({ queryKey, exact: true }, { revert: false });
    void client.resetQueries({ queryKey, exact: true });
  }, [identity, client, queryKey]);

  useEffect(() => {
    const onInvalidate = (event: Event) => {
      const detail = (event as CustomEvent<{ denied?: boolean; unauthorized?: boolean }>).detail;
      if (!detail?.denied && !detail?.unauthorized) return;
      epochRef.current++;
      setKeys((prev) => (Object.keys(prev).length ? {} : prev));
      setStaleRowIds((prev) => (prev.size ? new Set() : prev));
      void client.cancelQueries({ queryKey, exact: true }, { revert: false });
      clearVaultQueryData(client, queryKey);
    };
    window.addEventListener(VAULT_PENDING_INVALIDATE_EVENT, onInvalidate);
    return () => window.removeEventListener(VAULT_PENDING_INVALIDATE_EVENT, onInvalidate);
  }, [client, queryKey]);

  useEffect(() => {
    return () => {
      epochRef.current++;
      void client.cancelQueries({ queryKey, exact: true }, { revert: false });
      client.removeQueries({ queryKey, exact: true });
    };
  }, [client, queryKey]);

  const handleDecisionError = (error: unknown, rowId: string) => {
    toast.error(vaultErrorMessage(error));
    if (isVaultAuthRejection(error)) {
      const unauthorized = vaultLoadFailure(error).kind === "unauthorized";
      epochRef.current++;
      setSubmitBlockedError(error);
      setKeys({});
      setStaleRowIds(new Set());
      void client.cancelQueries({ queryKey, exact: true }, { revert: false });
      clearVaultQueryData(client, queryKey);
      notifyVaultPendingInvalidated({ denied: !unauthorized, unauthorized });
      return;
    }
    if (isVaultConflictError(error)) {
      setStaleRowIds((prev) => {
        const next = new Set(prev);
        next.add(rowId);
        return next;
      });
      setKeys((prev) => {
        if (!(rowId in prev)) return prev;
        const next = { ...prev };
        delete next[rowId];
        return next;
      });
    }
  };

  const handleDecisionSettled = (error: unknown) => {
    if (error && vaultLoadFailure(error).kind === "unauthorized") {
      return;
    }
    if (!error) {
      notifyVaultPendingInvalidated();
    }
    void refreshQueries(client, { queryKey: ["authVault"] });
  };

  const activeError = submitBlockedError ?? (list.isError ? list.error : null);
  const hasError = activeError !== null;
  const success = !hasError && list.isSuccess && Boolean(list.data);
  const pages = success ? (list.data?.pages ?? []) : [];
  const pending = success ? pages.flatMap((page) => page.acquisitions) : [];
  const total = success && pages.length ? pages[pages.length - 1].total : 0;
  const retry = () => {
    epochRef.current++;
    setSubmitBlockedError(null);
    setStaleRowIds((prev) => (prev.size ? new Set() : prev));
    setKeys((prev) => (Object.keys(prev).length ? {} : prev));
    void client.resetQueries({ queryKey, exact: true });
  };
  return {
    list,
    keys,
    setKeys,
    pending,
    total,
    success,
    hasError,
    activeError,
    staleRowIds,
    handleDecisionError,
    handleDecisionSettled,
    retry,
  };
}

export function LiveTaskControls({ taskId, vault, busy }: { taskId: string; vault: TaskVault; busy: boolean }) {
  const client = useQueryClient();
  const [auto, setAuto] = useState(vault.auto_bind_vault_scope === true);
  const [revision, setRevision] = useState(vault.policy_revision ?? 0);
  const decideGuard = useRef(false);
  const policyGuard = useRef(false);
  const queryKey = useMemo(() => [...queryKeys.authVault(taskId), "acquisitions", "pending"], [taskId]);
  const {
    list,
    keys,
    setKeys,
    pending,
    total,
    success,
    hasError,
    activeError,
    staleRowIds,
    handleDecisionError,
    handleDecisionSettled,
    retry,
  } = useVaultPendingAcquisitions(queryKey, (signal, cursor) =>
    vaultAcquisitions(taskId, signal, { pendingOnly: true, cursor }),
  );
  useEffect(() => {
    setAuto(vault.auto_bind_vault_scope === true);
    setRevision(vault.policy_revision ?? 0);
  }, [vault.auto_bind_vault_scope, vault.policy_revision]);
  const decide = useMutation({
    mutationFn: ({ id, approve, key }: { id: string; approve: boolean; key?: string }) =>
      decideVaultAcquisition(taskId, id, approve, key?.trim() || undefined),
    onSuccess: (data, vars) => {
      const notice = vaultDecisionNotice(data);
      if (notice.kind === "success") {
        toast.success(notice.message);
        setKeys((prev) => {
          if (!(vars.id in prev)) return prev;
          const next = { ...prev };
          delete next[vars.id];
          return next;
        });
      } else {
        toast.error(notice.message);
      }
    },
    onError: (error, vars) => handleDecisionError(error, vars.id),
    onSettled: (_data, error) => {
      decideGuard.current = false;
      handleDecisionSettled(error);
    },
  });
  const submitDecide = (vars: { id: string; approve: boolean; key?: string }) => {
    if (decideGuard.current || decide.isPending || hasError || staleRowIds.has(vars.id)) return;
    decideGuard.current = true;
    decide.mutate(vars);
  };
  const policy = useMutation({
    mutationFn: (enabled: boolean) => updateVaultPolicy(taskId, enabled, revision),
    onSuccess: (data) => {
      const notice = vaultPolicyNotice(data);
      if (notice.kind === "success" && data) {
        toast.success(notice.message);
        setAuto(data.auto_bind_vault_scope === true);
        setRevision(data.revision as number);
      } else {
        toast.error(notice.message);
      }
      void refreshQueries(client, { queryKey: ["authVault"] });
    },
    onError: (error) => toast.error(vaultErrorMessage(error)),
    onSettled: () => {
      policyGuard.current = false;
      void refreshQueries(client, { queryKey: ["authVault"] });
    },
  });
  const submitPolicy = (enabled: boolean) => {
    if (vault.can_manage_task_policy !== true || policyGuard.current || policy.isPending) return;
    policyGuard.current = true;
    policy.mutate(enabled);
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          {t("Agent requests")}
          {total > 0 && <Badge variant="outline">{total}</Badge>}
        </CardTitle>
        <CardDescription>
          {t("When automatic binding is off, Agent session requests wait for operator approval.")}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <Switch
            aria-label={t("Auto-bind vault sessions")}
            checked={auto}
            disabled={busy || policy.isPending || vault.can_manage_task_policy !== true}
            onCheckedChange={submitPolicy}
          />
          <span>{t("Auto-bind vault sessions")}</span>
          <span className="text-muted-foreground text-xs">
            {t("Allow this task to bind verified reusable sessions for approved hosts without another approval.")}
          </span>
        </div>
        {hasError && <VaultError error={activeError} retry={retry} />}
        {!hasError && list.isPending && <Skeleton className="h-5 w-full" />}
        {success && pending.length === 0 && (
          <span className="text-muted-foreground text-xs">{t("No pending requests")}</span>
        )}
        {success &&
          pending.map((a) => {
            const rowDisabled = decide.isPending || staleRowIds.has(a.id);
            return (
              <div key={a.id} className="flex flex-wrap items-center gap-2 border-t pt-2 text-xs">
                <code>{a.session_key}</code>
                <span className="break-all">
                  {a.origin} · {a.host}
                </span>
                <span className="text-muted-foreground">{a.actor_ref ? a.actor_ref : t("Unverified")}</span>
                {a.can_decide === true ? (
                  <>
                    <Input
                      className="w-36"
                      aria-label={t("Task alias")}
                      placeholder={t("Task alias")}
                      maxLength={64}
                      disabled={rowDisabled}
                      value={keys[a.id] ?? ""}
                      onChange={(e) => setKeys((prev) => ({ ...prev, [a.id]: e.target.value }))}
                    />
                    <div className="ml-auto flex gap-1">
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={rowDisabled}
                        onClick={() => submitDecide({ id: a.id, approve: true, key: keys[a.id] })}
                      >
                        {t("Approve")}
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={rowDisabled}
                        onClick={() => submitDecide({ id: a.id, approve: false })}
                      >
                        {t("Deny")}
                      </Button>
                    </div>
                  </>
                ) : (
                  <span className="ml-auto text-muted-foreground">{t("Read-only")}</span>
                )}
              </div>
            );
          })}
        {success && list.hasNextPage && (
          <Button size="sm" variant="outline" disabled={list.isFetching} onClick={() => void list.fetchNextPage()}>
            {t("Load more")}
          </Button>
        )}
      </CardContent>
    </Card>
  );
}

const originsKey = [...queryKeys.authVault("owner"), "origins"] as const;
const denylistKey = [...queryKeys.authVault("owner"), "denylist"] as const;

type RuleAccess = {
  pending: RefObject<AbortController | null>;
  reject: (error: unknown) => void;
  refresh: () => void;
};

// The query keeps its latest valid data through a failed refetch. Only an
// identity change or an authorization failure should discard the editor.
function VaultRuleList<Data>({
  queryKey,
  load,
  children,
}: {
  queryKey: readonly string[];
  load: (signal: AbortSignal) => Promise<Data>;
  children: (data: Data, access: RuleAccess, generation: number) => ReactNode;
}) {
  const client = useQueryClient();
  const [blocked, setBlocked] = useState<unknown>(null);
  const [generation, setGeneration] = useState(0);
  const pending = useRef<AbortController | null>(null);
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => abortable(signal, load(signal)),
    enabled: blocked === null,
    ...poll,
  });

  const discard = useCallback(() => {
    pending.current?.abort();
    pending.current = null;
    void client.cancelQueries({ queryKey, exact: true }, { revert: false });
    clearVaultQueryData(client, queryKey);
    setGeneration((n) => n + 1);
  }, [client, queryKey]);

  const reject = useCallback(
    (error: unknown) => {
      discard();
      setBlocked(error);
    },
    [discard],
  );

  const denied = isVaultAuthRejection(query.error) ? query.error : null;
  useEffect(() => {
    if (denied && blocked === null) reject(denied);
  }, [blocked, denied, reject]);

  const reset = useCallback(() => {
    void client.resetQueries({ queryKey, exact: true });
    setBlocked(null);
  }, [client, queryKey]);

  useEffect(() => {
    const changed = () => {
      // A 401 also emits the logout event. Do not refetch in a loop.
      if (!auth.getToken()) {
        reject(new Error(t("Unauthorized")));
        return;
      }
      discard();
      reset();
    };
    const onStorage = (event: StorageEvent) => {
      if (!event.key || event.key === "artex_token") changed();
    };
    window.addEventListener(AUTH_CHANGE_EVENT_NAME, changed);
    window.addEventListener("storage", onStorage);
    return () => {
      pending.current?.abort();
      window.removeEventListener(AUTH_CHANGE_EVENT_NAME, changed);
      window.removeEventListener("storage", onStorage);
    };
  }, [discard, reject, reset]);

  const refresh = () => void query.refetch();
  const error = blocked ?? denied;
  if (error) return <VaultError error={error} retry={reset} />;
  if (query.data === undefined) {
    if (query.isError) return <VaultError error={query.error} retry={refresh} />;
    return <Skeleton className="h-10 w-full" />;
  }
  return (
    <>
      {query.isError && (
        <div className="grid gap-1">
          <VaultError error={query.error} retry={refresh} />
          <p className="text-muted-foreground text-xs">{t("The list may be out of date. Your draft is preserved.")}</p>
        </div>
      )}
      <Fragment key={generation}>{children(query.data, { pending, reject, refresh }, generation)}</Fragment>
    </>
  );
}

type VersionedRule = { id: string; revision: number };

function useRuleEditor<Row extends VersionedRule, Form extends object>({
  rows,
  access,
  empty,
  toForm,
  initialEditing = null,
  saveRule,
  deleteRule,
  requireAck = false,
}: {
  rows: Row[];
  access: RuleAccess;
  empty: Form;
  toForm: (row: Row) => Form;
  initialEditing?: Row | null;
  saveRule: (input: Form, existing: Row | undefined, signal: AbortSignal) => Promise<unknown>;
  deleteRule: (row: Row, signal: AbortSignal) => Promise<unknown>;
  requireAck?: boolean;
}) {
  const client = useQueryClient();
  const [form, setForm] = useState(() => (initialEditing ? toForm(initialEditing) : empty));
  const [editing, setEditing] = useState(initialEditing);
  const [busy, setBusy] = useState(false);
  const [rejectedRevisions, setRejectedRevisions] = useState(() => new Map<string, number>());
  const draftVersionRef = useRef(0);
  const patch = (fields: Partial<Form>) => {
    draftVersionRef.current++;
    setForm((current) => ({ ...current, ...fields }));
  };
  const edit = (row: Row | null) => {
    draftVersionRef.current++;
    setEditing(row);
    setForm(row ? toForm(row) : empty);
  };
  const clear = () => edit(null);

  // Polling may report a change or deletion before the next write. Keep the
  // draft pinned to its original revision until the user chooses to reload.
  const latest = editing && rows.find((row) => row.id === editing.id);
  // A rejected revision remains unusable even after Clear if the refetch fails.
  const rejected = (row: Row) => (rejectedRevisions.get(row.id) ?? 0) >= row.revision;
  const stale = !!editing && (rejected(editing) || latest?.revision !== editing.revision);
  const rowDisabled = (row: Row) => busy || rejected(row) || (stale && row.id === editing?.id);

  async function write(target: Row | null, send: (signal: AbortSignal) => Promise<unknown>, onSuccess: () => void) {
    if (access.pending.current) return;
    const controller = new AbortController();
    const { signal } = controller;
    access.pending.current = controller;
    setBusy(true);
    try {
      const result = await abortable(signal, send(signal));
      if (signal.aborted) return;
      if (requireAck && (!result || typeof result !== "object" || !("ok" in result) || result.ok !== true)) {
        toast.error(t("Could not update the session vault. Check the latest status."));
        return;
      }
      onSuccess();
      toast.success(t("Saved"));
      void refreshQueries(client, { queryKey: ["authVault"] });
    } catch (error) {
      if (signal.aborted) return;
      if (isVaultAuthRejection(error)) {
        access.reject(error);
        return;
      }
      toast.error(vaultErrorMessage(error));
      if (isVaultConflictError(error)) {
        if (error instanceof ApiError && error.status === 412 && target) {
          setRejectedRevisions((previous) => new Map(previous).set(target.id, target.revision));
        }
        access.refresh();
      }
    } finally {
      if (access.pending.current === controller) {
        access.pending.current = null;
        setBusy(false);
      }
    }
  }

  const save = () => {
    if (stale) return;
    const submittedVersion = draftVersionRef.current;
    void write(
      editing,
      (signal) => saveRule(form, editing ?? undefined, signal),
      () => {
        if (draftVersionRef.current === submittedVersion) clear();
      },
    );
  };
  const remove = (deletedEntry: Row) => {
    if (rowDisabled(deletedEntry)) return;
    void write(
      deletedEntry,
      (signal) => deleteRule(deletedEntry, signal),
      () => {
        if (editing?.id === deletedEntry.id) clear();
        if (rejectedRevisions.has(deletedEntry.id)) {
          setRejectedRevisions((previous) => {
            const next = new Map(previous);
            next.delete(deletedEntry.id);
            return next;
          });
        }
      },
    );
  };

  const conflict = stale && editing && (
    <div role="alert" className="flex flex-wrap items-center gap-2 text-destructive text-sm">
      {latest
        ? t("The rule changed on the server. Your draft is based on an older version.")
        : t("This rule was removed. Your draft is still available.")}
      {latest && latest.revision > editing.revision ? (
        <Button size="sm" variant="outline" disabled={busy} onClick={() => edit(latest)}>
          {t("Discard draft and load latest version")}
        </Button>
      ) : (
        <Button size="sm" variant="outline" disabled={busy} onClick={access.refresh}>
          {t("Refresh")}
        </Button>
      )}
    </div>
  );
  return { form, editing, busy, stale, conflict, rowDisabled, patch, edit, clear, save, remove };
}

type OriginDraft = VaultOriginInput & { statusText: string; ttlText: string };
const emptyOrigin: OriginDraft = {
  statusText: "200",
  ttlText: "300",
  origin: "",
  host_only: false,
  auth_headers: "",
  ignore_cookies: "",
  verify_url: "",
  verify_method: "GET",
  verify_status: 200,
  verify_body_path: "",
  verify_expected: "",
  verify_ttl_seconds: 300,
  auto_verify: false,
};

function originToInput(o: VaultOrigin): OriginDraft {
  return {
    statusText: String(o.verify_status),
    ttlText: String(o.verify_ttl_seconds),
    origin: o.origin,
    host_only: o.host_only,
    auth_headers: o.auth_headers,
    ignore_cookies: o.ignore_cookies,
    verify_url: o.verify_url,
    verify_method: o.verify_method,
    verify_status: o.verify_status,
    verify_body_path: o.verify_body_path,
    verify_expected: o.verify_expected,
    verify_ttl_seconds: o.verify_ttl_seconds,
    auto_verify: o.auto_verify,
  };
}

export function VaultOriginsCard({
  initialEditing = null,
  policy,
}: {
  initialEditing?: VaultOrigin | null;
  policy?: string;
} = {}) {
  const denylistMode = policy === "denylist";
  return (
    <Card>
      <CardHeader>
        <CardTitle>{denylistMode ? t("Verification & extraction rules") : t("Allowed origins")}</CardTitle>
        <CardDescription>
          {denylistMode
            ? t(
                "Optional per-origin rules for verification URLs, custom auth headers, and ignored cookies. Default capture-all still applies.",
              )
            : t(
                "Origin allowlist controls which proxy traffic may be extracted into the vault. Verification contracts confirm a stored credential against a read-only same-origin endpoint.",
              )}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        <VaultRuleList queryKey={originsKey} load={vaultOrigins}>
          {({ origins }, access, generation) => (
            <VaultOriginsEditor
              origins={origins}
              access={access}
              initialEditing={generation === 0 ? (origins.find((o) => o.id === initialEditing?.id) ?? null) : null}
            />
          )}
        </VaultRuleList>
      </CardContent>
    </Card>
  );
}

function VaultOriginsEditor({
  origins,
  access,
  initialEditing,
}: {
  origins: VaultOrigin[];
  access: RuleAccess;
  initialEditing: VaultOrigin | null;
}) {
  const { form, editing, busy, stale, conflict, rowDisabled, patch, edit, clear, save, remove } = useRuleEditor<
    VaultOrigin,
    OriginDraft
  >({
    rows: origins,
    access,
    initialEditing,
    empty: emptyOrigin,
    toForm: originToInput,
    saveRule: saveVaultOrigin,
    deleteRule: deleteVaultOrigin,
    requireAck: true,
  });
  const { statusText, ttlText } = form;
  return (
    <>
      {conflict}
      {origins.length === 0 && <p className="text-muted-foreground text-xs">{t("No origins configured.")}</p>}
      {origins.map((o: VaultOrigin) => (
        <div key={o.id} className="flex flex-wrap items-center gap-2 border-t pt-2 text-xs">
          <code className="text-foreground">{o.origin}</code>
          {o.host_only && <Badge variant="outline">{t("Host only")}</Badge>}
          {o.auto_verify && <Badge variant="secondary">{t("Auto verify")}</Badge>}
          {o.verify_url && (
            <span className="break-all text-muted-foreground">
              {o.verify_method} {o.verify_url} → {o.verify_status}
            </span>
          )}
          <div className="ml-auto flex gap-1">
            <Button size="sm" variant="ghost" disabled={rowDisabled(o)} onClick={() => edit(o)}>
              {t("Edit")}
            </Button>
            <Button size="sm" variant="ghost" disabled={rowDisabled(o)} onClick={() => remove(o)}>
              {t("Delete")}
            </Button>
          </div>
        </div>
      ))}
      <div className="grid gap-2 border-t pt-3 sm:grid-cols-2">
        <div className="grid gap-1 text-xs">
          {t("Origin or host")}
          <Input
            placeholder="https://app.example.test"
            value={form.origin}
            disabled={busy || editing !== null}
            onChange={(e) => patch({ origin: e.target.value })}
          />
        </div>
        <div className="flex items-center gap-2 pt-4 text-xs">
          <Switch
            disabled={busy}
            aria-label={t("Host only")}
            checked={form.host_only}
            onCheckedChange={(v) => patch({ host_only: v })}
          />
          <span>{t("Host only")}</span>
        </div>
        <div className="grid gap-1 text-xs">
          {t("Verification URL")}
          <Input
            disabled={busy}
            placeholder="https://app.example.test/me"
            value={form.verify_url}
            onChange={(e) => patch({ verify_url: e.target.value })}
          />
        </div>
        <div className="grid gap-1 text-xs">
          {t("Verification method")}
          <NativeSelect
            disabled={busy}
            value={form.verify_method}
            onChange={(e) => patch({ verify_method: e.target.value })}
          >
            <NativeSelectOption value="GET">GET</NativeSelectOption>
          </NativeSelect>
        </div>
        <div className="grid gap-1 text-xs">
          {t("Expected status")}
          <Input
            disabled={busy}
            type="text"
            inputMode="numeric"
            value={statusText}
            onChange={(e) => {
              const v = e.target.value;
              patch({ statusText: v, verify_status: /^\d+$/.test(v) ? Number(v) : form.verify_status });
            }}
            onBlur={() => {
              if (!/^\d+$/.test(statusText)) patch({ statusText: String(form.verify_status) });
            }}
          />
        </div>
        <div className="grid gap-1 text-xs">
          {t("Subject JSON path")}
          <Input
            disabled={busy}
            placeholder="user.email"
            value={form.verify_body_path}
            onChange={(e) => patch({ verify_body_path: e.target.value })}
          />
        </div>
        <div className="grid gap-1 text-xs">
          {t("Expected subject")}
          <Input
            disabled={busy}
            placeholder={t("Optional for multi-account JSON")}
            value={form.verify_expected}
            onChange={(e) => patch({ verify_expected: e.target.value })}
          />
        </div>
        <div className="grid gap-1 text-xs">
          {t("Ignored cookies")}
          <Input
            disabled={busy}
            placeholder="_ga, csrf_token"
            value={form.ignore_cookies}
            onChange={(e) => patch({ ignore_cookies: e.target.value })}
          />
        </div>
        <div className="grid gap-1 text-xs">
          {t("Auth headers")}
          <Input
            disabled={busy}
            placeholder="X-API-Key"
            value={form.auth_headers}
            onChange={(e) => patch({ auth_headers: e.target.value })}
          />
        </div>
        <div className="grid gap-1 text-xs">
          {t("Verification TTL (seconds)")}
          <Input
            disabled={busy}
            type="text"
            inputMode="numeric"
            value={ttlText}
            onChange={(e) => {
              const v = e.target.value;
              patch({ ttlText: v, verify_ttl_seconds: /^\d+$/.test(v) ? Number(v) : form.verify_ttl_seconds });
            }}
            onBlur={() => {
              if (!/^\d+$/.test(ttlText)) patch({ ttlText: String(form.verify_ttl_seconds) });
            }}
          />
        </div>
        <div className="flex items-center gap-2 pt-4 text-xs">
          <Switch
            disabled={busy}
            aria-label={t("Auto verify")}
            checked={form.auto_verify}
            onCheckedChange={(v) => patch({ auto_verify: v })}
          />
          <span>{t("Auto verify")}</span>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" disabled={busy || stale || !form.origin.trim()} onClick={save}>
          {editing ? t("Save") : t("Add origin")}
        </Button>
        {editing && (
          <Button size="sm" variant="ghost" disabled={busy} onClick={clear}>
            {t("Clear")}
          </Button>
        )}
      </div>
    </>
  );
}

const emptyDenylist: VaultDenylistInput = {
  pattern: "",
  exact_host: false,
  note: "",
};

function denylistKindLabel(kind: VaultDenylistEntry["match_kind"]): string {
  switch (kind) {
    case "domain":
      return t("Domain and subdomains");
    case "subdomain":
      return t("Subdomains only");
    case "exact_host":
      return t("Exact host");
    case "origin":
      return t("Exact origin");
    case "cidr":
      return t("CIDR");
  }
}

export function VaultDenylistCard({ policy }: { policy?: string } = {}) {
  const allowlist = policy === "allowlist";
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("Capture denylist")}</CardTitle>
        <CardDescription>
          {allowlist
            ? t("Only approved sources are eligible. Exclusions take precedence.")
            : t(
                "Credentials from proxy traffic are captured in parallel by default. Optional denylist rules skip matching domains, subdomains, origins, or CIDRs.",
              )}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        <VaultRuleList queryKey={denylistKey} load={vaultDenylist}>
          {({ denylist }, access) => <VaultDenylistEditor entries={denylist} allowlist={allowlist} access={access} />}
        </VaultRuleList>
      </CardContent>
    </Card>
  );
}

function VaultDenylistEditor({
  entries,
  allowlist,
  access,
}: {
  entries: VaultDenylistEntry[];
  allowlist: boolean;
  access: RuleAccess;
}) {
  const { form, editing, busy, stale, conflict, rowDisabled, patch, edit, clear, save, remove } = useRuleEditor<
    VaultDenylistEntry,
    VaultDenylistInput
  >({
    rows: entries,
    access,
    empty: emptyDenylist,
    toForm: (row) => ({ pattern: row.pattern, exact_host: row.match_kind === "exact_host", note: row.note }),
    saveRule: saveVaultDenylist,
    deleteRule: deleteVaultDenylist,
    requireAck: true,
  });
  return (
    <>
      {conflict}
      {entries.length === 0 && (
        <p className="text-muted-foreground text-xs">
          {allowlist
            ? t("No denylist rules configured for your account.")
            : t("No denylist rules configured. All proxied traffic credentials are captured by default.")}
        </p>
      )}
      {entries.map((entry: VaultDenylistEntry) => (
        <div key={entry.id} className="flex flex-wrap items-center gap-2 border-t pt-2 text-xs">
          <code className="text-foreground">{entry.pattern}</code>
          <Badge variant="outline">{denylistKindLabel(entry.match_kind)}</Badge>
          {entry.note && <span className="break-all text-muted-foreground">{entry.note}</span>}
          <div className="ml-auto flex gap-1">
            <Button size="sm" variant="ghost" disabled={rowDisabled(entry)} onClick={() => edit(entry)}>
              {t("Edit")}
            </Button>
            <Button size="sm" variant="ghost" disabled={rowDisabled(entry)} onClick={() => remove(entry)}>
              {t("Delete")}
            </Button>
          </div>
        </div>
      ))}
      <div className="grid gap-2 border-t pt-3 sm:grid-cols-2">
        <div className="grid gap-1 text-xs">
          {t("Domain, subdomain, origin, or CIDR")}
          <Input
            disabled={busy}
            placeholder="example.com, *.cdn.example.com, https://host:8443"
            value={form.pattern}
            onChange={(e) => patch({ pattern: e.target.value })}
          />
        </div>
        <div className="grid gap-1 text-xs">
          {t("Note")}
          <Input
            disabled={busy}
            placeholder={t("Optional")}
            maxLength={256}
            value={form.note}
            onChange={(e) => patch({ note: e.target.value })}
          />
        </div>
        <div className="flex items-center gap-2 text-xs sm:col-span-2">
          <Switch
            disabled={busy}
            aria-label={t("Exact host only")}
            checked={form.exact_host}
            onCheckedChange={(v) => patch({ exact_host: v })}
          />
          <span>{t("Exact host only")}</span>
          <span className="text-muted-foreground">
            {t("When off, a bare domain also excludes all of its subdomains.")}
          </span>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" disabled={busy || stale || !form.pattern.trim()} onClick={save}>
          {editing ? t("Save") : t("Add rule")}
        </Button>
        {editing && (
          <Button size="sm" variant="ghost" disabled={busy} onClick={clear}>
            {t("Clear")}
          </Button>
        )}
      </div>
    </>
  );
}

function VaultProxySetupCard({ proxyAddr, allowlist = false }: { proxyAddr: string; allowlist?: boolean }) {
  const download = useMutation({
    mutationFn: () => api.downloadVaultProxyCA(),
    onError: (error) => toast.error(vaultErrorMessage(error)),
  });
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("Proxy & CA setup")}</CardTitle>
        <CardDescription>
          {allowlist
            ? t("Proxy access does not authorize session storage or reuse.")
            : t(
                "Forward authorized browser or proxy traffic through this address and trust its CA certificate. Credentials are captured automatically on a parallel tap pipeline unless excluded by the denylist.",
              )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-wrap items-center gap-3 text-xs">
        <span className="text-muted-foreground">{t("Proxy address")}:</span>
        <code className="rounded bg-muted px-2 py-1 text-foreground">{proxyAddr}</code>
        <Button size="sm" variant="outline" disabled={download.isPending} onClick={() => download.mutate()}>
          {t("Download CA certificate")}
        </Button>
      </CardContent>
    </Card>
  );
}

export function PendingVaultAcquisitionsCard() {
  const decideGuard = useRef(false);
  const queryKey = useMemo(() => [...queryKeys.authVault("owner"), "pendingAcquisitions"], []);
  const {
    list,
    keys,
    setKeys,
    pending,
    total,
    success,
    hasError,
    activeError,
    staleRowIds,
    handleDecisionError,
    handleDecisionSettled,
    retry,
  } = useVaultPendingAcquisitions(queryKey, (signal, cursor) => vaultPendingAcquisitions(signal, cursor));
  const decide = useMutation({
    mutationFn: ({ taskId, id, approve, key }: { taskId: number; id: string; approve: boolean; key?: string }) =>
      decideVaultAcquisition(String(taskId), id, approve, key?.trim() || undefined),
    onSuccess: (data, vars) => {
      const notice = vaultDecisionNotice(data);
      if (notice.kind === "success") {
        toast.success(notice.message);
        setKeys((prev) => {
          if (!(vars.id in prev)) return prev;
          const next = { ...prev };
          delete next[vars.id];
          return next;
        });
      } else {
        toast.error(notice.message);
      }
    },
    onError: (error, vars) => handleDecisionError(error, vars.id),
    onSettled: (_data, error) => {
      decideGuard.current = false;
      handleDecisionSettled(error);
    },
  });
  const submitDecide = (vars: { taskId: number; id: string; approve: boolean; key?: string }) => {
    if (decideGuard.current || decide.isPending || hasError || staleRowIds.has(vars.id)) return;
    decideGuard.current = true;
    decide.mutate(vars);
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          {t("Pending agent requests")}
          {total > 0 && <Badge variant="outline">{total}</Badge>}
        </CardTitle>
        <CardDescription>{t("Requests raised by tasks waiting for operator approval.")}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        {hasError && <VaultError error={activeError} retry={retry} />}
        {!hasError && list.isPending && <Skeleton className="h-8 w-full" />}
        {success && pending.length === 0 && (
          <span className="text-muted-foreground text-xs">{t("No pending requests")}</span>
        )}
        {success &&
          pending.map((a) => {
            const rowDisabled = decide.isPending || staleRowIds.has(a.id);
            return (
              <div key={a.id} className="flex flex-wrap items-center gap-2 border-t pt-2 text-xs">
                <Badge variant="outline">#{a.task_id}</Badge>
                <code>{a.session_key}</code>
                <span className="break-all">
                  {a.origin} · {a.host}
                </span>
                <span className="text-muted-foreground">{a.actor_ref ? a.actor_ref : t("Unverified")}</span>
                {a.can_decide === true ? (
                  <>
                    <Input
                      className="w-36"
                      aria-label={t("Task alias")}
                      placeholder={t("Task alias")}
                      maxLength={64}
                      disabled={rowDisabled}
                      value={keys[a.id] ?? ""}
                      onChange={(e) => setKeys((prev) => ({ ...prev, [a.id]: e.target.value }))}
                    />
                    <div className="ml-auto flex gap-1">
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={rowDisabled}
                        onClick={() => submitDecide({ taskId: a.task_id, id: a.id, approve: true, key: keys[a.id] })}
                      >
                        {t("Approve")}
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={rowDisabled}
                        onClick={() => submitDecide({ taskId: a.task_id, id: a.id, approve: false })}
                      >
                        {t("Deny")}
                      </Button>
                    </div>
                  </>
                ) : (
                  <span className="ml-auto text-muted-foreground">{t("Read-only")}</span>
                )}
              </div>
            );
          })}
        {success && list.hasNextPage && (
          <Button size="sm" variant="outline" disabled={list.isFetching} onClick={() => void list.fetchNextPage()}>
            {t("Load more")}
          </Button>
        )}
      </CardContent>
    </Card>
  );
}
