"use client";

import { useId, useState } from "react";

import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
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
import { ApiError } from "@/lib/api";
import {
  type Custody,
  type Observation,
  type SimulationCase,
  simulationCases,
  type TaskVault,
  taskObservations,
  updateVault,
  type VaultAction,
  type VaultEntry,
  validSessionKey,
  vaultDeadline,
  vaultEntries,
  vaultEvents,
} from "@/lib/auth-vault";
import { formatShortDateTime } from "@/lib/format";
import { POLL, refreshQueries } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";

const poll = { ...POLL, refetchInterval: 15000, gcTime: 0 };
const date = (s?: string) => formatShortDateTime(s, { empty: "–" });

export function VaultError({ retry }: { retry: () => void }) {
  return (
    <div role="alert" className="flex items-center gap-3 text-destructive text-sm">
      {t("Could not load the session vault.")}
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
    case "retention_ended":
      return t("Expired");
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
    default:
      return t("unknown");
  }
}

function SessionSummary({ entry }: { entry: VaultEntry }) {
  return (
    <div className="grid min-w-0 gap-1 text-muted-foreground text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <code className="font-medium text-foreground text-sm">{entry.actor_ref}</code>
        <Badge variant="secondary">{stateLabel(entry.state)}</Badge>
        <Badge variant="outline">{entry.custody_mode === "reusable" ? t("Reusable") : t("Single task")}</Badge>
        <span className="break-all">
          {entry.origin} · {entry.id.slice(0, 8)}
        </span>
      </div>
      <div className="flex flex-wrap gap-x-3">
        <span>{t("Verified at {time}", { time: date(entry.verified_at) })}</span>
        <span>{t("Recheck by {time}", { time: date(entry.verification_due_at) })}</span>
        <span>{t("Expires at {time}", { time: date(entry.credential_expires_at) })}</span>
        <span>{t("Keep until {time}", { time: date(vaultDeadline(entry)) })}</span>
        <span>
          {entry.login_until
            ? t("Login expires at {time}", { time: date(entry.login_until) })
            : t("Legacy identity without a login link")}
        </span>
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

function DecisionDialog({
  action,
  close,
  accept,
}: {
  action: Decision;
  close: () => void;
  accept: (action: Decision) => void;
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
  const copy = {
    bind: [
      t("Link to this task"),
      t("Allow this task to read the simulated profile until {time}.", { time: date(vaultDeadline(action.entry)) }),
    ],
    verify: [t("Verify identity"), t("This checks the simulated identity for all linked tasks.")],
    simulate: [
      t("Simulate response"),
      destructive
        ? t("All linked tasks will permanently lose access to this identity.")
        : t("This offline event affects all linked tasks. No request will be sent."),
    ],
    detach: [t("Remove from this task?"), t("Other tasks keep their access.")],
    resume: [t("Resume"), t("Linked tasks need a new identity check.")],
    suspend: [t("Pause"), t("All linked tasks will lose access until verification.")],
    revoke: [t("Revoke for all tasks"), t("All linked tasks will permanently lose access to this identity.")],
  };
  const [title, description] = copy[action.kind];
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
            disabled={action.kind === "bind" && !validSessionKey(alias)}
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
    gcTime: 0,
  });
  if (events.isError) return <VaultError retry={() => void events.refetch()} />;
  if (events.isPending) return <Skeleton className="h-10 w-full" />;
  if (!events.data.length) return <p className="text-muted-foreground text-xs">{t("No data")}</p>;
  return (
    <div className="max-h-40 overflow-auto rounded bg-muted p-2 font-mono text-xs">
      {events.data.map((event) => (
        <div key={`${event.occurred_at}-${event.action}-${event.reason}`}>
          {date(event.occurred_at)} · {event.action} {event.reason}
        </div>
      ))}
    </div>
  );
}

export function AuthSessionsPanel({ taskId, vault }: { taskId: string; vault: TaskVault }) {
  const [mode, setMode] = useState<Custody>("task_only");
  const [decision, setDecision] = useState<Decision | null>(null);
  const [history, setHistory] = useState("");
  const client = useQueryClient();
  const key = queryKeys.authVault(taskId);
  const entries = useInfiniteQuery({
    queryKey: [...key, "entries"],
    queryFn: ({ signal, pageParam }) => vaultEntries(taskId, signal, pageParam),
    initialPageParam: "",
    getNextPageParam: (last) => last.next || undefined,
    enabled: vault.can_manage,
    ...poll,
  });
  const observations = useQuery({
    queryKey: [...key, "observations"],
    queryFn: ({ signal }) => taskObservations(taskId, signal),
    enabled: vault.observations_enabled,
    ...poll,
  });
  const refresh = () => refreshQueries(client, { queryKey: key });
  const change = useMutation({
    mutationFn: (action: VaultAction) => updateVault(taskId, action),
    onSuccess: () => {
      toast.success(t("Saved"));
    },
    onError: (error) => {
      if (error instanceof ApiError && error.status === 403) toast.error(t("Access denied"));
      else if (error instanceof ApiError && error.status === 429) toast.error(t("please retry later"));
      else toast.error(t("Could not update the session vault. Check the latest status."));
    },
    onSettled: refresh,
    gcTime: 0,
  });
  const busy = change.isPending;
  return (
    <div className="grid min-w-0 gap-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2">
            {t("Authentication sessions")} <Badge variant="outline">{t("Simulation")}</Badge>
          </CardTitle>
          <CardDescription>
            {t("Only simulated identities are available. No real credentials or external requests are used.")}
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
                    {session.can_verify && session.usable && (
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
              {t(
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

      {vault.can_manage && (
        <Card>
          <CardHeader>
            <CardTitle>{t("Session vault")}</CardTitle>
            <CardDescription>
              {t("Link an identity separately for each task. Tasks can only read the simulated profile.")}{" "}
              {t("New identities stop working in all linked tasks when this login ends.")}
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-3">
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
              <Button disabled={busy || !entries.isSuccess} onClick={() => change.mutate({ kind: "enroll", mode })}>
                <PlusIcon />
                {t("Add simulated identity")}
              </Button>
            </div>
            {entries.isError && <VaultError retry={() => void entries.refetch()} />}
            {entries.isPending && <Skeleton className="h-16 w-full" />}
            {entries.isSuccess && entries.data.pages.every((page) => page.entries.length === 0) && (
              <span className="text-muted-foreground">{t("No data")}</span>
            )}
            {entries.isSuccess &&
              entries.data.pages
                .flatMap((page) => page.entries)
                .map((entry) => (
                  <div className="grid gap-2 border-t pt-3" key={entry.id}>
                    <SessionSummary entry={entry} />
                    <div className="flex flex-wrap items-center gap-1">
                      {entry.can_bind ? (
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
                      {["pending", "verified", "stale", "suspended"].includes(entry.state) && (
                        <div className="ml-auto flex flex-wrap gap-1">
                          <Button
                            variant="ghost"
                            size="sm"
                            disabled={busy}
                            onClick={() =>
                              setDecision({ kind: entry.state === "suspended" ? "resume" : "suspend", entry })
                            }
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
                    {history === entry.id && <EntryHistory taskId={taskId} entryId={entry.id} />}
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
        </Card>
      )}
      {vault.can_manage && decision && (
        <DecisionDialog action={decision} close={() => setDecision(null)} accept={change.mutate} />
      )}
    </div>
  );
}
