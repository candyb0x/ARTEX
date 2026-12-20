"use client";

import * as React from "react";

import { useQuery } from "@tanstack/react-query";
import { PlusIcon, TrashIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { taskVault, vaultProtected } from "@/lib/auth-vault";
import { setVisibleInterval } from "@/lib/polling";
import { POLL } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";

import { credentialsTabReducer, initialCredentialsTabState } from "../_state/credentials-tab.reducer";
import { AuthSessionsPanel, VaultError } from "./auth-sessions-panel";

export function CredentialsTab({ taskId }: { taskId: string }) {
  const vault = useQuery({
    queryKey: queryKeys.authVault(taskId),
    queryFn: ({ signal }) => taskVault(taskId, signal),
    refetchInterval: (q) => (q.state.data === null ? false : 15000),
    gcTime: 0,
    ...POLL,
  });
  // An ACL denial for the simulator must not hide unrelated test accounts.
  // Never fall back on a failed or ambiguous protection check.
  const protection = useQuery({
    queryKey: queryKeys.authVaultProtection(),
    queryFn: ({ signal }) => vaultProtected(signal),
    enabled: vault.isError,
    gcTime: 0,
  });
  if (vault.isError)
    return protection.isSuccess && protection.data === false && !protection.isFetching ? (
      <TestAccounts key={taskId} taskId={taskId} />
    ) : (
      <VaultError retry={() => void Promise.all([vault.refetch(), protection.refetch()])} />
    );
  if (vault.isPending) return <Skeleton className="h-24 w-full" />;
  if (!vault.data) return <TestAccounts key={taskId} taskId={taskId} />;
  return (
    <div className="grid gap-4">
      {vault.data.protected === false && <TestAccounts key={taskId} taskId={taskId} />}
      <AuthSessionsPanel key={`sessions-${taskId}`} taskId={taskId} vault={vault.data} />
    </div>
  );
}

// Credentials tab (#3): the task's test accounts — user-declared (program alias
// accounts) and agent-recorded (accounts the workers registered themselves).
// Passwords are masked server-side and never sent to the browser.
function TestAccounts({ taskId }: { taskId: string }) {
  const [state, dispatch] = React.useReducer(credentialsTabReducer, initialCredentialsTabState);
  const { items, error, form } = state;
  const adding = state.requests.add.pending;
  const { domain, username, password, note } = form;

  const load = React.useCallback(() => {
    api
      .taskCredentials(taskId)
      .then((r) => dispatch({ type: "listLoaded", items: r }))
      .catch((e) => dispatch({ type: "failed", error: (e as Error).message }));
  }, [taskId]);

  React.useEffect(() => {
    load();
    // Agent runs can record credentials mid-task; a light poll keeps the tab current.
    return setVisibleInterval(load, 15000);
  }, [load]);

  async function add() {
    if (!domain.trim() || !username.trim()) return;
    dispatch({ type: "request/started", key: "add" });
    try {
      await api.addTaskCredential(taskId, {
        domain: domain.trim(),
        username: username.trim(),
        password, // empty = "agent generates and records it"
        note: note.trim(),
      });
      dispatch({ type: "credentialAdded" });
      load();
    } catch (e) {
      dispatch({ type: "failed", error: (e as Error).message });
    } finally {
      dispatch({ type: "request/finished", key: "add" });
    }
  }

  async function remove(id: number) {
    try {
      await api.deleteTaskCredential(taskId, id);
      load();
    } catch (e) {
      dispatch({ type: "failed", error: (e as Error).message });
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("Test accounts")}</CardTitle>
        <CardDescription>
          {t(
            "Test accounts for this task. Entries with an empty password mean the agent registers that account and records it. Agent-recorded accounts appear here automatically.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {error ? <p className="text-destructive text-sm">{error}</p> : null}
        {items === null && <Skeleton className="h-24 w-full" />}
        {items?.length === 0 && (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>{t("No test accounts")}</EmptyTitle>
              <EmptyDescription>
                {t(
                  "Add one below, or declare them when creating the task — the agent reuses them for authenticated testing.",
                )}
              </EmptyDescription>
            </EmptyHeader>
          </Empty>
        )}
        {items && items.length > 0 && (
          <div className="flex flex-col divide-y">
            {items.map((c) => (
              <div key={c.id} className="flex flex-wrap items-center gap-2 py-2.5">
                <code className="font-medium text-sm">{c.domain}</code>
                <span className="text-muted-foreground text-sm">{c.username}</span>
                <Badge variant={c.source === "agent" ? "secondary" : "outline"}>
                  {c.source === "agent" ? t("agent-recorded") : t("declared")}
                </Badge>
                <div className="ml-auto flex items-center gap-1">
                  <code className="max-w-40 truncate rounded bg-muted px-2 py-0.5 text-sm">
                    {c.password === "" ? t("— agent generates —") : t("stored, hidden")}
                  </code>
                  <Button
                    size="icon"
                    variant="ghost"
                    className="size-7"
                    aria-label={t("Delete credential")}
                    onClick={() => remove(c.id)}
                  >
                    <TrashIcon />
                  </Button>
                </div>
                {c.note ? <p className="w-full text-muted-foreground text-xs">{c.note}</p> : null}
              </div>
            ))}
          </div>
        )}
        <div className="grid gap-2 sm:grid-cols-[1fr_1fr_1fr_auto]">
          <Input
            placeholder={t("domain (e.g. target.example.com)")}
            value={domain}
            onChange={(e) => dispatch({ type: "formFieldChanged", patch: { domain: e.target.value } })}
          />
          <Input
            placeholder={t("email or username")}
            value={username}
            onChange={(e) => dispatch({ type: "formFieldChanged", patch: { username: e.target.value } })}
          />
          <Input
            placeholder={t("password (empty = agent generates)")}
            type="text"
            value={password}
            onChange={(e) => dispatch({ type: "formFieldChanged", patch: { password: e.target.value } })}
          />
          <Button variant="outline" disabled={adding || !domain.trim() || !username.trim()} onClick={add}>
            <PlusIcon /> {t("Add")}
          </Button>
          <Input
            className="sm:col-span-4"
            placeholder={t("note (optional, e.g. program alias account)")}
            value={note}
            onChange={(e) => dispatch({ type: "formFieldChanged", patch: { note: e.target.value } })}
          />
        </div>
      </CardContent>
    </Card>
  );
}
