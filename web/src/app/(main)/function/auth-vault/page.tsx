"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { useQuery, useQueryClient } from "@tanstack/react-query";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { t } from "@/i18n";
import { VAULT_STATUS_POLL_MS, type VaultStatus, vaultStatus } from "@/lib/auth-vault";
import { formatShortDateTime } from "@/lib/format";
import { setVisibleInterval } from "@/lib/polling";
import { POLL, refreshQueries } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";

import { OwnerVaultPanel, VaultError } from "../tasks/detail/_tabs/auth-sessions-panel";

function degradedReasonLabel(reason: string): string {
  switch (reason) {
    case "startup_failed":
      return t("Startup failed");
    case "background_stopped":
      return t("Background worker stopped");
    case "recorder_unavailable":
      return t("Recorder unavailable");
    case "listener_unavailable":
      return t("Listener unavailable");
    case "cleanup_failed":
      return t("Cleanup failed");
    default:
      return reason;
  }
}

function cleanupStatusLabel(data: VaultStatus, reasons: string[]): string {
  if (data.cleanup_ready === true) return t("Ready");
  if (data.background !== undefined && data.background !== "running") return t("Stopped");
  if (reasons.includes("cleanup_failed") || data.last_cleanup_error) return t("Cleanup failed");
  return t("Pending");
}

export default function SessionVaultPage() {
  const client = useQueryClient();
  const inFlightStatusRef = useRef<Promise<unknown> | null>(null);
  const status = useQuery({
    queryKey: queryKeys.authVaultStatus(),
    queryFn: ({ signal }) => vaultStatus(signal),
    ...POLL,
    gcTime: 0,
  });
  const [lastKnown, setLastKnown] = useState<{ data: VaultStatus; at: string } | null>(() =>
    status.isSuccess && !status.isError && status.data
      ? { data: status.data, at: new Date(status.dataUpdatedAt || Date.now()).toISOString() }
      : null,
  );
  useEffect(() => {
    if (status.isSuccess && !status.isError && status.data) {
      setLastKnown({ data: status.data, at: new Date(status.dataUpdatedAt || Date.now()).toISOString() });
    }
  }, [status.isSuccess, status.isError, status.data, status.dataUpdatedAt]);

  const refreshStatus = useCallback(
    ({ force = false }: { force?: boolean } = {}) => {
      const statusKey = queryKeys.authVaultStatus();
      if (!force && inFlightStatusRef.current) {
        return inFlightStatusRef.current;
      }
      const run = (async () => {
        if (force) {
          await client.cancelQueries({ queryKey: statusKey, exact: true }, { revert: false });
        }
        await client.refetchQueries({ queryKey: statusKey, exact: true });
      })();
      inFlightStatusRef.current = run;
      void run.finally(() => {
        if (inFlightStatusRef.current === run) inFlightStatusRef.current = null;
      });
      return run;
    },
    [client],
  );

  const refreshAll = useCallback(() => {
    void refreshStatus({ force: false });
    void refreshQueries(client, { queryKey: ["authVault"] });
  }, [client, refreshStatus]);

  useEffect(() => {
    const stopPolling = setVisibleInterval(() => refreshStatus({ force: false }), VAULT_STATUS_POLL_MS);
    const onOnline = () => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      void refreshStatus({ force: true });
    };
    if (typeof window !== "undefined") window.addEventListener("online", onOnline);
    return () => {
      stopPolling();
      if (typeof window !== "undefined") window.removeEventListener("online", onOnline);
    };
  }, [refreshStatus]);

  const activeError = status.isError ? status.error : null;
  if (status.isPending && !lastKnown) return <Skeleton className="h-24 w-full" />;
  if (activeError && !lastKnown) {
    return <VaultError error={activeError} retry={() => void refreshStatus({ force: true })} />;
  }

  const currentData = !activeError && status.isSuccess ? status.data : null;
  const layoutData = currentData ?? lastKnown?.data;
  if (!layoutData) return <Skeleton className="h-24 w-full" />;
  if (!layoutData.enabled) return <p className="text-muted-foreground text-sm">{t("Session vault is disabled.")}</p>;

  const live = layoutData.live === true;
  const strict = layoutData.strict === true;
  const canManageOrigins = live && currentData?.can_manage_origins === true;
  const canManageDenylist = live && currentData?.can_manage_denylist === true;
  const reasons = currentData?.degraded_reasons ?? [];
  const starting = currentData !== null && (currentData.starting === true || currentData.state === "starting");
  const degraded =
    currentData !== null &&
    (currentData.degraded === true || (!starting && currentData.enabled && currentData.ready === false));
  const metrics = currentData?.metrics;

  return (
    <div className="flex min-w-0 flex-col gap-4 px-4 lg:px-6">
      <header className="grid gap-1">
        <h1 className="flex flex-wrap items-center gap-2 font-semibold text-xl">
          {t("Session vault")}
          <Badge variant="outline">{live ? t("Live") : t("Simulation")}</Badge>
          {strict && <Badge variant="secondary">{t("Strict")}</Badge>}
        </h1>
        <p className="text-muted-foreground text-sm">
          {live
            ? t("Real credentials extracted from authorized proxy traffic. Secret values are never displayed.")
            : t("Only simulated identities are available. No real credentials or external requests are used.")}
        </p>
      </header>
      {activeError !== null && (
        <div
          role="alert"
          className="flex flex-wrap items-center gap-3 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-destructive text-sm"
        >
          <span className="font-medium">{t("Session vault status is unknown.")}</span>
          {lastKnown?.at && (
            <span className="text-muted-foreground text-xs">
              {t("Last successful update: {time}", { time: formatShortDateTime(lastKnown.at, { empty: "–" }) })}
            </span>
          )}
          <Button size="sm" variant="outline" onClick={() => void refreshStatus({ force: true })}>
            {t("Retry")}
          </Button>
        </div>
      )}
      {starting && (
        <div role="status" className="rounded-md border border-sky-500/40 bg-sky-500/10 px-3 py-2 text-sm">
          {t("The session vault is starting.")}
        </div>
      )}
      {degraded && (
        <div role="status" className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm">
          <span className="font-medium">{t("The session vault is not ready.")}</span>
          {reasons.length > 0 && (
            <span className="text-muted-foreground">
              {" "}
              {reasons.map((reason) => degradedReasonLabel(reason)).join(" · ")}
            </span>
          )}
        </div>
      )}
      {currentData && (currentData.background !== undefined || metrics !== undefined) && (
        <Card>
          <CardHeader>
            <CardTitle>{t("Session vault status")}</CardTitle>
          </CardHeader>
          <CardContent className="grid gap-1 text-xs">
            {currentData.background !== undefined && (
              <div>
                {t("Background worker")}: {currentData.background === "running" ? t("Running") : t("Stopped")}
              </div>
            )}
            {currentData.listening !== undefined && (
              <div>
                {t("Listener")}: {currentData.listening ? t("Listening") : t("Stopped")}
                {currentData.listener_state ? ` (${currentData.listener_state})` : ""}
              </div>
            )}
            {currentData.recorder !== undefined && (
              <div>
                {t("Recorder")}: {currentData.recorder === "available" ? t("Ready") : t("Unavailable")}
              </div>
            )}
            {currentData.cleanup_ready !== undefined && (
              <div>
                {t("Cleanup")}: {cleanupStatusLabel(currentData, reasons)}
              </div>
            )}
            {currentData.last_cleanup_success ? (
              <div>
                {t("Last cleanup")}: {currentData.last_cleanup_success}
              </div>
            ) : null}
            {currentData.last_cleanup_error ? (
              <div>
                {t("Cleanup error")}: {currentData.last_cleanup_error}
              </div>
            ) : null}
            {metrics !== undefined && (
              <div>
                {t("Dropped events")}: {metrics.dropped ?? 0} · {t("Queue full")}: {metrics.queue_full ?? 0} ·{" "}
                {t("Permission unknown")}: {metrics.permission_unknown ?? 0} · {t("Write errors")}:{" "}
                {metrics.write_errors ?? 0} · {t("Cleanup failures")}: {metrics.cleanup_failures ?? 0}
              </div>
            )}
          </CardContent>
        </Card>
      )}
      <Tabs defaultValue="current">
        <TabsList aria-label={t("Session vault")}>
          <TabsTrigger value="current">{t("Current")}</TabsTrigger>
          <TabsTrigger value="ended">{t("Ended")}</TabsTrigger>
        </TabsList>
        <TabsContent value="current">
          <OwnerVaultPanel
            ended={false}
            live={live}
            strict={strict}
            canManageOrigins={canManageOrigins}
            canManageDenylist={canManageDenylist}
            capturePolicy={currentData?.capture_policy}
            proxyAddr={layoutData.proxy_addr}
            onRefresh={refreshAll}
            refreshLabel={t("Refresh status and sessions")}
          />
        </TabsContent>
        <TabsContent value="ended">
          <OwnerVaultPanel
            ended
            live={live}
            strict={strict}
            canManageOrigins={false}
            canManageDenylist={false}
            onRefresh={refreshAll}
            refreshLabel={t("Refresh status and sessions")}
          />
        </TabsContent>
      </Tabs>
    </div>
  );
}
