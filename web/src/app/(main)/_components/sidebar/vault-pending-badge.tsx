"use client";

import * as React from "react";

import { SidebarMenuBadge } from "@/components/ui/sidebar";
import { AUTH_CHANGE_EVENT_NAME, auth } from "@/lib/auth";
import { VAULT_PENDING_INVALIDATE_EVENT, vaultPendingAcquisitions } from "@/lib/auth-vault";
import { setVisibleInterval } from "@/lib/polling";

// VaultPendingBadge polls the global owner pending list and shows its total.
// A denied/failed poll or a submit-time 401/403 immediately clears the badge
// and invalidates earlier in-flight responses so stale counts cannot return.
export function VaultPendingBadge() {
  const [count, setCount] = React.useState(0);
  const [identity, setIdentity] = React.useState(() => auth.getToken() ?? "");
  const epochRef = React.useRef(0);
  React.useEffect(() => {
    const sync = () => {
      epochRef.current++;
      setIdentity(auth.getToken() ?? "");
      setCount(0);
    };
    window.addEventListener(AUTH_CHANGE_EVENT_NAME, sync);
    const onStorage = (event: StorageEvent) => {
      if (!event.key || event.key === "artex_token") sync();
    };
    window.addEventListener("storage", onStorage);
    return () => {
      window.removeEventListener(AUTH_CHANGE_EVENT_NAME, sync);
      window.removeEventListener("storage", onStorage);
    };
  }, []);
  React.useEffect(() => {
    const identityAtStart = identity;
    let live = true;
    let controller: AbortController | undefined;
    async function poll() {
      controller?.abort();
      const currentController = new AbortController();
      controller = currentController;
      const pollEpoch = ++epochRef.current;
      try {
        const page = await vaultPendingAcquisitions(currentController.signal);
        if (
          live &&
          !currentController.signal.aborted &&
          pollEpoch === epochRef.current &&
          identityAtStart === identity
        ) {
          setCount(page.total);
        }
      } catch {
        if (
          live &&
          !currentController.signal.aborted &&
          pollEpoch === epochRef.current &&
          identityAtStart === identity
        ) {
          setCount(0);
        }
      }
    }
    const onInvalidate = (event: Event) => {
      const detail = (event as CustomEvent<{ denied?: boolean; unauthorized?: boolean }>).detail;
      controller?.abort();
      epochRef.current++;
      setCount(0);
      if (detail?.unauthorized) return;
      void poll();
    };
    window.addEventListener(VAULT_PENDING_INVALIDATE_EVENT, onInvalidate);
    void poll();
    const stopPolling = setVisibleInterval(poll, 10000);
    return () => {
      live = false;
      window.removeEventListener(VAULT_PENDING_INVALIDATE_EVENT, onInvalidate);
      controller?.abort();
      stopPolling();
    };
  }, [identity]);
  if (count === 0) return null;
  return (
    <SidebarMenuBadge className="flex h-4.5 min-w-[18px] items-center justify-center rounded-full bg-amber-500 px-1 font-semibold text-[10px] text-white leading-none shadow-sm ring-1 ring-amber-400/40">
      {count > 99 ? "99+" : count}
    </SidebarMenuBadge>
  );
}
