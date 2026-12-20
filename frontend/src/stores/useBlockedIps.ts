import { useCallback, useEffect, useState } from "react";
import axios from "axios";
import { addBlockedIp, fetchBlockedIPs, deleteBlockedIp } from "../api/api";
import { getErrorMessage } from "../utils/errors";
import type { BlockedIp, NewBlockedIp } from "../models/blockips";

export function useBlockedIps() {
  const [items, setItems] = useState<BlockedIp[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busyIp, setBusyIp] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    const controller = new AbortController();

    const load = async () => {
      setLoading(true);
      setError(null);

      try {
        setItems(await fetchBlockedIPs(controller.signal));
      } catch (e) {
        if (axios.isCancel(e)) return;
        setError(getErrorMessage(e, "Nie udało się pobrać listy zablokowanych adresów IP"));
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    };

    load();

    return () => {
      controller.abort();
    };
  }, [reloadKey]);

  const retry = useCallback(() => setReloadKey((k) => k + 1), []);

  const add = useCallback(async (entry: NewBlockedIp) => {
    setActionError(null);
    await addBlockedIp(entry);

    try {
      setItems(await fetchBlockedIPs());
    } catch (e) {
      setActionError(
        `Adres został zablokowany, ale nie udało się odświeżyć listy. ${getErrorMessage(e, "")}`.trim()
      );
      setReloadKey((k) => k + 1);
    }
  }, []);

  const remove = useCallback(async (ip: string) => {
    setActionError(null);
    setBusyIp(ip);
    try {
      await deleteBlockedIp(ip);
      setItems((prev) => prev.filter((b) => b.ip !== ip));
    } catch (e) {
      setActionError(getErrorMessage(e, "Nie udało się odblokować adresu"));
    } finally {
      setBusyIp(null);
    }
  }, []);

  return { items, loading, error, actionError, busyIp, retry, add, remove };
}
