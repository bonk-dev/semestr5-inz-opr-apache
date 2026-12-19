import { useCallback, useEffect, useState } from "react";
import axios from "axios";
import { createRule, deleteRule, fetchRules, setRuleActive } from "../api/api";
import { getErrorMessage } from "../utils/errors";
import type { NewRule, Rule } from "../models/rules";

export function useRules() {
    const [rules, setRules] = useState<Rule[]>([]);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [actionError, setActionError] = useState<string | null>(null);
    const [busyId, setBusyId] = useState<number | null>(null);
    const [reloadKey, setReloadKey] = useState(0);

    useEffect(() => {
        const controller = new AbortController();

        const load = async () => {
            setLoading(true);
            setError(null);

            try{
                setRules(await fetchRules(controller.signal));
            }catch (e) {
                if (axios.isCancel(e)) return;
                setError(getErrorMessage(e,"Nie udało się pobrać reguł"));
            } finally {
                if (!controller.signal.aborted) setLoading(false);
            }
        };

        load();

        return () => {
            controller.abort();
        };
    },[reloadKey]);

    const retry = useCallback(() => setReloadKey((k) => k+1),[]);

   const create = useCallback(async (rule: NewRule) => {
        setActionError(null);
        await createRule(rule);
        try{
            setRules(await fetchRules());
        } catch (e){
            setActionError(`Reguła została dodana, ale nie udało się odświeżyć listy: ${getErrorMessage(e, "nieznany błąd")}`);
            setReloadKey((k) => k+1);
        }
    },[]);


    const toggle = useCallback(async (rule: Rule) => {
        setActionError(null);
        setBusyId(rule.id);
        try{
            await setRuleActive(rule.id, !rule.isActive);
            setRules((prev) =>
              prev.map((r) => (r.id === rule.id ? { ...r, isActive: !r.isActive }: r))
            );
        }catch (e) {
            setActionError(getErrorMessage(e, "Nie udało się zmienić statusu reguły"));
        } finally {
            setBusyId(null);
        }
    }, []);

    const remove = useCallback(async (id: number) => {
        setActionError(null);
        setBusyId(id);
        try {
            await deleteRule(id);
            setRules((prev) => prev.filter((r) => r.id !== id));
        } catch(e) {
            setActionError(getErrorMessage(e, "Nie udało się usunąć reguły"));
        } finally {
            setBusyId(null);
        }
    }, []);

    return { rules, loading, error, actionError, busyId, retry, create, toggle, remove};
}
