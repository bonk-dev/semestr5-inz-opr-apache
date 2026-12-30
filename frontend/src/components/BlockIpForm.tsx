import { useState } from "react";
import axios from "axios";
import type { FormEvent } from "react";
import type { NewBlockedIp } from "../models/blockips";
import { getErrorMessage } from "../utils/errors";
import { isValidIp } from "../utils/ip";

interface BlockIpFormProps {
    onAdd: (entry: NewBlockedIp) => Promise<void>;
    onClose: () => void;
}

export function BlockIpForm({onAdd, onClose} : BlockIpFormProps) {
    const [ip, setIp] = useState("");
    const [reason, setReason] = useState("");
    const [error, setError] = useState<string | null>(null);
    const [submitting, setSubmitting] = useState(false);

    async function handleSubmit(e: FormEvent){
        e.preventDefault();
        if (submitting) return;

        const value = ip.trim();
        if (!isValidIp(value)) {
            setError("Podaj poprawny adres IPv4");
            return;
        }

        setError(null);
        setSubmitting(true);
        try {
            await onAdd({ ip: value, reason: reason.trim() || null });
            onClose();
        } catch (e) {
            if (axios.isAxiosError(e) && e.response?.status === 409) {
                setError("Ten adres jest już zablokowany");
            } else {
                setError(getErrorMessage(e, "Nie udało się zablokować adresu"));
            }
        } finally {
            setSubmitting(false);
        }
    }

    return (
        <form className="rule-form" onSubmit={handleSubmit} noValidate>
            <h2>Zablokuj adres IP</h2>

            <div className="form-grid">
                <label className="form-field">
                    <span>Adres Ip</span>
                    <input
                      className="mono"
                      value={ip}
                      onChange={(e) => setIp(e.target.value)}
                      placeholder="203.0.113.77"
                      required
                      autoFocus
                    />
                </label>

                <label className="form-field">
                    <span>Powód (opcjonalnie)</span>
                    <input value={reason} onChange={(e) => setReason(e.target.value)}/>
                </label>
            </div>

            {error && <p role="alert">{error}</p>}

            <div className="form-actions">
                <button type="button" onClick={onClose} disabled={submitting}>
                    Anuluj
                </button>
                <button type="submit" className="primary" disabled={submitting || !ip.trim()}>
                    {submitting ? "Zapisywanie..." : "Zablokuj"}
                </button>
            </div>
        </form>
    );
}