import { useState,useEffect } from "react";
import axios from "axios";
import type { FormEvent } from "react";
import { Navigate, useLocation, useNavigate } from "react-router";
import { useAuth } from "../stores/useAuth";

export default function LoginPage() {
    const status = useAuth((s) => s.status);
    const login = useAuth((s) => s.login);
    const loadMe = useAuth((s) => s.loadMe);

    const navigate = useNavigate();
    const location = useLocation();
    const from = (location.state as { from?: string } | null)?.from ?? "/";

    const [userName, setUsername] = useState("");
    const [password, setPassword] = useState("");
    const [error, setError] = useState<string | null>(null);
    const [submitting, setSubmitting] = useState(false);

    useEffect(() => {
        if (status === "unknown") loadMe();
    }, [status, loadMe]);

    if (status === "authenticated") return <Navigate to={from} replace />;

    async function handleSubmit(e: FormEvent) {
        e.preventDefault();
        if (submitting) return;

        setError(null);
        setSubmitting(true);
        try {
            await login({ userName: userName.trim(), password });
            navigate(from, { replace: true });
        } catch (err) {
            if (axios.isAxiosError(err) && err.response?.status === 401) {
                setError("Nieprawidłowy login lub hasło.");
            } else if (axios.isAxiosError(err) && !err.response) {
                setError("Brak połączenia z serwerem.");
            } else {
                setError("Nie udało się zalogować. Spróbuj ponownie.");
            }
        } finally {
            setSubmitting(false);
        }
    }

    return (
        <main className="login">
            <form className="login__form" onSubmit={handleSubmit} noValidate>
                <h1 className="login__title">Zaloguj się</h1>

                <label className="login__field">
                    <span>Login</span>
                    <input
                        type="text"
                        value={userName}
                        onChange={(e) => setUsername(e.target.value)}
                        autoComplete="username"
                        autoFocus
                        required
                    />
                </label>

                <label className="login__field">
                    <span>Hasło</span>
                    <input
                        type="password"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        autoComplete="current-password"
                        required
                    />
                </label>

                <p className="login__error" aria-live="polite">
                    {error}
                </p>

                <button
                    className="login__submit"
                    type="submit"
                    disabled={submitting || !userName || !password}
                >
                    {submitting ? "Logowanie…" : "Zaloguj"}
                </button>
            </form>
        </main>
    );
}