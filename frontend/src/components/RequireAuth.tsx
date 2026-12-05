import { useEffect } from "react";
import { Navigate, Outlet, useLocation } from "react-router";
import { useAuth } from "../stores/useAuth";

export default function RequireAuth() {
    const status = useAuth((s) => s.status);
    const loadMe = useAuth((s) => s.loadMe);
    const location = useLocation();

    useEffect(() => {
        if (status === "unknown") loadMe();
    },[status, loadMe]);

    if (status === "unknown") return <p role="status">Sprawdzanie sesji...</p>;

    if (status === "anonymous") {
        return <Navigate to="/login" replace state={{ from: location.pathname }} />;
    }

    return <Outlet />;
}