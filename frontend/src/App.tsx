import { Navigate, NavLink, Outlet, Route, Routes } from "react-router";
import RequireAuth from "./components/RequireAuth";
import EventsPage from "./pages/EventsPage";
import BlockedIpsPage from "./pages/BlockedIpsPage";
import RulesPage from "./pages/RulesPage";
import LoginPage from "./pages/LoginPage";
import { useAuth } from "./stores/useAuth";

function Layout() {
  const userName = useAuth((s) => s.userName);
  const logout = useAuth((s) => s.logout);

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <strong>Monitor logów</strong>
          <span>Apache</span>
        </div>

        <nav className="side-nav" aria-label="Widoki">
          <NavLink to="/" end>Zdarzenia</NavLink>
          <NavLink to="/blocked">Zablokowane IP</NavLink>
          <NavLink to="/rules">Reguły</NavLink>
        </nav>

        <div className="sidebar-foot">
          <span>{userName}</span>
          <button onClick={logout}>Wyloguj</button>
        </div>
      </aside>

      <div className="content">
        <Outlet />
      </div>
    </div>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />

      <Route element={<RequireAuth />}>
        <Route element={<Layout />}>
          <Route index element={<EventsPage />} />
          <Route path="blocked" element={<BlockedIpsPage />} />
          <Route path="rules" element={<RulesPage />} />
        </Route>
      </Route>

      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}