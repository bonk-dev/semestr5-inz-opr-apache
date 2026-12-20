import { useState } from "react";
import { BlockIpForm } from "../components/BlockIpForm";
import { useBlockedIps } from "../stores/useBlockedIps";

export default function BlockedIpsPage() {
  const { items, loading, error, actionError, busyIp, retry, add, remove } = useBlockedIps();
  const [showForm, setShowForm] = useState(false);

  const handleRemove = (ip: string) => {
    if (window.confirm(`Odblokować adres ${ip}?`)) remove(ip);
  };

  return (
    <main className="blocked-ips-view">
      <header className="page-head">
        <h1>Zablokowane adresy IP</h1>
        <div className="page-head__actions">
          {!loading && !error && <p>Łącznie: {items.length}</p>}
          {!showForm && (
            <button className="primary" onClick={() => setShowForm(true)}>
              Zablokuj adres
            </button>
          )}
        </div>
      </header>

      {showForm && <BlockIpForm onAdd={add} onClose={() => setShowForm(false)} />}

      {actionError && <p role="alert">{actionError}</p>}
      {loading && <p role="status">Ładowanie…</p>}
      {error && (
        <p role="alert">
          {error} <button onClick={retry}>Spróbuj ponownie</button>
        </p>
      )}
      {!loading && !error && items.length === 0 && <p>Brak zablokowanych adresów IP.</p>}

      {!loading && !error && items.length > 0 && (
        <div className="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>Adres IP</th>
                <th>Powód</th>
                <th aria-label="Akcje" />
              </tr>
            </thead>
            <tbody>
              {items.map((b) => (
                <tr key={b.ip}>
                  <td className="cell-ip">{b.ip}</td>
                  <td>{b.reason ?? "—"}</td>
                  <td>
                    <button
                      className="danger"
                      disabled={busyIp === b.ip}
                      onClick={() => handleRemove(b.ip)}
                    >
                      Odblokuj
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </main>
  );
}
