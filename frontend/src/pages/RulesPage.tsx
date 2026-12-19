import { useState } from "react";
import { RuleForm } from "../components/RuleForm";
import { MATCH_TYPES, RULE_FIELDS, labelOf } from "../models/rules";
import type { Rule } from "../models/rules";
import { useRules } from "../stores/useRules";
import { formatDate } from "../utils/format";

export default function RulesPage() {
    const { rules, loading, error, actionError, busyId, retry, create, toggle, remove } =
     useRules();
    const [showForm, setShowForm] = useState(false);

    const handleDelete = (rule: Rule) => {
        if (window.confirm(`Usunąć regułę "${rule.name}"?`)) remove(rule.id);
    };

    return (
        <main className="rules-view">
            <header className="page-head">
                <h1>Reguły statyczne</h1>
                <div className="page-head__actions">
                    {!loading && !error && <p>Łącznie: {rules.length}</p>}
                    {!showForm && (
                        <button className="primary" onClick={() => setShowForm(true)}>
                            Nowa reguła
                        </button>
                    )}
                </div>
            </header>

            {showForm && <RuleForm onCreate={create} onClose={() => setShowForm(false)}/>}
            {actionError && <p role="alert">{actionError}</p>}
            {loading && <p role="status">Ładoiwanie</p>}
            {error && (
                <p role="alert">
                    {error} <button onClick={retry}> Spróbuj ponownie</button>
                </p>
            )}
            {!loading && !error && rules.length === 0 && <p>Brak zdefiniowanych reguł</p>}

            {!loading && !error && rules.length > 0 && (
                <div className="table-wrapper">
                    <table className="rules-table">
                        <thead>
                            <tr>
                                <th>ID</th>
                                <th>Nazwa</th>
                                <th>Pole</th>
                                <th>Typ dopasowania</th>
                                <th>Wzór</th>
                                <th>Wynik</th>
                                <th>Aktywna</th>
                                <th>Utworzono</th>
                                <th aria-label="Akcje"/>
                            </tr>
                        </thead>
                        <tbody>
                            {rules.map((r) => (
                                <tr key={r.id} className={r.isActive ? "" : "inactive"}>
                                    <td className="cell-ip">{r.id}</td>
                                    <td className="cell-name">
                                        <strong>{r.name}</strong>
                                        {r.description && <span>{r.description}</span>}
                                    </td>
                                    <td>{labelOf(RULE_FIELDS, r.field)}</td>
                                    <td>{labelOf(MATCH_TYPES, r.matchType)}</td>
                                    <td>
                                        <code>{r.pattern}</code>
                                    </td>
                                    <td className="cell-score">{r.score}</td>
                                    <td>
                                        <button
                                          type="button"
                                          role="switch"
                                          aria-checked={r.isActive}
                                          aria-label={`${r.isActive ? "Wyłącz" : "Włącz"} regułę ${r.name}`}
                                          className="switch"
                                          disabled={busyId === r.id}
                                          onClick={() => toggle(r)}/>
                                        
                                    </td>
                                    <td>{formatDate(r.createdAt)}</td>
                                    <td>
                                        <button
                                          className="danger"
                                          disabled={busyId === r.id}
                                          onClick={() => handleDelete(r)}>
                                            Usuń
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