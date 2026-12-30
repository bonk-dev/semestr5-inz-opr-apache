import { useState } from "react";
import axios from "axios";
import type { FormEvent } from "react";
import { MATCH_TYPES, RULE_FIELDS } from "../models/rules";
import type { NewRule } from "../models/rules";
import { getErrorMessage } from "../utils/errors";

interface RuleFormProps {
    onCreate: (rule: NewRule) => Promise<void>;
    onClose: () => void;
}

const initial = {
    name: "",
    description: "",
    field: RULE_FIELDS[0].value,
    matchType: MATCH_TYPES[0].value,
    pattern: "",
    score: "1",
    isActive: true,
};

export function RuleForm({ onCreate, onClose }: RuleFormProps){
    const [values, setValues] = useState(initial);
    const [error, setError] = useState<string | null>(null);
    const [submitting, setSubmitting] = useState(false);

    const set = <K extends keyof typeof initial>(key: K, value: (typeof initial)[K]) =>
        setValues((v) => ({ ...v, [key]: value }));

    async function handleSubmit(e: FormEvent) {
        e.preventDefault();
        if (submitting) return;

        const score = Number(values.score);
        if (values.score.trim() === "" || Number.isNaN(score) || score < 0 || score > 1) {
            setError("Wynik musi być liczbą od 0 do 1");
            return;
        }

        setError(null);
        setSubmitting(true)
        try {
            await onCreate ({
                name: values.name.trim(),
                description: values.description.trim() || null,
                field: values.field,
                matchType: values.matchType,
                pattern: values.pattern,
                score,
                isActive: values.isActive,
      });
      onClose();
    } catch (err) {
        if (values.matchType === "Regex" && axios.isAxiosError(err) && err.response?.data?.errors?.Pattern) {
            setError("Wzór nie jest poprawnym wyrażeniem regularnym");
        } else {
            setError(getErrorMessage(err,"Nie udało się utworzyć reguły"));
        }
    } finally {
        setSubmitting(false);
    }
  }
  return (
    <form className="rule-form" onSubmit={handleSubmit}>
        <h2>Nowa reguła</h2>

        <div className="form-grid">
            <label className="form-field">
                <span>Nazwa</span>
                <input
                  value={values.name}
                  onChange={(e) => set("name", e.target.value)}
                  required
                  autoFocus
                />
            </label>

            <label className="form-field">
                <span>Wynik (0-1)</span>
                <input
                  type="number"
                  min={0}
                  max={1}
                  step={0.05}
                  value={values.score}
                  onChange={(e) => set("score", e.target.value)}
                  required
                />
            </label>

            <label className="form-field">
                <span>Pole</span>
                <select value={values.field} onChange={(e) => set("field", e.target.value)}>
                    {RULE_FIELDS.map((o) => (
                        <option key={o.value} value={o.value}>
                            {o.label}
                        </option>
                    ))}
                </select>
            </label>

            <label className="form-field">
                <span>Typ dopasowania</span>
                <select value={values.matchType} onChange={(e) => set("matchType", e.target.value)}>
                    {MATCH_TYPES.map((o) => (
                        <option key={o.value} value={o.value}>
                            {o.label}
                        </option>
                    ))}
                </select>
            </label>

            <label className="form-field form-field--wide">
          <span>Wzór</span>
          <input
            className="mono"
            value={values.pattern}
            onChange={(e) => set("pattern", e.target.value)}
            required
          />
        </label>

        <label className="form-field form-field--wide">
          <span>Opis</span>
          <textarea
            rows={2}
            value={values.description}
            onChange={(e) => set("description", e.target.value)}
          />
        </label>
      </div>

      <label className="form-check">
        <input
          type="checkbox"
          checked={values.isActive}
          onChange={(e) => set("isActive", e.target.checked)}
        />
        Reguła aktywna od razu po utworzeniu
      </label>

      {error && <p role="alert">{error}</p>}

      <div className="form-actions">
        <button type="button" onClick={onClose} disabled={submitting}>
          Anuluj
        </button>
        <button
          type="submit"
          className="primary"
          disabled={submitting || !values.name.trim() || !values.pattern}
        >
          {submitting ? "Zapisywanie…" : "Utwórz regułę"}
        </button>
        </div>
    </form>
  )

}