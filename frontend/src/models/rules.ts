export interface Rule {
    id: number;
    name: string;
    description: string | null;
    field: string;
    matchType: string;
    pattern: string;
    score: number;
    isActive: boolean;
    createdAt: string;
}

export type NewRule = Omit<Rule, "id" | "createdAt">;

export interface Option {
    value: string;
    label: string;
}

export const RULE_FIELDS: Option[] = [
  { value: "Path", label: "Ścieżka" },
  { value: "Query", label: "Query" },
  { value: "UserAgent", label: "User-Agent" },
  { value: "Referer", label: "Referer" },
  { value: "Host", label: "Host" },
  { value: "RequestLine", label: "Linia żądania" },
  { value: "Body", label: "Treść żądania" },
];

export const MATCH_TYPES: Option[] = [
    {value: "Contains", label: "Zawiera"},
    {value: "Equals", label: "Równa się"},
    {value: "StartsWith", label: "Zaczyna się od"},
    {value: "EndsWith", label: "Kończy się na"},
    {value: "Regex", label: "Wyrażenie regularne"},
];

export const labelOf = (options: Option[], value:string): string =>
    options.find((o) => o.value === value)?.label ?? value;
