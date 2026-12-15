import axios from "axios";

export function getErrorMessage(e: unknown, fallback: string): string {
    if (axios.isAxiosError(e)){
        if (e.response) return `Błąd API: ${e.response.status} ${e.response.statusText}`;
        if (e.code === "ECONNABORATED") return "Przekroczono czas oczekiwania API";
        return "Brak połączenia z API";
    }
    return e instanceof Error ? e.message :fallback;
}