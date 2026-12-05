import { create } from "zustand";
import { apiClient, setUnauthorizedHandler } from "../api/apiClient";

type Status = "unknown" | "authenticated" | "anonymous";

interface Credentials {
  userName: string;
  password: string;
}

interface AuthState {
  status: Status;
  userName: string | null;
  login: (credentials: Credentials) => Promise<void>;
  logout: () => Promise<void>;
  loadMe: () => Promise<void>;
}

export const useAuth = create<AuthState>((set) => ({
  status: "unknown",
  userName: null,

  async login({ userName, password }) {
    const { data } = await apiClient.post<{ username: string }>("/api/auth/login", {
      username: userName,
      password,
    });
    set({ status: "authenticated", userName: data.username });
  },

  async logout() {
    try {
      await apiClient.post("/api/auth/logout");
    } finally {
      set({ status: "anonymous", userName: null });
    }
  },

  async loadMe() {
    try {
      const { data } = await apiClient.get<{ username: string }>("/api/auth/me");
      set({ status: "authenticated", userName: data.username });
    } catch {
      set({ status: "anonymous", userName: null });
    }
  },
}));

setUnauthorizedHandler(() => useAuth.setState({ status: "anonymous", userName: null }));