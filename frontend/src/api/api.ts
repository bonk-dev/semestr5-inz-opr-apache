import type { EventsResponse } from "../models/types";
import {PAGE_SIZE} from "../constants";
import { apiClient } from "./apiClient";
import type { BlockedIp, NewBlockedIp } from "../models/blockips";
import type { LoginRequest, User } from "../models/auth";
import type { Rule, NewRule } from "../models/rules";

export async function fetchEvents(
    page: number,
    signal?: AbortSignal,
): Promise<EventsResponse> {
    const { data } = await apiClient.get<EventsResponse>(
        "/events",
        {
            params: {
                Skip: page * PAGE_SIZE,
                Take: PAGE_SIZE,
            },
            signal,
        }
    );

    return data;
}

type RawBlockedIp = string | { ip: string; reason?: string };

export async function fetchBlockedIPs(signal?: AbortSignal): Promise<BlockedIp[]> {
    const { data } = await apiClient.get<RawBlockedIp[] | { items: RawBlockedIp[] }>(
        "/blocked-ips",
        { signal },
    );

    const raw =Array.isArray(data) ? data : data.items ?? [];

    return raw.map( (r) =>
    typeof r === "string"
      ? { ip: r, reason: null }
      : { ip: r.ip,reason: r.reason ?? null }
    );
}

export async function login(request: LoginRequest): Promise<User> {
    const { data } = await apiClient.post<User>("/auth/login", request, { skipAuthRedirect: true});
    return data;
}

export async function logout():Promise <void> {
    await apiClient.post("/auth/logout");
}

export async function fetchMe(signal?: AbortSignal): Promise<User> {
    const { data } = await apiClient.get<User>("/auth/me", { signal, skipAuthRedirect: true});
    return data;
}

export async function fetchRules(signal?: AbortSignal): Promise<Rule[]> {
    const { data } = await apiClient.get<Rule[] | { items: Rule[]}>("/rules", { signal});
    return Array.isArray(data) ? data : data.items ?? [];
}

export async function createRule(rule: NewRule): Promise<void> {
    await apiClient.post("/rules", rule);
}

export async function deleteRule(id: number): Promise<void>{
    await apiClient.delete(`/rules/${id}`);
}

export async function setRuleActive(id: number, isActive: boolean): Promise<void> {
    await apiClient.post(`/rules/${id}/${isActive ? "activate" : "deactivate"}`);
}

export async function addBlockedIp(entry: NewBlockedIp): Promise<void> {
    await apiClient.post("/blocked-ips", entry);
}

export async function deleteBlockedIp(ip: string): Promise<void> {
    await apiClient.delete(`/blocked-ips/${ip}`);
}
