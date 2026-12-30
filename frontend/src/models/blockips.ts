export interface BlockedIp {
    id: number;
    ip: string;
    reason: string | null;
}
export type NewBlockedIp = Omit<BlockedIp, "id">;
