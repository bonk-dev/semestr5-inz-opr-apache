namespace Schiza.Domain;

public sealed class BlockedIp
{
    public int Id { get; set; }
    public required string IpAddress { get; set; }
    public string? Reason { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? ExpiresAt { get; set; }
}
