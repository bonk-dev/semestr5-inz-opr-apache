using System.ComponentModel.DataAnnotations;

using Schiza.Domain;

namespace Schiza.Application.BlockedIps;

public sealed record CreateBlockedIpRequest(
    [Required] string Ip,
    [StringLength(1000)] string? Reason,
    DateTimeOffset? ExpiresAt);

public sealed record BlockedIpResponse(
    int Id,
    string Ip,
    string? Reason,
    DateTimeOffset CreatedAt,
    DateTimeOffset? ExpiresAt)
{
    public static BlockedIpResponse FromEntity(BlockedIp blockedIp) => new(
        blockedIp.Id,
        blockedIp.IpAddress,
        blockedIp.Reason,
        blockedIp.CreatedAt,
        blockedIp.ExpiresAt);
}
