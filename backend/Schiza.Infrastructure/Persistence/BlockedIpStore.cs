using System.Net;

using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

using Schiza.Application;
using Schiza.Application.BlockedIps;
using Schiza.Domain;

namespace Schiza.Infrastructure.Persistence;

public sealed class BlockedIpStore(IDbContextFactory<SchizaDbContext> contextFactory, TimeProvider time) : IBlockedIpStore
{
    private const int SqliteConstraintViolation = 19;

    public async Task<IReadOnlyList<BlockedIp>> GetAllAsync(CancellationToken cancellationToken)
    {
        await using SchizaDbContext context = await contextFactory.CreateDbContextAsync(cancellationToken);
        return await context.BlockedIps
            .AsNoTracking()
            .OrderByDescending(blockedIp => blockedIp.CreatedAt)
            .ThenByDescending(blockedIp => blockedIp.Id)
            .ToListAsync(cancellationToken);
    }

    public async Task<BlockedIp?> AddAsync(CreateBlockedIpRequest request, CancellationToken cancellationToken)
    {
        DateTimeOffset now = time.GetUtcNow();
        BlockedIp blockedIp = new()
        {
            IpAddress = Normalize(request.Ip),
            Reason = request.Reason,
            CreatedAt = now,
            ExpiresAt = request.ExpiresAt?.ToUniversalTime(),
        };

        await using SchizaDbContext context = await contextFactory.CreateDbContextAsync(cancellationToken);

        await context.BlockedIps
            .Where(existing => existing.IpAddress == blockedIp.IpAddress && existing.ExpiresAt <= now)
            .ExecuteDeleteAsync(cancellationToken);

        context.BlockedIps.Add(blockedIp);
        try
        {
            await context.SaveChangesAsync(cancellationToken);
            return blockedIp;
        }
        catch (DbUpdateException exception) when (exception.InnerException is SqliteException { SqliteErrorCode: SqliteConstraintViolation })
        {
            return null;
        }
    }

    public async Task<bool> RemoveAsync(int id, CancellationToken cancellationToken)
    {
        await using SchizaDbContext context = await contextFactory.CreateDbContextAsync(cancellationToken);
        return await context.BlockedIps.Where(blockedIp => blockedIp.Id == id).ExecuteDeleteAsync(cancellationToken) != 0;
    }

    public async Task<bool> IsBlockedAsync(string ipAddress, DateTimeOffset now, CancellationToken cancellationToken)
    {
        string normalizedIp = Normalize(ipAddress);
        await using SchizaDbContext context = await contextFactory.CreateDbContextAsync(cancellationToken);
        return await context.BlockedIps.AsNoTracking().AnyAsync(
            blockedIp => blockedIp.IpAddress == normalizedIp && (blockedIp.ExpiresAt == null || blockedIp.ExpiresAt > now),
            cancellationToken);
    }

    private static string Normalize(string ipAddress) => IPAddress.Parse(ipAddress).ToString();
}
