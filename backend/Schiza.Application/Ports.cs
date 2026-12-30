using Schiza.Application.BlockedIps;
using Schiza.Application.Classification;
using Schiza.Application.Events;
using Schiza.Domain;
using Schiza.Shared.Requests;

namespace Schiza.Application;

public interface IAnomalyDetector : IClassifier
{
}

public interface IClassifier
{
    Task<ClassificationResult> ClassifyAsync(ApacheRequest request, CancellationToken cancellationToken);
}

public interface IFlaggedEventRepository
{
    Task<FlaggedEvent?> GetAsync(long id, CancellationToken cancellationToken);
    Task<(IReadOnlyList<FlaggedEvent> Items, int Total)> QueryAsync(EventQuery query, CancellationToken cancellationToken);
    Task<SecurityEvent?> GetEventAsync(long id, CancellationToken cancellationToken);
    Task<EventPage> QueryEventsAsync(EventQuery query, CancellationToken cancellationToken);
    Task<FlaggedEvent?> AddIfNewAsync(ApacheRequest request, string rawLogLine, ClassificationResult classification, EventSource source, CancellationToken cancellationToken);
    Task<int> DeleteOlderThanAsync(DateTimeOffset cutoffUtc, CancellationToken cancellationToken);
}

public interface IBlockedIpStore
{
    Task<IReadOnlyList<BlockedIp>> GetAllAsync(CancellationToken cancellationToken);
    Task<BlockedIp?> AddAsync(CreateBlockedIpRequest request, CancellationToken cancellationToken);
    Task<bool> RemoveAsync(int id, CancellationToken cancellationToken);
    Task<bool> IsBlockedAsync(string ipAddress, DateTimeOffset now, CancellationToken cancellationToken);
}

public interface IPasswordVerifier
{
    bool Verify(string password, string encodedHash);
}
