using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

using Schiza.Application;
using Schiza.Application.Classification;
using Schiza.Application.Events;
using Schiza.Domain;
using Schiza.Shared.Requests;

namespace Schiza.Infrastructure.Persistence;

public sealed class FlaggedEventRepository(IDbContextFactory<SchizaDbContext> contextFactory, TimeProvider time, ILogger<FlaggedEventRepository> logger) : IFlaggedEventRepository
{
    private const int SqliteConstraintViolation = 19;

    public Task<FlaggedEvent?> AddIfNewAsync(ApacheRequest request, string rawLogLine, PythonDetectionResult detection, CancellationToken cancellationToken)
    {
        bool isAnomaly = detection.IsAnomaly;
        double score = detection.AnomalyScore ?? 1.0;
        ClassificationResult classification = new(isAnomaly ? Verdict.Unsafe : Verdict.Safe, score, "Autoencoder", null, false, isAnomaly, detection.AnomalyScore, JsonSerializer.Serialize(detection, JsonSerializerOptions.Web), detection.Severity);
        return AddIfNewAsync(request, rawLogLine, classification, EventSource.LogAnalysis, cancellationToken);
    }

    public async Task<FlaggedEvent?> AddIfNewAsync(ApacheRequest request, string rawLogLine, ClassificationResult classification, EventSource source, CancellationToken cancellationToken)
    {
        string key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{source}|{rawLogLine}")));
        await using SchizaDbContext context = await contextFactory.CreateDbContextAsync(cancellationToken);
        if (await FindByKeyAsync(context, key, cancellationToken) is { } existing) return existing;

        string detectionJson = JsonSerializer.Serialize(new StoredDetection(
            classification.Verdict == Verdict.Unsafe,
            classification.Score,
            classification.AnomalyScore,
            classification.Severity,
            classification.Reason,
            classification.RuleId,
            classification.StaticRulesMatched,
            classification.AutoencoderThresholdExceeded,
            classification.DetectionJson is { } autoencoderJson ? JsonSerializer.Deserialize<JsonElement>(autoencoderJson) : null), JsonSerializerOptions.Web);
        FlaggedEvent flaggedEvent = new(
            0,
            request.Timestamp.ToUniversalTime(),
            time.GetUtcNow(),
            rawLogLine,
            JsonSerializer.Serialize(request, JsonSerializerOptions.Web),
            detectionJson,
            classification.Severity ?? "unknown",
            request.RequestLine.Method ?? "UNKNOWN",
            request.RequestLine.Path ?? request.RequestLine.Raw,
            request.ClientIp.ToString(),
            source.ToString());
        context.FlaggedEvents.Add(flaggedEvent);
        context.Entry(flaggedEvent).Property(FlaggedEventConfiguration.EventKey).CurrentValue = key;
        context.Entry(flaggedEvent).Property(FlaggedEventConfiguration.RuleId).CurrentValue = classification.RuleId;
        try
        {
            await context.SaveChangesAsync(cancellationToken);
            return flaggedEvent;
        }
        catch (DbUpdateException exception) when (exception.InnerException is SqliteException { SqliteErrorCode: SqliteConstraintViolation })
        {
            // Another writer stored the same event between the lookup and the insert.
            context.ChangeTracker.Clear();
            return await FindByKeyAsync(context, key, cancellationToken);
        }
    }

    public async Task<FlaggedEvent?> GetAsync(long id, CancellationToken cancellationToken)
    {
        await using SchizaDbContext context = await contextFactory.CreateDbContextAsync(cancellationToken);
        return await context.FlaggedEvents.AsNoTracking().SingleOrDefaultAsync(e => e.Id == id, cancellationToken);
    }

    public async Task<SecurityEvent?> GetEventAsync(long id, CancellationToken cancellationToken) =>
        await GetAsync(id, cancellationToken) is { } flaggedEvent ? ToSecurityEvent(flaggedEvent) : null;

    public async Task<EventPage> QueryEventsAsync(EventQuery query, CancellationToken cancellationToken)
    {
        (IReadOnlyList<FlaggedEvent> items, int total) = await QueryAsync(query, cancellationToken);
        return new([.. items.Select(ToSecurityEvent)], total);
    }

    public async Task<int> DeleteOlderThanAsync(DateTimeOffset cutoffUtc, CancellationToken cancellationToken)
    {
        await using SchizaDbContext context = await contextFactory.CreateDbContextAsync(cancellationToken);
        int deleted = await context.FlaggedEvents.Where(e => e.EventTimeUtc < cutoffUtc).ExecuteDeleteAsync(cancellationToken);
        if (logger.IsEnabled(LogLevel.Information))
        {
            logger.LogInformation("Retencja zdarzeń: usunięto {DeletedCount} rekordów starszych niż {CutoffUtc}", deleted, cutoffUtc);
        }
        return deleted;
    }

    public async Task<(IReadOnlyList<FlaggedEvent> Items, int Total)> QueryAsync(EventQuery query, CancellationToken cancellationToken)
    {
        await using SchizaDbContext context = await contextFactory.CreateDbContextAsync(cancellationToken);
        IQueryable<FlaggedEvent> events = context.FlaggedEvents.AsNoTracking();
        if (query.From is { } from) events = events.Where(e => e.EventTimeUtc >= from);
        if (query.To is { } to) events = events.Where(e => e.EventTimeUtc < to);
        if (query.ClientIp is { } clientIp)
        {
            string ip = clientIp.ToString();
            events = events.Where(e => e.ClientIp == ip);
        }
        if (query.Source is { } source)
        {
            string sourceName = source.ToString();
            events = events.Where(e => e.Source == sourceName);
        }
        if (!string.IsNullOrWhiteSpace(query.Severity)) events = events.Where(e => e.Severity == query.Severity);
        if (query.RuleId is { } ruleId) events = events.Where(e => EF.Property<int?>(e, FlaggedEventConfiguration.RuleId) == ruleId);
        int total = await events.CountAsync(cancellationToken);
        List<FlaggedEvent> items = await events
            .OrderByDescending(e => e.EventTimeUtc).ThenByDescending(e => e.Id)
            .Skip(query.Skip).Take(query.Take)
            .ToListAsync(cancellationToken);
        return (items, total);
    }

    private static Task<FlaggedEvent?> FindByKeyAsync(SchizaDbContext context, string key, CancellationToken cancellationToken) =>
        context.FlaggedEvents.AsNoTracking().SingleOrDefaultAsync(e => EF.Property<string>(e, FlaggedEventConfiguration.EventKey) == key, cancellationToken);

    private static SecurityEvent ToSecurityEvent(FlaggedEvent flaggedEvent)
    {
        ApacheRequest request = JsonSerializer.Deserialize<ApacheRequest>(flaggedEvent.RequestJson, JsonSerializerOptions.Web)
            ?? throw new JsonException($"Zdarzenie {flaggedEvent.Id} nie ma zapisanego żądania.");
        StoredDetection detection = JsonSerializer.Deserialize<StoredDetection>(flaggedEvent.DetectionJson, JsonSerializerOptions.Web)
            ?? throw new JsonException($"Zdarzenie {flaggedEvent.Id} nie ma zapisanej detekcji.");
        bool legacy = detection.AutoencoderThresholdExceeded is null;
        ClassificationResult classification = new(
            Verdict.Unsafe,
            detection.Score ?? detection.AnomalyScore ?? 1.0,
            detection.Reason ?? "Autoencoder",
            detection.RuleId,
            detection.StaticRulesMatched ?? false,
            detection.AutoencoderThresholdExceeded ?? true,
            detection.AnomalyScore,
            legacy ? flaggedEvent.DetectionJson : detection.Autoencoder?.GetRawText(),
            detection.Severity);
        return new(flaggedEvent.Id, flaggedEvent.DetectedAtUtc, Enum.Parse<EventSource>(flaggedEvent.Source), request, classification);
    }

    private sealed record StoredDetection(
        [property: JsonPropertyName("is_anomaly")] bool IsAnomaly,
        [property: JsonPropertyName("score")] double? Score,
        [property: JsonPropertyName("anomaly_score")] double? AnomalyScore,
        [property: JsonPropertyName("severity")] string? Severity,
        [property: JsonPropertyName("reason")] string? Reason,
        [property: JsonPropertyName("rule_id")] int? RuleId,
        [property: JsonPropertyName("static_rules_matched")] bool? StaticRulesMatched,
        [property: JsonPropertyName("autoencoder_threshold_exceeded")] bool? AutoencoderThresholdExceeded,
        [property: JsonPropertyName("autoencoder")] JsonElement? Autoencoder);
}
