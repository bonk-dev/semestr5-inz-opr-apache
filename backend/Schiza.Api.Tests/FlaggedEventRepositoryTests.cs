using System.Net;

using Microsoft.Extensions.Logging.Abstractions;

using Schiza.Application.Classification;
using Schiza.Application.Events;
using Schiza.Domain;
using Schiza.Infrastructure;
using Schiza.Infrastructure.Persistence;
using Schiza.Shared.Requests;

namespace Schiza.Api.Tests;

public sealed class FlaggedEventRepositoryTests
{
    [Fact]
    public async Task WritesAndReadsFlaggedEvent()
    {
        await using TestDatabase database = new();
        FlaggedEventRepository repository = Repository(await database.OpenAsync());
        ApacheRequest request = Request("/attack");
        PythonDetectionResult detection = new()
        {
            IsAnomaly = true,
            Severity = "high",
            AdditionalData = new() { ["xai"] = System.Text.Json.JsonDocument.Parse("{\"reason\":\"test\"}").RootElement.Clone() },
        };

        FlaggedEvent? saved = await repository.AddIfNewAsync(request, "raw apache line", detection, CancellationToken.None);
        FlaggedEvent? loaded = await repository.GetAsync(saved!.Id, CancellationToken.None);

        Assert.NotNull(loaded);
        Assert.Equal("raw apache line", loaded.RawLogLine);
        Assert.Contains("xai", loaded.DetectionJson, StringComparison.Ordinal);
        Assert.Equal("LogAnalysis", loaded.Source);
        FlaggedEventRepository reopened = Repository(await database.OpenAsync());
        Assert.NotNull(await reopened.GetAsync(saved.Id, CancellationToken.None));
    }

    [Fact]
    public async Task StoresClassificationAndReadsItBackAsSecurityEvent()
    {
        await using TestDatabase database = new();
        FlaggedEventRepository repository = Repository(await database.OpenAsync());
        ApacheRequest request = Request("/.env") with { ClientIp = IPAddress.Parse("198.51.100.7") };
        ClassificationResult classification = new(Verdict.Unsafe, .95, "Environment file", 3, true, false, .2, "{\"is_anomaly\":false,\"anomaly_score\":0.2}", Severity.High);

        FlaggedEvent? saved = await repository.AddIfNewAsync(request, "raw .env line", classification, EventSource.LogAnalysis, CancellationToken.None);
        (IReadOnlyList<FlaggedEvent> byRule, _) = await repository.QueryAsync(new EventQuery(RuleId: 3), CancellationToken.None);
        (IReadOnlyList<FlaggedEvent> byOtherRule, _) = await repository.QueryAsync(new EventQuery(RuleId: 4), CancellationToken.None);
        (IReadOnlyList<FlaggedEvent> bySeverity, _) = await repository.QueryAsync(new EventQuery(Severity: Severity.High), CancellationToken.None);
        (IReadOnlyList<FlaggedEvent> byIp, _) = await repository.QueryAsync(new EventQuery(ClientIp: request.ClientIp), CancellationToken.None);
        EventPage page = await repository.QueryEventsAsync(new EventQuery(), CancellationToken.None);

        Assert.Equal(saved!.Id, Assert.Single(byRule).Id);
        Assert.Empty(byOtherRule);
        Assert.Single(bySeverity);
        Assert.Single(byIp);
        SecurityEvent securityEvent = Assert.Single(page.Items);
        Assert.Equal(EventSource.LogAnalysis, securityEvent.Source);
        Assert.Equal(request.ClientIp, securityEvent.Request.ClientIp);
        Assert.Equal("/.env", securityEvent.Request.RequestLine.Path);
        Assert.Equal(.95, securityEvent.Classification.Score);
        Assert.Equal("Environment file", securityEvent.Classification.Reason);
        Assert.Equal(3, securityEvent.Classification.RuleId);
    }

    [Fact]
    public async Task SameLineFromSameSourceIsStoredOnce()
    {
        await using TestDatabase database = new();
        FlaggedEventRepository repository = Repository(await database.OpenAsync());
        ClassificationResult classification = new(Verdict.Unsafe, 1, "Rule", 1, true, Severity: Severity.High);

        FlaggedEvent? first = await repository.AddIfNewAsync(Request("/dup"), "duplicated line", classification, EventSource.LogAnalysis, CancellationToken.None);
        FlaggedEvent? second = await repository.AddIfNewAsync(Request("/dup"), "duplicated line", classification, EventSource.LogAnalysis, CancellationToken.None);
        await repository.AddIfNewAsync(Request("/dup"), "duplicated line", classification, EventSource.BlockingModule, CancellationToken.None);
        (_, int total) = await repository.QueryAsync(new EventQuery(), CancellationToken.None);

        Assert.Equal(first!.Id, second!.Id);
        Assert.Equal(2, total);
    }

    [Fact]
    public async Task FiltersByTimeAndOrdersNewestFirst()
    {
        await using TestDatabase database = new();
        FlaggedEventRepository repository = Repository(await database.OpenAsync());
        DateTimeOffset now = DateTimeOffset.UtcNow;
        PythonDetectionResult detection = new() { IsAnomaly = true, Severity = "high" };
        foreach (int days in new[] { 3, 1, 2 })
        {
            await repository.AddIfNewAsync(Request("/time") with { Timestamp = now.AddDays(-days) }, $"line {days}", detection, CancellationToken.None);
        }

        (IReadOnlyList<FlaggedEvent> items, int total) = await repository.QueryAsync(new EventQuery(From: now.AddDays(-2.5), To: now), CancellationToken.None);

        Assert.Equal(2, total);
        Assert.Equal(["line 1", "line 2"], items.Select(e => e.RawLogLine));
    }

    [Fact]
    public async Task DeletesOnlyEventsOlderThanCutoff()
    {
        await using TestDatabase database = new();
        FlaggedEventRepository repository = Repository(await database.OpenAsync());
        DateTimeOffset now = DateTimeOffset.UtcNow;
        PythonDetectionResult detection = new() { IsAnomaly = true, Severity = "high" };

        await repository.AddIfNewAsync(Request("/retention") with { Timestamp = now.AddDays(-31) }, "old apache line", detection, CancellationToken.None);
        FlaggedEvent? recent = await repository.AddIfNewAsync(Request("/retention") with { Timestamp = now.AddDays(-29) }, "recent apache line", detection, CancellationToken.None);

        int deleted = await repository.DeleteOlderThanAsync(now.AddDays(-30), CancellationToken.None);

        Assert.Equal(1, deleted);
        Assert.Null(await repository.GetAsync(recent!.Id - 1, CancellationToken.None));
        Assert.NotNull(await repository.GetAsync(recent.Id, CancellationToken.None));
    }

    private static FlaggedEventRepository Repository(Microsoft.EntityFrameworkCore.IDbContextFactory<SchizaDbContext> factory) =>
        new(factory, TimeProvider.System, NullLogger<FlaggedEventRepository>.Instance);

    private static ApacheRequest Request(string path) => new(IPAddress.Loopback, DateTimeOffset.UtcNow,
        new RequestLine(RequestLineKind.Parsed, $"GET {path} HTTP/1.1", "GET", path, null, "HTTP/1.1"),
        null, "test-agent", "localhost", null, null, null);
}
