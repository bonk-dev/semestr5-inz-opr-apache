using System.Net;
using System.Security.Cryptography;
using System.Text;

using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;

using Schiza.Application.Classification;
using Schiza.Application.Events;
using Schiza.Domain;
using Schiza.Infrastructure;
using Schiza.Shared.Requests;

namespace Schiza.Api.Tests;

public sealed class SqliteFlaggedEventRepositoryTests
{
    [Fact]
    public async Task WritesAndReadsFlaggedEvent()
    {
        string directory = Path.Combine(Path.GetTempPath(), "schiza-tests", Guid.NewGuid().ToString("N"));
        string databasePath = Path.Combine(directory, "events.db");
        try
        {
            IConfiguration configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:DatabasePath"] = databasePath
            }).Build();
            SqliteFlaggedEventRepository repository = new(configuration, TimeProvider.System, NullLogger<SqliteFlaggedEventRepository>.Instance);
            await repository.InitializeAsync(CancellationToken.None);
            ApacheRequest request = new(IPAddress.Loopback, DateTimeOffset.UtcNow,
                new RequestLine(RequestLineKind.Parsed, "GET /attack HTTP/1.1", "GET", "/attack", null, "HTTP/1.1"),
                null, "test-agent", "localhost", null, null, null);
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
            SqliteFlaggedEventRepository reopened = new(configuration, TimeProvider.System, NullLogger<SqliteFlaggedEventRepository>.Instance);
            await reopened.InitializeAsync(CancellationToken.None);
            Assert.NotNull(await reopened.GetAsync(saved.Id, CancellationToken.None));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task StoresClassificationAndReadsItBackAsSecurityEvent()
    {
        string directory = Path.Combine(Path.GetTempPath(), "schiza-tests", Guid.NewGuid().ToString("N"));
        string databasePath = Path.Combine(directory, "events.db");
        try
        {
            IConfiguration configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:DatabasePath"] = databasePath
            }).Build();
            SqliteFlaggedEventRepository repository = new(configuration, TimeProvider.System, NullLogger<SqliteFlaggedEventRepository>.Instance);
            await repository.InitializeAsync(CancellationToken.None);
            ApacheRequest request = new(IPAddress.Parse("198.51.100.7"), DateTimeOffset.UtcNow,
                new RequestLine(RequestLineKind.Parsed, "GET /.env HTTP/1.1", "GET", "/.env", null, "HTTP/1.1"),
                null, "test-agent", "localhost", null, null, null);
            ClassificationResult classification = new(Verdict.Unsafe, .95, "Environment file", 3, true, false, .2, "{\"is_anomaly\":false,\"anomaly_score\":0.2}", Severity.High);

            FlaggedEvent? saved = await repository.AddIfNewAsync(request, "raw .env line", classification, EventSource.LogAnalysis, CancellationToken.None);
            (IReadOnlyList<FlaggedEvent> byRule, _) = await repository.QueryAsync(new EventQuery(RuleId: 3), CancellationToken.None);
            (IReadOnlyList<FlaggedEvent> bySeverity, _) = await repository.QueryAsync(new EventQuery(Severity: Severity.High), CancellationToken.None);
            EventPage page = await repository.QueryEventsAsync(new EventQuery(), CancellationToken.None);

            Assert.Equal(saved!.Id, Assert.Single(byRule).Id);
            Assert.Single(bySeverity);
            SecurityEvent securityEvent = Assert.Single(page.Items);
            Assert.Equal(EventSource.LogAnalysis, securityEvent.Source);
            Assert.Equal(request.ClientIp, securityEvent.Request.ClientIp);
            Assert.Equal("/.env", securityEvent.Request.RequestLine.Path);
            Assert.Equal(.95, securityEvent.Classification.Score);
            Assert.Equal("Environment file", securityEvent.Classification.Reason);
            Assert.Equal(3, securityEvent.Classification.RuleId);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task LogAnalysisKeepsDeduplicationKeyOfExistingEvents()
    {
        string directory = Path.Combine(Path.GetTempPath(), "schiza-tests", Guid.NewGuid().ToString("N"));
        string databasePath = Path.Combine(directory, "events.db");
        try
        {
            IConfiguration configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:DatabasePath"] = databasePath
            }).Build();
            SqliteFlaggedEventRepository repository = new(configuration, TimeProvider.System, NullLogger<SqliteFlaggedEventRepository>.Instance);
            await repository.InitializeAsync(CancellationToken.None);
            ApacheRequest request = new(IPAddress.Loopback, DateTimeOffset.UtcNow,
                new RequestLine(RequestLineKind.Parsed, "GET /old HTTP/1.1", "GET", "/old", null, "HTTP/1.1"),
                null, "test-agent", "localhost", null, null, null);
            const string rawLine = "already stored apache line";
            await using (SqliteConnection connection = new(new SqliteConnectionStringBuilder { DataSource = databasePath }.ToString()))
            {
                await connection.OpenAsync(CancellationToken.None);
                await using SqliteCommand command = connection.CreateCommand();
                command.CommandText = """
                    INSERT INTO FlaggedEvents (EventTimeUtc, DetectedAtUtc, RawLogLine, RequestJson, DetectionJson, Severity, Method, Url, ClientIp, EventKey)
                    VALUES ('2026-01-01T00:00:00.0000000Z', '2026-01-01T00:00:00.0000000Z', $raw, '{}', '{"is_anomaly":true,"severity":"high"}', 'high', 'GET', '/old', '127.0.0.1', $key)
                    """;
                command.Parameters.AddWithValue("$raw", rawLine);
                command.Parameters.AddWithValue("$key", Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(rawLine))));
                await command.ExecuteNonQueryAsync(CancellationToken.None);
            }

            await repository.AddIfNewAsync(request, rawLine, new ClassificationResult(Verdict.Unsafe, 1, "Rule", 1, true, Severity: Severity.High), EventSource.LogAnalysis, CancellationToken.None);
            (_, int total) = await repository.QueryAsync(new EventQuery(), CancellationToken.None);

            Assert.Equal(1, total);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task DeletesOnlyEventsOlderThanCutoff()
    {
        string directory = Path.Combine(Path.GetTempPath(), "schiza-tests", Guid.NewGuid().ToString("N"));
        string databasePath = Path.Combine(directory, "events.db");
        try
        {
            IConfiguration configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:DatabasePath"] = databasePath
            }).Build();
            SqliteFlaggedEventRepository repository = new(configuration, TimeProvider.System, NullLogger<SqliteFlaggedEventRepository>.Instance);
            await repository.InitializeAsync(CancellationToken.None);
            DateTimeOffset now = DateTimeOffset.UtcNow;
            ApacheRequest template = new(IPAddress.Loopback, now,
                new RequestLine(RequestLineKind.Parsed, "GET /retention HTTP/1.1", "GET", "/retention", null, "HTTP/1.1"),
                null, "test-agent", "localhost", null, null, null);
            PythonDetectionResult detection = new() { IsAnomaly = true, Severity = "high" };

            await repository.AddIfNewAsync(template with { Timestamp = now.AddDays(-31) }, "old apache line", detection, CancellationToken.None);
            FlaggedEvent? recent = await repository.AddIfNewAsync(template with { Timestamp = now.AddDays(-29) }, "recent apache line", detection, CancellationToken.None);

            int deleted = await repository.DeleteOlderThanAsync(now.AddDays(-30), CancellationToken.None);

            Assert.Equal(1, deleted);
            Assert.Null(await repository.GetAsync(recent!.Id - 1, CancellationToken.None));
            Assert.NotNull(await repository.GetAsync(recent.Id, CancellationToken.None));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }
}
