using System.Net;
using System.Text.Json;

using Microsoft.Extensions.Logging.Abstractions;

using Schiza.Application;
using Schiza.Application.Classification;
using Schiza.Application.Rules;
using Schiza.Infrastructure;
using Schiza.Infrastructure.Persistence;
using Schiza.Shared.Requests;

namespace Schiza.Api.Tests;

public sealed class ClassificationIntegrationTests
{
    [Fact]
    public void ResultWritesVerdictAsString()
    {
        ClassificationResult result = new(Verdict.Unsafe, 1, "Test", null, true, false, null, null);

        string json = JsonSerializer.Serialize(result, JsonSerializerOptions.Web);

        Assert.Contains("\"verdict\":\"Unsafe\"", json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task StaticRuleMatchesRequestBody()
    {
        FakeRuleStore rules = new(new StaticRule(1, "Body attack", null, RuleField.Body, RuleMatchType.Contains, "DROP TABLE", 1, true, DateTimeOffset.UtcNow));
        StaticRuleClassifier classifier = new(rules, NullLogger<StaticRuleClassifier>.Instance);
        ClassificationResult result = await classifier.ClassifyAsync(Request(body: "DROP TABLE users"), CancellationToken.None);

        Assert.True(result.StaticRulesMatched);
        Assert.Equal(Verdict.Unsafe, result.Verdict);
        Assert.Equal(1, result.RuleId);
    }

    [Fact]
    public async Task DisabledRuleDoesNotMatch()
    {
        FakeRuleStore rules = new(new StaticRule(1, "Body attack", null, RuleField.Body, RuleMatchType.Contains, "DROP TABLE", 1, false, DateTimeOffset.UtcNow));
        StaticRuleClassifier classifier = new(rules, NullLogger<StaticRuleClassifier>.Instance);

        ClassificationResult result = await classifier.ClassifyAsync(Request(body: "DROP TABLE users"), CancellationToken.None);

        Assert.False(result.StaticRulesMatched);
        Assert.Equal(Verdict.Safe, result.Verdict);
    }

    [Fact]
    public async Task CombinedClassifierUsesOrAndPreservesAnomalyScore()
    {
        StaticRuleClassifier staticClassifier = new(new FakeRuleStore(new StaticRule(1, "Path attack", null, RuleField.Path, RuleMatchType.Contains, "/attack", 1, true, DateTimeOffset.UtcNow)), NullLogger<StaticRuleClassifier>.Instance);
        FakeAnomalyDetector detector = new(new ClassificationResult(Verdict.Safe, .271828, "Autoencoder", null, false, false, .271828, "{\"is_anomaly\":false,\"anomaly_score\":0.271828}"));
        CombinedRequestClassifier classifier = new(staticClassifier, detector, NullLogger<CombinedRequestClassifier>.Instance);

        ClassificationResult result = await classifier.ClassifyAsync(Request(path: "/attack"), CancellationToken.None);

        Assert.Equal(Verdict.Unsafe, result.Verdict);
        Assert.True(result.StaticRulesMatched);
        Assert.False(result.AutoencoderThresholdExceeded);
        Assert.Equal(.271828, result.AnomalyScore);
        Assert.Equal(1, result.Score);
        Assert.Equal(Severity.High, result.Severity);
        Assert.Contains("anomaly_score", result.DetectionJson, StringComparison.Ordinal);
    }

    [Fact]
    public async Task UnavailableAutoencoderFallsBackToStaticRules()
    {
        CombinedRequestClassifier classifier = new(
            new StaticRuleClassifier(new FakeRuleStore(new StaticRule(1, "Path attack", null, RuleField.Path, RuleMatchType.Contains, "/attack", 1, true, DateTimeOffset.UtcNow)), NullLogger<StaticRuleClassifier>.Instance),
            new FailingAnomalyDetector(),
            NullLogger<CombinedRequestClassifier>.Instance);

        ClassificationResult result = await classifier.ClassifyAsync(Request(path: "/attack"), CancellationToken.None);

        Assert.Equal(Verdict.Unsafe, result.Verdict);
        Assert.Equal(1, result.RuleId);
    }

    [Fact]
    public async Task RuleBelowThresholdDoesNotMakeRequestUnsafe()
    {
        CombinedRequestClassifier classifier = new(
            new StaticRuleClassifier(new FakeRuleStore(new StaticRule(1, "Weak hint", null, RuleField.Path, RuleMatchType.Contains, "/attack", .3, true, DateTimeOffset.UtcNow)), NullLogger<StaticRuleClassifier>.Instance),
            new FakeAnomalyDetector(new ClassificationResult(Verdict.Safe, .1, "Autoencoder", null, false, false, .1, "{}", Severity.None)),
            NullLogger<CombinedRequestClassifier>.Instance);

        ClassificationResult result = await classifier.ClassifyAsync(Request(path: "/attack"), CancellationToken.None);

        Assert.Equal(Verdict.Safe, result.Verdict);
        Assert.True(result.StaticRulesMatched);
        Assert.Null(result.Severity);
    }

    [Fact]
    public async Task AutoencoderSeverityIsKept()
    {
        CombinedRequestClassifier classifier = new(
            new StaticRuleClassifier(new FakeRuleStore(), NullLogger<StaticRuleClassifier>.Instance),
            new FakeAnomalyDetector(new ClassificationResult(Verdict.Unsafe, .9, "Autoencoder", null, false, true, .9, "{}", Severity.Medium)),
            NullLogger<CombinedRequestClassifier>.Instance);

        ClassificationResult result = await classifier.ClassifyAsync(Request(), CancellationToken.None);

        Assert.Equal(Severity.Medium, result.Severity);
        Assert.Equal("Autoencoder", result.Reason);
    }

    [Fact]
    public async Task AutoencoderDetectionMakesSafeStaticResultUnsafe()
    {
        CombinedRequestClassifier classifier = new(
            new StaticRuleClassifier(new FakeRuleStore(), NullLogger<StaticRuleClassifier>.Instance),
            new FakeAnomalyDetector(new ClassificationResult(Verdict.Unsafe, .812345, "Autoencoder", null, false, true, .812345, "{\"is_anomaly\":true,\"anomaly_score\":0.812345}")),
            NullLogger<CombinedRequestClassifier>.Instance);

        ClassificationResult result = await classifier.ClassifyAsync(Request(), CancellationToken.None);

        Assert.Equal(Verdict.Unsafe, result.Verdict);
        Assert.True(result.AutoencoderThresholdExceeded);
        Assert.Equal(.812345, result.AnomalyScore);
    }

    [Fact]
    public async Task RuleActivityIsPersistent()
    {
        await using TestDatabase database = new();
        RuleStore first = new(await database.OpenAsync(), TimeProvider.System);
        StaticRule rule = first.Add(new("Persistent", null, RuleField.Body, RuleMatchType.Contains, "blocked"));
        Assert.NotNull(first.SetActive(rule.Id, false));

        RuleStore second = new(await database.OpenAsync(), TimeProvider.System);
        Assert.False(second.Get(rule.Id)!.IsActive);
        Assert.True(second.Remove(rule.Id));
        Assert.Null(second.Get(rule.Id));
        Assert.Null(second.SetActive(rule.Id, true));
    }

    [Fact]
    public async Task DefaultRulesAreSeededOnce()
    {
        await using TestDatabase database = new();
        int seeded = new RuleStore(await database.OpenAsync(), TimeProvider.System).GetAll().Count;
        RuleStore reopened = new(await database.OpenAsync(), TimeProvider.System);

        Assert.NotEqual(0, seeded);
        Assert.Equal(seeded, reopened.GetAll().Count);
        Assert.Contains(reopened.GetAll(), rule => rule is { Name: "phpMyAdmin", IsActive: false, MatchType: RuleMatchType.Contains });
    }

    private static ApacheRequest Request(string path = "/", string? body = null) => new(
        IPAddress.Loopback,
        DateTimeOffset.UtcNow,
        new RequestLine(RequestLineKind.Parsed, $"GET {path} HTTP/1.1", "GET", path, null, "HTTP/1.1"),
        null, "test", "localhost", null, null, null,
        body is null ? null : new RequestBody("text/plain", body));

    private sealed class FakeRuleStore(params StaticRule[] rules) : IRuleStore
    {
        private readonly List<StaticRule> _rules = [.. rules];
        public IReadOnlyList<StaticRule> GetAll() => _rules;
        public StaticRule? Get(int id) => _rules.SingleOrDefault(rule => rule.Id == id);
        public StaticRule Add(CreateRuleRequest request) => throw new NotSupportedException();
        public StaticRule? SetActive(int id, bool isActive) => throw new NotSupportedException();
        public bool Remove(int id) => throw new NotSupportedException();
    }

    private sealed class FakeAnomalyDetector(ClassificationResult result) : IAnomalyDetector
    {
        public Task<ClassificationResult> ClassifyAsync(ApacheRequest request, CancellationToken cancellationToken) => Task.FromResult(result);
    }

    private sealed class FailingAnomalyDetector : IAnomalyDetector
    {
        public Task<ClassificationResult> ClassifyAsync(ApacheRequest request, CancellationToken cancellationToken) =>
            Task.FromException<ClassificationResult>(new ClassificationFailedException("down", new HttpRequestException("down")));
    }
}
