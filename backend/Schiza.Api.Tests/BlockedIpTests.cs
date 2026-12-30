using System.Net;

using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;

using Schiza.Application;
using Schiza.Application.BlockedIps;
using Schiza.Application.Classification;
using Schiza.Application.Rules;
using Schiza.Domain;
using Schiza.Infrastructure;
using Schiza.Infrastructure.Persistence;
using Schiza.Shared.Requests;

namespace Schiza.Api.Tests;

public sealed class BlockedIpTests
{
    [Fact]
    public async Task ExpiredBlockedIpIsIgnored()
    {
        await using TestDatabase database = new();
        IDbContextFactory<SchizaDbContext> factory = await database.OpenAsync();
        BlockedIpStore store = new(factory, TimeProvider.System);

        BlockedIp? blockedIp = await store.AddAsync(new("127.0.0.1", "Expired", DateTimeOffset.UtcNow.AddMinutes(-1)), CancellationToken.None);

        Assert.NotNull(blockedIp);
        Assert.False(await store.IsBlockedAsync(blockedIp.IpAddress, DateTimeOffset.UtcNow, CancellationToken.None));
        Assert.Single(await store.GetAllAsync(CancellationToken.None));
    }

    [Fact]
    public async Task ActiveBlockedIpCannotBeAddedTwice()
    {
        await using TestDatabase database = new();
        IDbContextFactory<SchizaDbContext> factory = await database.OpenAsync();
        BlockedIpStore store = new(factory, TimeProvider.System);

        BlockedIp? first = await store.AddAsync(new("127.0.0.1", "First", null), CancellationToken.None);
        BlockedIp? second = await store.AddAsync(new("127.0.0.1", "Second", null), CancellationToken.None);

        Assert.NotNull(first);
        Assert.Null(second);
        Assert.True(await store.RemoveAsync(first.Id, CancellationToken.None));
        Assert.False(await store.IsBlockedAsync("127.0.0.1", DateTimeOffset.UtcNow, CancellationToken.None));
    }

    [Fact]
    public async Task ExpiredBlockedIpCanBeBlockedAgain()
    {
        await using TestDatabase database = new();
        IDbContextFactory<SchizaDbContext> factory = await database.OpenAsync();
        BlockedIpStore store = new(factory, TimeProvider.System);

        await store.AddAsync(new("127.0.0.1", "Expired", DateTimeOffset.UtcNow.AddMinutes(-1)), CancellationToken.None);
        BlockedIp? renewed = await store.AddAsync(new("127.0.0.1", "Renewed", null), CancellationToken.None);

        Assert.NotNull(renewed);
        Assert.Equal("Renewed", Assert.Single(await store.GetAllAsync(CancellationToken.None)).Reason);
        Assert.True(await store.IsBlockedAsync("127.0.0.1", DateTimeOffset.UtcNow, CancellationToken.None));
    }

    [Fact]
    public async Task ActiveBlockedIpHasPriorityOverRulesAndDetector()
    {
        CountingAnomalyDetector detector = new();
        CombinedRequestClassifier classifier = new(
            new StaticRuleClassifier(
                new FakeRuleStore(new StaticRule(1, "Rule", null, RuleField.Path, RuleMatchType.Contains, "/attack", 1, true, DateTimeOffset.UtcNow)),
                NullLogger<StaticRuleClassifier>.Instance),
            detector,
            NullLogger<CombinedRequestClassifier>.Instance,
            new FakeBlockedIpStore(true),
            TimeProvider.System);

        ClassificationResult result = await classifier.ClassifyAsync(Request("/attack"), CancellationToken.None);

        Assert.Equal(Verdict.Unsafe, result.Verdict);
        Assert.Equal("Blocked IP", result.Reason);
        Assert.Equal(Severity.High, result.Severity);
        Assert.Equal(0, detector.CallCount);
        Assert.Null(result.RuleId);
    }

    private static ApacheRequest Request(string path) => new(
        IPAddress.Loopback,
        DateTimeOffset.UtcNow,
        new RequestLine(RequestLineKind.Parsed, $"GET {path} HTTP/1.1", "GET", path, null, "HTTP/1.1"),
        null, "test", "localhost", null, null, null);

    private sealed class FakeBlockedIpStore(bool blocked) : IBlockedIpStore
    {
        public Task<IReadOnlyList<BlockedIp>> GetAllAsync(CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<BlockedIp?> AddAsync(CreateBlockedIpRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<bool> RemoveAsync(int id, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<bool> IsBlockedAsync(string ipAddress, DateTimeOffset now, CancellationToken cancellationToken) => Task.FromResult(blocked);
    }

    private sealed class CountingAnomalyDetector : IAnomalyDetector
    {
        public int CallCount { get; private set; }

        public Task<ClassificationResult> ClassifyAsync(ApacheRequest request, CancellationToken cancellationToken)
        {
            CallCount++;
            return Task.FromResult(ClassificationResult.Safe);
        }
    }

    private sealed class FakeRuleStore(params StaticRule[] rules) : IRuleStore
    {
        public IReadOnlyList<StaticRule> GetAll() => rules;
        public StaticRule? Get(int id) => rules.SingleOrDefault(rule => rule.Id == id);
        public StaticRule Add(CreateRuleRequest request) => throw new NotSupportedException();
        public StaticRule? SetActive(int id, bool isActive) => throw new NotSupportedException();
        public bool Remove(int id) => throw new NotSupportedException();
    }
}
