using System.Net;
using System.Text.Json;

using Schiza.Application;
using Schiza.Application.Rules;
using Schiza.Shared.Requests;

namespace Schiza.Api.Tests;

public sealed class StaticRuleTests
{
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);

    [Theory]
    [InlineData(RuleMatchType.Contains, "admin", true)]
    [InlineData(RuleMatchType.Contains, "nope", false)]
    [InlineData(RuleMatchType.Equals, "/WP-ADMIN/setup.php", true)]
    [InlineData(RuleMatchType.Equals, "/wp-admin", false)]
    [InlineData(RuleMatchType.StartsWith, "/wp-admin/", true)]
    [InlineData(RuleMatchType.StartsWith, "/setup.php", false)]
    [InlineData(RuleMatchType.EndsWith, ".PHP", true)]
    [InlineData(RuleMatchType.EndsWith, "/wp-admin", false)]
    [InlineData(RuleMatchType.Regex, @"^/wp-admin/.+\.php$", true)]
    public void MatchTypeIsAppliedToField(RuleMatchType matchType, string pattern, bool expected)
    {
        StaticRule rule = new(1, "Test", null, RuleField.Path, matchType, pattern, 1, true, DateTimeOffset.UtcNow);

        Assert.Equal(expected, StaticRuleMatcher.IsMatch(rule, Request("/wp-admin/setup.php")));
    }

    [Fact]
    public void CreateRequestReadsEnumsAsStrings()
    {
        CreateRuleRequest? request = JsonSerializer.Deserialize<CreateRuleRequest>(
            """{"name":"Admin","field":"Path","matchType":"StartsWith","pattern":"/admin"}""", Web);

        Assert.NotNull(request);
        Assert.Equal(RuleField.Path, request.Field);
        Assert.Equal(RuleMatchType.StartsWith, request.MatchType);
    }

    [Fact]
    public void RuleWritesEnumsAsStrings()
    {
        StaticRule rule = new(1, "Agent", null, RuleField.UserAgent, RuleMatchType.EndsWith, "bot", 1, true, DateTimeOffset.UtcNow);

        string json = JsonSerializer.Serialize(rule, Web);

        Assert.Contains("\"field\":\"UserAgent\"", json, StringComparison.Ordinal);
        Assert.Contains("\"matchType\":\"EndsWith\"", json, StringComparison.Ordinal);
    }

    private static ApacheRequest Request(string path) => new(
        IPAddress.Loopback,
        DateTimeOffset.UtcNow,
        new RequestLine(RequestLineKind.Parsed, $"GET {path} HTTP/1.1", "GET", path, null, "HTTP/1.1"),
        null, "test", "localhost", null, null, null, null);
}
