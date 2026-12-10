namespace Schiza.Application.Rules;

public sealed record StaticRule(
    int Id,
    string Name,
    string? Description,
    RuleField Field,
    RuleMatchType MatchType,
    string Pattern,
    double Score,
    bool IsActive,
    DateTimeOffset CreatedAt);
