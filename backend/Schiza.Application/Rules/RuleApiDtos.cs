using System.ComponentModel.DataAnnotations;

namespace Schiza.Application.Rules;

public sealed record CreateRuleRequest(
    [Required, StringLength(100)] string Name,
    [StringLength(1000)] string? Description,
    [Required] RuleField? Field,
    RuleMatchType MatchType,
    [Required, StringLength(1000)] string Pattern,
    [Range(0.0, 1.0)] double Score = 1.0,
    bool IsActive = true);
