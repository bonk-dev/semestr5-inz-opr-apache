namespace Schiza.Application.Classification;

public sealed record ClassificationResult(
    Verdict Verdict,
    double Score,
    string? Reason,
    int? RuleId,
    bool StaticRulesMatched = false,
    bool AutoencoderThresholdExceeded = false,
    double? AnomalyScore = null,
    string? DetectionJson = null,
    string? Severity = null)
{
    public static ClassificationResult Safe { get; } = new(Verdict.Safe, 0.0, null, null);
}
