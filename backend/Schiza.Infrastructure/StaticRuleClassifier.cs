using System.Text.RegularExpressions;

using Microsoft.Extensions.Logging;

using Schiza.Application;
using Schiza.Application.Classification;
using Schiza.Application.Rules;
using Schiza.Shared.Requests;

namespace Schiza.Infrastructure;

public sealed class StaticRuleClassifier(IRuleStore rules, ILogger<StaticRuleClassifier> logger) : IRequestClassifier
{
    public Task<ClassificationResult> ClassifyAsync(ApacheRequest request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        StaticRule? best = null;
        foreach (StaticRule rule in rules.GetAll().Where(rule => rule.IsActive))
        {
            try
            {
                if (StaticRuleMatcher.IsMatch(rule, request) && (best is null || rule.Score > best.Score)) best = rule;
            }
            catch (RegexMatchTimeoutException exception)
            {
                logger.LogWarning(exception, "Reguła statyczna {RuleId} przekroczyła limit czasu dopasowania regex", rule.Id);
            }
        }
        ClassificationResult result = best is null
            ? ClassificationResult.Safe
            : new(best.Score >= .5 ? Verdict.Unsafe : Verdict.Safe, best.Score, best.Name, best.Id, true, Severity: Severity.FromRuleScore(best.Score));
        return Task.FromResult(result);
    }
}
