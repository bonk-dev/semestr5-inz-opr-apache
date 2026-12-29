using Microsoft.Extensions.Logging;

using Schiza.Application;
using Schiza.Application.BlockedIps;
using Schiza.Application.Classification;
using Schiza.Shared.Requests;

namespace Schiza.Infrastructure;

public sealed class CombinedRequestClassifier(
    StaticRuleClassifier staticRules,
    IAnomalyDetector autoencoder,
    ILogger<CombinedRequestClassifier> logger,
    IBlockedIpStore? blockedIps = null,
    TimeProvider? time = null) : IRequestClassifier
{
    public async Task<ClassificationResult> ClassifyAsync(ApacheRequest request, CancellationToken cancellationToken)
    {
        if (blockedIps is not null && await blockedIps.IsBlockedAsync(request.ClientIp.ToString(), (time ?? TimeProvider.System).GetUtcNow(), cancellationToken))
        {
            return new(Verdict.Unsafe, 1.0, "Blocked IP", null);
        }

        ClassificationResult staticResult = await staticRules.ClassifyAsync(request, cancellationToken);
        ClassificationResult autoencoderResult;
        try
        {
            autoencoderResult = await autoencoder.ClassifyAsync(request, cancellationToken);
        }
        catch (ClassificationFailedException exception)
        {
            logger.LogWarning(exception, "Autoenkoder niedostępny, klasyfikacja tylko regułami statycznymi");
            return staticResult;
        }

        bool staticUnsafe = staticResult.Verdict == Verdict.Unsafe;
        bool autoencoderUnsafe = autoencoderResult.AutoencoderThresholdExceeded;
        string? reason = (staticUnsafe, autoencoderUnsafe) switch
        {
            (true, true) => $"{staticResult.Reason}; {autoencoderResult.Reason}",
            (true, false) => staticResult.Reason,
            (false, true) => autoencoderResult.Reason,
            _ => null,
        };
        return new(
            staticUnsafe || autoencoderUnsafe ? Verdict.Unsafe : Verdict.Safe,
            Math.Max(staticResult.Score, autoencoderResult.Score),
            reason,
            staticResult.RuleId,
            staticResult.StaticRulesMatched,
            autoencoderUnsafe,
            autoencoderResult.AnomalyScore,
            autoencoderResult.DetectionJson,
            Severity.Max(staticUnsafe ? staticResult.Severity : null, autoencoderUnsafe ? autoencoderResult.Severity : null));
    }
}
