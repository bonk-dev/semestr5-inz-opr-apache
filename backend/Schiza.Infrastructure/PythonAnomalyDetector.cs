using System.Net.Http.Json;
using System.Text.Json;

using Schiza.Application;
using Schiza.Application.Classification;
using Schiza.Shared.Requests;

namespace Schiza.Infrastructure;

public sealed class PythonAnomalyDetector(HttpClient client) : IAnomalyDetector
{
    public async Task<ClassificationResult> ClassifyAsync(ApacheRequest request, CancellationToken cancellationToken)
    {
        try
        {
            PythonDetectionResult detection = await PredictAsync(request, cancellationToken);
            bool isAnomaly = detection.IsAnomaly;
            double? score = detection.AnomalyScore;
            double responseScore = score ?? (isAnomaly ? 1.0 : 0.0);
            string detectionJson = JsonSerializer.Serialize(detection, JsonSerializerOptions.Web);
            return new(isAnomaly ? Verdict.Unsafe : Verdict.Safe, responseScore, "Autoencoder", null, false, isAnomaly, score, detectionJson, detection.Severity);
        }
        catch (Exception exception) when (exception is HttpRequestException or JsonException or InvalidOperationException
            || (exception is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            throw new ClassificationFailedException("Nie udało się uzyskać klasyfikacji z modułu Python.", exception);
        }
    }

    public async Task<PythonDetectionResult> PredictAsync(ApacheRequest request, CancellationToken cancellationToken)
    {
        var input = new
        {
            method = request.RequestLine.Method ?? "UNKNOWN",
            url = request.RequestLine.Path is { } path ? path + (request.RequestLine.Query is { } query ? "?" + query : "") : request.RequestLine.Raw,
            user_agent = request.UserAgent ?? "",
            body = request.Body?.Content ?? ""
        };
        using HttpResponseMessage response = await client.PostAsJsonAsync("predict", input, cancellationToken);
        response.EnsureSuccessStatusCode();
        await using Stream content = await response.Content.ReadAsStreamAsync(cancellationToken);
        return await JsonSerializer.DeserializeAsync<PythonDetectionResult>(content, JsonSerializerOptions.Web, cancellationToken)
            ?? throw new JsonException("Odpowiedź modułu Python była pusta.");
    }
}
