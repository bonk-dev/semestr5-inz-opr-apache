using System.Text.Json;
using System.Text.Json.Serialization;

namespace Schiza.Infrastructure;

public sealed class PythonDetectionResult
{
    [JsonPropertyName("is_anomaly")]
    public bool IsAnomaly { get; init; }

    [JsonPropertyName("anomaly_score")]
    public double? AnomalyScore { get; init; }

    [JsonPropertyName("severity")]
    public string? Severity { get; init; }

    [JsonExtensionData]
    public Dictionary<string, JsonElement>? AdditionalData { get; init; }
}
