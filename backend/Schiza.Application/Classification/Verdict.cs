using System.Text.Json.Serialization;

namespace Schiza.Application.Classification;

[JsonConverter(typeof(JsonStringEnumConverter<Verdict>))]
public enum Verdict
{
    Safe,
    Unsafe,
}
