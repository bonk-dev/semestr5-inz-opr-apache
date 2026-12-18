using System.Text.Json.Serialization;

namespace Schiza.Application.Rules;

[JsonConverter(typeof(JsonStringEnumConverter<RuleField>))]
public enum RuleField
{
    Path,
    Query,
    RequestLine,
    UserAgent,
    Referer,
    Host,
    Body,
}
