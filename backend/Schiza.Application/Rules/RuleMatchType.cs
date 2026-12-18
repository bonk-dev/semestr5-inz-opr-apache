using System.Text.Json.Serialization;

namespace Schiza.Application.Rules;

[JsonConverter(typeof(JsonStringEnumConverter<RuleMatchType>))]
public enum RuleMatchType
{
    Contains,
    Regex,
    Equals,
    StartsWith,
    EndsWith,
}
