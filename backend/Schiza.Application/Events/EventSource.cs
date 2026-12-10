using System.Text.Json.Serialization;

namespace Schiza.Application.Events;

[JsonConverter(typeof(JsonStringEnumConverter<EventSource>))]
public enum EventSource
{
    LogAnalysis,
    BlockingModule,
}
