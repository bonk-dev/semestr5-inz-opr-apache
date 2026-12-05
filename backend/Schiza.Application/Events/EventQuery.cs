using System.ComponentModel.DataAnnotations;
using System.Net;

namespace Schiza.Application.Events;

public sealed record EventQuery(
    DateTimeOffset? From = null,
    DateTimeOffset? To = null,
    IPAddress? ClientIp = null,
    int? RuleId = null,
    EventSource? Source = null,
    string? Severity = null,
    [property: Range(0, int.MaxValue)] int Skip = 0,
    [property: Range(1, 200)] int Take = 50);
