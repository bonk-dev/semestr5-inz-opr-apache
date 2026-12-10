namespace Schiza.Application.Events;

public sealed record EventPage(IReadOnlyList<SecurityEvent> Items, int Total);
