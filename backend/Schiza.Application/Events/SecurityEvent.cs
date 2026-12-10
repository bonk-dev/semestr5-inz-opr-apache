using Schiza.Application.Classification;
using Schiza.Shared.Requests;

namespace Schiza.Application.Events;

public sealed record SecurityEvent(int Id, DateTimeOffset ClassifiedAt, EventSource Source, ApacheRequest Request, ClassificationResult Classification);
