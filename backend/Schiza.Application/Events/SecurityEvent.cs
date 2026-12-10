using Schiza.Application.Classification;
using Schiza.Shared.Requests;

namespace Schiza.Application.Events;

public sealed record SecurityEvent(long Id, DateTimeOffset ClassifiedAt, EventSource Source, ApacheRequest Request, ClassificationResult Classification);
