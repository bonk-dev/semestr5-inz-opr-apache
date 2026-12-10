using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

using Schiza.Application;
using Schiza.Application.Events;

namespace Schiza.Api.Controllers;

[ApiController]
[Authorize(Roles = "Admin")]
[Route("events")]
public sealed class EventsController(FlaggedEventQueries events) : ControllerBase
{
    /// <summary>
    /// Lists classified events with their classification, newest first.
    /// </summary>
    /// <remarks>
    /// Only unsafe requests are stored, safe requests are not kept (client addresses are personal data).
    /// </remarks>
    [HttpGet]
    [ProducesResponseType<EventPage>(StatusCodes.Status200OK)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    public Task<EventPage> Query([FromQuery] EventQuery query, CancellationToken cancellationToken) => events.ListEventsAsync(query, cancellationToken);

    [HttpGet("{id:long}")]
    [ProducesResponseType<SecurityEvent>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<ActionResult<SecurityEvent>> Get(long id, CancellationToken cancellationToken) => await events.GetEventAsync(id, cancellationToken) is { } securityEvent ? securityEvent : NotFound();
}
