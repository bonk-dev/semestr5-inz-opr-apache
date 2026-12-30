using System.Net;

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

using Schiza.Application;
using Schiza.Application.BlockedIps;
using Schiza.Domain;

namespace Schiza.Api.Controllers;

[ApiController]
[Authorize(Roles = "Admin")]
[Route("blocked-ips")]
public sealed class BlockedIpsController(IBlockedIpStore blockedIps) : ControllerBase
{
    [HttpGet]
    [ProducesResponseType<IReadOnlyList<BlockedIpResponse>>(StatusCodes.Status200OK)]
    public async Task<IReadOnlyList<BlockedIpResponse>> GetAll(CancellationToken cancellationToken)
    {
        IReadOnlyList<BlockedIp> items = await blockedIps.GetAllAsync(cancellationToken);
        return [.. items.Select(BlockedIpResponse.FromEntity)];
    }

    [HttpPost]
    [ProducesResponseType<BlockedIpResponse>(StatusCodes.Status201Created)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status409Conflict)]
    public async Task<ActionResult<BlockedIpResponse>> Create(CreateBlockedIpRequest request, CancellationToken cancellationToken)
    {
        if (!IPAddress.TryParse(request.Ip, out _))
        {
            ModelState.AddModelError(nameof(request.Ip), "The value is not a valid IP address.");
            return ValidationProblem(ModelState);
        }

        BlockedIp? blockedIp = await blockedIps.AddAsync(request, cancellationToken);
        if (blockedIp is null)
        {
            return Problem("The IP address is already blocked.", statusCode: StatusCodes.Status409Conflict);
        }

        BlockedIpResponse response = BlockedIpResponse.FromEntity(blockedIp);
        return CreatedAtAction(nameof(GetAll), response);
    }

    [HttpDelete("{id:int}")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Delete(int id, CancellationToken cancellationToken) =>
        await blockedIps.RemoveAsync(id, cancellationToken) ? NoContent() : NotFound();
}
