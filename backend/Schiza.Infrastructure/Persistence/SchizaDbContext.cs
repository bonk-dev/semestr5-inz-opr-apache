using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

using Schiza.Application.Rules;
using Schiza.Domain;

namespace Schiza.Infrastructure.Persistence;

public sealed class SchizaDbContext(DbContextOptions<SchizaDbContext> options) : DbContext(options)
{
    public DbSet<FlaggedEvent> FlaggedEvents => Set<FlaggedEvent>();
    public DbSet<StaticRule> StaticRules => Set<StaticRule>();
    public DbSet<BlockedIp> BlockedIps => Set<BlockedIp>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(SchizaDbContext).Assembly);

    // SQLite cannot compare or sort DateTimeOffset columns, so they are stored as UTC DateTime.
    protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder) =>
        configurationBuilder.Properties<DateTimeOffset>().HaveConversion<UtcDateTimeConverter>();

    private sealed class UtcDateTimeConverter() : ValueConverter<DateTimeOffset, DateTime>(
        value => value.UtcDateTime,
        value => new DateTimeOffset(DateTime.SpecifyKind(value, DateTimeKind.Utc)));
}
