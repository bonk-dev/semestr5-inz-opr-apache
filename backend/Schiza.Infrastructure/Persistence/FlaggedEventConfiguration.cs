using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

using Schiza.Domain;

namespace Schiza.Infrastructure.Persistence;

internal sealed class FlaggedEventConfiguration : IEntityTypeConfiguration<FlaggedEvent>
{
    public const string EventKey = nameof(EventKey);
    public const string RuleId = nameof(RuleId);

    public void Configure(EntityTypeBuilder<FlaggedEvent> builder)
    {
        builder.ToTable("FlaggedEvents");
        builder.HasKey(e => e.Id);
        builder.Property<string>(EventKey).IsRequired();
        builder.Property<int?>(RuleId);
        builder.HasIndex(EventKey).IsUnique();
        builder.HasIndex(e => e.EventTimeUtc).IsDescending();
        builder.HasIndex(RuleId);
    }
}
