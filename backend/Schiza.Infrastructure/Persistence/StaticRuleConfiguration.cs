using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

using Schiza.Application.Rules;

namespace Schiza.Infrastructure.Persistence;

internal sealed class StaticRuleConfiguration : IEntityTypeConfiguration<StaticRule>
{
    public void Configure(EntityTypeBuilder<StaticRule> builder)
    {
        builder.ToTable("StaticRules");
        builder.HasKey(r => r.Id);
        builder.Property(r => r.Field).HasConversion<string>();
        builder.Property(r => r.MatchType).HasConversion<string>();
    }
}
