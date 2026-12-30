using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

using Schiza.Domain;

namespace Schiza.Infrastructure.Persistence;

internal sealed class BlockedIpConfiguration : IEntityTypeConfiguration<BlockedIp>
{
    public void Configure(EntityTypeBuilder<BlockedIp> builder)
    {
        builder.ToTable("BlockedIps");
        builder.HasKey(blockedIp => blockedIp.Id);
        builder.Property(blockedIp => blockedIp.IpAddress).IsRequired().HasMaxLength(45);
        builder.Property(blockedIp => blockedIp.Reason).HasMaxLength(1000);
        builder.HasIndex(blockedIp => blockedIp.IpAddress).IsUnique();
        builder.HasIndex(blockedIp => blockedIp.ExpiresAt);
    }
}
