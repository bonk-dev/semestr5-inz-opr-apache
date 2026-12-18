using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

using Schiza.Application.Rules;

namespace Schiza.Infrastructure.Persistence;

public sealed class DatabaseInitializer(IDbContextFactory<SchizaDbContext> contextFactory, TimeProvider time)
{
    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        await using SchizaDbContext context = await contextFactory.CreateDbContextAsync(cancellationToken);
        string? directory = Path.GetDirectoryName(new SqliteConnectionStringBuilder(context.Database.GetConnectionString()).DataSource);
        if (!string.IsNullOrWhiteSpace(directory)) Directory.CreateDirectory(directory);
        await context.Database.MigrateAsync(cancellationToken);
        if (await context.StaticRules.AnyAsync(cancellationToken)) return;
        DateTimeOffset createdAt = time.GetUtcNow();
        context.StaticRules.AddRange(DefaultRules.Select(rule => RuleStore.ToRule(rule, createdAt)));
        await context.SaveChangesAsync(cancellationToken);
    }

    private static readonly CreateRuleRequest[] DefaultRules =
    [
        new("Path traversal", "../ and URL-encoded forms", RuleField.Path, RuleMatchType.Regex, @"\.\./|\.\.%2f|%2e%2e|\.%2e"),
        new("/etc/passwd", null, RuleField.RequestLine, RuleMatchType.Contains, "/etc/passwd"),
        new("Environment file", "Probing for leaked .env files", RuleField.Path, RuleMatchType.Contains, "/.env"),
        new("Git repository", "Probing for an exposed .git directory", RuleField.Path, RuleMatchType.Contains, "/.git"),
        new("WordPress login", "We do not run WordPress", RuleField.Path, RuleMatchType.Contains, "/wp-login.php", .8),
        new("Scanner user agent", null, RuleField.UserAgent, RuleMatchType.Regex, "sqlmap|nikto|zgrab|masscan|nmap|l9scan", .95),
        new("phpMyAdmin", "Disabled example rule", RuleField.Path, RuleMatchType.Contains, "/phpmyadmin", .7, false),
    ];
}
