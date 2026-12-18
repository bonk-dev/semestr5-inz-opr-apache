using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;

using Schiza.Infrastructure.Persistence;

namespace Schiza.Api.Tests;

internal sealed class TestDatabase : IAsyncDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "schiza-tests", Guid.NewGuid().ToString("N"));

    public async Task<IDbContextFactory<SchizaDbContext>> OpenAsync()
    {
        DbContextOptions<SchizaDbContext> options = new DbContextOptionsBuilder<SchizaDbContext>()
            .UseSqlite(new SqliteConnectionStringBuilder { DataSource = Path.Combine(_directory, "schiza.db") }.ToString())
            .Options;
        PooledDbContextFactory<SchizaDbContext> factory = new(options);
        await new DatabaseInitializer(factory, TimeProvider.System).InitializeAsync(CancellationToken.None);
        return factory;
    }

    public ValueTask DisposeAsync()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_directory)) Directory.Delete(_directory, recursive: true);
        return ValueTask.CompletedTask;
    }
}
