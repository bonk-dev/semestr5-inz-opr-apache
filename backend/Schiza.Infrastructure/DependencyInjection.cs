using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

using Schiza.Application;
using Schiza.Application.Classification;
using Schiza.Application.Rules;
using Schiza.Infrastructure.Persistence;
using Schiza.LogEngine.Parsing;

namespace Schiza.Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddInfrastructure(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddSingleton<IApacheLogParser, ApacheLogParser>();
        string connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = configuration["Storage:DatabasePath"] ?? "App_Data/schiza.db",
            Mode = SqliteOpenMode.ReadWriteCreate,
        }.ToString();
        services.AddDbContextFactory<SchizaDbContext>(options => options.UseSqlite(connectionString));
        services.AddSingleton<DatabaseInitializer>();
        services.AddSingleton<IFlaggedEventRepository, FlaggedEventRepository>();
        services.AddSingleton<IBlockedIpStore, BlockedIpStore>();
        services.AddSingleton<LogEventProcessor>();
        services.AddSingleton<FlaggedEventQueries>();
        services.AddSingleton<IAuthenticationService, ConfigurationAuthenticationService>();
        services.AddSingleton<IRuleStore, RuleStore>();
        services.AddSingleton<StaticRuleClassifier>();
        services.AddSingleton<IRequestClassifier, CombinedRequestClassifier>();
        services.AddHostedService<ApacheLogWorker>();
        services.AddHostedService<FlaggedEventRetentionWorker>();
        services.AddHttpClient<IAnomalyDetector, PythonAnomalyDetector>(client =>
        {
            string url = configuration["PythonDetection:BaseUrl"] ?? "http://127.0.0.1:8000/";
            client.BaseAddress = new Uri(url, UriKind.Absolute);
            client.Timeout = TimeSpan.FromSeconds(30);
        });
        return services;
    }
}
