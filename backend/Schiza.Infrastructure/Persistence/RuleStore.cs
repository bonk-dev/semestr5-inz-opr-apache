using Microsoft.EntityFrameworkCore;

using Schiza.Application.Rules;

namespace Schiza.Infrastructure.Persistence;

public sealed class RuleStore(IDbContextFactory<SchizaDbContext> contextFactory, TimeProvider time) : IRuleStore
{
    public IReadOnlyList<StaticRule> GetAll()
    {
        using SchizaDbContext context = contextFactory.CreateDbContext();
        return [.. context.StaticRules.AsNoTracking().OrderBy(rule => rule.Id)];
    }

    public StaticRule? Get(int id)
    {
        using SchizaDbContext context = contextFactory.CreateDbContext();
        return context.StaticRules.AsNoTracking().SingleOrDefault(rule => rule.Id == id);
    }

    public StaticRule Add(CreateRuleRequest request)
    {
        StaticRule rule = ToRule(request, time.GetUtcNow());
        using SchizaDbContext context = contextFactory.CreateDbContext();
        context.StaticRules.Add(rule);
        context.SaveChanges();
        return rule;
    }

    public StaticRule? SetActive(int id, bool isActive)
    {
        using SchizaDbContext context = contextFactory.CreateDbContext();
        int updated = context.StaticRules.Where(rule => rule.Id == id).ExecuteUpdate(setters => setters.SetProperty(rule => rule.IsActive, isActive));
        return updated == 0 ? null : Get(id);
    }

    public bool Remove(int id)
    {
        using SchizaDbContext context = contextFactory.CreateDbContext();
        return context.StaticRules.Where(rule => rule.Id == id).ExecuteDelete() != 0;
    }

    internal static StaticRule ToRule(CreateRuleRequest request, DateTimeOffset createdAt) => new(
        0,
        request.Name,
        request.Description,
        request.Field ?? throw new ArgumentException("Rule field is required.", nameof(request)),
        request.MatchType,
        request.Pattern,
        request.Score,
        request.IsActive,
        createdAt);
}
