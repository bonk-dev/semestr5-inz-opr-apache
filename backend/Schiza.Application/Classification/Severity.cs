namespace Schiza.Application.Classification;

public static class Severity
{
    public const string None = "none";
    public const string Low = "low";
    public const string Medium = "medium";
    public const string High = "high";

    private static readonly string[] Order = [None, Low, Medium, High];

    public static string FromRuleScore(double score) => score >= .9 ? High : score >= .7 ? Medium : Low;

    public static string? Max(string? first, string? second) => Rank(first) >= Rank(second) ? first : second;

    private static int Rank(string? severity) => severity is null ? -1 : Array.IndexOf(Order, severity);
}
