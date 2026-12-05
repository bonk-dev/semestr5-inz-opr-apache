namespace Schiza.Application;

public sealed class ClassificationFailedException : Exception
{
    public ClassificationFailedException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
