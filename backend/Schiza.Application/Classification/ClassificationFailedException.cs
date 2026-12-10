namespace Schiza.Application.Classification;

public sealed class ClassificationFailedException(string message, Exception innerException) : Exception(message, innerException)
{
}
