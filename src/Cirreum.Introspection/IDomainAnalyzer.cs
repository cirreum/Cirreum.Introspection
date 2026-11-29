namespace Cirreum.Introspection;

/// <summary>
/// Analyzes one area of a domain's authorization configuration.
/// </summary>
public interface IDomainAnalyzer {

	/// <summary>
	/// Gets the category this analyzer reports under.
	/// </summary>
	/// <remarks>
	/// Matched against <see cref="AnalysisOptions.ExcludedCategories"/> and stamped on every
	/// <see cref="AnalysisIssue"/> the analyzer produces.
	/// </remarks>
	string Category { get; }

	/// <summary>
	/// Analyzes the domain described by <paramref name="context"/>.
	/// </summary>
	/// <param name="context">The domain, runtime, role registry, and options to analyze with.</param>
	/// <returns>The issues and metrics found.</returns>
	AnalysisReport Analyze(AnalysisContext context);

}
