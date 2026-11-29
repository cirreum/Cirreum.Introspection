namespace Cirreum.Introspection;

/// <summary>
/// Runs a set of analyzers and combines their reports.
/// </summary>
/// <param name="analyzers">The analyzers to run, in order.</param>
public class CompositeAnalyzer(IEnumerable<IDomainAnalyzer> analyzers) {

	/// <summary>
	/// Runs every analyzer whose <see cref="IDomainAnalyzer.Category"/> is not in the context's
	/// <see cref="AnalysisOptions.ExcludedCategories"/> and combines the reports.
	/// </summary>
	/// <param name="context">The context to analyze with.</param>
	/// <returns>The combined report.</returns>
	public AnalysisReport AnalyzeAll(AnalysisContext context) {

		ArgumentNullException.ThrowIfNull(context);

		List<AnalysisReport> reports = [];
		foreach (var analyzer in analyzers) {
			if (context.Options.ExcludedCategories.Contains(analyzer.Category)) {
				continue;
			}
			reports.Add(analyzer.Analyze(context));
		}

		return AnalysisReport.Combine(reports);
	}

}
