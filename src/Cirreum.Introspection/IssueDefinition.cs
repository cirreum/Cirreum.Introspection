namespace Cirreum.Introspection;

/// <summary>
/// The text of an issue: what was found and what to do about it.
/// </summary>
/// <param name="Description">What was found.</param>
/// <param name="Recommendation">What to do about it, or <see langword="null"/> when there is nothing to do.</param>
public record IssueDefinition(string Description, string? Recommendation) {

	/// <summary>
	/// Creates the <see cref="AnalysisIssue"/> for this definition.
	/// </summary>
	/// <param name="category">The category the issue is reported under.</param>
	/// <param name="severity">The severity of the issue.</param>
	/// <param name="relatedTypeNames">The names of the types the issue concerns, or <see langword="null"/> for none.</param>
	/// <returns>The issue.</returns>
	public AnalysisIssue ToIssue(
		AnalysisCategory category,
		IssueSeverity severity,
		IReadOnlyList<string>? relatedTypeNames = null) {

		ArgumentNullException.ThrowIfNull(category);
		return new AnalysisIssue(
			Category: category.Name,
			Severity: severity,
			Description: this.Description,
			RelatedTypeNames: relatedTypeNames ?? [],
			Recommendation: this.Recommendation);
	}

}
