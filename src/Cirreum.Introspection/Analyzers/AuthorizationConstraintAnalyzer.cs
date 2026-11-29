namespace Cirreum.Introspection.Analyzers;

using Cirreum.Introspection.Modeling;

/// <summary>
/// Analyzes authorization constraint registrations.
/// </summary>
public class AuthorizationConstraintAnalyzer : IDomainAnalyzer {

	private static readonly AnalysisCategory Area = AnalysisCategories.AuthorizationConstraints;

	/// <inheritdoc/>
	public string Category => Area.Name;

	private static class Issues {

		public static IssueDefinition ConstraintSummary(int count) => new(
			$"{count} authorization constraint(s) registered. These run in registration order " +
			"as Stage 1, Step 1 of the authorization pipeline.",
			null);
	}

	/// <inheritdoc/>
	public AnalysisReport Analyze(AnalysisContext context) {

		ArgumentNullException.ThrowIfNull(context);
		var domainModel = context.Model;

		var issues = new List<AnalysisIssue>();
		var metrics = new Dictionary<string, int>();

		var constraintTypes = domainModel.GetAuthorizationConstraintTypes();
		var authorizableOperations = domainModel.GetAuthorizableOperations();
		var authorizableCount = authorizableOperations.Count(r => r.RequiresAuthorization);

		metrics[Area.Metric("ConstraintCount")] = constraintTypes.Count;
		metrics[Area.Metric("AuthorizableOperationCount")] = authorizableCount;

		if (constraintTypes.Count > 0) {
			var issue = Issues.ConstraintSummary(constraintTypes.Count);
			issues.Add(issue.ToIssue(Area, IssueSeverity.Info, [.. constraintTypes.Select(t => t.FullName ?? t.Name)]));
		}

		return AnalysisReport.ForCategory(Area.Name, issues, metrics);
	}
}
