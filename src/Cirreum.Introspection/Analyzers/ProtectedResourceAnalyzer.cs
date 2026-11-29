namespace Cirreum.Introspection.Analyzers;

using Cirreum.Introspection.Modeling;

/// <summary>
/// Analyzes object-level ACL configuration.
/// </summary>
public class ProtectedResourceAnalyzer : IDomainAnalyzer {

	private static readonly AnalysisCategory Area = AnalysisCategories.ObjectLevelAcl;

	/// <inheritdoc/>
	public string Category => Area.Name;

	private static class Issues {

		public static IssueDefinition NoEvaluatorRegistered() => new(
			"No IResourceAccessEvaluator is registered. Object-level ACL checks " +
			"(Check/Filter on IProtectedResource) are not available.",
			"If the application uses IProtectedResource types for object-level access control, " +
			"register via services.AddResourceAccess(...). If object-level ACLs are not needed, " +
			"this can be safely ignored.");

		public static IssueDefinition MissingProviders(int missingCount, int totalCount) => new(
			$"Found {missingCount} of {totalCount} IProtectedResource type(s) without a registered " +
			"IAccessEntryProvider<T>. Object-level ACL checks for these types will fail at runtime.",
			"Register an IAccessEntryProvider<T> for each IProtectedResource type to supply access " +
			"entries and hierarchy navigation.");

		public static IssueDefinition ProvidersEnforcedByServer(int missingCount, int totalCount) => new(
			$"Found {missingCount} of {totalCount} IProtectedResource type(s) without a registered " +
			"IAccessEntryProvider<T>. This client runtime registers no IResourceAccessEvaluator; " +
			"object-level ACL checks for these types are enforced by the server that handles them.",
			null);

		public static IssueDefinition EvaluatorWithoutProtectedTypes() => new(
			"IResourceAccessEvaluator is registered but no IProtectedResource types were found " +
			"in the domain. The evaluator is available but has no types to protect.",
			"If object-level ACLs are intended, implement IProtectedResource on domain model types " +
			"that carry embedded access lists.");

		public static IssueDefinition Summary(int typeCount, int providerCount) => new(
			$"Object-level ACL active: {typeCount} IProtectedResource type(s) with " +
			$"{providerCount} IAccessEntryProvider registration(s).",
			null);
	}

	/// <inheritdoc/>
	public AnalysisReport Analyze(AnalysisContext context) {

		ArgumentNullException.ThrowIfNull(context);
		var domainModel = context.Model;

		var issues = new List<AnalysisIssue>();
		var metrics = new Dictionary<string, int>();

		var evaluatorRegistered = domainModel.IsResourceAccessEvaluatorRegistered;
		var protectedTypes = domainModel.GetProtectedResourceTypes();
		var typesWithProvider = domainModel.GetTypesWithRegisteredAccessEntryProvider();
		var providerCount = typesWithProvider.Count;
		var missingProviders = protectedTypes.Where(t => !typesWithProvider.Contains(t)).ToList();

		metrics[Area.Metric("EvaluatorRegistered")] = evaluatorRegistered ? 1 : 0;
		metrics[Area.Metric("ProtectedResourceTypeCount")] = protectedTypes.Count;
		metrics[Area.Metric("ProviderCount")] = providerCount;

		if (!evaluatorRegistered && protectedTypes.Count == 0) {
			var issue = Issues.NoEvaluatorRegistered();
			issues.Add(issue.ToIssue(Area, IssueSeverity.Info));
		}

		if (evaluatorRegistered && protectedTypes.Count == 0) {
			var issue = Issues.EvaluatorWithoutProtectedTypes();
			issues.Add(issue.ToIssue(Area, IssueSeverity.Info));
		}

		if (missingProviders.Count > 0) {
			// A client that registers no evaluator does not run object-level checks; the
			// server handling the resource does.
			var enforcedByServer = context.IsClientRuntime && !evaluatorRegistered;
			var issue = enforcedByServer
				? Issues.ProvidersEnforcedByServer(missingProviders.Count, protectedTypes.Count)
				: Issues.MissingProviders(missingProviders.Count, protectedTypes.Count);
			issues.Add(issue.ToIssue(
				Area,
				evaluatorRegistered ? IssueSeverity.Warning : IssueSeverity.Info,
				[.. missingProviders.Select(t => t.FullName ?? t.Name)]));
		}

		if (evaluatorRegistered && protectedTypes.Count > 0) {
			var issue = Issues.Summary(protectedTypes.Count, providerCount);
			issues.Add(issue.ToIssue(Area, IssueSeverity.Info, [.. protectedTypes.Select(t => t.FullName ?? t.Name)]));
		}

		return AnalysisReport.ForCategory(Area.Name, issues, metrics);
	}
}
