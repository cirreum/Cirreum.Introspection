namespace Cirreum.Introspection;

using Cirreum.Introspection.Analyzers;

/// <summary>
/// Builds the default analyzer suite.
/// </summary>
public static class DomainAnalyzerProvider {

	/// <summary>
	/// Creates a <see cref="CompositeAnalyzer"/> over the default analyzers.
	/// </summary>
	/// <returns>The composite analyzer.</returns>
	public static CompositeAnalyzer CreateAnalyzer() => new(GetDefaultAnalyzers());

	/// <summary>
	/// Returns the default analyzers, in the order they run.
	/// </summary>
	/// <returns>The analyzers.</returns>
	public static IReadOnlyList<IDomainAnalyzer> GetDefaultAnalyzers() => [
		new AuthorizationRuleAnalyzer(),
		new RoleHierarchyAnalyzer(),
		new AnonymousOperationAnalyzer(),
		new GrantedOperationAnalyzer(),
		new AuthorizableOperationAnalyzer(),
		new AuthorizationConstraintAnalyzer(),
		new PolicyValidatorAnalyzer(),
		new ProtectedResourceAnalyzer(),
	];

}
