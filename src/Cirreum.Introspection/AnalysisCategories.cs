namespace Cirreum.Introspection;

/// <summary>
/// The categories of the built-in analyzers.
/// </summary>
public static class AnalysisCategories {

	/// <summary>Gets the anonymous operations category.</summary>
	public static AnalysisCategory AnonymousOperations { get; } = new("Anonymous Operations", "AnonymousOperations.");

	/// <summary>Gets the authorizable operations category.</summary>
	public static AnalysisCategory AuthorizableOperations { get; } = new("Authorizable Operations", "AuthorizableOperations.");

	/// <summary>Gets the authorization constraints category.</summary>
	public static AnalysisCategory AuthorizationConstraints { get; } = new("Authorization Constraints", "AuthorizationConstraints.");

	/// <summary>Gets the authorization rules category.</summary>
	public static AnalysisCategory AuthorizationRules { get; } = new("Authorization Rules", "AuthorizationRules.");

	/// <summary>Gets the granted operations category.</summary>
	public static AnalysisCategory GrantedOperations { get; } = new("Granted Operations", "GrantedOperations.");

	/// <summary>Gets the object-level access control category.</summary>
	public static AnalysisCategory ObjectLevelAcl { get; } = new("Object-Level ACL", "ObjectLevelACL.");

	/// <summary>Gets the policy validators category.</summary>
	public static AnalysisCategory PolicyValidators { get; } = new("Policy Validators", "PolicyValidation.");

	/// <summary>Gets the role hierarchy category.</summary>
	public static AnalysisCategory RoleHierarchy { get; } = new("Role Hierarchy", "RoleHierarchy.");

	/// <summary>
	/// Gets every built-in category.
	/// </summary>
	public static IReadOnlyList<AnalysisCategory> All { get; } = [
		AnonymousOperations,
		AuthorizableOperations,
		AuthorizationConstraints,
		AuthorizationRules,
		GrantedOperations,
		ObjectLevelAcl,
		PolicyValidators,
		RoleHierarchy
	];

}
