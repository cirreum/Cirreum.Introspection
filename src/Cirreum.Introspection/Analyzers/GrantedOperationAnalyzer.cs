namespace Cirreum.Introspection.Analyzers;

using Cirreum.Authorization.Operations;
using Cirreum.Introspection.Modeling.Types;

/// <summary>
/// Analyzes granted operations and grant domain hygiene.
/// </summary>
/// <remarks>
/// Grant evaluation is Stage 1, Step 0 of the authorization pipeline and runs only where an
/// <c>IOperationGrantProvider</c> is registered. A client runtime that registers none shares
/// the granted operation types with the server that enforces them, and is reported that way.
/// </remarks>
public class GrantedOperationAnalyzer : IDomainAnalyzer {

	private static readonly AnalysisCategory Area = AnalysisCategories.GrantedOperations;

	/// <inheritdoc/>
	public string Category => Area.Name;

	private static class Issues {

		public static IssueDefinition MissingPermissions(int count) => new(
			$"Found {count} granted operation(s) without [RequiresGrant]. " +
			"These operations participate in the grant pipeline but have no permission gate, " +
			"so grant evaluation cannot enforce access control.",
			"Add [RequiresGrant(\"name\")] to each granted operation to define " +
			"the grant permission(s) required for access.");

		public static IssueDefinition PermissionsWithoutGrants(int count) => new(
			$"Found {count} operation(s) with [RequiresGrant] " +
			"that do not implement a Granted interface. The declared permissions are available on " +
			"AuthorizationContext.RequiredGrants for inspection in operation authorizers.",
			"If grant-based access control is intended, add the appropriate Granted " +
			"interface (e.g., IOwnerMutateOperation). Otherwise, ensure the operation authorizer " +
			"consumes RequiredGrants for authorization decisions.");

		public static IssueDefinition GrantedWithoutAuthorizer(int count) => new(
			$"Found {count} granted operation(s) without an operation authorizer (Stage 2). " +
			"Grant evaluation (Stage 1, Step 0) runs, but no operation-level authorization rules are applied.",
			"If these operations require operation-level authorization beyond grant " +
			"evaluation, add an AuthorizerBase<T> implementation. If grants-only " +
			"authorization is intentional, this can be safely ignored.");

		public static IssueDefinition GrantedWithoutAuthorizerOnClient(int count) => new(
			$"Found {count} granted operation(s) without an operation authorizer (Stage 2). " +
			"This client runtime does not run grant evaluation (Stage 1, Step 0), so nothing here " +
			"authorizes these operations; the server that handles them does.",
			"Send these operations to the server. Dispatched in-process on this runtime, only " +
			"authorization constraints and policies would apply to them.");

		public static IssueDefinition MixedAuthorizationDomain(string boundary, int grantedCount, int nonGrantedCount) => new(
			$"Domain boundary '{boundary}' has {grantedCount} granted and " +
			$"{nonGrantedCount} non-granted authorizable operation(s). " +
			"This may indicate an incomplete migration to grants.",
			"If all operations in this domain should use grant-based access control, " +
			"add the appropriate Granted interface to the remaining operations. If the mix is " +
			"intentional (e.g., some operations are role-only), this can be safely ignored.");

		public static IssueDefinition NoGrantProvider(int count) => new(
			$"Found {count} granted operation(s) but no IOperationGrantProvider " +
			"is registered. Grant evaluation (Stage 1, Step 0) cannot run without a grant provider.",
			"Register an IOperationGrantProvider implementation via " +
			"services.AddOperationGrants<TResolver>() to enable grant-based access control.");

		public static IssueDefinition GrantsEnforcedByServer(int count) => new(
			$"Found {count} granted operation(s). This client runtime registers no " +
			"IOperationGrantProvider; grant evaluation (Stage 1, Step 0) is enforced by the server " +
			"that handles these operations.",
			null);

		public static IssueDefinition SelfScoped(int count) => new(
			$"{count} self-scoped operation(s) detected. These use identity " +
			"matching (ExternalId == UserId) instead of owner-scope grant resolution.",
			null);

		public static IssueDefinition SelfScopedWithoutPermissions(int count) => new(
			$"Found {count} self-scoped operation(s) without " +
			"[RequiresGrant]. Self-scoped operations rely on identity matching; " +
			"permissions are optional but enable permission-gated self-access.",
			"Add [RequiresGrant] if you need the grant system to verify specific " +
			"permissions before allowing self-access. Otherwise, identity matching alone is sufficient.");

		public static IssueDefinition CrossFeaturePermissions(int count) => new(
			$"Found {count} operation(s) with [RequiresGrant] attributes " +
			"spanning multiple features.",
			"All permissions on a granted operation should use the same feature. " +
			"Cross-cutting concerns belong in Stage 2 operation authorizers or Stage 3 policies.");

		public static IssueDefinition UnsafeCacheableGrants(int count) => new(
			$"Found {count} operation(s) combining ICacheableOperation " +
			"with a grant-aware interface other than IOwnerCacheableLookupOperation<T>. " +
			"ICacheableOperation entries are shared across all callers; mixing with grant " +
			"semantics can leak data to callers whose grant scope no longer covers the cached " +
			"entry.",
			"If owner-scoped caching is intended, switch to IOwnerCacheableLookupOperation<T> " +
			"— the framework composes the OwnerId and authentication boundary into the cache key. " +
			"Otherwise, drop ICacheableOperation; per-caller authorization decisions cannot share " +
			"a cache entry safely.");

		public static IssueDefinition Summary(int operationCount, int domainCount, int permissionCount) => new(
			$"Grant system active: {operationCount} granted operation(s) across " +
			$"{domainCount} domain(s) using {permissionCount} distinct permission(s).",
			null);

		public static IssueDefinition SummaryOnClient(int operationCount, int domainCount, int permissionCount) => new(
			$"Grants declared: {operationCount} granted operation(s) across " +
			$"{domainCount} domain(s) using {permissionCount} distinct permission(s), enforced by the server.",
			null);

	}

	/// <inheritdoc/>
	public AnalysisReport Analyze(AnalysisContext context) {

		ArgumentNullException.ThrowIfNull(context);
		var domainModel = context.Model;

		var issues = new List<AnalysisIssue>();
		var metrics = new Dictionary<string, int>();

		var allOperations = domainModel.GetAllOperations();

		var grantedOperations = allOperations.Where(r => r.IsGranted).ToList();
		var grantDomains = grantedOperations
			.Where(r => r.GrantDomain is not null)
			.Select(r => r.GrantDomain!)
			.Distinct(StringComparer.OrdinalIgnoreCase)
			.ToList();

		var grantProviderRegistered = domainModel.IsOperationGrantProviderRegistered;

		// A client that registers no provider does not run the grant gate; the server
		// handling the operation does. A client that registers one is analyzed as a server is.
		var enforcedByServer = context.IsClientRuntime && !grantProviderRegistered;

		// Granted operations without [RequiresGrant].
		//
		// Self-scoped operations are excluded: they enforce access via identity
		// matching (ExternalId == UserId), so a missing permission gate is not an
		// enforcement gap. They are reported below at Info severity with
		// "permissions are optional" semantics.
		var missingPermissions = grantedOperations
			.Where(r => !r.IsSelfScoped)
			.Where(r => r.Permissions.Count == 0)
			.ToList();

		if (missingPermissions.Count > 0) {
			issues.Add(Issues.MissingPermissions(missingPermissions.Count)
				.ToIssue(Area, IssueSeverity.Warning, [.. missingPermissions.Select(TypeName)]));
		}

		// [RequiresGrant] on non-granted operations.
		var permissionsWithoutGrants = allOperations
			.Where(r => !r.IsGranted && r.Permissions.Count > 0)
			.ToList();

		if (permissionsWithoutGrants.Count > 0) {
			issues.Add(Issues.PermissionsWithoutGrants(permissionsWithoutGrants.Count)
				.ToIssue(Area, IssueSeverity.Info, [.. permissionsWithoutGrants.Select(TypeName)]));
		}

		// Granted operations without an operation authorizer.
		var grantedWithoutAuthorizer = grantedOperations
			.Where(r => !r.IsProtected)
			.ToList();

		if (grantedWithoutAuthorizer.Count > 0) {
			var issue = enforcedByServer
				? Issues.GrantedWithoutAuthorizerOnClient(grantedWithoutAuthorizer.Count)
				: Issues.GrantedWithoutAuthorizer(grantedWithoutAuthorizer.Count);
			issues.Add(issue.ToIssue(Area, IssueSeverity.Info, [.. grantedWithoutAuthorizer.Select(TypeName)]));
		}

		// Mixed authorization within a domain.
		DetectMixedAuthorizationDomains(allOperations, grantDomains, issues);

		// No IOperationGrantProvider registered.
		if (grantedOperations.Count > 0 && !grantProviderRegistered) {
			issues.Add(enforcedByServer
				? Issues.GrantsEnforcedByServer(grantedOperations.Count).ToIssue(Area, IssueSeverity.Info)
				: Issues.NoGrantProvider(grantedOperations.Count).ToIssue(Area, IssueSeverity.Error));
		}

		// Self-scoped operations.
		var selfScoped = grantedOperations.Where(r => r.IsSelfScoped).ToList();

		if (selfScoped.Count > 0) {
			issues.Add(Issues.SelfScoped(selfScoped.Count)
				.ToIssue(Area, IssueSeverity.Info, [.. selfScoped.Select(TypeName)]));
		}

		// Self-scoped operations without permissions.
		var selfScopedNoPermissions = selfScoped
			.Where(r => r.Permissions.Count == 0)
			.ToList();

		if (selfScopedNoPermissions.Count > 0) {
			issues.Add(Issues.SelfScopedWithoutPermissions(selfScopedNoPermissions.Count)
				.ToIssue(Area, IssueSeverity.Info, [.. selfScopedNoPermissions.Select(TypeName)]));
		}

		// Cross-feature permissions.
		var crossFeature = grantedOperations
			.Where(r => r.Permissions.Count >= 2)
			.Where(r => r.Permissions.Select(p => p.Feature).Distinct(StringComparer.OrdinalIgnoreCase).Count() > 1)
			.ToList();

		if (crossFeature.Count > 0) {
			issues.Add(Issues.CrossFeaturePermissions(crossFeature.Count)
				.ToIssue(Area, IssueSeverity.Warning, [.. crossFeature.Select(TypeName)]));
		}

		// Unsafe ICacheableOperation + grant interface combinations.
		//
		// SAFE:   IOwnerCacheableLookupOperation<T> — designed for this combination;
		//         framework composes {owner}:{boundary}:{CacheKey}, adding tenant scope.
		// UNSAFE: any other IGrantable*Base + ICacheableOperation — shared cache entry
		//         spans callers with potentially different grant scopes, causing leaks.
		var unsafeCacheableGrants = allOperations
			.Where(r => r.IsGranted && r.IsCacheableQuery)
			.Where(r => !typeof(IOwnerCacheableLookupOperation<>)
				.IsAssignableFromGenericInterface(r.OperationType))
			.ToList();

		if (unsafeCacheableGrants.Count > 0) {
			issues.Add(Issues.UnsafeCacheableGrants(unsafeCacheableGrants.Count)
				.ToIssue(Area, IssueSeverity.Error, [.. unsafeCacheableGrants.Select(TypeName)]));
		}

		var permissionCount = grantedOperations
			.SelectMany(r => r.Permissions)
			.Select(p => p.ToString())
			.Distinct(StringComparer.OrdinalIgnoreCase)
			.Count();

		metrics[Area.Metric("GrantedOperationCount")] = grantedOperations.Count;
		metrics[Area.Metric("GrantFeatureCount")] = grantDomains.Count;
		metrics[Area.Metric("TotalPermissionCount")] = permissionCount;
		metrics[Area.Metric("MissingPermissionCount")] = missingPermissions.Count;
		metrics[Area.Metric("PermissionsWithoutGrantsCount")] = permissionsWithoutGrants.Count;
		metrics[Area.Metric("GrantProviderRegistered")] = grantProviderRegistered ? 1 : 0;
		metrics[Area.Metric("SelfScopedCount")] = selfScoped.Count;
		metrics[Area.Metric("CrossFeaturePermissionCount")] = crossFeature.Count;
		metrics[Area.Metric("UnsafeCacheableGrantCount")] = unsafeCacheableGrants.Count;

		if (grantedOperations.Count > 0) {
			var summary = enforcedByServer
				? Issues.SummaryOnClient(grantedOperations.Count, grantDomains.Count, permissionCount)
				: Issues.Summary(grantedOperations.Count, grantDomains.Count, permissionCount);
			issues.Add(summary.ToIssue(Area, IssueSeverity.Info, grantDomains));
		}

		return AnalysisReport.ForCategory(Area.Name, issues, metrics);

	}

	/// <summary>
	/// Detects domain boundaries where some authorizable operations are granted and others
	/// are not — may indicate an incomplete migration to grants.
	/// </summary>
	private static void DetectMixedAuthorizationDomains(
		IReadOnlyList<OperationTypeInfo> allOperations,
		List<string> grantDomains,
		List<AnalysisIssue> issues) {

		if (grantDomains.Count == 0) {
			return;
		}

		// Group authorizable operations by DomainBoundary, then check if the boundary
		// has both granted and non-granted operations
		var authorizableByBoundary = allOperations
			.Where(r => r.RequiresAuthorization)
			.GroupBy(r => r.DomainBoundary, StringComparer.OrdinalIgnoreCase);

		foreach (var group in authorizableByBoundary) {
			var granted = group.Where(r => r.IsGranted).ToList();
			var nonGranted = group.Where(r => !r.IsGranted).ToList();

			if (granted.Count > 0 && nonGranted.Count > 0) {
				issues.Add(Issues.MixedAuthorizationDomain(group.Key, granted.Count, nonGranted.Count)
					.ToIssue(Area, IssueSeverity.Info, [.. nonGranted.Select(TypeName)]));
			}
		}

	}

	private static string TypeName(OperationTypeInfo r) =>
		r.OperationType.FullName ?? r.OperationType.Name;

}
