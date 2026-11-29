namespace Cirreum.Introspection.Tests.Analyzers;

using Cirreum.Authorization;
using Cirreum.Introspection.Analyzers;
using Cirreum.Introspection.Modeling.Types;

public sealed class AuthorizableOperationAnalyzerTests {

	// A self-scoped operation (e.g. ISelfLookupOperation<User>): it implements
	// IAuthorizableOperationBase (RequiresAuthorization) but is authorized by the grant
	// pipeline's self rule (ExternalId == UserId), so it has no IAuthorizer<T> (IsProtected
	// == false, IsGranted == true). This is the shape that GetUser / GetUserByExternalId take.
	private static OperationTypeInfo SelfScopedGranted(Type operationType) => new(
		OperationType: operationType,
		DomainBoundary: "Users",
		OperationKind: "Queries",
		IsAnonymous: false,
		IsCacheableQuery: false,
		IsProtected: false,
		RequiresAuthorization: true,
		AuthorizerType: null,
		Rules: [],
		IsGranted: true,
		GrantDomain: "users",
		GrantableKind: "Self",
		IsSelfScoped: true,
		Permissions: PermissionSet.Empty);

	// A plain IAuthorizableOperation<T> with no authorizer and no grant participation. This
	// genuinely will fail authorization and MUST still be flagged.
	private static OperationTypeInfo PlainUnprotected(Type operationType) => new(
		OperationType: operationType,
		DomainBoundary: "Widgets",
		OperationKind: "Commands",
		IsAnonymous: false,
		IsCacheableQuery: false,
		IsProtected: false,
		RequiresAuthorization: true,
		AuthorizerType: null,
		Rules: [],
		IsGranted: false,
		Permissions: PermissionSet.Empty);

	private static AnalysisReport Analyze(params OperationTypeInfo[] operations) =>
		new AuthorizableOperationAnalyzer().Analyze(TestAnalysis.Context(TestAnalysis.Model(operations)));

	[Fact]
	public void Self_scoped_granted_operation_without_authorizer_produces_no_error() {
		var report = Analyze(
			SelfScopedGranted(typeof(GetUser)),
			SelfScopedGranted(typeof(GetUserByExternalId)));

		report.GetSummary().Passed.Should().BeTrue();
		report.Issues.Should().NotContain(i => i.Severity == IssueSeverity.Error);
	}

	[Fact]
	public void Plain_authorizable_operation_without_authorizer_still_produces_error() {
		var report = Analyze(PlainUnprotected(typeof(DeleteWidget)));

		var error = report.Issues.Should().ContainSingle(i => i.Severity == IssueSeverity.Error).Subject;
		error.Description.Should().Contain("have no authorizer defined");
		error.RelatedTypeNames.Should().Contain(typeof(DeleteWidget).FullName);
	}

	[Fact]
	public void Error_names_only_the_plain_operation_not_the_granted_one() {
		var report = Analyze(
			SelfScopedGranted(typeof(GetUser)),
			PlainUnprotected(typeof(DeleteWidget)));

		var error = report.Issues.Should().ContainSingle(i => i.Severity == IssueSeverity.Error).Subject;
		error.RelatedTypeNames.Should().ContainSingle().Which.Should().Be(typeof(DeleteWidget).FullName);
		error.RelatedTypeNames.Should().NotContain(typeof(GetUser).FullName);
	}

	// Fake operation marker types — the analyzer reads the OperationTypeInfo fields set above
	// and only uses these Types for their names, so they need no interface implementations.
	private sealed record GetUser;
	private sealed record GetUserByExternalId;
	private sealed record DeleteWidget;

}
