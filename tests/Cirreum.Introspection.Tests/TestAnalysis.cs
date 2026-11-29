namespace Cirreum.Introspection.Tests;

using Cirreum.Authorization;
using Cirreum.Introspection.Modeling;
using Cirreum.Introspection.Modeling.Types;

/// <summary>
/// Builds the model and context analyzers are tested against.
/// </summary>
internal static class TestAnalysis {

	/// <summary>
	/// A domain model that reports <paramref name="operations"/> and nothing else.
	/// </summary>
	public static IDomainModel Model(params OperationTypeInfo[] operations) {
		var model = Substitute.For<IDomainModel>();
		model.GetAllOperations().Returns(operations);
		model.GetAuthorizableOperations().Returns([.. operations.Where(o => !o.IsAnonymous)]);
		model.GetAnonymousOperations().Returns([.. operations.Where(o => o.IsAnonymous)]);
		model.GetPolicyRules().Returns([]);
		model.GetAuthorizationRules().Returns([]);
		model.GetAuthorizationConstraintTypes().Returns([]);
		model.GetProtectedResourceTypes().Returns([]);
		model.GetTypesWithRegisteredAccessEntryProvider().Returns(new HashSet<Type>());
		return model;
	}

	public static AnalysisContext Context(
		IDomainModel model,
		DomainRuntimeType runtime = DomainRuntimeType.WebApi,
		AnalysisOptions? options = null) {

		var environment = Substitute.For<IDomainEnvironment>();
		environment.RuntimeType.Returns(runtime);

		return new AnalysisContext(
			model,
			environment,
			Substitute.For<IAuthorizationRoleRegistry>(),
			options ?? AnalysisOptions.Default);
	}

	/// <summary>
	/// An owner-scoped granted operation with no operation authorizer.
	/// </summary>
	public static OperationTypeInfo Granted(Type operationType, bool isProtected = false) => new(
		OperationType: operationType,
		DomainBoundary: "Widgets",
		OperationKind: "Commands",
		IsAnonymous: false,
		IsCacheableQuery: false,
		IsProtected: isProtected,
		RequiresAuthorization: true,
		AuthorizerType: null,
		Rules: [],
		IsGranted: true,
		GrantDomain: "widgets",
		GrantableKind: "Mutate",
		IsSelfScoped: false,
		Permissions: PermissionSet.Empty);

}
