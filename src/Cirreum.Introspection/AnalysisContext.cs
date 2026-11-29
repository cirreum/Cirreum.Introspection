namespace Cirreum.Introspection;

using Cirreum.Authorization;
using Cirreum.Introspection.Modeling;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// The inputs every <see cref="IDomainAnalyzer"/> analyzes with.
/// </summary>
/// <param name="Model">The domain model.</param>
/// <param name="Environment">The environment the analysis runs in.</param>
/// <param name="RoleRegistry">The authorization role registry.</param>
/// <param name="Options">The analysis options.</param>
public sealed record AnalysisContext(
	IDomainModel Model,
	IDomainEnvironment Environment,
	IAuthorizationRoleRegistry RoleRegistry,
	AnalysisOptions Options) {

	/// <summary>
	/// Gets a value indicating whether the analysis runs in a client runtime
	/// (<see cref="DomainRuntimeType.BlazorWasm"/> or <see cref="DomainRuntimeType.MauiHybrid"/>).
	/// </summary>
	/// <remarks>
	/// A client shares the domain's operation types with the server that handles them, and
	/// does not register the server-side enforcement services for them.
	/// </remarks>
	public bool IsClientRuntime =>
		this.Environment.RuntimeType is DomainRuntimeType.BlazorWasm or DomainRuntimeType.MauiHybrid;

	/// <summary>
	/// Creates a context from the services registered in <paramref name="services"/>.
	/// </summary>
	/// <param name="services">The provider to resolve the model, environment, and role registry from.</param>
	/// <param name="options">The analysis options, or <see langword="null"/> for <see cref="AnalysisOptions.Default"/>.</param>
	/// <returns>The context.</returns>
	public static AnalysisContext Create(IServiceProvider services, AnalysisOptions? options = null) {
		ArgumentNullException.ThrowIfNull(services);
		return new AnalysisContext(
			services.GetRequiredService<IDomainModel>(),
			services.GetRequiredService<IDomainEnvironment>(),
			services.GetRequiredService<IAuthorizationRoleRegistry>(),
			options ?? AnalysisOptions.Default);
	}

}
