namespace Cirreum.Introspection.Tests.Analyzers;

using Cirreum.Introspection.Analyzers;

/// <summary>
/// A missing grant provider is an error where grants are enforced, and a statement of fact
/// on a client that shares the granted operation types with the server enforcing them.
/// </summary>
public sealed class GrantedOperationAnalyzerTests {

	private static AnalysisReport Analyze(DomainRuntimeType runtime, bool providerRegistered, bool isProtected = false) {
		var model = TestAnalysis.Model(
			TestAnalysis.Granted(typeof(CreateWidget), isProtected),
			TestAnalysis.Granted(typeof(UpdateWidget), isProtected));
		model.IsOperationGrantProviderRegistered.Returns(providerRegistered);
		return new GrantedOperationAnalyzer().Analyze(TestAnalysis.Context(model, runtime));
	}

	[Theory]
	[InlineData(DomainRuntimeType.WebApi)]
	[InlineData(DomainRuntimeType.WebApp)]
	[InlineData(DomainRuntimeType.Function)]
	[InlineData(DomainRuntimeType.Console)]
	public void Missing_provider_is_an_error_where_grants_are_enforced(DomainRuntimeType runtime) {
		var report = Analyze(runtime, providerRegistered: false);

		var error = report.Issues.Should().ContainSingle(i => i.Severity == IssueSeverity.Error).Subject;
		error.Description.Should().Contain("no IOperationGrantProvider is registered");
		error.Recommendation.Should().Contain("AddOperationGrants");
		report.GetSummary().Passed.Should().BeFalse();
	}

	[Theory]
	[InlineData(DomainRuntimeType.BlazorWasm)]
	[InlineData(DomainRuntimeType.MauiHybrid)]
	public void Missing_provider_on_a_client_is_reported_as_enforced_by_the_server(DomainRuntimeType runtime) {
		var report = Analyze(runtime, providerRegistered: false);

		report.Issues.Should().NotContain(i => i.Severity == IssueSeverity.Error);
		report.GetSummary().Passed.Should().BeTrue();

		var info = report.Issues.Should()
			.ContainSingle(i => i.Description.Contains("registers no IOperationGrantProvider")).Subject;
		info.Severity.Should().Be(IssueSeverity.Info);
		info.Description.Should().Contain("enforced by the server");
		info.Recommendation.Should().BeNull();
	}

	[Fact]
	public void Client_report_never_tells_the_reader_to_register_a_provider() {
		var report = Analyze(DomainRuntimeType.BlazorWasm, providerRegistered: false);

		report.Issues.Should().NotContain(i =>
			i.Recommendation != null && i.Recommendation.Contains("AddOperationGrants"));
	}

	[Fact]
	public void Grants_only_operations_on_a_client_are_not_described_as_grant_evaluated() {
		var report = Analyze(DomainRuntimeType.BlazorWasm, providerRegistered: false);

		var issue = report.Issues.Should()
			.ContainSingle(i => i.Description.Contains("without an operation authorizer")).Subject;
		issue.Description.Should().Contain("does not run grant evaluation");
		issue.Recommendation.Should().NotContain("safely ignored");
		issue.RelatedTypeNames.Should().BeEquivalentTo([typeof(CreateWidget).FullName, typeof(UpdateWidget).FullName]);
	}

	[Fact]
	public void Grants_only_operations_on_a_server_keep_the_grants_only_guidance() {
		var report = Analyze(DomainRuntimeType.WebApi, providerRegistered: true);

		var issue = report.Issues.Should()
			.ContainSingle(i => i.Description.Contains("without an operation authorizer")).Subject;
		issue.Description.Should().Contain("Grant evaluation (Stage 1, Step 0) runs");
		issue.Recommendation.Should().Contain("safely ignored");
	}

	[Fact]
	public void Client_that_registers_a_provider_is_analyzed_as_a_server_is() {
		var report = Analyze(DomainRuntimeType.BlazorWasm, providerRegistered: true);

		report.Issues.Should().NotContain(i => i.Description.Contains("enforced by the server"));
		report.Issues.Should().Contain(i => i.Description.StartsWith("Grant system active"));
	}

	[Fact]
	public void Summary_on_a_client_says_grants_are_declared_not_active() {
		var report = Analyze(DomainRuntimeType.BlazorWasm, providerRegistered: false);

		report.Issues.Should().NotContain(i => i.Description.StartsWith("Grant system active"));
		report.Issues.Should().Contain(i => i.Description.StartsWith("Grants declared"));
	}

	[Fact]
	public void Provider_registration_is_reported_in_the_metrics_on_every_runtime() {
		var server = Analyze(DomainRuntimeType.WebApi, providerRegistered: true);
		var client = Analyze(DomainRuntimeType.BlazorWasm, providerRegistered: false);

		var key = AnalysisCategories.GrantedOperations.Metric("GrantProviderRegistered");
		server.Metrics[key].Should().Be(1);
		client.Metrics[key].Should().Be(0);
	}

	[Fact]
	public void No_issue_text_uses_the_retired_phase_vocabulary() {
		foreach (var runtime in new[] { DomainRuntimeType.WebApi, DomainRuntimeType.BlazorWasm }) {
			var report = Analyze(runtime, providerRegistered: false);
			report.Issues.Should().NotContain(i =>
				i.Description.Contains("Phase") || (i.Recommendation != null && i.Recommendation.Contains("Phase")));
		}
	}

	private sealed record CreateWidget;
	private sealed record UpdateWidget;

}
