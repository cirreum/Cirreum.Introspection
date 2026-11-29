namespace Cirreum.Introspection.Tests.Analyzers;

using Cirreum.Introspection.Analyzers;

/// <summary>
/// Protected resource types without access-entry providers are a gap where object-level
/// checks run, and enforced by the server on a client that registers no evaluator.
/// </summary>
public sealed class ProtectedResourceAnalyzerTests {

	private static AnalysisReport Analyze(DomainRuntimeType runtime, bool evaluatorRegistered) {
		var model = TestAnalysis.Model();
		model.GetProtectedResourceTypes().Returns([typeof(Folder), typeof(Document)]);
		model.GetTypesWithRegisteredAccessEntryProvider().Returns(new HashSet<Type>());
		model.IsResourceAccessEvaluatorRegistered.Returns(evaluatorRegistered);
		return new ProtectedResourceAnalyzer().Analyze(TestAnalysis.Context(model, runtime));
	}

	[Fact]
	public void Missing_providers_with_an_evaluator_registered_is_a_warning() {
		var report = Analyze(DomainRuntimeType.WebApi, evaluatorRegistered: true);

		var issue = report.Issues.Should().ContainSingle(i => i.Severity == IssueSeverity.Warning).Subject;
		issue.Description.Should().Contain("will fail at runtime");
		issue.RelatedTypeNames.Should().BeEquivalentTo([typeof(Folder).FullName, typeof(Document).FullName]);
	}

	[Theory]
	[InlineData(DomainRuntimeType.BlazorWasm)]
	[InlineData(DomainRuntimeType.MauiHybrid)]
	public void Missing_providers_on_a_client_are_reported_as_enforced_by_the_server(DomainRuntimeType runtime) {
		var report = Analyze(runtime, evaluatorRegistered: false);

		var issue = report.Issues.Should().ContainSingle().Subject;
		issue.Severity.Should().Be(IssueSeverity.Info);
		issue.Description.Should().Contain("enforced by the server").And.NotContain("will fail at runtime");
		issue.Recommendation.Should().BeNull();
	}

	[Fact]
	public void Missing_providers_on_a_server_without_an_evaluator_keep_the_runtime_failure_wording() {
		var report = Analyze(DomainRuntimeType.WebApi, evaluatorRegistered: false);

		var issue = report.Issues.Should().ContainSingle().Subject;
		issue.Severity.Should().Be(IssueSeverity.Info);
		issue.Description.Should().Contain("will fail at runtime");
	}

	[Fact]
	public void Client_that_registers_an_evaluator_is_analyzed_as_a_server_is() {
		var report = Analyze(DomainRuntimeType.BlazorWasm, evaluatorRegistered: true);

		report.Issues.Should().Contain(i =>
			i.Severity == IssueSeverity.Warning && i.Description.Contains("will fail at runtime"));
	}

	private sealed record Folder;
	private sealed record Document;

}
