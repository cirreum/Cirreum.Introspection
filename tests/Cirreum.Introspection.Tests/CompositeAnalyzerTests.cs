namespace Cirreum.Introspection.Tests;

/// <summary>
/// The composite runs analyzers in order, skips excluded categories by each analyzer's own
/// <see cref="IDomainAnalyzer.Category"/>, and hands every analyzer the same context.
/// </summary>
public sealed class CompositeAnalyzerTests {

	private sealed class RecordingAnalyzer(string category) : IDomainAnalyzer {

		public AnalysisContext? Received { get; private set; }

		public string Category => category;

		public AnalysisReport Analyze(AnalysisContext context) {
			this.Received = context;
			return AnalysisReport.ForCategory(
				category,
				[new AnalysisIssue(category, IssueSeverity.Info, $"{category} ran", [])]);
		}

	}

	[Fact]
	public void Runs_every_analyzer_with_the_supplied_context() {
		var first = new RecordingAnalyzer("First");
		var second = new RecordingAnalyzer("Second");
		var context = TestAnalysis.Context(TestAnalysis.Model());

		var report = new CompositeAnalyzer([first, second]).AnalyzeAll(context);

		first.Received.Should().BeSameAs(context);
		second.Received.Should().BeSameAs(context);
		report.Issues.Select(i => i.Description).Should().Equal("First ran", "Second ran");
		report.AnalyzerCategories.Should().BeEquivalentTo(["First", "Second"]);
	}

	[Fact]
	public void Skips_an_analyzer_whose_category_is_excluded() {
		var kept = new RecordingAnalyzer("Kept");
		var excluded = new RecordingAnalyzer("Excluded");
		var context = TestAnalysis.Context(
			TestAnalysis.Model(),
			options: new AnalysisOptions { ExcludedCategories = ["Excluded"] });

		var report = new CompositeAnalyzer([kept, excluded]).AnalyzeAll(context);

		excluded.Received.Should().BeNull();
		report.Issues.Should().ContainSingle().Which.Category.Should().Be("Kept");
	}

	[Fact]
	public void Every_default_analyzer_can_be_excluded_by_its_category() {
		var analyzers = DomainAnalyzerProvider.GetDefaultAnalyzers();
		var context = TestAnalysis.Context(
			TestAnalysis.Model(),
			options: new AnalysisOptions { ExcludedCategories = [.. analyzers.Select(a => a.Category)] });

		var report = new CompositeAnalyzer(analyzers).AnalyzeAll(context);

		report.Issues.Should().BeEmpty();
		report.Metrics.Should().BeEmpty();
		report.AnalyzerCategories.Should().BeEmpty();
	}

	[Fact]
	public void Default_analyzers_cover_each_built_in_category_exactly_once() {
		var categories = DomainAnalyzerProvider.GetDefaultAnalyzers().Select(a => a.Category);

		categories.Should().BeEquivalentTo(AnalysisCategories.All.Select(c => c.Name));
	}

	[Fact]
	public void Default_analyzers_report_under_their_own_category_and_metric_prefix() {
		var context = TestAnalysis.Context(TestAnalysis.Model());

		foreach (var analyzer in DomainAnalyzerProvider.GetDefaultAnalyzers()) {
			var category = AnalysisCategories.All.Single(c => c.Name == analyzer.Category);
			var report = analyzer.Analyze(context);

			report.AnalyzerCategories.Should().Equal(category.Name);
			report.Issues.Should().OnlyContain(i => i.Category == category.Name);
			report.Metrics.Keys.Should().OnlyContain(k => k.StartsWith(category.MetricPrefix));
		}
	}

	[Fact]
	public void Metric_keys_resolve_to_the_category_that_produced_them() {
		foreach (var category in AnalysisCategories.All) {
			var key = category.Metric("SomeCount");

			MetricCategories.GetMetricCategoryDisplayName(key).Should().Be(category.Name);
			MetricCategories.GetMetricName(key).Should().Be("SomeCount");
		}

		MetricCategories.GetMetricCategoryDisplayName("Custom.Count").Should().Be("General");
	}

}
