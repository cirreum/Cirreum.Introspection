namespace Cirreum.Introspection;

/// <summary>
/// A category of analysis: the name issues are reported under and the prefix of its metric keys.
/// </summary>
/// <param name="Name">The display name.</param>
/// <param name="MetricPrefix">The prefix of every metric key in the category, including its trailing separator.</param>
public sealed record AnalysisCategory(string Name, string MetricPrefix) {

	/// <summary>
	/// Returns the key of the metric named <paramref name="name"/> in this category.
	/// </summary>
	/// <param name="name">The metric name.</param>
	/// <returns>The metric key.</returns>
	public string Metric(string name) => this.MetricPrefix + name;

}
