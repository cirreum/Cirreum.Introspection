namespace Cirreum.Introspection;

/// <summary>
/// Resolves the parts of a metric key.
/// </summary>
public static class MetricCategories {

	private const string GeneralCategory = "General";

	/// <summary>
	/// Returns the display name of the built-in category that <paramref name="metricKey"/> belongs to.
	/// </summary>
	/// <param name="metricKey">The metric key.</param>
	/// <returns>
	/// The category's <see cref="AnalysisCategory.Name"/>, or <c>General</c> when the key belongs
	/// to no built-in category.
	/// </returns>
	public static string GetMetricCategoryDisplayName(string metricKey) {
		foreach (var category in AnalysisCategories.All) {
			if (metricKey.StartsWith(category.MetricPrefix, StringComparison.Ordinal)) {
				return category.Name;
			}
		}
		return GeneralCategory;
	}

	/// <summary>
	/// Returns the metric name in <paramref name="metricKey"/>, without its category prefix.
	/// </summary>
	/// <param name="metricKey">The metric key.</param>
	/// <returns>The metric name.</returns>
	public static string GetMetricName(string metricKey) {
		var lastDot = metricKey.LastIndexOf('.');
		return lastDot >= 0 ? metricKey[(lastDot + 1)..] : metricKey;
	}

}
