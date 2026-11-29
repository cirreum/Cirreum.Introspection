namespace Cirreum.Introspection.Analyzers;

internal static class GenericInterfaceExtensions {

	/// <summary>
	/// Returns <see langword="true"/> when <paramref name="candidate"/> implements a closed
	/// construction of the open generic interface <paramref name="openGenericInterface"/>
	/// (e.g., does the type implement <c>IOwnerCacheableLookupOperation&lt;&gt;</c> for any
	/// <c>T</c>).
	/// </summary>
	internal static bool IsAssignableFromGenericInterface(this Type openGenericInterface, Type candidate) {
		if (!openGenericInterface.IsGenericTypeDefinition || !openGenericInterface.IsInterface) {
			return false;
		}
		foreach (var iface in candidate.GetInterfaces()) {
			if (iface.IsGenericType && iface.GetGenericTypeDefinition() == openGenericInterface) {
				return true;
			}
		}
		return false;
	}

}
