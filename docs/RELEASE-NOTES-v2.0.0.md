# Cirreum.Introspection 2.0.0 — One analyzer shape, and a client view that tells the truth

## Why this release exists

Two things came together.

A Blazor WebAssembly application running the authorization visualizer saw an Error: granted
operations were found but no `IOperationGrantProvider` was registered. The application was
configured correctly. Its shared domain assembly declares the granted operations, so the client
scan finds them, but the client sends them to an API, and the API is where grants are enforced. The
recommendation printed beside the error — register a provider — was the wrong thing to do on a
client.

Fixing that needed the runtime type in analyzers that did not have it, and the analyzers had no
common way to receive it. Each took its inputs through its own constructor, two took options
through a second interface, and category exclusion worked by reflecting for a field by name. This
release settles all of that at once.

## What's new

### Every analyzer takes an `AnalysisContext`

```csharp
public interface IDomainAnalyzer {
    string Category { get; }
    AnalysisReport Analyze(AnalysisContext context);
}

public sealed record AnalysisContext(
    IDomainModel Model,
    IDomainEnvironment Environment,
    IAuthorizationRoleRegistry RoleRegistry,
    AnalysisOptions Options);
```

Analyzers are stateless and constructed without arguments. `IDomainAnalyzerWithOptions` is gone;
options are on the context. `Category` replaces the `AnalyzerCategory` constant and the reflection
that read it, so an analyzer cannot be written in a way that escapes
`AnalysisOptions.ExcludedCategories`.

```csharp
var context = AnalysisContext.Create(services, options);
var report = DomainAnalyzerProvider.CreateAnalyzer().AnalyzeAll(context);
```

### Categories are defined once

`AnalysisCategories` holds each built-in category's display name and metric-key prefix. Analyzers,
`MetricCategories`, and the formatters all read from it.

### A client runtime is analyzed as a client

Server-side enforcement that a client does not register is reported as enforced by the server, at
Info, in four places:

| Output | v1 on a client | v2 on a client |
|---|---|---|
| Granted operations, no provider | Error: register a provider | Info: enforced by the server |
| Granted operations, no operation authorizer | "Grant evaluation runs… can be safely ignored" | "This client runtime does not run grant evaluation" |
| Protected resources, no access-entry provider | "Checks will fail at runtime" | Enforced by the server |
| Generated Markdown and HTML | Provider "Missing", red, "Critical" | "Server-enforced" |

"Client" means `BlazorWasm` or `MauiHybrid` **and** the service in question is not registered. A
client that registers its own grant provider or resource access evaluator is analyzed exactly as a
server is.

### The pipeline is named the way the evaluator names it

Issue text and generated documentation now say Stage 1 Step 0 (grants), Stage 1 Step 1
(constraints), Stage 2 (operation authorizers), and Stage 3 (policies). They previously said
"Phase", numbered one step higher.

## Compatibility

Breaking for code that implements `IDomainAnalyzer`, constructs analyzers or the composite
directly, or reads `AnalyzerCategory` or the `MetricCategories` prefix constants.

Not breaking for code that calls `ValidateAuthorizationConfiguration`,
`CheckAuthorizationConfiguration`, `AnalyzeAuthorization`, `DomainSnapshot.Capture`, or
`IDomainDocumenter`. Category names, metric keys, and the snapshot's serialized shape are unchanged.

One behavioural difference to expect: a client application whose analysis failed only on the
grant-provider error now passes.

## See also

- [MIGRATION-v2.md](MIGRATION-v2.md) — find/replace tables and a custom-analyzer walkthrough
- [CHANGELOG.md](CHANGELOG.md)
