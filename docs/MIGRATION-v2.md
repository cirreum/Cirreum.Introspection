# Cirreum.Introspection v2.0.0 — Migration Guide

> **From:** v1.x &nbsp;•&nbsp; **To:** v2.0.0
>
> Migrating from an earlier major? See [MIGRATION-v1.md](MIGRATION-v1.md).

## Why v2

Analyzers were given their inputs three different ways. Most took the domain model in their
constructor, one also took the environment, one took the role registry, and two accepted options
through a second interface. Fixing the client-runtime findings in this release needed the
environment in two more analyzers, which would have been a third and fourth constructor shape.

Separately, `AnalysisOptions.ExcludedCategories` was applied by reflecting for a public static
field named `AnalyzerCategory` on each analyzer. An analyzer without that exact field was silently
never excluded.

v2 gives every analyzer the same inputs through one `AnalysisContext` and makes the category a
member of the interface.

**If you only call `ValidateAuthorizationConfiguration`, `CheckAuthorizationConfiguration`,
`AnalyzeAuthorization`, `DomainSnapshot.Capture`, or `IDomainDocumenter`, nothing changes for you.**
Those signatures are the same. This guide is for code that constructs analyzers, implements
`IDomainAnalyzer`, or reads the category and metric constants.

---

## Breaking Changes — Find/Replace Table

### Running the analysis

| v1.x | v2.0 | Notes |
|---|---|---|
| `DomainAnalyzerProvider.CreateAnalyzer(registry, model, services, options)` | `DomainAnalyzerProvider.CreateAnalyzer()` | The domain moves to the context. |
| `analyzer.AnalyzeAll()` | `analyzer.AnalyzeAll(context)` | |
| `DomainAnalyzerProvider.GetDefaultAnalyzers(registry, model, services)` | `DomainAnalyzerProvider.GetDefaultAnalyzers()` | |
| `DomainAnalyzerProvider.GetAnalyzers(registry, model, services, options)` | `GetDefaultAnalyzers()` | Exclusion happens in `CompositeAnalyzer.AnalyzeAll`. |
| `new CompositeAnalyzer(analyzers, options)` | `new CompositeAnalyzer(analyzers)` | Options are on the context. |

### Constructing an analyzer

| v1.x | v2.0 |
|---|---|
| `new GrantedOperationAnalyzer(model)` | `new GrantedOperationAnalyzer()` |
| `new PolicyValidatorAnalyzer(model, environment)` | `new PolicyValidatorAnalyzer()` |
| `new RoleHierarchyAnalyzer(registry)` | `new RoleHierarchyAnalyzer()` |
| `analyzer.Analyze()` | `analyzer.Analyze(context)` |
| `analyzer.Analyze(options)` | `analyzer.Analyze(context)` with `context.Options` |

The same applies to `AnonymousOperationAnalyzer`, `AuthorizableOperationAnalyzer`,
`AuthorizationConstraintAnalyzer`, `AuthorizationRuleAnalyzer`, and `ProtectedResourceAnalyzer`.

### Categories and metric keys

| v1.x | v2.0 |
|---|---|
| `GrantedOperationAnalyzer.AnalyzerCategory` | `AnalysisCategories.GrantedOperations.Name` |
| `PolicyValidatorAnalyzer.AnalyzerCategory` | `AnalysisCategories.PolicyValidators.Name` |
| `ProtectedResourceAnalyzer.AnalyzerCategory` | `AnalysisCategories.ObjectLevelAcl.Name` |
| `<Any>Analyzer.AnalyzerCategory` | `AnalysisCategories.<Category>.Name` |
| `MetricCategories.GrantedOperations` | `AnalysisCategories.GrantedOperations.MetricPrefix` |
| `$"{MetricCategories.GrantedOperations}Count"` | `AnalysisCategories.GrantedOperations.Metric("Count")` |
| `IDomainAnalyzerWithOptions` | `IDomainAnalyzer` |

The category names and metric keys themselves are unchanged, so stored reports, excluded-category
lists, and dashboards keyed on them keep working.

---

## New Capabilities

### `AnalysisContext`

```csharp
// Before
var analyzer = DomainAnalyzerProvider.CreateAnalyzer(registry, domainModel, services, options);
var report = analyzer.AnalyzeAll();

// After
var context = AnalysisContext.Create(services, options);
var report = DomainAnalyzerProvider.CreateAnalyzer().AnalyzeAll(context);
```

`AnalysisContext.Create` resolves `IDomainModel`, `IDomainEnvironment`, and
`IAuthorizationRoleRegistry` from the provider. Construct the record directly to supply your own.

`context.IsClientRuntime` is `true` for `BlazorWasm` and `MauiHybrid`.

### `IssueDefinition.ToIssue`

```csharp
// Before
issues.Add(new AnalysisIssue(
    Category: AnalyzerCategory,
    Severity: IssueSeverity.Warning,
    Description: issue.Description,
    RelatedTypeNames: [.. types],
    Recommendation: issue.Recommendation));

// After
issues.Add(issue.ToIssue(Area, IssueSeverity.Warning, [.. types]));
```

---

## Migration Walkthrough

### 1. Update the package reference

```xml
<PackageReference Include="Cirreum.Introspection" Version="2.0.0" />
```

### 2. Update a custom analyzer

```csharp
// Before
public class TenantAnalyzer(IDomainModel domainModel) : IDomainAnalyzer {

    public const string AnalyzerCategory = "Tenancy";

    public AnalysisReport Analyze() {
        var operations = domainModel.GetAllOperations();
        // ...
        return AnalysisReport.ForCategory(AnalyzerCategory, issues, metrics);
    }
}

// After
public class TenantAnalyzer : IDomainAnalyzer {

    private static readonly AnalysisCategory Area = new("Tenancy", "Tenancy.");

    public string Category => Area.Name;

    public AnalysisReport Analyze(AnalysisContext context) {
        var operations = context.Model.GetAllOperations();
        // ...
        return AnalysisReport.ForCategory(Area.Name, issues, metrics);
    }
}
```

An analyzer that implemented `IDomainAnalyzerWithOptions` reads `context.Options` instead of its
`options` parameter and drops the parameterless overload.

### 3. Update call sites that run a custom suite

```csharp
// Before
var composite = new CompositeAnalyzer(
    [.. DomainAnalyzerProvider.GetDefaultAnalyzers(registry, domainModel, services), new TenantAnalyzer(domainModel)],
    options);
var report = composite.AnalyzeAll();

// After
var composite = new CompositeAnalyzer(
    [.. DomainAnalyzerProvider.GetDefaultAnalyzers(), new TenantAnalyzer()]);
var report = composite.AnalyzeAll(AnalysisContext.Create(services, options));
```

### 4. Verify

```powershell
dotnet build
dotnet test
```

---

## What Didn't Change

- `ValidateAuthorizationConfiguration`, `CheckAuthorizationConfiguration`, and
  `AnalyzeAuthorization` on `IServiceProvider`.
- `DomainSnapshot.Capture` and the snapshot's serialized shape.
- `IDomainModel`, `IDomainDocumenter`, and `AddIntrospection()`.
- `AnalysisReport`, `AnalysisIssue`, `AnalysisOptions`, `AnalysisSummary`, and `IssueSeverity`.
- Category names and metric keys.
- `MetricCategories.GetMetricCategoryDisplayName` and `GetMetricName`.

## What Reads Differently

These are text changes in issues and generated documentation. Anything matching on the old wording
needs updating.

- **Pipeline vocabulary.** "Phase 1, Step 1" (grants) is "Stage 1, Step 0"; "Phase 1, Step 2"
  (constraints) is "Stage 1, Step 1"; "Phase 2" and "Phase 3" are "Stage 2" and "Stage 3".
- **Client runtimes.** In `BlazorWasm` and `MauiHybrid`, a missing `IOperationGrantProvider` is an
  Info issue ("enforced by the server") where it was an Error, and a report that failed on that
  error alone now passes. Missing `IAccessEntryProvider<T>` registrations are described the same way.
- **Policy metrics** are grouped under "Policy Validators" where they were under "Policy Validation".

## Downstream Package Impact

Packages and applications that only call the `IServiceProvider` extensions, capture a
`DomainSnapshot`, or use `IDomainDocumenter` need the version bump and nothing else. Code that
references `MetricCategories` prefix constants, an analyzer's `AnalyzerCategory`, or constructs
analyzers directly follows the tables above.
