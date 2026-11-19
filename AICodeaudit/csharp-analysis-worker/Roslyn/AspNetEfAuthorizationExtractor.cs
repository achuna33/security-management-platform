using AICodeaudit.CsharpAnalysisWorker.Facts;
using AICodeaudit.CsharpAnalysisWorker.Inventory;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AICodeaudit.CsharpAnalysisWorker.Roslyn;

public sealed class AspNetEfAuthorizationExtractor
{
    public const string Schema = "csharp-aspnet-ef-facts/1";
    public const string Adapter = "csharp-aspnet-ef/1";
    private static readonly HashSet<string> Terminals = new(StringComparer.Ordinal)
    {
        "ToList", "ToListAsync", "First", "FirstAsync", "FirstOrDefault", "FirstOrDefaultAsync",
        "Single", "SingleAsync", "SingleOrDefault", "SingleOrDefaultAsync", "Any", "AnyAsync", "Count", "CountAsync",
        "Find", "FindAsync", "Add", "AddAsync", "AddRange", "Update", "UpdateRange", "Remove", "RemoveRange", "ExecuteUpdateAsync", "ExecuteDeleteAsync"
    };
    private static readonly HashSet<string> Scopes = new(StringComparer.Ordinal) { "IgnoreQueryFilters", "AsNoTracking", "AsTracking" };
    private readonly SortedSet<string> debts = new(StringComparer.Ordinal);
    private readonly List<Dictionary<string, object?>> resources = new();
    private readonly List<Dictionary<string, object?>> operations = new();
    private readonly List<Dictionary<string, object?>> routes = new();
    private readonly Dictionary<string, List<TypeEntry>> types = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Dictionary<string, object?>> resourceByMember = new(StringComparer.Ordinal);
    private readonly Dictionary<(string, int, int), Dictionary<string, object?>> sourceCache = new();
    private int work;
    private long coordinateWork;
    private int bytesRead;

    private sealed record SourceFile(SyntaxTree Tree, string Relative, CompilationUnitSyntax Root, string Text, string Hash);
    private sealed record TypeEntry(ClassDeclarationSyntax Node, SourceFile File, string Namespace, string Name, List<UsingDirectiveSyntax> Imports);
    private sealed record Receiver(string Name, TypeEntry Context, SyntaxNode Declaration);

    public void Analyze(ProjectInventory inventory, FactsDocument facts,
        IReadOnlyList<(SyntaxTree Tree, string Relative, CompilationUnitSyntax Root)> parsed)
    {
        Gap("RUNTIME_INSTANCE_PRINCIPAL_TENANT_OBJECT_POLICY_AND_CONTROL_EFFECT_UNRESOLVED");
        Gap("FRAMEWORK_BINDING_VERSION_AND_BOOTSTRAP_UNRESOLVED");
        Gap("GLOBAL_FILTERS_TRACKING_SAVECHANGES_AND_MODEL_CONFIGURATION_UNRESOLVED");
        if (facts.AffectedFiles.Count > 0) Gap("INCREMENTAL_FACTS_NOT_A_COMPLETE_SCOPE");
        try
        {
            if (parsed.Count > 20000 || facts.Symbols.Count > 100000) throw new InvalidOperationException("FILE_OR_SYMBOL_SCOPE_BUDGET");
            CollectTypes(inventory, parsed);
            foreach (var group in types.Values)
                if (group.Count == 1) CollectResources(group[0]); else Gap("TYPE_DECLARATION_AMBIGUOUS");
            var methodSymbols = facts.Symbols.Where(symbol => Equals(symbol.GetValueOrDefault("kind"), "method"))
                .GroupBy(symbol => symbol.GetValueOrDefault("logicalId")?.ToString() ?? "", StringComparer.Ordinal)
                .Where(group => group.Key.Length > 0 && group.Key.Length <= 2048 && group.Count() == 1)
                .Select(group => group.Single()).Where(symbol => symbol.GetValueOrDefault("sourceBoundary") is Dictionary<string, object?>)
                .GroupBy(symbol => {
                    var boundary = (Dictionary<string, object?>)symbol["sourceBoundary"]!;
                    return (boundary.GetValueOrDefault("file"), boundary.GetValueOrDefault("byteStart"), boundary.GetValueOrDefault("byteEndExclusive"), boundary.GetValueOrDefault("sourceSha256"));
                }).ToDictionary(group => group.Key, group => group.ToList());
            foreach (var group in types.Values)
            {
                if (group.Count != 1) continue;
                var type = group[0]; var receivers = Receivers(type);
                foreach (var method in type.Node.Members.OfType<MethodDeclarationSyntax>())
                {
                    Charge();
                    if (method.Modifiers.Any(SyntaxKind.StaticKeyword) || method.TypeParameterList != null || method.Body == null && method.ExpressionBody == null) continue;
                    var handler = BindMethod(type, method, methodSymbols);
                    if (handler == null) { Gap("HANDLER_SYMBOL_OR_BOUNDARY_UNRESOLVED"); continue; }
                    CollectOperations(type, method, handler, receivers);
                    CollectRoutes(type, method, handler);
                }
            }
            var references = 0;
            if (!SourceBudget(resources, ref references) || !SourceBudget(operations, ref references) || !SourceBudget(routes, ref references))
                throw new InvalidOperationException("OUTPUT_SOURCE_REFERENCE_BUDGET");
        }
        catch (Exception failure) when (failure is InvalidOperationException or DecoderFallbackException or IOException or UnauthorizedAccessException)
        {
            resources.Clear(); operations.Clear(); routes.Clear(); Gap(failure is InvalidOperationException ? failure.Message : "SOURCE_READ_OR_ENCODING_UNSUPPORTED");
        }
        facts.BusinessRelationFacts = new Dictionary<string, object?> { ["schemaVersion"] = Schema, ["adapterVersion"] = Adapter,
            ["completeness"] = "PARTIAL", ["resources"] = resources, ["operations"] = operations, ["routes"] = routes, ["discoveryDebts"] = debts.ToList() };
        ProjectEntries(facts);
    }

    private void CollectTypes(ProjectInventory inventory, IReadOnlyList<(SyntaxTree Tree, string Relative, CompilationUnitSyntax Root)> parsed)
    {
        foreach (var (tree, relative, root) in parsed)
        {
            Charge();
            if (!relative.EndsWith(".cs", StringComparison.Ordinal) || relative.Length > 1024 || root.GetDiagnostics().Any(diagnostic => diagnostic.Severity == DiagnosticSeverity.Error))
            { Gap("SOURCE_EXTENSION_OR_PARSE_UNSUPPORTED"); continue; }
            var bytes = File.ReadAllBytes(Path.Combine(inventory.Root, relative)); bytesRead += bytes.Length;
            if (bytes.Length > 2097152 || bytesRead > 67108864) throw new InvalidOperationException("SOURCE_INPUT_BUDGET");
            var text = new UTF8Encoding(false, true).GetString(bytes);
            if (!string.Equals(text, tree.GetText().ToString(), StringComparison.Ordinal)) { Gap("SOURCE_ENCODING_OR_BOM_UNSUPPORTED"); continue; }
            var file = new SourceFile(tree, relative, root, text, Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant());
            foreach (var node in Nodes(root))
            {
                if (node is InvocationExpressionSyntax invocation && invocation.Expression is MemberAccessExpressionSyntax access
                    && access.Name.Identifier.ValueText.StartsWith("Map", StringComparison.Ordinal)) Gap("MINIMAL_API_OR_DYNAMIC_REGISTRATION_UNRESOLVED");
                if (node is not ClassDeclarationSyntax declaration) continue;
                var namespaces = declaration.Ancestors().OfType<BaseNamespaceDeclarationSyntax>().ToList();
                if (declaration.Ancestors().OfType<TypeDeclarationSyntax>().Any() || namespaces.Count > 1 || declaration.Modifiers.Any(SyntaxKind.PartialKeyword))
                { Gap("NESTED_OR_PARTIAL_TYPE_UNRESOLVED"); continue; }
                var nameSpace = namespaces.FirstOrDefault()?.Name.ToString() ?? "";
                var name = string.IsNullOrEmpty(nameSpace) ? declaration.Identifier.ValueText : nameSpace + "." + declaration.Identifier.ValueText;
                if (name.Length > 2048) { Gap("TYPE_NAME_BUDGET"); continue; }
                var imports = root.Usings.Concat(namespaces.SelectMany(scope => scope.Usings)).ToList();
                if (imports.Count > 128) throw new InvalidOperationException("IMPORT_SOURCE_LIST_BUDGET");
                if (imports.Any(import => import.Alias != null || import.GlobalKeyword.IsKind(SyntaxKind.GlobalKeyword)))
                { Gap("USING_ALIAS_OR_GLOBAL_SCOPE_UNRESOLVED"); continue; }
                var type = new TypeEntry(declaration, file, nameSpace, name, imports.Where(import => import.Alias == null
                    && !import.StaticKeyword.IsKind(SyntaxKind.StaticKeyword) && !import.GlobalKeyword.IsKind(SyntaxKind.GlobalKeyword)).ToList());
                if (!types.TryGetValue(name, out var group)) types[name] = group = new();
                group.Add(type);
            }
        }
    }

    private void CollectResources(TypeEntry type)
    {
        var import = Import(type, "Microsoft.EntityFrameworkCore");
        if (import == null || type.Node.BaseList == null || !type.Node.BaseList.Types.Any(parent => parent.Type.ToString() == "DbContext")) return;
        if (Resolve(type, "DbContext") != null) { Gap("FRAMEWORK_TYPE_SHADOWED"); return; }
        foreach (var group in type.Node.Members.OfType<PropertyDeclarationSyntax>().GroupBy(property => property.Identifier.ValueText, StringComparer.Ordinal))
        {
            if (group.Count() != 1) { Gap("DBSET_MEMBER_AMBIGUOUS"); continue; }
            var property = group.Single();
            Charge();
            if (property.Type is not GenericNameSyntax generic || generic.Identifier.ValueText != "DbSet" || generic.TypeArgumentList.Arguments.Count != 1) continue;
            if (property.Identifier.ValueText.Length > 256) { Gap("DBSET_NAME_BUDGET"); continue; }
            if (property.Modifiers.Any(SyntaxKind.StaticKeyword) || Resolve(type, "DbSet") != null) { Gap("STATIC_OR_SHADOWED_DBSET_UNRESOLVED"); continue; }
            var entity = Resolve(type, generic.TypeArgumentList.Arguments[0].ToString());
            if (entity == null) { Gap("DBSET_ENTITY_DECLARATION_UNRESOLVED"); continue; }
            if (resources.Count >= 4096) throw new InvalidOperationException("RESOURCE_BUDGET");
            var resource = new Dictionary<string, object?> { ["contextFqcn"] = type.Name, ["entityFqcn"] = entity.Name,
                ["dbSetName"] = property.Identifier.ValueText, ["declarationSource"] = Source(type, type.Node), ["dbSetSource"] = Source(type, property),
                ["entitySource"] = Source(entity, entity.Node), ["frameworkImportSource"] = Source(type, import),
                ["contextImportSources"] = type.Imports.Select(value => Source(type, value)).ToList(),
                ["relationship"] = "WORKER_REPORTED_DECLARED_DBSET_NOT_RUNTIME_ENTITY_OR_TABLE_PROOF" };
            resource["resourceId"] = Identity("csharp-dbset:", resource);
            var key = type.Name + "." + property.Identifier.ValueText;
            resourceByMember[key] = resource; resources.Add(resource);
        }
    }

    private Dictionary<string, Receiver> Receivers(TypeEntry type)
    {
        var candidates = new List<Receiver>();
        foreach (var field in type.Node.Members.OfType<FieldDeclarationSyntax>())
        {
            Charge(); if (field.Modifiers.Any(SyntaxKind.StaticKeyword)) continue;
            var context = Resolve(type, field.Declaration.Type.ToString());
            if (context == null) continue;
            foreach (var variable in field.Declaration.Variables) candidates.Add(new Receiver(variable.Identifier.ValueText, context, field));
        }
        foreach (var property in type.Node.Members.OfType<PropertyDeclarationSyntax>())
        {
            Charge(); if (property.Modifiers.Any(SyntaxKind.StaticKeyword)) continue;
            var context = Resolve(type, property.Type.ToString());
            if (context != null) candidates.Add(new Receiver(property.Identifier.ValueText, context, property));
        }
        return candidates.GroupBy(receiver => receiver.Name, StringComparer.Ordinal).Where(group => group.Count() == 1)
            .ToDictionary(group => group.Key, group => group.Single(), StringComparer.Ordinal);
    }

    private void CollectOperations(TypeEntry type, MethodDeclarationSyntax method, Dictionary<string, object?> handler, Dictionary<string, Receiver> receivers)
    {
        var invocations = Nodes(method).OfType<InvocationExpressionSyntax>().ToList();
        var shadowed = method.ParameterList.Parameters.Select(parameter => parameter.Identifier.ValueText)
            .Concat(Nodes(method).OfType<VariableDeclaratorSyntax>().Select(variable => variable.Identifier.ValueText)).ToHashSet(StringComparer.Ordinal);
        foreach (var invocation in invocations)
        {
            if (invocation.Expression is not MemberAccessExpressionSyntax terminal || !Terminals.Contains(terminal.Name.Identifier.ValueText)) continue;
            if (invocation.Ancestors().TakeWhile(parent => parent != method).Any(parent => parent is AnonymousFunctionExpressionSyntax or LocalFunctionStatementSyntax))
            { Gap("NESTED_OPERATION_UNRESOLVED"); continue; }
            var calls = new List<InvocationExpressionSyntax>(); ExpressionSyntax root = invocation;
            while (root is InvocationExpressionSyntax call && call.Expression is MemberAccessExpressionSyntax member)
            { Charge(); if (calls.Count >= 128) throw new InvalidOperationException("QUERY_CHAIN_DEPTH_BUDGET"); calls.Add(call); root = member.Expression; }
            calls.Reverse();
            if (root is not MemberAccessExpressionSyntax set || ReceiverName(set.Expression) is not { } receiverName || shadowed.Contains(receiverName) && set.Expression is IdentifierNameSyntax
                || !receivers.TryGetValue(receiverName, out var receiver) || !resourceByMember.TryGetValue(receiver.Context.Name + "." + set.Name.Identifier.ValueText, out var resource))
            { Gap("QUERY_RECEIVER_OR_ALIAS_UNRESOLVED"); continue; }
            var predicates = new List<Dictionary<string, object?>>(); var scopes = new List<Dictionary<string, object?>>(); var valid = true;
            foreach (var call in calls.Take(calls.Count - 1))
            {
                var name = ((MemberAccessExpressionSyntax)call.Expression).Name.Identifier.ValueText;
                if (name == "Where" && call.ArgumentList.Arguments.Count > 0) predicates.Add(new Dictionary<string, object?> { ["operator"] = name, ["source"] = Source(type, call), ["arguments"] = Arguments(type, call) });
                else if (Scopes.Contains(name)) scopes.Add(Source(type, call));
                else { valid = false; break; }
            }
            if (!valid) { Gap("QUERY_CHAIN_UNSUPPORTED"); continue; }
            if (operations.Count >= 10000) throw new InvalidOperationException("OPERATION_BUDGET");
            var saves = invocations.Where(call => call.Expression is MemberAccessExpressionSyntax access
                && access.Name.Identifier.ValueText is "SaveChanges" or "SaveChangesAsync" && ReceiverName(access.Expression) == receiverName
                && !call.Ancestors().TakeWhile(parent => parent != method).Any(parent => parent is AnonymousFunctionExpressionSyntax or LocalFunctionStatementSyntax))
                .Select(call => Source(type, call)).ToList();
            if (saves.Count > 128) throw new InvalidOperationException("SAVE_SOURCE_LIST_BUDGET");
            var operation = new Dictionary<string, object?>(handler) { ["resourceId"] = resource["resourceId"], ["api"] = terminal.Name.Identifier.ValueText,
                ["source"] = Source(type, invocation), ["receiverSource"] = Source(type, receiver.Declaration),
                ["handlerImportSources"] = type.Imports.Select(import => Source(type, import)).ToList(), ["argumentSources"] = Arguments(type, invocation),
                ["predicates"] = predicates, ["scopeSources"] = scopes, ["saveSources"] = saves,
                ["relationship"] = "WORKER_REPORTED_EF_CHAIN_NOT_OBJECT_POLICY_OR_EXECUTION_PROOF" };
            operation["operationId"] = Identity("csharp-ef-op:", operation); operations.Add(operation);
        }
    }

    private void CollectRoutes(TypeEntry type, MethodDeclarationSyntax method, Dictionary<string, object?> handler)
    {
        var import = Import(type, "Microsoft.AspNetCore.Mvc");
        if (import == null || !method.Modifiers.Any(SyntaxKind.PublicKeyword)
            || type.Node.BaseList == null || !type.Node.BaseList.Types.Any(parent => parent.Type.ToString() is "ControllerBase" or "Controller")) return;
        if (Resolve(type, "ControllerBase") != null || Resolve(type, "Controller") != null) { Gap("MVC_TYPE_SHADOWED"); return; }
        var attributes = method.AttributeLists.SelectMany(list => list.Attributes).ToList();
        if (attributes.Any(attribute => AttributeName(attribute) is "Route" or "RouteAttribute")) { Gap("METHOD_ROUTE_COMPOSITION_UNRESOLVED"); return; }
        var prefixes = type.Node.AttributeLists.SelectMany(list => list.Attributes).Where(attribute => AttributeName(attribute) is "Route" or "RouteAttribute").ToList();
        var prefixValues = new List<(string Path, List<Dictionary<string, object?>> Sources)>();
        if (prefixes.Count == 0) prefixValues.Add(("", new()));
        foreach (var prefix in prefixes)
            if (Template(prefix, false) is { } path) prefixValues.Add((path, new() { Source(type, prefix) })); else Gap("DYNAMIC_ROUTE_PREFIX_UNRESOLVED");
        foreach (var attribute in attributes)
        {
            Charge(); var name = AttributeName(attribute); if (name.EndsWith("Attribute", StringComparison.Ordinal)) name = name[..^9];
            if (!new[] { "HttpGet", "HttpPost", "HttpPut", "HttpPatch", "HttpDelete", "HttpHead", "HttpOptions" }.Contains(name)) continue;
            if (Resolve(type, name) != null || Resolve(type, name + "Attribute") != null) { Gap("MVC_ATTRIBUTE_SHADOWED"); continue; }
            var actionPath = Template(attribute, true); if (actionPath == null) { Gap("DYNAMIC_ROUTE_PATH_UNRESOLVED"); continue; }
            foreach (var prefix in prefixValues)
            {
                var controller = type.Node.Identifier.ValueText; if (controller.EndsWith("Controller", StringComparison.Ordinal)) controller = controller[..^10];
                var path = (actionPath.StartsWith('/') || actionPath.StartsWith("~/", StringComparison.Ordinal) ? actionPath.TrimStart('~') : prefix.Path + "/" + actionPath)
                    .Replace("[controller]", controller, StringComparison.Ordinal).Replace("[action]", method.Identifier.ValueText, StringComparison.Ordinal);
                path = "/" + path.Trim('/');
                if (path.Contains('[') || path.Length > 2048) { Gap("ROUTE_TEMPLATE_UNSUPPORTED"); continue; }
                if (routes.Count >= 5000) throw new InvalidOperationException("ROUTE_BUDGET");
                var authorization = type.Node.AttributeLists.SelectMany(list => list.Attributes).Concat(attributes)
                    .Where(value => AttributeName(value) is "Authorize" or "AuthorizeAttribute" or "AllowAnonymous" or "AllowAnonymousAttribute")
                    .Select(value => Source(type, value)).ToList();
                if (authorization.Count > 128) throw new InvalidOperationException("AUTHORIZATION_SOURCE_LIST_BUDGET");
                var route = new Dictionary<string, object?>(handler) { ["file"] = type.File.Relative, ["method"] = name[4..].ToUpperInvariant(),
                    ["path"] = path, ["source"] = Source(type, attribute), ["controllerSource"] = Source(type, type.Node),
                    ["mvcImportSource"] = Source(type, import), ["prefixSources"] = prefix.Sources, ["authorizationSources"] = authorization,
                    ["resolution"] = "WORKER_REPORTED_ATTRIBUTE_ROUTE_NOT_AUTHORIZATION_PIPELINE_PROOF" };
                route["routeId"] = Identity("csharp-route:", route); routes.Add(route);
            }
        }
    }

    private Dictionary<string, object?>? BindMethod(TypeEntry type, MethodDeclarationSyntax method,
        Dictionary<(object?, object?, object?, object?), List<Dictionary<string, object?>>> symbols)
    {
        Charge(); var source = Source(type, method);
        symbols.TryGetValue((type.File.Relative, source["byteStart"], source["byteEndExclusive"], type.File.Hash), out var matches);
        return matches?.Count == 1 && ((Dictionary<string, object?>)matches[0]["sourceBoundary"]!).GetValueOrDefault("bodyState")?.ToString() == "BODY_PRESENT"
            ? new Dictionary<string, object?> { ["handlerRef"] = matches[0]["logicalId"], ["handlerName"] = method.Identifier.ValueText,
            ["handlerLine"] = source["line"], ["handlerSource"] = source } : null;
    }

    private TypeEntry? Resolve(TypeEntry owner, string name)
    {
        name = name.Replace("global::", "", StringComparison.Ordinal).TrimEnd('?');
        var local = string.IsNullOrEmpty(owner.Namespace) ? name : owner.Namespace + "." + name;
        if (types.TryGetValue(local, out var localGroup)) return localGroup.Count == 1 ? localGroup[0] : null;
        var keys = new HashSet<string>(StringComparer.Ordinal) { name };
        foreach (var import in owner.Imports) keys.Add(import.Name + "." + name);
        var matches = keys.Where(types.ContainsKey).SelectMany(key => types[key]).ToList();
        return matches.Count == 1 ? matches[0] : null;
    }

    private static UsingDirectiveSyntax? Import(TypeEntry type, string name) => type.Imports.FirstOrDefault(import => import.Name?.ToString() == name);
    private static string AttributeName(AttributeSyntax attribute) => attribute.Name.ToString();
    private static string? ReceiverName(ExpressionSyntax expression) => expression switch
    { IdentifierNameSyntax identifier => identifier.Identifier.ValueText, MemberAccessExpressionSyntax { Expression: ThisExpressionSyntax } access => access.Name.Identifier.ValueText, _ => null };
    private static string? Template(AttributeSyntax attribute, bool emptyAllowed)
    {
        var arguments = attribute.ArgumentList?.Arguments.Where(argument => argument.NameColon == null && argument.NameEquals == null).ToList();
        if (arguments == null || arguments.Count == 0) return emptyAllowed ? "" : null;
        return arguments.Count == 1 && arguments[0].Expression is LiteralExpressionSyntax literal && literal.IsKind(SyntaxKind.StringLiteralExpression) ? literal.Token.ValueText : null;
    }

    private List<Dictionary<string, object?>> Arguments(TypeEntry type, InvocationExpressionSyntax call)
    {
        if (call.ArgumentList.Arguments.Count > 128) throw new InvalidOperationException("ARGUMENT_SOURCE_LIST_BUDGET");
        return call.ArgumentList.Arguments.Select(argument => Source(type, argument.Expression)).ToList();
    }

    private Dictionary<string, object?> Source(TypeEntry type, SyntaxNode node)
    {
        var file = type.File; var key = (file.Relative, node.SpanStart, node.Span.End);
        if (sourceCache.TryGetValue(key, out var source)) return source;
        coordinateWork += node.SpanStart + node.Span.End;
        if (coordinateWork > 67108864 || sourceCache.Count >= 100000) throw new InvalidOperationException("SOURCE_COORDINATE_BUDGET");
        var range = node.GetLocation().GetLineSpan();
        return sourceCache[key] = new Dictionary<string, object?> { ["file"] = file.Relative, ["sourceSha256"] = file.Hash,
            ["byteStart"] = Encoding.UTF8.GetByteCount(file.Text.AsSpan(0, node.SpanStart)), ["byteEndExclusive"] = Encoding.UTF8.GetByteCount(file.Text.AsSpan(0, node.Span.End)),
            ["line"] = range.StartLinePosition.Line + 1, ["column"] = range.StartLinePosition.Character + 1,
            ["endLine"] = range.EndLinePosition.Line + 1, ["endColumnExclusive"] = range.EndLinePosition.Character + 1, ["nodeKind"] = node.Kind().ToString() };
    }

    private IEnumerable<SyntaxNode> Nodes(SyntaxNode root) { foreach (var node in root.DescendantNodes()) { Charge(); yield return node; } }
    private void Charge() { if (++work > 2000000) throw new InvalidOperationException("AST_OR_BINDING_WORK_BUDGET"); }
    private void Gap(string reason) { if (debts.Count < 499) debts.Add(reason); else debts.Add("DISCOVERY_DEBT_BUDGET"); }
    private static string Identity(string prefix, object value) => prefix + Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(value))).ToLowerInvariant();
    private static bool SourceBudget(object? value, ref int references)
    {
        if (value is Dictionary<string, object?> map)
        {
            if (map.ContainsKey("sourceSha256") && ++references > 100000) return false;
            foreach (var nested in map.Values) if (!SourceBudget(nested, ref references)) return false;
        }
        else if (value is IEnumerable<Dictionary<string, object?>> list)
            foreach (var item in list) if (!SourceBudget(item, ref references)) return false;
        return true;
    }

    private void ProjectEntries(FactsDocument facts)
    {
        var projected = routes.GroupBy(route => (route["file"], ((Dictionary<string, object?>)route["source"]!)["line"], route["method"]))
            .ToDictionary(group => group.Key, group => new Queue<Dictionary<string, object?>>(group));
        foreach (var original in facts.Routes)
        {
            var key = (original.GetValueOrDefault("file"), original.GetValueOrDefault("line"), original.GetValueOrDefault("httpMethod"));
            if (!projected.TryGetValue(key, out var candidates) || candidates.Count == 0) continue;
            var route = candidates.Dequeue(); AddProjection(original, route);
        }
        foreach (var remaining in projected.Values)
            while (remaining.TryDequeue(out var route)) { var projectedRoute = new Dictionary<string, object?>(); AddProjection(projectedRoute, route); facts.Routes.Add(projectedRoute); }
    }

    private static void AddProjection(Dictionary<string, object?> target, Dictionary<string, object?> route)
    {
        target["framework"] = "aspnet-core"; target["method"] = route["method"]; target["path"] = route["path"];
        target.TryAdd("httpMethod", route["method"]); target.TryAdd("uri", route["path"]); target.TryAdd("action", route["handlerName"]);
        target["registrationFile"] = ((Dictionary<string, object?>)route["source"]!)["file"];
        target["registrationLine"] = ((Dictionary<string, object?>)route["source"]!)["line"];
        target["handlerLogicalId"] = route["handlerRef"]; target["file"] = route["file"]; target["line"] = route["handlerLine"];
        target["authorizationRouteId"] = route["routeId"]; target["authorizationContract"] = Adapter;
    }
}
