<!-- Generated from workflow sources by scripts/sync_client_workflow.py; do not edit directly. -->

# C# Profile

Apply this file only to C# source, C# assemblies/IL and ASP.NET applications in
addition to the generic profile.

## Runtime, build and deployment identity

- Detect solutions/projects, central package management, target frameworks,
  NuGet lock/asset files, publish output, single-file/self-contained builds,
  trimming, ReadyToRun/native AOT, `web.config`, `appsettings*.json`, user
  secrets, environment overrides and IIS/Kestrel hosting. Reconstruct the
  shipped assemblies, runtime identifier, dependency graph and effective
  configuration rather than trusting the source project alone.
- Separate .NET Framework from modern .NET and ASP.NET from ASP.NET Core. Pin
  runtime/hosting-bundle versions, Windows versus Linux behavior, IIS in-process
  versus out-of-process hosting, application pool identity, Kestrel bindings,
  reverse proxies and any independently exposed management endpoint.

## Entrypoints, authorization and sinks

- Enumerate ASP.NET MVC/Web API controllers, minimal APIs, Razor Pages/Blazor,
  SignalR hubs, gRPC, middleware, endpoint filters, authorization handlers,
  model binders, hosted/background services, queues, remoting/WCF, PowerShell
  hosts and plugin loaders. Include conventional routes, attribute routes,
  endpoint conventions and generated endpoints.
- Reconstruct the actual ASP.NET Core pipeline: forwarding/path-base/rewrites,
  routing, authentication, authorization, session/antiforgery, endpoint
  execution and exception/status-code branches. Verify `UseRouting`,
  `UseAuthentication`, `UseAuthorization`, `UseEndpoints` ordering, branch
  pipelines (`Map`, `MapWhen`, `UseWhen`) and re-execution behavior.
- Resolve endpoint metadata and every policy source: `[Authorize]`,
  `[AllowAnonymous]`, fallback/default policies, schemes, roles/claims,
  resource-based handlers, MVC filters and per-object/tenant checks. A valid
  identity does not prove authorization to the selected resource.
- Trace into `Process.Start`, PowerShell/script hosts, `Assembly.Load*`, dynamic
  compilation, reflection, unsafe/P/Invoke code, Razor/template compilation,
  filesystem/archive APIs, URL clients and raw SQL. Resolve overloads,
  `UseShellExecute`, `ArgumentList` versus command strings, quoting and
  platform-specific behavior before claiming command injection.
- Treat `BinaryFormatter`, `LosFormatter`, `ObjectStateFormatter`,
  `NetDataContractSerializer`, ViewState, JSON type-name handling, XML/XSLT and
  `DataSet` inputs as runtime-and-configuration-sensitive. Prove the concrete
  formatter, attacker-controlled boundary, signing/encryption settings,
  binder/type restrictions, available types and reachable side effect.

## IIS, Kestrel and ASP.NET request semantics

- Model the real request path instead of collapsing it into one ASP.NET value:

  `raw request-target → CDN/proxy → HTTP.sys/IIS → ANCM → Kestrel →
  forwarded-header/path-base/rewrite middleware → routing → auth policy → endpoint`

  Include only deployed hops. At each one record decoding, escaping,
  normalization, path base, host/scheme/client-IP trust, method, content type,
  duplicate headers/parameters and forwarded identity headers.
- Distinguish `IHttpRequestFeature.RawTarget`, `Request.PathBase`,
  `Request.Path`, route values, endpoint metadata and values recomputed during
  status-code/exception re-execution. Prove both `AuthView(P)` and
  `EndpointView(P)` for the same request before confirming a routing/auth bypass.
- Verify forwarded-header trust (`KnownProxies`/`KnownNetworks`, symmetry and
  forward limits), IIS/ANCM integration, `UsePathBase`, URL rewriting and direct
  Kestrel exposure. Do not infer external reachability or client identity from
  development defaults.
- Test HTTP method override, ambiguous content types/model binders, duplicate
  keys, case sensitivity, encoded separators and WebSocket/gRPC upgrades only
  when an identified component makes their representations diverge. Preserve
  raw requests and layer-specific observations; a final status code alone is
  not enough.

## Assembly recovery and confirmation gates

- Recover IL with targeted ILSpy/dnSpy/`ildasm`-style inspection where
  available. Preserve resources, generated async/iterator state machines,
  Razor artifacts, PDB/source-link data, publish config and native images; do
  not assume reconstructed C# is exact at dynamic, unsafe or interop boundaries.
- Do not confirm a formatter/gadget issue from a dependency or API name alone.
  Require attacker control plus the exact deployed runtime and enabling options.
- Do not treat endpoint attributes as reachable until hosting, proxy mappings,
  middleware branches, endpoint metadata, authentication schemes and resource
  authorization agree.
- Validate Razor/expression/dynamic-compilation contexts and exposed objects;
  many values are encoded, constrained, compiled only at build time or never
  reachable from attacker input.
- Record P/Invoke, COM, C++/CLI and native-host transitions as separate cover
  units; apply a matching named profile when available and the generic profile
  otherwise.
