package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.EntryVariant;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class AuditPythonAuthorizationPlanner {
    static final String VERSION = "python-fastapi-sqlalchemy-source-consumer/17";
    static final String DECLARATION_VERSION = "python-fastapi-sqlalchemy-source-consumer/16";
    static final String REQUEST_VERSION = "python-fastapi-sqlalchemy-source-consumer/15";
    static final String CONTROL_STATE_VERSION = "python-fastapi-sqlalchemy-source-consumer/14";
    static final String INITIALIZATION_VERSION = "python-fastapi-sqlalchemy-source-consumer/13";
    static final String DISCOVERY_VERSION = "python-fastapi-sqlalchemy-source-consumer/12";
    static final String ASSEMBLY_VERSION = "python-fastapi-sqlalchemy-source-consumer/11";
    static final String OVERRIDE_VERSION = "python-fastapi-sqlalchemy-source-consumer/10";
    static final String MODULE_VERSION = "python-fastapi-sqlalchemy-source-consumer/9";
    static final String ASYNC_VERSION = "python-fastapi-sqlalchemy-source-consumer/8";
    static final String EXCEPTION_VERSION = "python-fastapi-sqlalchemy-source-consumer/7";
    static final String CONTROL_VERSION = "python-fastapi-sqlalchemy-source-consumer/6";
    static final String INDEPENDENT_VERSION = "python-fastapi-sqlalchemy-source-consumer/5";
    static final String WRITE_VERSION = "python-fastapi-sqlalchemy-source-consumer/4";
    static final String DEPENDENCY_VERSION = "python-fastapi-sqlalchemy-source-consumer/3";
    static final String VALUE_VERSION = "python-fastapi-sqlalchemy-source-consumer/2";
    static final String LEGACY_VERSION = "python-fastapi-sqlalchemy-source-consumer/1";
    static final String KIND = "SOURCE_BOUND_FASTAPI_SQLALCHEMY_OPERATION";
    private static final Set<String> APIS = new HashSet<String>(Arrays.asList("SELECT", "UPDATE", "DELETE", "INSERT"));
    private static final Set<String> SOURCE_KEYS = new HashSet<String>(Arrays.asList("file", "sourceSha256", "byteStart", "byteEndExclusive", "line", "column", "endLine", "endColumnExclusive", "nodeKind"));
    private final ProjectArchiveSession session;
    private final Map<String, byte[]> files = new HashMap<String, byte[]>();
    private final Map<BusinessRelationFacts.Source, Boolean> checked = new HashMap<BusinessRelationFacts.Source, Boolean>();
    private int bytesRead;
    private long sourceWork;
    private final AuditPythonValueOrigins valueOrigins = new AuditPythonValueOrigins();
    private final AuditPythonIndependentWriteAst independentWrites = new AuditPythonIndependentWriteAst();
    private final AuditPythonOperationControl operationControl = new AuditPythonOperationControl();
    private final AuditPythonModuleDependencies moduleDependencies = new AuditPythonModuleDependencies();
    private final AuditPythonDependencyOverrides dependencyOverrides = new AuditPythonDependencyOverrides();
    private final AuditPythonApplicationAssembly applicationAssembly = new AuditPythonApplicationAssembly();
    private final AuditPythonEntryDiscovery entryDiscovery = new AuditPythonEntryDiscovery();
    private final AuditPythonInitialization initialization = new AuditPythonInitialization();
    private final AuditPythonDependencyDeclarations dependencyDeclarations = new AuditPythonDependencyDeclarations();

    AuditPythonAuthorizationPlanner(ProjectArchiveSession session) { this.session = session; }

    private static String controlVersion(String contract) {
        return CONTROL_VERSION.equals(contract) ? AuditPythonOperationControl.LEGACY_VERSION
                : EXCEPTION_VERSION.equals(contract) ? AuditPythonOperationControl.EXCEPTION_VERSION : AuditPythonOperationControl.VERSION;
    }

    static boolean accepts(Map<String, Object> facts) {
        Object raw = facts == null ? null : facts.get(AuditWorkerFacts.BUSINESS_FACTS);
        return raw instanceof Map && Arrays.asList(PythonAuthorizationFacts.SCHEMA, PythonAuthorizationFacts.SCHEMA_V2, PythonAuthorizationFacts.SCHEMA_V3, PythonAuthorizationFacts.SCHEMA_V4, PythonAuthorizationFacts.SCHEMA_V5).contains(((Map<?, ?>) raw).get("schemaVersion"));
    }

    static boolean executableDiscovery(AuditScopeDefinition scope) {
        return scope != null && "FLOW_DISCOVERY".equals(scope.getKind()) && scope.getEntryKeys().size() == 1 && scope.getResourceCandidate() != null
                && scope.getResourceCandidate().startsWith("python-sa:") && !scope.getObservations().isEmpty()
                && scope.getObservations().stream().allMatch(observation -> KIND.equals(observation.get("kind")) && Arrays.asList(LEGACY_VERSION, VALUE_VERSION, DEPENDENCY_VERSION, WRITE_VERSION, INDEPENDENT_VERSION, CONTROL_VERSION, EXCEPTION_VERSION, ASYNC_VERSION, MODULE_VERSION, OVERRIDE_VERSION, ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(observation.get("sourceContract"))
                && scope.getEntryKeys().contains(observation.get("entryKey")));
    }

    static List<AuditPlanUnit> plan(AuditRunContext context, Map<String, Object> frozen, ProjectArchiveSession session,
            List<EntryVariant> entries, Set<String> debts) {
        List<AuditPlanUnit> result = new ArrayList<AuditPlanUnit>();
        if (!accepts(frozen)) return result;
        if (context == null || !Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true).equals(frozen.get("_snapshotSourceBinding"))) {
            debts.add("PY_AUTHZ_FACTS_ARTIFACT_UNBOUND"); return result;
        }
        PythonAuthorizationFacts facts;
        try { facts = decode(frozen.get(AuditWorkerFacts.BUSINESS_FACTS)); }
        catch (IllegalArgumentException invalid) { debts.add("PY_AUTHZ_FACTS_CONTRACT_INVALID"); return result; }
        String contract = PythonAuthorizationFacts.SCHEMA_V5.equals(facts.getSchemaVersion()) ? VERSION : PythonAuthorizationFacts.SCHEMA_V4.equals(facts.getSchemaVersion()) ? ASSEMBLY_VERSION : PythonAuthorizationFacts.SCHEMA_V3.equals(facts.getSchemaVersion()) ? DEPENDENCY_VERSION : PythonAuthorizationFacts.SCHEMA_V2.equals(facts.getSchemaVersion()) ? VALUE_VERSION : LEGACY_VERSION;
        for (String debt : facts.getDiscoveryDebts()) debts.add("PY_AUTHZ_" + debt);
        AuditPythonAuthorizationPlanner reader = new AuditPythonAuthorizationPlanner(session);
        Map<String, PythonAuthorizationFacts.Resource> resources = new LinkedHashMap<String, PythonAuthorizationFacts.Resource>();
        Set<String> resourceIds = new HashSet<String>();
        for (PythonAuthorizationFacts.Resource resource : facts.getResources()) {
            if (!resourceIds.add(resource.getResourceId()) || !reader.resource(resource)) { debts.add("PY_AUTHZ_RESOURCE_INVALID_OR_DUPLICATE"); return result; }
            resources.put(resource.getResourceId(), resource);
        }
        Map<String, PythonAuthorizationFacts.Route> routes = new LinkedHashMap<String, PythonAuthorizationFacts.Route>();
        Map<String, List<Map<?, ?>>> nodes = nodes(frozen);
        for (PythonAuthorizationFacts.Route route : facts.getRoutes()) {
            if (routes.put(route.getRouteId(), route) != null || !reader.route(route)) { debts.add("PY_AUTHZ_ROUTE_INVALID_OR_DUPLICATE"); return result; }
            if (!method(nodes, route)) { debts.add("PY_AUTHZ_HANDLER_BOUNDARY_UNRESOLVED"); routes.remove(route.getRouteId()); }
        }
        Set<String> operationIds = new HashSet<String>();
        Map<String, List<Map<String, Object>>> grouped = new TreeMap<String, List<Map<String, Object>>>();
        int work = 0;
        int observations = 0;
        for (PythonAuthorizationFacts.Operation operation : facts.getOperations()) {
            PythonAuthorizationFacts.Resource resource = resources.get(operation.getResourceId());
            if (!operationIds.add(operation.getOperationId()) || resource == null || !reader.operation(operation) || !sameFile(resource.getDeclarationSource(), operation.getSource())) {
                debts.add("PY_AUTHZ_OPERATION_INVALID_OR_DUPLICATE"); continue;
            }
            for (PythonAuthorizationFacts.Route route : routes.values()) {
                if (++work > 1000000) { debts.add("PY_AUTHZ_BINDING_WORK_LIMIT"); break; }
                if (!operation.getHandlerRef().equals(route.getHandlerRef()) || !operation.getHandlerSource().equals(route.getHandlerSource())) continue;
                Map<String, Object> discovered = null;
                if (Arrays.asList(DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) {
                    discovered = reader.entryDiscovery.check(operation, session, reader::content);
                    if (!entryMatches(discovered, route)) { debts.add("PY_AUTHZ_ENTRY_DISCOVERY_SOURCE_MISMATCH_OR_UNRESOLVED"); continue; }
                }
                for (EntryVariant entry : entries) {
                    if (++work > 1000000) { debts.add("PY_AUTHZ_BINDING_WORK_LIMIT"); break; }
                    if (!owner(entry, route)) continue;
                    Map<String, Object> observed = new TreeMap<String, Object>();
                    observed.put("entryKey", entry.getEntryKey()); observed.put("kind", KIND); observed.put("file", route.getFile());
                    observed.put("methodName", route.getHandlerName()); observed.put("line", route.getHandlerLine());
                    observed.put("sourceContract", contract); observed.put("pythonResource", resource); observed.put("pythonOperation", operation); observed.put("pythonRoute", route);
                    if (!LEGACY_VERSION.equals(contract)) observed.put("pythonValueOriginRecheck", AuditPythonValueOrigins.recheck(operation));
                    if (Arrays.asList(DEPENDENCY_VERSION, WRITE_VERSION, INDEPENDENT_VERSION, CONTROL_VERSION, EXCEPTION_VERSION, ASYNC_VERSION, MODULE_VERSION, OVERRIDE_VERSION, ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) observed.put("pythonDependencyRecheck", AuditPythonDependencyBindings.recheck(operation));
                    if (Arrays.asList(WRITE_VERSION, INDEPENDENT_VERSION, CONTROL_VERSION, EXCEPTION_VERSION, ASYNC_VERSION, MODULE_VERSION, OVERRIDE_VERSION, ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) observed.put("pythonWriteRecheck", AuditPythonWriteBindings.recheck(operation));
                    if (Arrays.asList(INDEPENDENT_VERSION, CONTROL_VERSION, EXCEPTION_VERSION, ASYNC_VERSION, MODULE_VERSION, OVERRIDE_VERSION, ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) observed.put("pythonWriteAstRecheck", reader.independentWrites.check(operation, reader.content(operation.getQuerySource().getFile())));
                    if (Arrays.asList(CONTROL_VERSION, EXCEPTION_VERSION, ASYNC_VERSION, MODULE_VERSION, OVERRIDE_VERSION, ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) observed.put("pythonOperationControlRecheck", reader.operationControl.check(operation, reader.content(operation.getQuerySource().getFile()), controlVersion(contract)));
                    if (Arrays.asList(MODULE_VERSION, OVERRIDE_VERSION, ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) observed.put("pythonModuleDependencyRecheck", reader.moduleDependencies.check(operation, session, reader::content));
                    if (Arrays.asList(OVERRIDE_VERSION, ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) observed.put("pythonDependencyOverrideRecheck", reader.dependencyOverrides.check(operation, session, reader::content));
                    if (Arrays.asList(ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) observed.put("pythonApplicationAssemblyRecheck", reader.applicationAssembly.check(operation, session, reader::content));
                    if (Arrays.asList(DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) observed.put("pythonEntryDiscoveryRecheck", discovered);
                    if (Arrays.asList(INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) observed.put("pythonInitializationRecheck", reader.initialization.check(operation, session, reader::content));
                    if (Arrays.asList(CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) observed.put("pythonInitializationControlState", AuditPythonInitializationControlState.project((Map<String, Object>) observed.get("pythonInitializationRecheck"), route));
                    if (REQUEST_VERSION.equals(contract)) observed.put("pythonRequestDependencySelection", AuditPythonRequestDependencies.project((Map<String, Object>) observed.get("pythonInitializationRecheck"), (Map<String, Object>) observed.get("pythonInitializationControlState"), route));
                    if (Arrays.asList(DECLARATION_VERSION, VERSION).contains(contract)) {
                        observed.put("pythonDependencyDeclarationRecheck", reader.dependencyDeclarations.check(operation, (Map<String, Object>) observed.get("pythonInitializationRecheck"), reader::content));
                        observed.put("pythonRequestDependencySelection", AuditPythonRequestDependencies.project((Map<String, Object>) observed.get("pythonInitializationRecheck"), (Map<String, Object>) observed.get("pythonInitializationControlState"), route, (Map<String, Object>) observed.get("pythonDependencyDeclarationRecheck")));
                    }
                    if (VERSION.equals(contract)) observed.put("pythonOperationDependencyUses", AuditPythonOperationDependencyUses.project(operation, route,
                            (Map<String, Object>) observed.get("pythonOperationControlRecheck"), (Map<String, Object>) observed.get("pythonInitializationRecheck"),
                            (Map<String, Object>) observed.get("pythonDependencyDeclarationRecheck"), (Map<String, Object>) observed.get("pythonRequestDependencySelection")));
                    List<Map<String, Object>> group = grouped.computeIfAbsent(resource.getResourceId(), ignored -> new ArrayList<Map<String, Object>>());
                    if (observations < 10000) { group.add(observed); observations++; } else debts.add("PY_AUTHZ_OBSERVATION_LIMIT");
                }
            }
        }
        for (Map.Entry<String, List<Map<String, Object>>> resource : grouped.entrySet()) {
            Map<String, List<Map<String, Object>>> byEntry = new TreeMap<String, List<Map<String, Object>>>();
            for (Map<String, Object> observation : resource.getValue()) byEntry.computeIfAbsent((String) observation.get("entryKey"), ignored -> new ArrayList<Map<String, Object>>()).add(observation);
            List<String> entryKeys = new ArrayList<String>(byEntry.keySet());
            for (int start = 0; start < entryKeys.size(); start += 12) {
                List<String> shard = new ArrayList<String>(entryKeys.subList(start, Math.min(start + 12, entryKeys.size())));
                AuditScopeDefinition scope = new AuditScopeDefinition(); scope.setSnapshotId(context.getSnapshotId()); scope.setKind(shard.size() > 1 ? "FLOW" : "FLOW_DISCOVERY");
                scope.setResourceCandidate(resource.getKey()); scope.setEntryKeys(shard);
                Set<String> scopeDebts = new TreeSet<String>();
                scopeDebts.add("PY_AUTHZ_RUNTIME_INSTANCE_SUBJECT_TENANT_POLICY_AND_CONTROL_EFFECT_UNRESOLVED");
                scopeDebts.add("PY_AUTHZ_SOURCE_RECHECK_NOT_PYTHON_AST_OR_EXECUTION_PROOF");
                if (!LEGACY_VERSION.equals(contract)) scopeDebts.add("PY_AUTHZ_VALUE_ORIGINS_WORKER_REPORTED_NOT_INDEPENDENT_SCOPE_HEAP_IDENTITY_OR_POLICY_PROOF");
                if (Arrays.asList(DEPENDENCY_VERSION, WRITE_VERSION, INDEPENDENT_VERSION, CONTROL_VERSION, EXCEPTION_VERSION, ASYNC_VERSION, MODULE_VERSION, OVERRIDE_VERSION, ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) scopeDebts.add("PY_AUTHZ_DEPENDENCY_AND_EXIT_SOURCES_NOT_IDENTITY_OR_CONTROL_EFFECT_PROOF");
                if (Arrays.asList(ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) scopeDebts.add("PY_AUTHZ_WRITE_SOURCES_NOT_EFFECTIVE_SQL_TRANSACTION_COMMIT_OR_FIELD_POLICY_PROOF");
                if (Arrays.asList(ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) scopeDebts.add("PY_AUTHZ_MODULE_DECLARATIONS_NOT_RUNTIME_IMPORT_ROOT_OVERRIDE_PROVIDER_IDENTITY_OR_POLICY_PROOF");
                if (Arrays.asList(ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) scopeDebts.add("PY_AUTHZ_OVERRIDE_SOURCE_ORDER_TRANSFORMS_NOT_EFFECTIVE_CONFIGURATION_IDENTITY_OR_POLICY_PROOF");
                if (Arrays.asList(ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) scopeDebts.add("PY_AUTHZ_ASSEMBLY_CANDIDATES_NOT_COMPLETE_ENTRY_INVENTORY_EFFECTIVE_EXPOSURE_OR_PROVIDER_PROOF");
                if (Arrays.asList(DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) scopeDebts.add("PY_AUTHZ_DISCOVERED_MOUNT_AND_NON_HTTP_DECLARATIONS_NOT_COMPLETE_EFFECTIVE_DEPLOYMENT_OR_POLICY_PROOF");
                if (Arrays.asList(INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) scopeDebts.add("PY_AUTHZ_INITIALIZATION_EVENT_ORDER_IS_CONDITIONAL_NOT_EFFECTIVE_STARTUP_OR_POLICY_PROOF");
                if (Arrays.asList(CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) scopeDebts.add("PY_AUTHZ_INITIALIZATION_CONTROL_STATE_NOT_RUNTIME_PROVIDER_OR_POLICY_PROOF");
                if (Arrays.asList(REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) scopeDebts.add("PY_AUTHZ_REQUEST_DEPENDENCY_SELECTION_CONDITIONAL_NOT_RUNTIME_IDENTITY_OR_POLICY_PROOF");
                if (Arrays.asList(DECLARATION_VERSION, VERSION).contains(contract)) scopeDebts.add("PY_AUTHZ_DECLARATION_EAGER_HYPOTHESIS_NOT_COMPLETE_DEFERRED_SIGNATURE_OR_REGISTRATION");
                if (VERSION.equals(contract)) scopeDebts.add("PY_AUTHZ_OPERATION_DEPENDENCY_USE_NOT_TRUSTED_SUBJECT_CONNECTION_OBJECT_POLICY_OR_EFFECT_PROOF");
                for (String entryKey : shard) for (Map<String, Object> observation : byEntry.get(entryKey)) {
                    if (scope.getObservations().size() >= 960) { scopeDebts.add("PY_AUTHZ_OBSERVATION_LIMIT"); break; }
                    scope.getObservations().add(observation);
                    if (Arrays.asList(ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) {
                        Map<?, ?> recheck = (Map<?, ?>) observation.get("pythonWriteAstRecheck");
                        if (!AuditPythonIndependentWriteAst.MATCHED.equals(recheck.get("status"))) scopeDebts.add("PY_AUTHZ_INDEPENDENT_WRITE_AST_" + recheck.get("status") + ":" + recheck.get("reasonCode"));
                        Map<?, ?> control = (Map<?, ?>) observation.get("pythonOperationControlRecheck");
                        scopeDebts.add("PY_AUTHZ_HANDLER_PATH_RELATIONS_NOT_FRAMEWORK_IDENTITY_INSTANCE_POLICY_OR_TRANSACTION_PROOF");
                        if (!"FINITE_HANDLER_PATH_RELATIONS".equals(control.get("status"))) scopeDebts.add("PY_AUTHZ_OPERATION_CONTROL_" + control.get("status"));
                        Map<?, ?> modules = (Map<?, ?>) observation.get("pythonModuleDependencyRecheck");
                        if (!"NO_IMPORTED_PROVIDER_RELATION".equals(modules.get("status"))) scopeDebts.add("PY_AUTHZ_MODULE_DEPENDENCIES_" + modules.get("status"));
                        if (modules.get("reasonCode") instanceof String) scopeDebts.add("PY_AUTHZ_MODULE_" + modules.get("reasonCode"));
                        if (modules.get("reasonCodes") instanceof List) for (Object reason : (List<?>) modules.get("reasonCodes")) {
                            if (reason instanceof String && scopeDebts.size() < 499) scopeDebts.add("PY_AUTHZ_MODULE_" + reason);
                        }
                        Map<?, ?> overrides = (Map<?, ?>) observation.get("pythonDependencyOverrideRecheck");
                        if (!"NO_STATIC_OVERRIDE_REFERENCE".equals(overrides.get("status"))) scopeDebts.add("PY_AUTHZ_DEPENDENCY_OVERRIDES_" + overrides.get("status"));
                        if (overrides.get("reasonCode") instanceof String && scopeDebts.size() < 499) scopeDebts.add("PY_AUTHZ_" + overrides.get("reasonCode"));
                        if (overrides.get("reasonCodes") instanceof List) for (Object reason : (List<?>) overrides.get("reasonCodes")) {
                            if (reason instanceof String && scopeDebts.size() < 499) scopeDebts.add("PY_AUTHZ_" + reason);
                        }
                        Map<?, ?> assembly = (Map<?, ?>) observation.get("pythonApplicationAssemblyRecheck");
                        scopeDebts.add("PY_AUTHZ_APPLICATION_ASSEMBLY_" + assembly.get("status"));
                        if (assembly.get("reasonCode") instanceof String && scopeDebts.size() < 499) scopeDebts.add("PY_AUTHZ_" + assembly.get("reasonCode"));
                        if (assembly.get("reasonCodes") instanceof List) for (Object reason : (List<?>) assembly.get("reasonCodes")) {
                            if (reason instanceof String && scopeDebts.size() < 499) scopeDebts.add("PY_AUTHZ_" + reason);
                        }
                        if (Arrays.asList(INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) {
                            Map<?, ?> initialization = (Map<?, ?>) observation.get("pythonInitializationRecheck");
                            if (scopeDebts.size() < 499) scopeDebts.add("PY_AUTHZ_INITIALIZATION_" + initialization.get("status"));
                            if (initialization.get("reasonCode") instanceof String && scopeDebts.size() < 499) scopeDebts.add("PY_AUTHZ_" + initialization.get("reasonCode"));
                        }
                        if (Arrays.asList(CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) {
                            Map<?, ?> projected = (Map<?, ?>) observation.get("pythonInitializationControlState");
                            if (scopeDebts.size() < 499) scopeDebts.add("PY_AUTHZ_INITIALIZATION_CONTROL_STATE_" + projected.get("status"));
                            if (projected.get("reasonCode") instanceof String && scopeDebts.size() < 499) scopeDebts.add("PY_AUTHZ_" + projected.get("reasonCode"));
                        }
                        if (Arrays.asList(REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) {
                            Map<?, ?> request = (Map<?, ?>) observation.get("pythonRequestDependencySelection");
                            if (scopeDebts.size() < 499) scopeDebts.add("PY_AUTHZ_REQUEST_DEPENDENCIES_" + request.get("status"));
                            if (request.get("reasonCode") instanceof String && scopeDebts.size() < 499) scopeDebts.add("PY_AUTHZ_" + request.get("reasonCode"));
                        }
                        if (Arrays.asList(DECLARATION_VERSION, VERSION).contains(contract)) {
                            Map<?, ?> declarations = (Map<?, ?>) observation.get("pythonDependencyDeclarationRecheck");
                            if (scopeDebts.size() < 499) scopeDebts.add("PY_AUTHZ_DECLARATION_" + declarations.get("status"));
                            if (declarations.get("reasonCode") instanceof String && scopeDebts.size() < 499) scopeDebts.add("PY_AUTHZ_" + declarations.get("reasonCode"));
                        }
                        if (VERSION.equals(contract)) {
                            Map<?, ?> uses = (Map<?, ?>) observation.get("pythonOperationDependencyUses");
                            if (scopeDebts.size() < 499) scopeDebts.add("PY_AUTHZ_OPERATION_DEPENDENCY_USES_" + uses.get("status"));
                            if (uses.get("reasonCode") instanceof String && scopeDebts.size() < 499) scopeDebts.add("PY_AUTHZ_" + uses.get("reasonCode"));
                        }
                    }
                }
                for (String debt : debts) if (debt.startsWith("PY_AUTHZ_") && scopeDebts.size() < 499) scopeDebts.add(debt);
                scope.setDiscoveryDebts(new ArrayList<String>(scopeDebts)); scope.validate(context.getSnapshotId());
                AuditPlanUnit unit = AuditPlanUnit.of(scope.unitKey(), AuditPlanOrigin.BUSINESS_FLOW, 0.9, shard); unit.setScopeDefinition(scope); result.add(unit);
            }
        }
        if (!facts.getOperations().isEmpty() && grouped.isEmpty()) debts.add("PY_AUTHZ_OPERATION_ENTRY_BINDING_UNRESOLVED");
        return result;
    }

    List<SourceEvidenceRequirement> requirements(Map<String, Object> observation, EntryVariant owner) {
        try {
            String contract = observation.get("sourceContract") instanceof String ? (String) observation.get("sourceContract") : null;
            if (!Arrays.asList(LEGACY_VERSION, VALUE_VERSION, DEPENDENCY_VERSION, WRITE_VERSION, INDEPENDENT_VERSION, CONTROL_VERSION, EXCEPTION_VERSION, ASYNC_VERSION, MODULE_VERSION, OVERRIDE_VERSION, ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) throw new IllegalArgumentException();
            boolean control = Arrays.asList(CONTROL_VERSION, EXCEPTION_VERSION, ASYNC_VERSION, MODULE_VERSION, OVERRIDE_VERSION, ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract);
            boolean independent = control || INDEPENDENT_VERSION.equals(contract);
            boolean write = independent || WRITE_VERSION.equals(contract);
            boolean dependency = write || DEPENDENCY_VERSION.equals(contract);
            boolean current = !LEGACY_VERSION.equals(contract);
            Map<String, Object> wrapper = new LinkedHashMap<String, Object>();
            wrapper.put("schemaVersion", Arrays.asList(DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract) ? PythonAuthorizationFacts.SCHEMA_V5 : write ? PythonAuthorizationFacts.SCHEMA_V4 : dependency ? PythonAuthorizationFacts.SCHEMA_V3 : current ? PythonAuthorizationFacts.SCHEMA_V2 : PythonAuthorizationFacts.SCHEMA); wrapper.put("adapterVersion", Arrays.asList(DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract) ? PythonAuthorizationFacts.ADAPTER_V5 : write ? PythonAuthorizationFacts.ADAPTER_V4 : dependency ? PythonAuthorizationFacts.ADAPTER_V3 : current ? PythonAuthorizationFacts.ADAPTER_V2 : PythonAuthorizationFacts.ADAPTER); wrapper.put("completeness", "PARTIAL");
            wrapper.put("resources", Collections.singletonList(observation.get("pythonResource"))); wrapper.put("operations", Collections.singletonList(observation.get("pythonOperation")));
            wrapper.put("routes", Collections.singletonList(observation.get("pythonRoute"))); wrapper.put("discoveryDebts", Collections.emptyList());
            PythonAuthorizationFacts facts = decode(new ObjectMapper().convertValue(wrapper, Map.class));
            PythonAuthorizationFacts.Resource resource = facts.getResources().get(0); PythonAuthorizationFacts.Operation operation = facts.getOperations().get(0); PythonAuthorizationFacts.Route route = facts.getRoutes().get(0);
            if (!resource(resource) || !operation(operation) || !route(route) || !owner(owner, route) || !resource.getResourceId().equals(operation.getResourceId())
                    || !sameFile(resource.getDeclarationSource(), operation.getSource()) || !operation.getHandlerRef().equals(route.getHandlerRef()) || !operation.getHandlerSource().equals(route.getHandlerSource())) throw new IllegalArgumentException();
            if (current ? !AuditPythonValueOrigins.recheck(operation).equals(observation.get("pythonValueOriginRecheck")) : observation.containsKey("pythonValueOriginRecheck")) throw new IllegalArgumentException();
            if (dependency ? !AuditPythonDependencyBindings.recheck(operation).equals(observation.get("pythonDependencyRecheck")) : observation.containsKey("pythonDependencyRecheck")) throw new IllegalArgumentException();
            if (write ? !AuditPythonWriteBindings.recheck(operation).equals(observation.get("pythonWriteRecheck")) : observation.containsKey("pythonWriteRecheck")) throw new IllegalArgumentException();
            if (independent) {
                Map<String, Object> recheck = independentWrites.check(operation, content(operation.getQuerySource().getFile()));
                if (!recheck.equals(observation.get("pythonWriteAstRecheck")) || AuditPythonIndependentWriteAst.MISMATCH.equals(recheck.get("status"))) throw new IllegalArgumentException();
            } else if (observation.containsKey("pythonWriteAstRecheck")) throw new IllegalArgumentException();
            if (control) {
                Map<String, Object> recheck = operationControl.check(operation, content(operation.getQuerySource().getFile()), controlVersion(contract));
                if (!recheck.equals(observation.get("pythonOperationControlRecheck")) || "AST_BINDING_MISMATCH".equals(recheck.get("status"))) throw new IllegalArgumentException();
            } else if (observation.containsKey("pythonOperationControlRecheck")) throw new IllegalArgumentException();
            List<BusinessRelationFacts.Source> sources = new ArrayList<BusinessRelationFacts.Source>(Arrays.asList(resource.getDeclarationSource(), resource.getImportSource(), route.getSource(), route.getHandlerSource(), route.getRouterSource(), route.getFastapiImportSource(), operation.getSource(), operation.getQuerySource()));
            if (Arrays.asList(MODULE_VERSION, OVERRIDE_VERSION, ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) {
                Map<String, Object> recheck = moduleDependencies.check(operation, session, this::content);
                if (!recheck.equals(observation.get("pythonModuleDependencyRecheck"))) throw new IllegalArgumentException();
                Object rawSources = recheck.get("moduleSources");
                if (rawSources != null) for (Object raw : bounded(rawSources, 32)) {
                    sourceWire(raw);
                    BusinessRelationFacts.Source module = new ObjectMapper().convertValue(raw, BusinessRelationFacts.Source.class);
                    if (!"Module".equals(module.getNodeKind()) || !source(module) || module.getByteStart() != 0 || module.getByteEndExclusive() != content(module.getFile()).length) throw new IllegalArgumentException();
                    sources.add(module);
                }
            } else if (observation.containsKey("pythonModuleDependencyRecheck")) throw new IllegalArgumentException();
            if (Arrays.asList(OVERRIDE_VERSION, ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) {
                Map<String, Object> recheck = dependencyOverrides.check(operation, session, this::content);
                if (!recheck.equals(observation.get("pythonDependencyOverrideRecheck"))) throw new IllegalArgumentException();
                Object rawSources = recheck.get("moduleSources");
                if (rawSources != null) for (Object raw : bounded(rawSources, 32)) {
                    sourceWire(raw);
                    BusinessRelationFacts.Source module = new ObjectMapper().convertValue(raw, BusinessRelationFacts.Source.class);
                    if (!"Module".equals(module.getNodeKind()) || !source(module) || module.getByteStart() != 0 || module.getByteEndExclusive() != content(module.getFile()).length) throw new IllegalArgumentException();
                    sources.add(module);
                }
            } else if (observation.containsKey("pythonDependencyOverrideRecheck")) throw new IllegalArgumentException();
            if (Arrays.asList(ASSEMBLY_VERSION, DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) {
                Map<String, Object> recheck = applicationAssembly.check(operation, session, this::content);
                if (!recheck.equals(observation.get("pythonApplicationAssemblyRecheck"))) throw new IllegalArgumentException();
                Object rawSources = recheck.get("moduleSources");
                if (rawSources != null) for (Object raw : bounded(rawSources, 32)) {
                    sourceWire(raw);
                    BusinessRelationFacts.Source module = new ObjectMapper().convertValue(raw, BusinessRelationFacts.Source.class);
                    if (!"Module".equals(module.getNodeKind()) || !source(module) || module.getByteStart() != 0 || module.getByteEndExclusive() != content(module.getFile()).length) throw new IllegalArgumentException();
                    sources.add(module);
                }
            } else if (observation.containsKey("pythonApplicationAssemblyRecheck")) throw new IllegalArgumentException();
            if (Arrays.asList(DISCOVERY_VERSION, INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) {
                Map<String, Object> recheck = entryDiscovery.check(operation, session, this::content);
                if (!recheck.equals(observation.get("pythonEntryDiscoveryRecheck")) || !entryMatches(recheck, route)) throw new IllegalArgumentException();
                Object rawSources = recheck.get("moduleSources");
                if (rawSources != null) for (Object raw : bounded(rawSources, 32)) {
                    sourceWire(raw);
                    BusinessRelationFacts.Source module = new ObjectMapper().convertValue(raw, BusinessRelationFacts.Source.class);
                    if (!"Module".equals(module.getNodeKind()) || !source(module) || module.getByteStart() != 0 || module.getByteEndExclusive() != content(module.getFile()).length) throw new IllegalArgumentException();
                    sources.add(module);
                }
            } else if (observation.containsKey("pythonEntryDiscoveryRecheck")) throw new IllegalArgumentException();
            if (Arrays.asList(INITIALIZATION_VERSION, CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) {
                Map<String, Object> recheck = initialization.check(operation, session, this::content);
                if (!recheck.equals(observation.get("pythonInitializationRecheck"))) throw new IllegalArgumentException();
                Object rawSources = recheck.get("moduleSources");
                if (rawSources != null) for (Object raw : bounded(rawSources, 32)) {
                    sourceWire(raw);
                    BusinessRelationFacts.Source module = new ObjectMapper().convertValue(raw, BusinessRelationFacts.Source.class);
                    if (!"Module".equals(module.getNodeKind()) || !source(module) || module.getByteStart() != 0 || module.getByteEndExclusive() != content(module.getFile()).length) throw new IllegalArgumentException();
                    sources.add(module);
                }
            } else if (observation.containsKey("pythonInitializationRecheck")) throw new IllegalArgumentException();
            if (Arrays.asList(CONTROL_STATE_VERSION, REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) {
                Map<String, Object> projected = AuditPythonInitializationControlState.project((Map<String, Object>) observation.get("pythonInitializationRecheck"), route);
                if (!projected.equals(observation.get("pythonInitializationControlState"))) throw new IllegalArgumentException();
            } else if (observation.containsKey("pythonInitializationControlState")) throw new IllegalArgumentException();
            Map<String, Object> declarations = null;
            if (Arrays.asList(DECLARATION_VERSION, VERSION).contains(contract)) {
                declarations = dependencyDeclarations.check(operation, (Map<String, Object>) observation.get("pythonInitializationRecheck"), this::content);
                if (!declarations.equals(observation.get("pythonDependencyDeclarationRecheck"))) throw new IllegalArgumentException();
            } else if (observation.containsKey("pythonDependencyDeclarationRecheck")) throw new IllegalArgumentException();
            if (Arrays.asList(REQUEST_VERSION, DECLARATION_VERSION, VERSION).contains(contract)) {
                Map<String, Object> request = Arrays.asList(DECLARATION_VERSION, VERSION).contains(contract)
                        ? AuditPythonRequestDependencies.project((Map<String, Object>) observation.get("pythonInitializationRecheck"), (Map<String, Object>) observation.get("pythonInitializationControlState"), route, declarations)
                        : AuditPythonRequestDependencies.project((Map<String, Object>) observation.get("pythonInitializationRecheck"), (Map<String, Object>) observation.get("pythonInitializationControlState"), route);
                if (!request.equals(observation.get("pythonRequestDependencySelection"))) throw new IllegalArgumentException();
            } else if (observation.containsKey("pythonRequestDependencySelection")) throw new IllegalArgumentException();
            if (VERSION.equals(contract)) {
                Map<String, Object> uses = AuditPythonOperationDependencyUses.project(operation, route,
                        (Map<String, Object>) observation.get("pythonOperationControlRecheck"), (Map<String, Object>) observation.get("pythonInitializationRecheck"),
                        (Map<String, Object>) observation.get("pythonDependencyDeclarationRecheck"), (Map<String, Object>) observation.get("pythonRequestDependencySelection"));
                if (!uses.equals(observation.get("pythonOperationDependencyUses"))) throw new IllegalArgumentException();
            } else if (observation.containsKey("pythonOperationDependencyUses")) throw new IllegalArgumentException();
            sources.addAll(route.getMountSources()); sources.addAll(route.getDependencySources());
            if (operation.getWhereSource() != null) sources.add(operation.getWhereSource()); if (operation.getDataSource() != null) sources.add(operation.getDataSource());
            sources.addAll(operation.getSupportSources());
            if (dependency) sources.addAll(AuditPythonDependencyBindings.sources(operation.getDependencyGraph()));
            if (write) sources.addAll(AuditPythonWriteBindings.sources(operation.getWriteBindings()));
            for (PythonAuthorizationFacts.Predicate predicate : operation.getPredicates()) {
                sources.add(predicate.getSource());
                if (predicate.getLeftSource() != null) sources.add(predicate.getLeftSource());
                if (predicate.getRightSource() != null) sources.add(predicate.getRightSource());
            }
            for (PythonAuthorizationFacts.ValueUse use : operation.getValueUses()) {
                sources.add(use.getSource());
                if (use.getParameterSource() != null) sources.add(use.getParameterSource());
                if (use.getDependencySource() != null) sources.add(use.getDependencySource());
                if (use.getProviderSource() != null) sources.add(use.getProviderSource());
                sources.addAll(AuditPythonValueOrigins.sources(use));
            }
            LinkedHashMap<String, SourceEvidenceRequirement> result = new LinkedHashMap<String, SourceEvidenceRequirement>();
            for (BusinessRelationFacts.Source source : sources) {
                SourceEvidenceRequirement target = new SourceEvidenceRequirement(); target.setTargetId(AuditRunContext.digest(Arrays.asList(contract, source)));
                target.setFile(source.getFile()); target.setSourceSha256(source.getSourceSha256()); target.setAnchorLine(source.getLine());
                target.setRequiredRange(AuditBusinessRelationGraph.range(source)); target.setResolution("RESOLVED"); target.setRangeKind("DECLARATION");
                result.put(target.getTargetId(), target);
            }
            return new ArrayList<SourceEvidenceRequirement>(result.values());
        } catch (IllegalArgumentException invalid) {
            SourceEvidenceRequirement gap = new SourceEvidenceRequirement(); gap.setTargetId(AuditRunContext.digest(Arrays.asList(VERSION, "INVALID")));
            gap.setReasonCode("PY_AUTHZ_SOURCE_OR_OBSERVATION_INVALID"); return Collections.singletonList(gap);
        }
    }

    static PythonAuthorizationFacts decode(Object raw) {
        if (!(raw instanceof Map)) throw new IllegalArgumentException();
        Map<?, ?> map = (Map<?, ?>) raw;
        keys(map, "schemaVersion", "adapterVersion", "completeness", "resources", "operations", "routes", "discoveryDebts");
        boolean discovery = PythonAuthorizationFacts.SCHEMA_V5.equals(map.get("schemaVersion"));
        boolean write = discovery || PythonAuthorizationFacts.SCHEMA_V4.equals(map.get("schemaVersion"));
        boolean dependency = write || PythonAuthorizationFacts.SCHEMA_V3.equals(map.get("schemaVersion"));
        boolean current = dependency || PythonAuthorizationFacts.SCHEMA_V2.equals(map.get("schemaVersion"));
        if (!(discovery ? PythonAuthorizationFacts.ADAPTER_V5.equals(map.get("adapterVersion")) : write ? PythonAuthorizationFacts.ADAPTER_V4.equals(map.get("adapterVersion")) : dependency ? PythonAuthorizationFacts.ADAPTER_V3.equals(map.get("adapterVersion")) : current ? PythonAuthorizationFacts.ADAPTER_V2.equals(map.get("adapterVersion")) : PythonAuthorizationFacts.SCHEMA.equals(map.get("schemaVersion")) && PythonAuthorizationFacts.ADAPTER.equals(map.get("adapterVersion"))) || !"PARTIAL".equals(map.get("completeness"))) throw new IllegalArgumentException();
        for (Object item : bounded(map.get("resources"), 4096)) {
            Map<?, ?> row = object(item); keys(row, "resourceId", "bindingName", "tableName", "declarationSource", "importSource");
            sourceWire(row.get("declarationSource")); sourceWire(row.get("importSource"));
            strings(row, "resourceId", "bindingName", "tableName");
        }
        long references = 0;
        for (Object item : bounded(map.get("operations"), 10000)) {
            Map<?, ?> row = object(item);
            if (write) keys(row, "operationId", "resourceId", "api", "handlerRef", "handlerName", "handlerLine", "handlerSource", "source", "querySource", "whereSource", "dataSource", "supportSources", "predicates", "predicateRoots", "valueUses", "relationship", "dependencyGraph", "writeBindings");
            else if (dependency) keys(row, "operationId", "resourceId", "api", "handlerRef", "handlerName", "handlerLine", "handlerSource", "source", "querySource", "whereSource", "dataSource", "supportSources", "predicates", "predicateRoots", "valueUses", "relationship", "dependencyGraph");
            else keys(row, "operationId", "resourceId", "api", "handlerRef", "handlerName", "handlerLine", "handlerSource", "source", "querySource", "whereSource", "dataSource", "supportSources", "predicates", "predicateRoots", "valueUses", "relationship");
            strings(row, "operationId", "resourceId", "api", "handlerRef", "handlerName", "relationship"); positive(row.get("handlerLine"));
            for (String name : Arrays.asList("handlerSource", "source", "querySource")) sourceWire(row.get(name));
            for (String name : Arrays.asList("whereSource", "dataSource")) if (row.get(name) != null) sourceWire(row.get(name));
            references += bounded(row.get("supportSources"), 128).size() + 3L * bounded(row.get("predicates"), 128).size() + 4L * bounded(row.get("valueUses"), 256).size() + 5;
            if (write) references += AuditPythonWriteBindings.wire(row.get("writeBindings"));
            if (dependency) references += AuditPythonDependencyBindings.wire(row.get("dependencyGraph"));
            if (references > 100000) throw new IllegalArgumentException();
            for (Object target : bounded(row.get("supportSources"), 128)) sourceWire(target);
            for (Object target : bounded(row.get("predicates"), 128)) {
                Map<?, ?> predicate = object(target); keys(predicate, "kind", "operator", "source", "leftSource", "rightSource", "children");
                strings(predicate, "kind"); sourceWire(predicate.get("source"));
                if (predicate.get("operator") != null) strings(predicate, "operator");
                for (String name : Arrays.asList("leftSource", "rightSource")) if (predicate.get(name) != null) sourceWire(predicate.get(name));
                for (Object reference : bounded(predicate.get("children"), 128)) index(reference);
            }
            for (Object reference : bounded(row.get("predicateRoots"), 128)) index(reference);
            for (Object target : bounded(row.get("valueUses"), 256)) {
                Map<?, ?> use = object(target);
                if (current) keys(use, "source", "parameterSource", "dependencySource", "providerSource", "resolution", "valueOrigin");
                else keys(use, "source", "parameterSource", "dependencySource", "providerSource", "resolution");
                strings(use, "resolution"); sourceWire(use.get("source"));
                for (String name : Arrays.asList("parameterSource", "dependencySource", "providerSource")) if (use.get(name) != null) sourceWire(use.get(name));
                if (current) {
                    Map<?, ?> origin = object(use.get("valueOrigin"));
                    keys(origin, "schemaVersion", "resolution", "reasonCode", "rootName", "accessPath", "parameterName", "parameterPath", "bindings", "relationship");
                    strings(origin, "schemaVersion", "resolution", "relationship");
                    if (origin.get("reasonCode") != null) strings(origin, "reasonCode");
                    for (String key : Arrays.asList("rootName", "parameterName")) if (origin.get(key) != null && (!(origin.get(key) instanceof String) || !AuditPythonValueOrigins.identifier((String) origin.get(key)))) throw new IllegalArgumentException();
                    pathWire(origin.get("accessPath")); pathWire(origin.get("parameterPath"));
                    for (Object value : bounded(origin.get("bindings"), 16)) {
                        Map<?, ?> binding = object(value); keys(binding, "name", "inputName", "inputPath", "source", "targetSource", "valueSource");
                        strings(binding, "name", "inputName");
                        if (!AuditPythonValueOrigins.identifier((String) binding.get("name")) || !AuditPythonValueOrigins.identifier((String) binding.get("inputName"))) throw new IllegalArgumentException();
                        pathWire(binding.get("inputPath"));
                        for (String name : Arrays.asList("source", "targetSource", "valueSource")) sourceWire(binding.get(name));
                        references += 3;
                    }
                    if (references > 100000) throw new IllegalArgumentException();
                }
            }
        }
        for (Object item : bounded(map.get("routes"), 5000)) {
            Map<?, ?> row = object(item);
            if (discovery) keys(row, "routeId", "file", "method", "path", "handlerRef", "handlerName", "handlerLine", "source", "handlerSource", "routerSource", "fastapiImportSource", "mountSources", "dependencySources", "resolution", "assemblyBinding");
            else keys(row, "routeId", "file", "method", "path", "handlerRef", "handlerName", "handlerLine", "source", "handlerSource", "routerSource", "fastapiImportSource", "mountSources", "dependencySources", "resolution");
            if (discovery) assemblyWire(row.get("assemblyBinding"));
            strings(row, "routeId", "file", "method", "path", "handlerRef", "handlerName", "resolution"); positive(row.get("handlerLine"));
            for (String name : Arrays.asList("source", "handlerSource", "routerSource", "fastapiImportSource")) sourceWire(row.get(name));
            references += bounded(row.get("mountSources"), discovery ? 8 : 6).size() + bounded(row.get("dependencySources"), 128).size() + 4;
            if (references > 100000) throw new IllegalArgumentException();
            for (Object value : bounded(row.get("mountSources"), discovery ? 8 : 6)) sourceWire(value);
            for (Object value : bounded(row.get("dependencySources"), 128)) sourceWire(value);
        }
        for (Object debt : bounded(map.get("discoveryDebts"), 500)) if (!(debt instanceof String) || !text((String) debt, 512)) throw new IllegalArgumentException();
        return new ObjectMapper().convertValue(raw, PythonAuthorizationFacts.class);
    }

    private boolean resource(PythonAuthorizationFacts.Resource resource) {
        return resource != null && matches(resource.getResourceId(), "python-sa:") && text(resource.getBindingName(), 256) && text(resource.getTableName(), 256)
                && source(resource.getDeclarationSource()) && "Assign".equals(resource.getDeclarationSource().getNodeKind()) && source(resource.getImportSource())
                && sameFile(resource.getDeclarationSource(), resource.getImportSource())
                && "ImportFrom".equals(resource.getImportSource().getNodeKind());
    }

    private boolean operation(PythonAuthorizationFacts.Operation operation) {
        return operation != null && matches(operation.getOperationId(), "python-sa-op:") && matches(operation.getResourceId(), "python-sa:")
                && APIS.contains(operation.getApi()) && handler(operation.getHandlerRef(), operation.getHandlerName(), operation.getHandlerLine(), operation.getHandlerSource())
                && "WORKER_REPORTED_SQLALCHEMY_OPERATION_NOT_OBJECT_OR_POLICY_PROOF".equals(operation.getRelationship())
                && source(operation.getSource()) && "Call".equals(operation.getSource().getNodeKind())
                && source(operation.getQuerySource()) && "Call".equals(operation.getQuerySource().getNodeKind())
                && nested(operation.getHandlerSource(), operation.getSource()) && nested(operation.getHandlerSource(), operation.getQuerySource())
                && (operation.getWhereSource() == null || source(operation.getWhereSource()) && nested(operation.getQuerySource(), operation.getWhereSource()))
                && (operation.getDataSource() == null || source(operation.getDataSource()) && nested(operation.getQuerySource(), operation.getDataSource()))
                && relations(operation) && AuditPythonDependencyBindings.valid(operation, this::source)
                && AuditPythonWriteBindings.valid(operation, this::source, this::fragment);
    }

    private boolean relations(PythonAuthorizationFacts.Operation operation) {
        for (BusinessRelationFacts.Source target : operation.getSupportSources())
            if (!source(target) || !sameFile(operation.getSource(), target)) return false;
        List<PythonAuthorizationFacts.Predicate> predicates = operation.getPredicates();
        Set<Integer> reachable = new HashSet<Integer>();
        for (int index = 0; index < predicates.size(); index++) {
            PythonAuthorizationFacts.Predicate predicate = predicates.get(index);
            if (!source(predicate.getSource()) || !nested(operation.getQuerySource(), predicate.getSource())) return false;
            if ("COMPARE".equals(predicate.getKind())) {
                if (!Arrays.asList("Eq", "NotEq", "Lt", "LtE", "Gt", "GtE", "Is", "IsNot", "In", "NotIn").contains(predicate.getOperator())
                        || !predicate.getChildren().isEmpty() || !source(predicate.getLeftSource()) || !source(predicate.getRightSource())
                        || !nested(predicate.getSource(), predicate.getLeftSource()) || !nested(predicate.getSource(), predicate.getRightSource())) return false;
            } else {
                if (!Arrays.asList("AND", "OR", "NOT", "UNKNOWN").contains(predicate.getKind()) || predicate.getOperator() != null
                        || predicate.getLeftSource() != null || predicate.getRightSource() != null
                        || "UNKNOWN".equals(predicate.getKind()) && !predicate.getChildren().isEmpty()
                        || !"UNKNOWN".equals(predicate.getKind()) && predicate.getChildren().isEmpty()
                        || "NOT".equals(predicate.getKind()) && predicate.getChildren().size() != 1) return false;
            }
            Set<Integer> children = new HashSet<Integer>();
            for (Integer child : predicate.getChildren()) if (child == null || child < 0 || child >= index || !children.add(child)
                    || !nested(predicate.getSource(), predicates.get(child).getSource())) return false;
        }
        Deque<Integer> pending = new ArrayDeque<Integer>();
        Set<Integer> roots = new HashSet<Integer>();
        for (Integer root : operation.getPredicateRoots()) {
            if (root == null || root < 0 || root >= predicates.size() || !roots.add(root)) return false;
            pending.add(root);
        }
        while (!pending.isEmpty()) {
            Integer current = pending.remove();
            if (reachable.add(current)) pending.addAll(predicates.get(current).getChildren());
        }
        if (reachable.size() != predicates.size()) return false;
        for (PythonAuthorizationFacts.ValueUse use : operation.getValueUses()) {
            if (!source(use.getSource()) || !nested(operation.getQuerySource(), use.getSource())) return false;
            if ("UNRESOLVED".equals(use.getResolution())) {
                if (use.getParameterSource() != null || use.getDependencySource() != null || use.getProviderSource() != null) return false;
            } else {
                if (!source(use.getParameterSource()) || !"arg".equals(use.getParameterSource().getNodeKind()) || !nested(operation.getHandlerSource(), use.getParameterSource())) return false;
                if ("DEPENDENCY_RESULT".equals(use.getResolution())) {
                    if (!source(use.getDependencySource()) || !"Call".equals(use.getDependencySource().getNodeKind()) || !nested(operation.getHandlerSource(), use.getDependencySource())) return false;
                    if (use.getProviderSource() != null && (!source(use.getProviderSource()) || !sameFile(operation.getSource(), use.getProviderSource())
                            || !Arrays.asList("FunctionDef", "AsyncFunctionDef").contains(use.getProviderSource().getNodeKind()))) return false;
                } else if (!"PARAMETER".equals(use.getResolution()) || use.getDependencySource() != null || use.getProviderSource() != null) return false;
            }
            if (!valueOrigins.valid(operation, use, this::source, this::fragment)) return false;
        }
        return true;
    }

    private boolean route(PythonAuthorizationFacts.Route route) {
        boolean discovery = route != null && route.getAssemblyBinding() != null;
        if (route == null || !matches(route.getRouteId(), "python-route:") || !text(route.getPath(), 2048) || !route.getPath().startsWith("/")
                || !Arrays.asList("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ALL").contains(route.getMethod())
                || !handler(route.getHandlerRef(), route.getHandlerName(), route.getHandlerLine(), route.getHandlerSource()) || !Objects.equals(route.getFile(), route.getHandlerSource().getFile())
                || !(discovery ? "SOURCE_BOUND_ASSEMBLY_ENTRY_CANDIDATE_NOT_EFFECTIVE_EXPOSURE".equals(route.getResolution()) : "SOURCE_BOUND_REGISTRATION_CANDIDATE_NOT_CONTROL_PROOF".equals(route.getResolution())) || !source(route.getSource()) || !"Call".equals(route.getSource().getNodeKind())
                || !source(route.getRouterSource()) || !source(route.getFastapiImportSource()) || !sameFile(route.getSource(), route.getHandlerSource())
                || !sameFile(route.getSource(), route.getRouterSource()) || !sameFile(route.getSource(), route.getFastapiImportSource())
                || !"Assign".equals(route.getRouterSource().getNodeKind()) || !"ImportFrom".equals(route.getFastapiImportSource().getNodeKind())) return false;
        for (BusinessRelationFacts.Source target : route.getMountSources()) if (!source(target) || !discovery && !sameFile(route.getSource(), target) || !"Call".equals(target.getNodeKind())) return false;
        for (BusinessRelationFacts.Source target : route.getDependencySources()) if (!source(target) || !sameFile(route.getSource(), target)) return false;
        return true;
    }

    private boolean handler(String reference, String name, Integer line, BusinessRelationFacts.Source source) {
        return text(reference, 2048) && text(name, 256) && source(source) && line != null && line >= source.getLine() && line <= source.getEndLine()
                && Arrays.asList("FunctionDef", "AsyncFunctionDef").contains(source.getNodeKind());
    }

    static boolean owner(EntryVariant entry, PythonAuthorizationFacts.Route route) {
        if (entry.getLegacyEntry() == null || !Objects.equals(entry.getSourceFile(), route.getFile()) || entry.getStartLine() != route.getHandlerLine()
                || !Objects.equals(entry.getHandlerRef(), route.getHandlerRef()) || !Objects.equals(entry.getLegacyEntry().getMethodName(), route.getHandlerName())) return false;
        if (route.getAssemblyBinding() == null) return Objects.equals(entry.getTransportBinding().get("httpMethod"), route.getMethod()) && Objects.equals(entry.getTransportBinding().get("route"), route.getPath());
        boolean declaration = "HANDLER_DECLARATION".equals(route.getAssemblyBinding().get("kind"));
        Map<String, Object> marker = new LinkedHashMap<String, Object>(); marker.put("kind", "PYTHON_ASSEMBLY_ENTRY"); marker.put("binding", route.getAssemblyBinding());
        return Objects.equals(entry.getTransportBinding().get("sourceDeclarationRouteId"), route.getRouteId())
                && Objects.equals(entry.getTransportBinding().get("discoveryKind"), declaration ? "PYTHON_HANDLER_DECLARATION" : "PYTHON_MOUNT_CANDIDATE")
                && !entry.getMountChain().isEmpty() && marker.equals(entry.getMountChain().get(0))
                && (declaration ? "CONFIG_DECLARED".equals(entry.getEntryKind()) && entry.getTransportBinding().get("httpMethod") == null && entry.getTransportBinding().get("route") == null
                : "ANNOTATION_ROUTE".equals(entry.getEntryKind()) && Objects.equals(entry.getTransportBinding().get("httpMethod"), route.getMethod()) && Objects.equals(entry.getTransportBinding().get("route"), route.getPath()));
    }

    private static boolean entryMatches(Map<String, Object> recheck, PythonAuthorizationFacts.Route route) {
        if (!"PARTIAL".equals(recheck.get("status")) || !(recheck.get("entryCandidates") instanceof List)) return false;
        Map<String, Object> expected = new LinkedHashMap<String, Object>(); expected.put("routeId", route.getRouteId());
        expected.put("source", new ObjectMapper().convertValue(route.getSource(), Map.class)); expected.put("method", route.getMethod());
        expected.put("path", route.getPath()); expected.put("assemblyBinding", route.getAssemblyBinding());
        return ((List<?>) recheck.get("entryCandidates")).contains(expected)
                && new ObjectMapper().convertValue(route.getMountSources(), List.class).equals(route.getAssemblyBinding().get("mountSources"));
    }

    private static void assemblyWire(Object raw) {
        Map<?, ?> binding = object(raw);
        keys(binding, "kind", "applicationSource", "mountSources", "orderRelations", "sourceOrderCompatibility", "executionConditionsUnresolved");
        if (!Arrays.asList("MOUNT_CANDIDATE", "HANDLER_DECLARATION").contains(binding.get("kind")) || !(binding.get("executionConditionsUnresolved") instanceof Boolean)
                || !Arrays.asList("FINITE_SAME_MODULE_ORDER_ONLY", "CROSS_MODULE_OR_RUNTIME_ORDER_UNRESOLVED", "EXPOSURE_UNRESOLVED").contains(binding.get("sourceOrderCompatibility"))) throw new IllegalArgumentException();
        boolean declaration = "HANDLER_DECLARATION".equals(binding.get("kind"));
        if (declaration ? binding.get("applicationSource") != null : binding.get("applicationSource") == null) throw new IllegalArgumentException();
        if (binding.get("applicationSource") != null) sourceWire(binding.get("applicationSource"));
        List<?> mounts = bounded(binding.get("mountSources"), 8); List<?> order = bounded(binding.get("orderRelations"), 8);
        if (mounts.size() != order.size() || declaration && (!mounts.isEmpty() || !"EXPOSURE_UNRESOLVED".equals(binding.get("sourceOrderCompatibility")) || !Boolean.TRUE.equals(binding.get("executionConditionsUnresolved")))) throw new IllegalArgumentException();
        for (Object source : mounts) sourceWire(source);
        for (Object relation : order) if (!Arrays.asList("REGISTRATION_BEFORE_SAME_MODULE_INCLUDE", "REGISTRATION_AFTER_SAME_MODULE_INCLUDE", "CROSS_MODULE_INITIALIZATION_ORDER_UNRESOLVED", "DEFERRED_OR_CONDITIONAL_ORDER_UNRESOLVED").contains(relation)) throw new IllegalArgumentException();
    }

    private static Map<String, List<Map<?, ?>>> nodes(Map<String, Object> frozen) {
        Map<String, List<Map<?, ?>>> result = new HashMap<String, List<Map<?, ?>>>();
        if (!(frozen.get("nodes") instanceof List) || ((List<?>) frozen.get("nodes")).size() > 50000) return result;
        for (Object raw : (List<?>) frozen.get("nodes")) if (raw instanceof Map && ((Map<?, ?>) raw).get("logicalId") instanceof String) {
            Map<?, ?> node = (Map<?, ?>) raw; result.computeIfAbsent((String) node.get("logicalId"), ignored -> new ArrayList<Map<?, ?>>()).add(node);
        }
        return result;
    }

    private static boolean method(Map<String, List<Map<?, ?>>> nodes, PythonAuthorizationFacts.Route route) {
        int matches = 0;
        for (Map<?, ?> node : nodes.getOrDefault(route.getHandlerRef(), Collections.emptyList())) {
            if (!(node.get("sourceBoundary") instanceof Map)) return false;
            Map<?, ?> boundary = (Map<?, ?>) node.get("sourceBoundary"); BusinessRelationFacts.Source source = route.getHandlerSource();
            if (!Objects.equals(2, boundary.get("contractVersion")) || !"python/ast".equals(boundary.get("parser")) || !"PARSED".equals(boundary.get("parseStatus")) || !"BODY_PRESENT".equals(boundary.get("bodyState"))
                    || !Objects.equals(source.getSourceSha256(), boundary.get("sourceSha256")) || !Objects.equals(source.getFile(), boundary.get("file"))
                    || !Objects.equals(source.getByteStart(), boundary.get("byteStart")) || !Objects.equals(source.getByteEndExclusive(), boundary.get("byteEndExclusive"))
                    || !Objects.equals(route.getHandlerName(), boundary.get("methodName")) || !Objects.equals(route.getHandlerLine(), node.get("startLine"))) return false;
            matches++;
        }
        return matches == 1;
    }

    private boolean source(BusinessRelationFacts.Source source) {
        if (source == null || !text(source.getFile(), 1024) || !source.getFile().endsWith(".py") || source.getSourceSha256() == null || !source.getSourceSha256().matches("[0-9a-f]{64}")
                || source.getByteStart() == null || source.getByteEndExclusive() == null || source.getByteStart() < 0 || source.getByteEndExclusive() <= source.getByteStart()
                || source.getLine() == null || source.getColumn() == null || source.getEndLine() == null || source.getEndColumnExclusive() == null
                || source.getLine() < 1 || source.getColumn() < 1 || source.getEndLine() < 1 || source.getEndColumnExclusive() < 1) return false;
        if (checked.containsKey(source)) return checked.get(source);
        if (checked.size() >= 50000) return false;
        byte[] bytes = content(source.getFile());
        if (bytes == null || source.getByteEndExclusive() > bytes.length || sourceWork + bytes.length > 64L * 1024 * 1024) return false;
        sourceWork += bytes.length;
        SourceEvidenceBundle evidence = SourceEvidenceBundle.fromByteRange("python-authz-source", source.getFile(), bytes, source.getByteStart(), source.getByteEndExclusive(), 1);
        boolean valid = "FOUND".equals(evidence.getResolution()) && source.getSourceSha256().equals(evidence.getSourceSha256()) && AuditBusinessRelationGraph.range(source).equals(evidence.getExtractedRange());
        checked.put(source, valid); return valid;
    }

    private byte[] content(String file) {
        if (!files.containsKey(file)) {
            if (session == null || files.size() >= 64 || bytesRead >= 8 * 1024 * 1024) return null;
            String text = session.readEntryText(file, 2 * 1024 * 1024); byte[] bytes = text == null ? null : text.getBytes(StandardCharsets.UTF_8);
            if (bytes != null && (bytes.length > 2 * 1024 * 1024 || bytesRead + bytes.length > 8 * 1024 * 1024)) bytes = null;
            files.put(file, bytes); if (bytes != null) bytesRead += bytes.length;
        }
        return files.get(file);
    }

    private String fragment(BusinessRelationFacts.Source source) {
        byte[] bytes = content(source.getFile());
        return bytes == null ? null : new String(bytes, source.getByteStart(), source.getByteEndExclusive() - source.getByteStart(), StandardCharsets.UTF_8);
    }

    private static void pathWire(Object value) {
        for (Object name : bounded(value, 16)) if (!(name instanceof String) || !AuditPythonValueOrigins.identifier((String) name)) throw new IllegalArgumentException();
    }

    static void sourceWire(Object value) {
        Map<?, ?> source = object(value); if (!source.keySet().equals(SOURCE_KEYS)) throw new IllegalArgumentException();
        strings(source, "file", "sourceSha256", "nodeKind");
        for (String key : Arrays.asList("byteStart", "byteEndExclusive", "line", "column", "endLine", "endColumnExclusive")) {
            Object number = source.get(key); if (!(number instanceof Integer || number instanceof Long) || ((Number) number).longValue() < ("byteStart".equals(key) ? 0 : 1) || ((Number) number).longValue() > Integer.MAX_VALUE) throw new IllegalArgumentException();
        }
    }
    private static void positive(Object value) { if (!(value instanceof Integer || value instanceof Long) || ((Number) value).longValue() < 1 || ((Number) value).longValue() > Integer.MAX_VALUE) throw new IllegalArgumentException(); }
    private static void index(Object value) { if (!(value instanceof Integer || value instanceof Long) || ((Number) value).longValue() < 0 || ((Number) value).longValue() >= 128) throw new IllegalArgumentException(); }
    private static Map<?, ?> object(Object value) { if (!(value instanceof Map)) throw new IllegalArgumentException(); return (Map<?, ?>) value; }
    private static List<?> bounded(Object value, int maximum) { if (!(value instanceof List) || ((List<?>) value).size() > maximum) throw new IllegalArgumentException(); return (List<?>) value; }
    private static void keys(Map<?, ?> value, String... names) { if (!value.keySet().equals(new HashSet<String>(Arrays.asList(names)))) throw new IllegalArgumentException(); }
    private static void strings(Map<?, ?> value, String... names) { for (String name : names) if (!(value.get(name) instanceof String) || !text((String) value.get(name), 2048)) throw new IllegalArgumentException(); }
    private static boolean text(String value, int maximum) { return value != null && !value.trim().isEmpty() && value.length() <= maximum; }
    private static boolean matches(String value, String prefix) { return value != null && value.matches(prefix + "[0-9a-f]{64}"); }
    private static boolean sameFile(BusinessRelationFacts.Source first, BusinessRelationFacts.Source second) { return Objects.equals(first.getFile(), second.getFile()) && Objects.equals(first.getSourceSha256(), second.getSourceSha256()); }
    private static boolean nested(BusinessRelationFacts.Source outer, BusinessRelationFacts.Source inner) { return sameFile(outer, inner) && outer.getByteStart() <= inner.getByteStart() && outer.getByteEndExclusive() >= inner.getByteEndExclusive(); }
}
