package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanService;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditConcurrencyGovernor;
import com.codeaudit.code_audit_backend.audit.ai.engine.*;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolV2Coordinator;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.model.*;
import com.codeaudit.code_audit_backend.repository.*;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.hibernate.SessionFactory;
import org.hibernate.cfg.Configuration;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.data.jpa.repository.support.JpaRepositoryFactory;
import org.springframework.orm.jpa.*;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.annotation.AnnotationTransactionAttributeSource;
import org.springframework.transaction.interceptor.TransactionInterceptor;
import org.springframework.transaction.support.TransactionTemplate;
import javax.persistence.EntityManager;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.*;
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class AuditFlowExecutionDatabaseTest {
    @TempDir Path directory;
    private SessionFactory factory;
    private final ObjectMapper mapper = new ObjectMapper();

    @AfterEach
    void closeDatabase() {
        if (factory != null) factory.close();
    }

    @Test
    void realFrozenFlowSurvivesPersistenceNativeReadsReviewAndRecoveryWithoutInventingClosure() throws Exception {
        runFrozenScenario(null);
    }

    @Test
    void realCapOneRunsFlowAndRecordsDiscoveryBeforeBlockingRemainingEntries() throws Exception {
        runFrozenScenario(1);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.java.worker.fixtureDir", matches = ".+")
    void actualJavaWorkerJsonReachesFrozenFlowNativeReadsReviewAndCapRecovery() throws Exception {
        runFrozenScenario(1, Paths.get(System.getProperty("authz.java.worker.fixtureDir")));
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.java.business.fixtureDir", matches = ".+")
    void actualResourceFactsCannotCloseSourceClaimsAfterReadingOnlyHandler() throws Exception {
        runFrozenScenario(1, Paths.get(System.getProperty("authz.java.business.fixtureDir")));
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.java.business.fixtureDir", matches = ".+")
    void actualResourceFactsRemainOpenAfterAllDeclarationTargetsAreDelivered() throws Exception {
        runFrozenScenario(1, Paths.get(System.getProperty("authz.java.business.fixtureDir")), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.java.values.fixtureDir", matches = ".+")
    void actualValueFactsReachNativeSourceTargetsReviewAndRecoveryWithoutBecomingAuthorizationProof() throws Exception {
        runFrozenScenario(1, Paths.get(System.getProperty("authz.java.values.fixtureDir")), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.java.controls.fixtureDir", matches = ".+")
    void actualControlFactsReachNativeAndRecoveryWithoutResolvingPolicyOrPredicateInputs() throws Exception {
        runFrozenScenario(1, Paths.get(System.getProperty("authz.java.controls.fixtureDir")), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.java.inputs.fixtureDir", matches = ".+")
    void actualInputFactsReachNativeSourceReviewAndRecoveryWithoutBecomingPolicyProof() throws Exception {
        runFrozenScenario(1, Paths.get(System.getProperty("authz.java.inputs.fixtureDir")), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.java.singleton.fixtureDir", matches = ".+")
    void actualJavaSingletonReachesNativeReviewAndRecoveryWithoutAnotherEntry() throws Exception {
        runFrozenScenario(1, Paths.get(System.getProperty("authz.java.singleton.fixtureDir"), "single"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.java.singleton.fixtureDir", matches = ".+")
    void actualJavaSingletonDownstreamReachesNativeReviewAndRecoveryWithoutLexicalResource() throws Exception {
        runFrozenScenario(1, Paths.get(System.getProperty("authz.java.singleton.fixtureDir"), "downstream"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.java.constraints.fixtureDir", matches = ".+")
    void actualPrimitiveCheckUseReachesNativeReviewAndFrozenRecoveryWithoutPolicyProof() throws Exception {
        runFrozenScenario(1, Paths.get(System.getProperty("authz.java.constraints.fixtureDir"), "direct"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.java.constraints.fixtureDir", matches = ".+")
    void actualBoxedCheckUseReachesNativeReviewAndFrozenRecoveryWithoutPrimitiveProof() throws Exception {
        runFrozenScenario(1, Paths.get(System.getProperty("authz.java.constraints.fixtureDir"), "boxed"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.java.exitbranch.fixtureDir", matches = ".+")
    void actualExitBranchDirectRelationReachesNativeReviewAndFrozenRecoveryWithoutPolicyProof() throws Exception {
        runFrozenScenario(1, Paths.get(System.getProperty("authz.java.exitbranch.fixtureDir"), "direct"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.java.exitbranch.fixtureDir", matches = ".+")
    void actualExitBranchOrReachesNativeReviewWithoutInventingNecessaryComparison() throws Exception {
        runFrozenScenario(1, Paths.get(System.getProperty("authz.java.exitbranch.fixtureDir"), "or"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.node.query.fixtureDir", matches = ".+")
    void actualPrismaQueryStructureReachesNativeReviewAndRecoveryWithoutTrustProof() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.node.query.fixtureDir"), "direct"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.node.query.fixtureDir", matches = ".+")
    void actualPrismaOverrideReachesNativeReviewWithoutFirstPropertyAssumption() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.node.query.fixtureDir"), "spread-after"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.node.values.fixtureDir", matches = ".+")
    void actualReassignedValueSourcesReachNativeReviewAndRecoveryWithoutTrustProof() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.node.values.fixtureDir"), "reassigned"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.node.values.fixtureDir", matches = ".+")
    void actualBranchCandidateValuesReachNativeReviewAndRecoveryWithoutExecutionProof() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.node.values.fixtureDir"), "branch"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.node.values.fixtureDir", matches = ".+")
    void unsupportedClosureKeepsOperationAndSourceDebtThroughNativeReview() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.node.values.fixtureDir"), "closure"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.node.lexical.fixtureDir", matches = ".+")
    void independentNestedBranchDefinitionsReachNativeReviewAndFrozenRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.node.lexical.fixtureDir"), "branch-nested"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.node.lexical.fixtureDir", matches = ".+")
    void unsupportedTypedDeclarationRetainsSourceOnlyStateThroughNativeReviewAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.node.lexical.fixtureDir"), "typed-declaration"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.origins.fixtureDir", matches = ".+")
    void actualPythonAliasSourcesReachNativeReviewAndFrozenRecoveryWithoutIdentityProof() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.origins.fixtureDir"), "chain"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.origins.fixtureDir", matches = ".+")
    void unresolvedPythonAliasPreservesOperationAndDebtThroughNativeReviewAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.origins.fixtureDir"), "after-query"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.dependencies.fixtureDir", matches = ".+")
    void actualPythonAnnotatedSecurityProviderAndExitSourcesReachNativeReviewAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.dependencies.fixtureDir"), "annotated-security"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.dependencies.fixtureDir", matches = ".+")
    void pythonSecurityScopeDeclarationWithoutProviderCheckRemainsIndependentReviewMaterial() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.dependencies.fixtureDir"), "scope-ignored"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.dependencies.fixtureDir", matches = ".+")
    void swallowedPythonProviderFailurePreservesFullSourceAndExplicitFlowGapThroughRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.dependencies.fixtureDir"), "swallowed-token-rejection"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.writes.fixtureDir", matches = ".+")
    void actualPythonOverwrittenFieldsReachNativeReviewAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.writes.fixtureDir"), "overwritten-write"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.writes.fixtureDir", matches = ".+")
    void actualPythonNumericalWriteExpressionRemainsOpenThroughNativeReviewAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.writes.fixtureDir"), "expression-write"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.control.fixtureDir", matches = ".+")
    void actualPythonChangedSelectorIsDeliveredWithIndependentControlVersionsThroughRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.control.fixtureDir"), "check-then-change"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.control.fixtureDir", matches = ".+")
    void actualPythonConstructedQueryRetainsEarlierSelectorVersionThroughRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.control.fixtureDir"), "query-before-change"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.control.fixtureDir", matches = ".+")
    void actualPythonSwallowedGuardRemainsPartialThroughNativeReviewAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.control.fixtureDir"), "swallowed-raise"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.control.fixtureDir", matches = ".+")
    void actualPythonFinallyEffectCannotBorrowTryExitGuardThroughRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.control.fixtureDir"), "try-finally"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.exceptions.fixtureDir", matches = ".+")
    void actualPythonReraisePreservesNecessaryGuardThroughReviewAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.exceptions.fixtureDir"), "caught-reraise"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.exceptions.fixtureDir", matches = ".+")
    void actualPythonFinallyEffectCarriesPendingExceptionThroughReviewAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.exceptions.fixtureDir"), "finally-effect-pending-raise"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.exceptions.fixtureDir", matches = ".+")
    void actualPythonCaughtCallCanBypassLaterGuardThroughReviewAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.exceptions.fixtureDir"), "call-before-guard"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.exceptions.fixtureDir", matches = ".+")
    void actualPythonConstructedQuerySurvivesFinallyRebindingThroughReviewAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.exceptions.fixtureDir"), "constructed-finally-rebind"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.exceptions.fixtureDir", matches = ".+")
    void actualPythonFinallyReturnMakesLaterOperationUnreachableWithoutDroppingItsAuditUnit() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.exceptions.fixtureDir"), "finally-return-override"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.async.fixtureDir", matches = ".+")
    void actualPythonAwaitGuardReachesNativeReviewAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.async.fixtureDir"), "await-guard"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.async.fixtureDir", matches = ".+")
    void actualPythonAwaitCheckThenChangeRetainsDifferentSelectorThroughRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.async.fixtureDir"), "await-check-change"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.async.fixtureDir", matches = ".+")
    void actualPythonAwaitConstructedQueryRetainsEarlierDefinitionThroughRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.async.fixtureDir"), "await-query-before-change"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.async.fixtureDir", matches = ".+")
    void actualPythonUnawaitedCallDoesNotAcquireAwaitQualificationThroughRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.async.fixtureDir"), "unawaited-call"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.async.fixtureDir", matches = ".+")
    void actualPythonAwaitFinallyEffectKeepsPendingRaiseThroughRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.async.fixtureDir"), "await-finally-raise"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.async.fixtureDir", matches = ".+")
    void actualPythonCaughtAwaitCannotBorrowLaterGuardThroughRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.async.fixtureDir"), "await-caught-check"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.java.calls.fixtureDir", matches = ".+")
    void actualCrossFileMappingsReachNativeCompleteMethodsReviewAndFrozenRecovery() throws Exception {
        runFrozenScenario(1, Paths.get(System.getProperty("authz.java.calls.fixtureDir")), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.java.returns.fixtureDir", matches = ".+")
    void actualCrossReturnOriginsReachNativeHelperMethodsReviewAndFrozenRecovery() throws Exception {
        runFrozenScenario(1, Paths.get(System.getProperty("authz.java.returns.fixtureDir")), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.java.expressions.fixtureDir", matches = ".+")
    void actualExpressionRolesReachNativeCompleteMethodsReviewAndFrozenRecovery() throws Exception {
        runFrozenScenario(1, Paths.get(System.getProperty("authz.java.expressions.fixtureDir")), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.java.joins.fixtureDir", matches = ".+")
    void actualStatementJoinSourcesReachNativeCompleteMethodsReviewAndFrozenRecovery() throws Exception {
        runFrozenScenario(1, Paths.get(System.getProperty("authz.java.joins.fixtureDir")), true);
    }

    private void runFrozenScenario(Integer cap) throws Exception {
        runFrozenScenario(cap, null);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.go.sql.fixtureDir", matches = ".+")
    void actualGoSqlFactsReachNativeIndependentReviewAndFrozenRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.go.sql.fixtureDir")), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.go.sql.fixtureDir", matches = ".+")
    void actualGoCrossFileFieldRemainsASeparateNativeSourceObligation() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.go.sql.fixtureDir"), "cross-file"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.go.sql.fixtureDir", matches = ".+")
    void actualGoDownstreamMethodsReachNativeReviewAndRecoveryWithoutJavaMappings() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.go.sql.fixtureDir"), "downstream"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.node.fixtureDir", matches = ".+")
    void actualNodeMountVariantsReachIndependentReviewAndDatabaseRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.node.fixtureDir"), "base"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.node.fixtureDir", matches = ".+")
    void actualNodeSingleEntryDiscoveryExecutesAndRetainsSemanticDebtAfterRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.node.fixtureDir"), "single"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.node.fixtureDir", matches = ".+")
    void actualNodeCommonjsAnonymousHandlerPreservesSourceReceiptsThroughReviewAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.node.fixtureDir"), "commonjs"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.fixtureDir", matches = ".+")
    void actualPythonMountVariantsReachIndependentReviewAndDatabaseRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.fixtureDir"), "base"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.fixtureDir", matches = ".+")
    void actualPythonSingleEntryDiscoveryRunsAndRetainsUnresolvedSemantics() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.fixtureDir"), "single"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.fixtureDir", matches = ".+")
    void actualPythonAsyncHandlerRetainsSourcesAndReviewAcrossRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.fixtureDir"), "async"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.fixtureDir", matches = ".+")
    void actualPythonNonClaimProviderSourceSurvivesIndependentNativeReviewAndDatabaseRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.fixtureDir"), "base"), true, "python:orders.py#get_user");
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.node.fixtureDir", matches = ".+")
    void actualNodeNonClaimMiddlewareSourceSurvivesIndependentNativeReviewAndDatabaseRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.node.fixtureDir"), "base"), true, "js:orders.ts#authenticated");
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.php.fixtureDir", matches = ".+")
    void actualPhpCrossFileModelsQueriesAndRouteGroupsReachIndependentNativeReviewAndDatabaseRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.php.fixtureDir"), "base"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.php.fixtureDir", matches = ".+")
    void actualPhpSingleEntryDiscoveryRetainsPolicyGapsAcrossNativeAndDatabaseRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.php.fixtureDir"), "single"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.csharp.fixtureDir", matches = ".+")
    void actualCsharpCrossFileDbSetQueriesReachIndependentNativeReviewAndDatabaseRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.csharp.fixtureDir"), "base"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.csharp.fixtureDir", matches = ".+")
    void actualCsharpSingleEntryDiscoveryRetainsPolicyGapsAcrossNativeAndDatabaseRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.csharp.fixtureDir"), "single"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.modules.fixtureDir", matches = ".+")
    void actualPythonNestedImportedProvidersDeliverCompleteSourcesToBothReviewsAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.modules.fixtureDir"), "nested-module"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.modules.fixtureDir", matches = ".+")
    void actualPythonRelativePackageDeliversInitializerAndIdentitySourcesThroughRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.modules.fixtureDir"), "relative-package"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.modules.fixtureDir", matches = ".+")
    void actualPythonEmptyPackageRetainsInitializerDigestWithoutForgedSourceRange() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.modules.fixtureDir"), "empty-package"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.modules.fixtureDir", matches = ".+")
    void actualPythonReexportChainPreservesEveryModuleAcrossIndependentReview() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.modules.fixtureDir"), "reexport-chain"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.modules.fixtureDir", matches = ".+")
    void actualPythonImportedAlternateSubjectDoesNotGainIdentityOrPolicyProof() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.modules.fixtureDir"), "provider-substitution"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.modules.fixtureDir", matches = ".+")
    void actualPythonDecoratedImportedProviderKeepsUnresolvedRelationAndFullModuleSource() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.modules.fixtureDir"), "provider-decorated"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.overrides.fixtureDir", matches = ".+")
    void actualPythonOverrideBootstrapOutsideHandlerImportsReachesBothReviewsAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.overrides.fixtureDir"), "bootstrap-module"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.overrides.fixtureDir", matches = ".+")
    void actualPythonOverrideInlineReplacementRetainsConfigurationAndIdentityDebtThroughRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.overrides.fixtureDir"), "inline-set"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.overrides.fixtureDir", matches = ".+")
    void actualPythonOverrideLastKeyWriteDoesNotKeepEarlierReplacementAsEffective() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.overrides.fixtureDir"), "last-write"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.overrides.fixtureDir", matches = ".+")
    void actualPythonOverrideClearRemovesEnumeratedEntriesWithoutRuntimeAbsenceProof() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.overrides.fixtureDir"), "clear-after-set"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.overrides.fixtureDir", matches = ".+")
    void actualPythonOverrideConditionalRegistrationRemainsUnresolvedAndDelivered() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.overrides.fixtureDir"), "conditional-true"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.overrides.fixtureDir", matches = ".+")
    void actualPythonOverrideCheckedReplacementDeliversItsOwnCredentialDependency() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.overrides.fixtureDir"), "checked-replacement"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.overrides.fixtureDir", matches = ".+")
    void actualPythonOverrideDifferentApplicationCannotBorrowHandlerReceiverBinding() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.overrides.fixtureDir"), "other-application"), true);
    }

    private void runFrozenScenario(Integer cap, Path workerFixture) throws Exception {
        runFrozenScenario(cap, workerFixture, false);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.assembly.fixtureDir", matches = ".+")
    void actualPythonAssemblyCrossFileCandidateSourcesReachBothReviewsAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.assembly.fixtureDir"), "cross-file"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.assembly.fixtureDir", matches = ".+")
    void actualPythonAssemblyFactoryContextsStayUnresolvedAcrossBothReviewsAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.assembly.fixtureDir"), "factory-two-calls"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.assembly.fixtureDir", matches = ".+")
    void actualPythonAssemblyApplicationOverrideSourcesRemainSeparateFromEffectiveProviderProof() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.assembly.fixtureDir"), "application-override"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.discovery.fixtureDir", matches = ".+")
    void actualPythonDiscoveryRouterOnlyCrossFileRunsThroughNativeReviewsAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.discovery.fixtureDir"), "router-only-cross-file"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.discovery.fixtureDir", matches = ".+")
    void actualPythonDiscoveryUnmountedDeclarationHasNoHttpBindingButRetainsAuditTask() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.discovery.fixtureDir"), "router-only-unmounted"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.discovery.fixtureDir", matches = ".+")
    void actualPythonDiscoveryTwoApplicationsRetainDistinctEntryKeysThroughRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.discovery.fixtureDir"), "router-only-two-applications"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.discovery.fixtureDir", matches = ".+")
    void actualPythonDiscoveryConditionalMountNeverBecomesEffectiveReachabilityProof() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.discovery.fixtureDir"), "router-only-conditional-false"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.request.fixtureDir", matches = ".+")
    void actualPythonRequestReplacementSubgraphReachesBothNativeReviewsAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.request.fixtureDir"), "request-replacement"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.request.fixtureDir", matches = ".+")
    void actualPythonRequestReplacementIsNotRecursivelyOverriddenThroughNativeRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.request.fixtureDir"), "request-replacement-key"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.request.fixtureDir", matches = ".+")
    void actualPythonRequestApplicationsKeepDifferentConditionalProvidersAcrossBothReviews() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.request.fixtureDir"), "request-two-applications"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.declarations.fixtureDir", matches = ".+")
    void actualPythonDeclarationReplacementSubgraphReachesBothNativeReviewsAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.declarations.fixtureDir"), "declaration-replacement"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.declarations.fixtureDir", matches = ".+")
    void actualPythonDeclarationReplacementKeyDoesNotRecursivelyReplaceTheSameNode() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.declarations.fixtureDir"), "declaration-replacement-key"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.declarations.fixtureDir", matches = ".+")
    void actualPythonDeclarationApplicationsKeepSeparateConditionalSubgraphs() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.declarations.fixtureDir"), "declaration-two-applications"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.operation-uses.fixtureDir", matches = ".+")
    void actualPythonOperationUseDirectReachesBothReviewsAndRecovery() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.operation-uses.fixtureDir"), "operation-use-direct"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.operation-uses.fixtureDir", matches = ".+")
    void actualPythonOperationUseReassignedParameterDoesNotBorrowTheOriginalProvider() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.operation-uses.fixtureDir"), "operation-use-reassigned"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.operation-uses.fixtureDir", matches = ".+")
    void actualPythonOperationUseQueryCaptureKeepsItsConstructionTimeParameter() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.operation-uses.fixtureDir"), "operation-use-captured-before-reassignment"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.operation-uses.fixtureDir", matches = ".+")
    void actualPythonOperationUseBranchOriginsStaySeparateAcrossBothReviews() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.operation-uses.fixtureDir"), "operation-use-branch"), true);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "authz.python.operation-uses.fixtureDir", matches = ".+")
    void actualPythonOperationUseLocalAliasKeepsItsOriginalParameterAcrossBothReviews() throws Exception {
        runFrozenScenario(null, Paths.get(System.getProperty("authz.python.operation-uses.fixtureDir"), "operation-use-alias"), true);
    }

    private void runFrozenScenario(Integer cap, Path workerFixture, boolean deliverDeclarations) throws Exception {
        runFrozenScenario(cap, workerFixture, deliverDeclarations, null);
    }

    private void runFrozenScenario(Integer cap, Path workerFixture, boolean deliverDeclarations, String sourceGapRef) throws Exception {
        final Map<String, Object> workerEnvelope = workerFixture == null ? null : mapper.readValue(workerFixture.resolve("worker-result.json").toFile(), Map.class);
        final com.codeaudit.code_audit_backend.analysis.AnalysisResult workerResult = workerEnvelope == null ? null
                : "NODE_SAST".equals(workerEnvelope.get("engine")) ? com.codeaudit.code_audit_backend.analysis.node.NodeFactMapper.toResult("actual-node",
                com.codeaudit.code_audit_backend.analysis.node.NodeFactMapper.extractFacts(workerEnvelope))
                : "PYTHON_SAST".equals(workerEnvelope.get("engine")) ? com.codeaudit.code_audit_backend.analysis.python.PythonFactMapper.toResult("actual-python",
                com.codeaudit.code_audit_backend.analysis.python.PythonFactMapper.extractFacts(workerEnvelope))
                : "PHP_SAST".equals(workerEnvelope.get("engine")) ? AuditPhpAuthorizationPlannerTest.productionResult(workerEnvelope)
                : "CSHARP_SAST".equals(workerEnvelope.get("engine")) ? AuditCsharpAuthorizationPlannerTest.productionResult(workerEnvelope)
                : mapper.convertValue(workerEnvelope, com.codeaudit.code_audit_backend.analysis.AnalysisResult.class);
        final boolean businessFixture = workerResult != null && workerResult.getBusinessRelationFacts() != null
                && workerResult.getBusinessRelationFacts().get("resources") instanceof List
                && !((List<?>) workerResult.getBusinessRelationFacts().get("resources")).isEmpty();
        final boolean goFixture = businessFixture && "go-sql-resource-facts/1".equals(workerResult.getBusinessRelationFacts().get("schemaVersion"));
        final boolean nodeFixture = businessFixture && NodeAuthorizationFacts.supports(workerResult.getBusinessRelationFacts().get("schemaVersion"));
        final boolean nodeValueFixture = nodeFixture && NodeAuthorizationFacts.VALUE_SCHEMA.equals(workerResult.getBusinessRelationFacts().get("schemaVersion"));
        final boolean nodeQueryFixture = nodeFixture && (nodeValueFixture || NodeAuthorizationFacts.QUERY_SCHEMA.equals(workerResult.getBusinessRelationFacts().get("schemaVersion")));
        final boolean pythonFixture = businessFixture && Arrays.asList(PythonAuthorizationFacts.SCHEMA, PythonAuthorizationFacts.SCHEMA_V2, PythonAuthorizationFacts.SCHEMA_V3, PythonAuthorizationFacts.SCHEMA_V4, PythonAuthorizationFacts.SCHEMA_V5).contains(workerResult.getBusinessRelationFacts().get("schemaVersion"));
        final boolean pythonDiscoverySample = pythonFixture && PythonAuthorizationFacts.SCHEMA_V5.equals(workerResult.getBusinessRelationFacts().get("schemaVersion"));
        final boolean pythonRequestSample = pythonDiscoverySample && (System.getProperty("authz.python.request.fixtureDir") != null
                && workerFixture.getParent().equals(Paths.get(System.getProperty("authz.python.request.fixtureDir")))
                || System.getProperty("authz.python.declarations.fixtureDir") != null
                && workerFixture.getParent().equals(Paths.get(System.getProperty("authz.python.declarations.fixtureDir"))));
        final boolean pythonOperationUseSample = pythonDiscoverySample && System.getProperty("authz.python.operation-uses.fixtureDir") != null
                && workerFixture.getParent().equals(Paths.get(System.getProperty("authz.python.operation-uses.fixtureDir")));
        final boolean pythonWriteFixture = pythonFixture && (pythonDiscoverySample || PythonAuthorizationFacts.SCHEMA_V4.equals(workerResult.getBusinessRelationFacts().get("schemaVersion")));
        final boolean pythonWriteSample = pythonWriteFixture && System.getProperty("authz.python.writes.fixtureDir") != null
                && workerFixture.getParent().equals(Paths.get(System.getProperty("authz.python.writes.fixtureDir")));
        final boolean pythonControlSample = pythonWriteFixture && System.getProperty("authz.python.control.fixtureDir") != null
                && workerFixture.getParent().equals(Paths.get(System.getProperty("authz.python.control.fixtureDir")));
        final boolean pythonExceptionSample = pythonWriteFixture && System.getProperty("authz.python.exceptions.fixtureDir") != null
                && workerFixture.getParent().equals(Paths.get(System.getProperty("authz.python.exceptions.fixtureDir")));
        final boolean pythonAsyncSample = pythonWriteFixture && System.getProperty("authz.python.async.fixtureDir") != null
                && workerFixture.getParent().equals(Paths.get(System.getProperty("authz.python.async.fixtureDir")));
        final boolean pythonModuleSample = pythonWriteFixture && System.getProperty("authz.python.modules.fixtureDir") != null
                && workerFixture.getParent().equals(Paths.get(System.getProperty("authz.python.modules.fixtureDir")));
        final boolean pythonOverrideSample = pythonWriteFixture && System.getProperty("authz.python.overrides.fixtureDir") != null
                && workerFixture.getParent().equals(Paths.get(System.getProperty("authz.python.overrides.fixtureDir")));
        final boolean pythonAssemblySample = pythonWriteFixture && System.getProperty("authz.python.assembly.fixtureDir") != null
                && workerFixture.getParent().equals(Paths.get(System.getProperty("authz.python.assembly.fixtureDir")));
        final boolean pythonDependencyFixture = pythonFixture && (pythonWriteFixture || PythonAuthorizationFacts.SCHEMA_V3.equals(workerResult.getBusinessRelationFacts().get("schemaVersion")));
        final boolean pythonDependencySample = pythonDependencyFixture && System.getProperty("authz.python.dependencies.fixtureDir") != null
                && workerFixture.getParent().equals(Paths.get(System.getProperty("authz.python.dependencies.fixtureDir")));
        final boolean pythonValueFixture = pythonFixture && (pythonDependencyFixture || PythonAuthorizationFacts.SCHEMA_V2.equals(workerResult.getBusinessRelationFacts().get("schemaVersion")));
        final boolean phpFixture = businessFixture && PhpAuthorizationFacts.SCHEMA.equals(workerResult.getBusinessRelationFacts().get("schemaVersion"));
        final boolean csharpFixture = businessFixture && CsharpAuthorizationFacts.SCHEMA.equals(workerResult.getBusinessRelationFacts().get("schemaVersion"));
        final boolean nativeFixture = nodeFixture || pythonFixture || phpFixture || csharpFixture;
        final boolean exitBranchFixture = workerFixture != null && System.getProperty("authz.java.exitbranch.fixtureDir") != null
                && workerFixture.getParent().equals(Paths.get(System.getProperty("authz.java.exitbranch.fixtureDir")));
        final boolean exitBranchOrFixture = exitBranchFixture && "or".equals(workerFixture.getFileName().toString());
        final boolean constraintsFixture = exitBranchFixture || workerFixture != null && System.getProperty("authz.java.constraints.fixtureDir") != null
                && workerFixture.getParent().equals(Paths.get(System.getProperty("authz.java.constraints.fixtureDir")));
        final boolean javaSingleton = constraintsFixture || workerFixture != null && System.getProperty("authz.java.singleton.fixtureDir") != null
                && workerFixture.getParent().equals(Paths.get(System.getProperty("authz.java.singleton.fixtureDir")));
        final boolean javaSingletonDownstream = javaSingleton && "downstream".equals(workerFixture.getFileName().toString());
        final String nativePrefix = csharpFixture ? "csharp-dbset:" : phpFixture ? "php-eloquent:" : pythonFixture ? "python-sa:" : "node-prisma:";
        final String nativeDebt = csharpFixture ? "CSHARP_AUTHZ_" : phpFixture ? "PHP_AUTHZ_" : pythonFixture ? "PY_AUTHZ_" : "NODE_AUTHZ_";
        final int expectedEntries = pythonDiscoverySample ? ((List<?>) ((Map<?, ?>) workerEnvelope.get("facts")).get("routes")).size() : javaSingleton ? 1 : pythonFixture ? "base".equals(workerFixture.getFileName().toString()) ? 4 : "async".equals(workerFixture.getFileName().toString()) ? 2 : 1 : nativeFixture ? "base".equals(workerFixture.getFileName().toString()) ? 4 : 1 : 2;
        final int expectedClaims = expectedEntries * 6 + 6;
        final boolean goDownstream = goFixture && "downstream".equals(workerFixture.getFileName().toString());
        final boolean callsFixture = workerResult != null && ((List<?>) workerResult.getCallGraph().get("nodes")).stream()
                .anyMatch(node -> "Gateway".equals(((Map<?, ?>) node).get("className")));
        final boolean returnsFixture = workerResult != null && ((List<?>) workerResult.getCallGraph().get("nodes")).stream()
                .anyMatch(node -> "Picker".equals(((Map<?, ?>) node).get("className")));
        final boolean expressionsFixture = workerFixture != null && System.getProperty("authz.java.expressions.fixtureDir") != null
                && workerFixture.equals(Paths.get(System.getProperty("authz.java.expressions.fixtureDir")));
        final boolean joinsFixture = workerFixture != null && System.getProperty("authz.java.joins.fixtureDir") != null
                && workerFixture.equals(Paths.get(System.getProperty("authz.java.joins.fixtureDir")));
        final String handlerFile = csharpFixture ? "Controllers/Orders.cs" : phpFixture ? "app/Http/Controllers/Orders.php" : pythonFixture ? pythonModuleSample && Arrays.asList("relative-package", "empty-package").contains(workerFixture.getFileName().toString()) ? "app/orders.py" : "orders.py" : nativeFixture ? "commonjs".equals(workerFixture.getFileName().toString()) ? "orders.js" : "orders.ts" : goFixture ? "orders.go" : businessFixture ? "Handler.java" : "Orders.java";
        factory = new Configuration().addAnnotatedClass(AuditEvidenceSnapshot.class)
                .addAnnotatedClass(AuditPlanEntity.class).addAnnotatedClass(AuditPlanUnitEntity.class)
                .addAnnotatedClass(AuditUnitAssessmentEntity.class)
                .setProperty("hibernate.connection.driver_class", "org.h2.Driver")
                .setProperty("hibernate.connection.url", "jdbc:h2:mem:" + UUID.randomUUID() + ";MODE=MySQL;LOCK_TIMEOUT=10000")
                .setProperty("hibernate.dialect", "org.hibernate.dialect.H2Dialect")
                .setProperty("hibernate.hbm2ddl.auto", "create-drop").buildSessionFactory();
        JpaTransactionManager transactionManager = new JpaTransactionManager(factory);
        TransactionTemplate transactions = new TransactionTemplate(transactionManager);
        EntityManager manager = SharedEntityManagerCreator.createSharedEntityManager(factory);
        JpaRepositoryFactory repositories = new JpaRepositoryFactory(manager);
        AuditPlanRepository plans = repositories.getRepository(AuditPlanRepository.class);
        AuditPlanUnitRepository units = repositories.getRepository(AuditPlanUnitRepository.class);
        AuditUnitAssessmentRepository assessments = repositories.getRepository(AuditUnitAssessmentRepository.class);
        AuditEvidenceSnapshotRepository snapshots = repositories.getRepository(AuditEvidenceSnapshotRepository.class);
        EvidenceSnapshotBuilder evidence = new EvidenceSnapshotBuilder(snapshots, mapper, directory.resolve("snapshots").toString());
        Path archive = directory.resolve("source.zip");
        if (workerFixture != null) {
            Files.copy(workerFixture.resolve("source.zip"), archive);
        } else try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(archive))) {
            output.putNextEntry(new ZipEntry("Orders.java"));
            output.write(("class Orders {\n Object load(Object id) { return service.fetch(id); }\n"
                    + " void save(Object id) { service.commit(id); }\n}").getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
            output.putNextEntry(new ZipEntry("Store.java"));
            output.write(("class Store {\n Object fetch(Object id) { return repository.load(id); }\n"
                    + " void commit(Object id) { repository.save(id); }\n}").getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
        EvidenceSnapshotBuilder.FrozenArtifact artifact = evidence.freeze(7L, archive,
                SourceEvidenceBundle.sha256(Files.readAllBytes(archive)));
        AuditEvidenceSnapshot snapshot = transactions.execute(status -> {
            try {
                if (workerFixture != null) {
                    com.codeaudit.code_audit_backend.analysis.AnalysisResult produced = workerResult;
                    if (nativeFixture) {
                        Map<String, Object> facts = phpFixture || csharpFixture ? (Map<String, Object>) workerEnvelope.get("facts") : pythonFixture ? com.codeaudit.code_audit_backend.analysis.python.PythonFactMapper.extractFacts(workerEnvelope)
                                : com.codeaudit.code_audit_backend.analysis.node.NodeFactMapper.extractFacts(workerEnvelope);
                        List<EntryRecord> extracted = FactsRouteEntryNormalizer.normalize((List<Map<String, Object>>) facts.get("routes"),
                                (List<Map<String, Object>>) produced.getCallGraph().get("nodes"), csharpFixture ? "csharp" : phpFixture ? "php" : pythonFixture ? "python" : "javascript", csharpFixture ? "aspnet-core" : phpFixture ? "LARAVEL" : pythonFixture ? "FASTAPI" : "EXPRESS");
                        assertEquals(expectedEntries, extracted.size());
                        return evidence.publish(artifact, 1L, AuditWorkerFacts.combine(produced.getCallGraph(), produced.getBusinessRelationFacts()), extracted, Collections.emptyList());
                    }
                    if (goFixture) {
                        assertEquals("go-deep-ast/0.4.0", produced.getAnalyzerVersion());
                        List<EntryRecord> extracted = new ArrayList<EntryRecord>();
                        if (goDownstream) try (ZipFile zip = new ZipFile(archive.toFile()); java.io.InputStream input = zip.getInputStream(zip.getEntry(handlerFile))) {
                            java.io.ByteArrayOutputStream source = new java.io.ByteArrayOutputStream(); byte[] buffer = new byte[4096]; int count;
                            while ((count = input.read(buffer)) != -1) source.write(buffer, 0, count);
                            extracted = GoSourceEntryExtractor.extract(new String(source.toByteArray(), StandardCharsets.UTF_8), handlerFile);
                        } else for (Object value : (List<?>) produced.getCallGraph().get("nodes")) {
                            Map<?, ?> node = (Map<?, ?>) value;
                            if (!Arrays.asList("Read", "Write").contains(node.get("name"))) continue;
                            EntryRecord entry = new EntryRecord(); entry.setFilePath((String) node.get("file")); entry.setMethodName((String) node.get("name"));
                            entry.setLine(((Number) node.get("startLine")).intValue()); entry.setLogicalId((String) node.get("logicalId"));
                            entry.setRoute("/orders/" + node.get("name")); entry.setHttpMethod("Read".equals(node.get("name")) ? "GET" : "POST"); extracted.add(entry);
                        }
                        assertEquals(2, extracted.size()); for (EntryRecord entry : extracted) entry.setLanguage("go");
                        return evidence.publish(artifact, 1L, AuditWorkerFacts.combine(produced.getCallGraph(), produced.getBusinessRelationFacts()), extracted, Collections.emptyList());
                    }
                    assertTrue(Arrays.asList("java-analysis-worker-0.16.0", "java-analysis-worker-0.17.0", "java-analysis-worker-0.18.0", "java-analysis-worker-0.19.0", "java-analysis-worker-0.20.0", "java-analysis-worker-0.21.0").contains(produced.getAnalyzerVersion()));
                    assertEquals("java-source-call-graph/1", produced.getCallGraph().get("schemaVersion"));
                    assertEquals(javaSingletonDownstream ? 1 : returnsFixture ? 6 : callsFixture ? 4 : businessFixture ? 0 : 2, ((List<?>) produced.getCallGraph().get("edges")).size());
                    List<EntryRecord> extracted;
                    try (ZipFile zip = new ZipFile(archive.toFile())) {
                        java.io.ByteArrayOutputStream source = new java.io.ByteArrayOutputStream();
                        try (java.io.InputStream input = zip.getInputStream(zip.getEntry(handlerFile))) {
                            byte[] buffer = new byte[4096]; int read;
                            while ((read = input.read(buffer)) != -1) source.write(buffer, 0, read);
                        }
                        extracted = AnnotationRouteEntryExtractor.extract(new String(source.toByteArray(), StandardCharsets.UTF_8), handlerFile);
                    }
                    assertEquals(expectedEntries, extracted.size());
                    for (EntryRecord entry : extracted) entry.setLanguage("java");
                    return evidence.publish(artifact, 1L, AuditWorkerFacts.combine(produced.getCallGraph(), produced.getBusinessRelationFacts()),
                            extracted, Collections.emptyList());
                }
                Map<String, Object> graph = new LinkedHashMap<String, Object>();
                graph.put("nodes", Arrays.asList(node("Orders.java", "load", 2), node("Orders.java", "save", 3),
                        node("Store.java", "fetch", 2), node("Store.java", "commit", 3)));
                graph.put("edges", Arrays.asList(edge("Orders.java#load", "Store.java#fetch"),
                        edge("Orders.java#save", "Store.java#commit")));
                return evidence.publish(artifact, 1L, graph,
                        Arrays.asList(entry("load", "GET", 2), entry("save", "POST", 3)), Collections.emptyList());
            } catch (java.io.IOException exception) { throw new IllegalStateException(exception); }
        });
        AuditPlanService planTarget = new AuditPlanService(plans, units, mapper, null, null, null);
        ReflectionTestUtils.setField(planTarget, "snapshotRepository", snapshots);
        ReflectionTestUtils.setField(planTarget, "assessmentRepository", assessments);
        AuditPlanService planService = proxy(planTarget, transactionManager);
        AuditBudgetService budgets = proxy(new AuditBudgetService(plans, mapper), transactionManager);
        SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
        SkillEngineInvoker.FrozenAuditModel model = frozenModel();
        when(invoker.freezeAuditModel(null, null, null)).thenReturn(model);
        AtomicInteger calls = new AtomicInteger();
        AtomicInteger flowPasses = new AtomicInteger();
        AtomicInteger requestReplacementPasses = new AtomicInteger();
        AtomicInteger operationDependencyPasses = new AtomicInteger();
        when(invoker.completeFrozenTurn(eq(model), anyList(), any(), isNull())).thenAnswer(invocation -> {
            calls.incrementAndGet();
            List<AuditLlmMessage> messages = invocation.getArgument(1);
            JsonNode input = mapper.readTree(messages.get(1).getContent());
            if (!input.path("flow").path("entryKeys").isEmpty()) assertInvariantContractDelivered(input);
            JsonNode coverage = input.path("controlRegistrationObservations");
            assertEquals("FROZEN_SNAPSHOT", coverage.path("binding").path("kind").asText());
            assertEquals(snapshot.getId().longValue(), coverage.path("binding").path("snapshotId").asLong());
            assertEquals(snapshot.getArtifactSha256(), coverage.path("binding").path("artifactSha256").asText());
            assertEquals(snapshot.getFactsDigest(), coverage.path("binding").path("factsDigest").asText());
            Set<String> coverageKeys = new HashSet<String>();
            for (JsonNode observed : coverage.path("entries")) {
                coverageKeys.add(observed.path("entryKey").asText());
                assertEquals("UNRESOLVED", observed.path("applicability").asText());
                assertEquals("UNRESOLVED", observed.path("effectiveness").asText());
            }
            Set<String> expectedCoverageKeys = new HashSet<String>();
            if (input.has("entry")) expectedCoverageKeys.add(input.path("entry").path("entryKey").asText());
            else for (JsonNode member : input.path("entries")) expectedCoverageKeys.add(member.path("entryKey").asText());
            assertEquals(expectedCoverageKeys, coverageKeys);
            assertEquals(0, coverage.path("omittedEntryCount").asInt());
            if (pythonDiscoverySample) {
                assertFrozenBindingDelivered(input, snapshot);
                mapper.writerWithDefaultPrettyPrinter().writeValue(workerFixture.resolve("database-native-input-" + calls.get() + ".json").toFile(), input);
            }
            if (input.path("flow").path("resourceCandidate").asText().startsWith("python-discovery:"))
                return discoverySourceReply(messages, input, calls.get(), workerFixture);
            AuditLlmResult result = new AuditLlmResult();
            if (messages.stream().noneMatch(message -> AuditLlmMessage.ROLE_TOOL.equals(message.getRole()))) {
                if ("FLOW".equals(input.path("scopeKind").asText()) || (nativeFixture || javaSingleton) && "FLOW_DISCOVERY".equals(input.path("scopeKind").asText())
                        && input.path("flow").path("resourceCandidate").asText().length() > 0) {
                    flowPasses.incrementAndGet();
                    assertEquals(expectedEntries, input.path("entries").size());
                    assertEquals(expectedClaims, input.path("requiredClaims").size());
                    if (pythonValueFixture) {
                        JsonNode observation = input.path("flow").path("observations").get(0);
                        assertEquals(pythonDiscoverySample ? AuditPythonAuthorizationPlanner.VERSION : pythonWriteFixture ? AuditPythonAuthorizationPlanner.ASSEMBLY_VERSION : pythonDependencyFixture ? AuditPythonAuthorizationPlanner.DEPENDENCY_VERSION : AuditPythonAuthorizationPlanner.VALUE_VERSION, observation.path("sourceContract").asText());
                        if (pythonDiscoverySample) {
                            JsonNode initialization = sourceFact(input, observation, "pythonInitializationRecheck");
                            assertEquals(AuditPythonInitialization.VERSION, initialization.path("version").asText());
                            assertEquals(AuditPythonInitialization.BOUNDARY, initialization.path("boundary").asText());
                            assertEquals("PARTIAL", initialization.path("status").asText());
                            assertTrue(initialization.path("moduleSources").size() > 0);
                            assertTrue(initialization.path("scenarios").size() > 0);
                            if (input.path("flow").path("observations").size() > 1) {
                                assertTrue(input.path("flow").path("sourceFactTable").size() >= 2);
                                assertTrue(observation.path("pythonInitializationRecheck").has("sourceFactRef"));
                            }
                            JsonNode controlState = observation.path("pythonInitializationControlState");
                            JsonNode requestDependencies = observation.path("pythonRequestDependencySelection");
                            assertEquals(AuditPythonRequestDependencies.DECLARATION_VERSION, requestDependencies.path("version").asText());
                            assertEquals(AuditPythonRequestDependencies.DECLARATION_BOUNDARY, requestDependencies.path("boundary").asText());
                            assertEquals("PARTIAL", requestDependencies.path("status").asText());
                            assertEquals(controlState.path("initializationDigest").asText(), requestDependencies.path("initializationDigest").asText());
                            assertEquals(initialization.path("scenarios").size(), requestDependencies.path("scenarios").size());
                            assertEquals("OBSERVED_DEFAULTS_AND_EAGER_ANNOTATED_HYPOTHESIS_NOT_COMPLETE_REGISTRATION_OR_DEFERRED_SIGNATURE_GRAPH", requestDependencies.path("declarationCoverage").asText());
                            JsonNode declarations = sourceFact(input, observation, "pythonDependencyDeclarationRecheck");
                            assertEquals(AuditPythonDependencyDeclarations.VERSION, declarations.path("version").asText());
                            assertEquals("PARTIAL", declarations.path("status").asText());
                            assertEquals(controlState.path("initializationDigest"), declarations.path("initializationDigest"));
                            assertTrue(declarations.path("annotationEvaluationHypothesis").asText().contains("DEFERRED_RESOLUTION_UNRESOLVED"));
                            JsonNode dependencyUses = observation.path("pythonOperationDependencyUses");
                            assertEquals(AuditPythonOperationDependencyUses.VERSION, dependencyUses.path("version").asText());
                            assertEquals(AuditPythonOperationDependencyUses.BOUNDARY, dependencyUses.path("boundary").asText());
                            if (pythonOperationUseSample) {
                                assertEquals("PARTIAL", dependencyUses.path("status").asText());
                                assertEquals(requestDependencies.path("initializationDigest"), dependencyUses.path("initializationDigest"));
                                Set<String> parameters = new TreeSet<String>();
                                Set<Integer> pathIndices = new TreeSet<Integer>();
                                for (JsonNode use : dependencyUses.path("operandUses")) {
                                    if (!"SELECTOR".equals(use.path("role").asText()) || !mapper.readTree("[\"id\"]").equals(use.path("parameterPath"))) continue;
                                    parameters.add(use.path("parameterName").asText()); pathIndices.add(use.path("executionPathIndex").asInt());
                                    assertTrue(use.path("dependencyBindings").size() > 0);
                                    for (JsonNode binding : use.path("dependencyBindings")) {
                                        JsonNode events = null;
                                        for (JsonNode root : initialization.path("scenarios")) if (root.path("rootFile").equals(binding.path("rootFile"))) events = root.path("events");
                                        assertNotNull(events);
                                        String selectedName = events.get(binding.path("selectedDefinitionSequence").asInt()).path("name").asText();
                                        assertEquals("other".equals(use.path("parameterName").asText()) ? "other_subject" : "replacement", selectedName);
                                    }
                                }
                                String variant = workerFixture.getFileName().toString();
                                assertEquals(new TreeSet<String>("operation-use-branch".equals(variant) ? Arrays.asList("user", "other") : Collections.singletonList("operation-use-reassigned".equals(variant) ? "other" : "user")), parameters);
                                if ("operation-use-branch".equals(variant)) assertEquals(2, pathIndices.size());
                                assertTrue(dependencyUses.path("reasonCodes").toString().contains("CREDENTIAL_VERIFICATION_UNRESOLVED"));
                                operationDependencyPasses.incrementAndGet();
                            }
                            if (pythonRequestSample) {
                                boolean sawReplacement = false;
                                boolean sawOriginal = false;
                                for (JsonNode candidateObservation : input.path("flow").path("observations")) {
                                    JsonNode candidateInitialization = sourceFact(input, candidateObservation, "pythonInitializationRecheck");
                                    JsonNode candidateRequest = candidateObservation.path("pythonRequestDependencySelection");
                                    assertEquals(AuditPythonRequestDependencies.DECLARATION_VERSION, candidateRequest.path("version").asText());
                                    for (JsonNode root : candidateRequest.path("scenarios")) {
                                        JsonNode rootEvents = null;
                                        for (JsonNode originalRoot : candidateInitialization.path("scenarios")) if (root.path("rootFile").equals(originalRoot.path("rootFile"))) rootEvents = originalRoot.path("events");
                                        assertNotNull(rootEvents);
                                        for (JsonNode application : root.path("applicationGraphs")) {
                                            boolean replaced = false;
                                            boolean replacementChild = false;
                                            boolean oldChild = false;
                                            for (JsonNode edge : application.path("dependencies")) if (edge.path("selectedDefinitionSequence").isNumber()) {
                                                String selectedName = rootEvents.get(edge.path("selectedDefinitionSequence").asInt()).path("name").asText();
                                                replaced |= "replacement".equals(selectedName);
                                                sawOriginal |= "get_subject".equals(selectedName);
                                                replacementChild |= "replacement_token".equals(selectedName);
                                                oldChild |= "get_token".equals(selectedName);
                                                assertNotEquals("fresh", selectedName);
                                            }
                                            if (replaced) { assertTrue(replacementChild); assertFalse(oldChild); sawReplacement = true; }
                                        }
                                    }
                                }
                                if (workerFixture.getFileName().toString().endsWith("-two-applications")) assertTrue(sawOriginal, "the other application must retain its own original-provider branch");
                                if (sawReplacement) requestReplacementPasses.incrementAndGet();
                            }
                            assertEquals(AuditPythonInitializationControlState.VERSION, controlState.path("version").asText());
                            assertEquals(AuditPythonInitializationControlState.BOUNDARY, controlState.path("boundary").asText());
                            assertEquals("PARTIAL", controlState.path("status").asText());
                            assertEquals(initialization.path("scenarios").size(), controlState.path("scenarios").size());
                            assertTrue(controlState.path("reasonCodes").toString().contains("CONTROL_STATE_ROUTE_DECORATOR_AND_REQUEST_PROVIDER_BINDING_UNRESOLVED"));
                            assertTrue(controlState.path("reasonCodes").toString().contains("CONTROL_STATE_UNKNOWN_INITIAL_DICTIONARY_AND_EXTERNAL_MUTATIONS"));
                            assertEquals("OBSERVATION_ONLY_INITIAL_FRAMEWORK_AND_EXTERNAL_STATE_UNRESOLVED", controlState.path("stateCompleteness").asText());
                            for (JsonNode projected : controlState.path("scenarios")) {
                                assertEquals("IMPORT_MODULE_HYPOTHESIS", projected.path("rootMode").asText());
                            }
                            for (JsonNode scenario : initialization.path("scenarios")) {
                                assertEquals("IMPORT_MODULE_HYPOTHESIS", scenario.path("rootMode").asText());
                                assertTrue(scenario.path("reasonCodes").toString().contains("INITIALIZATION_ROOT_IS_IMPORT_HYPOTHESIS_NOT_DEPLOYMENT_EVIDENCE"));
                            }
                        }
                        if (pythonWriteFixture) {
                            assertEquals(AuditPythonWriteBindings.VERSION, sourceFact(input, observation, "pythonWriteRecheck").path("version").asText());
                            assertEquals(AuditPythonWriteBindings.SCHEMA, observation.path("pythonOperation").path("writeBindings").path("schemaVersion").asText());
                            if (pythonWriteSample) assertTrue(observation.path("pythonOperation").path("writeBindings").path("writes").size() > 0);
                            assertEquals("NOT_INDEPENDENT_PYTHON_AST_EFFECTIVE_SQL_COMMIT_IDENTITY_OR_FIELD_POLICY_PROOF", sourceFact(input, observation, "pythonWriteRecheck").path("boundary").asText());
                            assertEquals(AuditPythonIndependentWriteAst.VERSION, sourceFact(input, observation, "pythonWriteAstRecheck").path("version").asText());
                            if (pythonWriteSample) assertEquals(AuditPythonIndependentWriteAst.MATCHED, sourceFact(input, observation, "pythonWriteAstRecheck").path("status").asText());
                            assertTrue(sourceFact(input, observation, "pythonWriteAstRecheck").path("boundary").asText().contains("NOT_RUNTIME_SQL_IDENTITY_INSTANCE_POLICY_CONTROL_OR_COMMIT_PROOF"));
                            assertEquals(AuditPythonOperationControl.VERSION, sourceFact(input, observation, "pythonOperationControlRecheck").path("version").asText());
                            assertEquals(AuditPythonOperationControl.BOUNDARY, sourceFact(input, observation, "pythonOperationControlRecheck").path("boundary").asText());
                            assertEquals(AuditPythonModuleDependencies.VERSION, sourceFact(input, observation, "pythonModuleDependencyRecheck").path("version").asText());
                            assertEquals(AuditPythonDependencyOverrides.VERSION, sourceFact(input, observation, "pythonDependencyOverrideRecheck").path("version").asText());
                            if (pythonOverrideSample) {
                                assertEquals("PARTIAL", sourceFact(input, observation, "pythonDependencyOverrideRecheck").path("status").asText());
                                assertEquals(AuditPythonDependencyOverrides.BOUNDARY, sourceFact(input, observation, "pythonDependencyOverrideRecheck").path("boundary").asText());
                            }
                            if (pythonModuleSample) {
                                assertEquals("PARTIAL", sourceFact(input, observation, "pythonModuleDependencyRecheck").path("status").asText());
                                assertEquals(AuditPythonModuleDependencies.BOUNDARY, sourceFact(input, observation, "pythonModuleDependencyRecheck").path("boundary").asText());
                            }
                            if (pythonControlSample) {
                                JsonNode control = sourceFact(input, observation, "pythonOperationControlRecheck");
                                boolean partial = "swallowed-raise".equals(workerFixture.getFileName().toString());
                                assertEquals(partial ? "PARTIAL" : "FINITE_HANDLER_PATH_RELATIONS", control.path("status").asText());
                                assertEquals(partial || "try-finally".equals(workerFixture.getFileName().toString()) ? 0 : 1, control.path("necessaryConditions").size());
                                assertEquals("CONDITIONAL_HANDLER_PATH", control.path("pathStatus").asText());
                            }
                            if (pythonExceptionSample) {
                                JsonNode control = sourceFact(input, observation, "pythonOperationControlRecheck");
                                assertTrue(control.path("exceptionalEdges").isArray());
                                String variant = workerFixture.getFileName().toString();
                                assertEquals(Arrays.asList("caught-reraise", "finally-effect-pending-raise").contains(variant) ? 1 : 0, control.path("necessaryConditions").size());
                                if ("finally-return-override".equals(variant)) {
                                    assertEquals("UNREACHABLE_IN_FINITE_HANDLER_FLOW", control.path("pathStatus").asText());
                                    assertEquals(0, control.path("executionPathAlternatives").asInt());
                                }
                                if ("finally-effect-pending-raise".equals(variant)) assertEquals("RAISE", control.path("executionPaths").get(0).path("finallyContext").get(0).path("pendingCompletion").asText());
                            }
                            if (pythonAsyncSample) {
                                JsonNode control = sourceFact(input, observation, "pythonOperationControlRecheck");
                                assertEquals("PARTIAL", control.path("status").asText());
                                String variant = workerFixture.getFileName().toString();
                                assertEquals("unawaited-call".equals(variant) ? "CALL_WITHOUT_DIRECT_AWAIT_SYNTAX" : "DIRECT_AWAIT_SYNTAX", control.path("executionEvaluation").path("kind").asText());
                                assertEquals(Arrays.asList("await-guard", "await-check-change", "await-query-before-change").contains(variant) ? 1 : 0, control.path("necessaryConditions").size());
                            }
                        }
                        assertEquals(AuditPythonValueOrigins.VERSION, sourceFact(input, observation, "pythonValueOriginRecheck").path("schemaVersion").asText());
                        assertEquals("SOURCE_PATH_REFERENCES_RECHECKED_BINDINGS_WORKER_REPORTED", sourceFact(input, observation, "pythonValueOriginRecheck").path("resolution").asText());
                        assertEquals("NOT_INDEPENDENT_PYTHON_SCOPE_HEAP_IDENTITY_POLICY_OR_EXECUTION_PROOF", sourceFact(input, observation, "pythonValueOriginRecheck").path("relationship").asText());
                        if (pythonDependencyFixture) {
                            assertEquals(AuditPythonDependencyBindings.VERSION, sourceFact(input, observation, "pythonDependencyRecheck").path("schemaVersion").asText());
                            assertEquals("NOT_INDEPENDENT_PYTHON_CONTROL_IDENTITY_POLICY_OR_EXECUTION_PROOF", sourceFact(input, observation, "pythonDependencyRecheck").path("relationship").asText());
                            if (pythonDependencySample) assertTrue(sourceFact(input, observation, "pythonDependencyRecheck").path("valueUseBindings").size() > 0);
                            JsonNode bindings = observation.path("pythonOperation").path("dependencyGraph").path("bindings");
                            assertEquals(pythonOperationUseSample || pythonDependencySample || pythonWriteSample || pythonControlSample || pythonExceptionSample || pythonAsyncSample ? 3 : 2, bindings.size());
                            if ("swallowed-token-rejection".equals(workerFixture.getFileName().toString()))
                                assertEquals("UNRESOLVED", bindings.get(2).path("providerFlow").path("resolution").asText());
                        }
                        if (Arrays.asList("chain", "after-query").contains(workerFixture.getFileName().toString())) {
                            JsonNode uses = observation.path("pythonOperation").path("valueUses");
                            JsonNode origin = uses.get(uses.size() - 1).path("valueOrigin");
                            boolean unresolved = "after-query".equals(workerFixture.getFileName().toString());
                            assertEquals(unresolved ? "UNRESOLVED" : "LOCAL_ALIAS_CHAIN", origin.path("resolution").asText());
                            assertEquals(unresolved ? 0 : 2, origin.path("bindings").size());
                            if (unresolved) assertEquals("DEFINITION_NOT_BEFORE_READ", origin.path("reasonCode").asText());
                            else assertEquals("user", origin.path("parameterName").asText());
                        }
                    }
                    if (nodeQueryFixture) {
                        JsonNode observation = input.path("flow").path("observations").get(0);
                        assertEquals("prisma-query-constraints/1", observation.path("nodeOperation").path("queryConstraints").path("schemaVersion").asText());
                        assertEquals(AuditPrismaQueryConstraints.VERSION, observation.path("nodeQueryRecheck").path("schemaVersion").asText());
                        assertEquals("UNRESOLVED", observation.path("nodeQueryRecheck").path("policyAndPrincipalTrust").asText());
                        assertEquals("UNRESOLVED", observation.path("nodeQueryRecheck").path("runtimeQueryEffect").asText());
                        assertEquals("spread-after".equals(workerFixture.getFileName().toString()) ? "SOURCE_DYNAMIC_OVERRIDE_UNRESOLVED" : "SOURCE_LAST_LITERAL_PROPERTY",
                                observation.path("nodeQueryRecheck").path("roleBindings").get(0).path("resolution").asText());
                        if (nodeValueFixture) {
                            assertEquals("audit-value-relations/1", observation.path("nodeOperation").path("valueRelations").path("schemaVersion").asText());
                            assertEquals(AuditValueRelations.VERSION, observation.path("nodeValueRecheck").path("schemaVersion").asText());
                            boolean sourceOnly = Arrays.asList("closure", "typed-declaration").contains(workerFixture.getFileName().toString());
                            assertEquals(sourceOnly ? "NOT_RECHECKED" : AuditNodeLexicalRecheck.VERIFIED, observation.path("nodeValueRecheck").path("independentLexicalSemantics").asText());
                            assertEquals("UNRESOLVED", observation.path("nodeValueRecheck").path("heapAndRuntimeValues").asText());
                            assertEquals("closure".equals(workerFixture.getFileName().toString()) ? "UNRESOLVED" : sourceOnly ? "SOURCE_RANGES_AND_REFERENCES_RECHECKED_BINDINGS_WORKER_REPORTED" : "FINITE_LEXICAL_BINDINGS_AND_SOURCE_REFERENCES_RECHECKED",
                                    observation.path("nodeValueRecheck").path("resolution").asText());
                        }
                    }
                    if (businessFixture && BusinessRelationFacts.VALUE_VERSION.equals(workerResult.getBusinessRelationFacts().get("schemaVersion"))) {
                        assertEquals(4, input.path("flow").path("values").size());
                        assertEquals(2, input.path("flow").path("keyBindings").size());
                    }
                    if (businessFixture && BusinessRelationFacts.CONTROL_VERSION.equals(workerResult.getBusinessRelationFacts().get("schemaVersion"))) {
                        assertEquals(2, input.path("flow").path("predicates").size());
                        assertEquals(2, input.path("flow").path("controlBindings").size());
                        for (JsonNode binding : input.path("flow").path("controlBindings"))
                            assertEquals("AST_RECHECKED_STRUCTURAL", binding.path("resolution").asText());
                    }
                    if (businessFixture && BusinessRelationFacts.INPUT_VERSION.equals(workerResult.getBusinessRelationFacts().get("schemaVersion"))) {
                        assertEquals(exitBranchOrFixture ? 3 : constraintsFixture ? 2 : javaSingleton ? 1 : returnsFixture ? 5 : callsFixture ? 4 : 6, input.path("flow").path("values").size());
                        assertEquals(javaSingleton ? javaSingletonDownstream ? 0 : 1 : callsFixture ? 1 : 2, input.path("flow").path("predicates").size());
                        for (JsonNode predicate : input.path("flow").path("predicates")) {
                            assertEquals("AST_RECHECKED_LEXICAL", predicate.path("inputResolution").asText());
                            assertEquals(exitBranchOrFixture ? 3 : constraintsFixture ? 2 : 1, predicate.path("inputs").size());
                        }
                        if (!callsFixture && !returnsFixture) {
                            int observedRelations = 0;
                            for (JsonNode observation : input.path("flow").path("observations"))
                                for (JsonNode relation : observation.path("predicateRelations")) {
                                    assertEquals(AuditJavaPredicateRelations.VERSION, relation.path("schemaVersion").asText());
                                    assertEquals("NOT_EVALUATED", relation.path("reachability").asText()); observedRelations++;
                                }
                            assertEquals(javaSingleton ? javaSingletonDownstream ? 0 : 1 : 2, observedRelations);
                        }
                        if (constraintsFixture) {
                            int constraints = 0;
                            for (JsonNode observation : input.path("flow").path("observations"))
                                for (JsonNode relation : observation.path("operationConstraints")) {
                                    assertEquals(AuditJavaOperationConstraints.VERSION, relation.path("schemaVersion").asText());
                                    assertEquals("UNRESOLVED", relation.path("policyAndPrincipalTrust").asText());
                                    assertEquals("UNRESOLVED", relation.path("resourceKeyAndRuntimeDispatch").asText());
                                    JsonNode comparison = relation.path("comparisons").get(0);
                                    assertEquals("direct".equals(workerFixture.getFileName().toString())
                                            ? "CALL_ARGUMENT_EXPRESSION_PRIMITIVE_RELATION_ON_SELECTED_STRUCTURAL_PATH"
                                            : "NO_TYPED_ARGUMENT_CONSEQUENCE_ESTABLISHED", comparison.path("argumentLinks").get(0).path("constraint").asText());
                                    constraints++;
                                }
                            assertEquals(1, constraints);
                        }
                        for (JsonNode observation : input.path("flow").path("observations")) if (observation.has("operation"))
                            assertEquals(returnsFixture && "load".equals(observation.path("methodName").asText()) ? "UNRESOLVED" : "AST_RECHECKED_LEXICAL", observation.path("operation").path("argumentBindingResolution").asText());
                    }
                    if (callsFixture) {
                        assertEquals(returnsFixture ? 6 : 4, input.path("flow").path("callBindings").size());
                        for (JsonNode binding : input.path("flow").path("callBindings")) {
                            assertEquals("AST_RECHECKED_DECLARED_MAPPING", binding.path("resolution").asText());
                            assertEquals("DECLARED_TARGET_CANDIDATE_NOT_RUNTIME_PROOF", binding.path("dispatchResolution").asText());
                        }
                    }
                    if (returnsFixture) {
                        assertTrue(input.path("flow").path("valueOrigins").size() > 10);
                        assertTrue(java.util.stream.StreamSupport.stream(input.path("flow").path("valueOrigins").spliterator(), false).anyMatch(origin -> "CALL_RETURNS".equals(origin.path("kind").asText())));
                        for (JsonNode origin : input.path("flow").path("valueOrigins")) assertEquals("SOURCE_CANDIDATES_NOT_RUNTIME_VALUE_OR_POLICY_PROOF", origin.path("relationship").asText());
                    }
                    if (expressionsFixture) {
                        assertEquals(AuditScopeDefinition.VERSION, input.path("flow").path("version").asText());
                        assertTrue(java.util.stream.StreamSupport.stream(input.path("flow").path("valueOrigins").spliterator(), false).anyMatch(origin -> "BINARY_PLUS".equals(origin.path("expressionOperator").asText())));
                        assertTrue(java.util.stream.StreamSupport.stream(input.path("flow").path("valueOrigins").spliterator(), false).anyMatch(origin -> "CONDITIONAL".equals(origin.path("expressionOperator").asText())));
                    }
                    if (joinsFixture) {
                        assertEquals(AuditScopeDefinition.VERSION, input.path("flow").path("version").asText());
                        assertTrue(java.util.stream.StreamSupport.stream(input.path("flow").path("valueOrigins").spliterator(), false).anyMatch(origin -> "BRANCH_MERGE".equals(origin.path("kind").asText())
                                && "selected".equals(origin.path("branch").path("symbol").asText()) && "DEFINITION".equals(origin.path("branch").path("thenOutcome").asText())
                                && "DEFINITION".equals(origin.path("branch").path("elseOutcome").asText())));
                    }
                }
                List<AuditLlmToolCall> reads = new ArrayList<AuditLlmToolCall>();
                reads.add(new AuditLlmToolCall("read-" + calls.get(), "read_source_file", nativeFixture ? "{\"path\":\"" + handlerFile + "\"}" : goFixture ? "{\"path\":\"orders.go\"}" : businessFixture
                        ? "{\"path\":\"Handler.java\"}" : "{\"path\":\"Orders.java\",\"methodName\":\"load\"}"));
                Set<String> pythonModuleReads = new TreeSet<String>();
                if (pythonWriteFixture) for (JsonNode observation : input.path("flow").path("observations")) {
                    for (String field : Arrays.asList("pythonModuleDependencyRecheck", "pythonDependencyOverrideRecheck", "pythonApplicationAssemblyRecheck", "pythonEntryDiscoveryRecheck", "pythonInitializationRecheck", "pythonInitializationControlState")) for (JsonNode source : sourceFact(input, observation, field).path("moduleSources")) {
                        if (handlerFile.equals(source.path("file").asText())) continue;
                        if (!pythonModuleReads.add(source.path("file").asText())) continue;
                        Map<String, Object> request = new LinkedHashMap<String, Object>(); request.put("path", source.path("file").asText());
                        reads.add(new AuditLlmToolCall("python-module-" + calls.get() + "-" + reads.size(), "read_source_file", mapper.writeValueAsString(request)));
                    }
                }
                if (phpFixture) {
                    reads.add(new AuditLlmToolCall("model-" + calls.get(), "read_source_file", "{\"path\":\"app/Models/Order.php\"}"));
                    reads.add(new AuditLlmToolCall("routes-" + calls.get(), "read_source_file", "{\"path\":\"routes/web.php\"}"));
                }
                if (csharpFixture) {
                    reads.add(new AuditLlmToolCall("entity-" + calls.get(), "read_source_file", "{\"path\":\"Models/Order.cs\"}"));
                    reads.add(new AuditLlmToolCall("context-" + calls.get(), "read_source_file", "{\"path\":\"Data/AppDb.cs\"}"));
                }
                if (goFixture && deliverDeclarations) {
                    for (JsonNode requirement : input.path("sourceRequirements")) {
                        if (!"RESOLVED".equals(requirement.path("resolution").asText())) continue;
                        Map<String, Object> request = new LinkedHashMap<String, Object>(); request.put("path", requirement.path("file").asText());
                        if ("DECLARATION".equals(requirement.path("rangeKind").asText())) {
                            JsonNode range = requirement.path("requiredRange"); request.put("startLine", range.path("startLine").asInt());
                            request.put("startColumn", range.path("startColumn").asInt()); request.put("endLine", range.path("endLine").asInt());
                        } else {
                            request.put("methodName", requirement.path("methodName").asText()); request.put("anchorLine", requirement.path("anchorLine").asInt());
                        }
                        reads.add(new AuditLlmToolCall("go-source-" + calls.get() + "-" + reads.size(), "read_source_file", mapper.writeValueAsString(request)));
                    }
                } else if (businessFixture && !nativeFixture && deliverDeclarations) {
                    reads.add(new AuditLlmToolCall("entity-" + calls.get(), "read_source_file", declarationRead(input, "Order.java")));
                    reads.add(new AuditLlmToolCall("repository-" + calls.get(), "read_source_file", declarationRead(input, "Repositories.java")));
                    if (callsFixture || javaSingletonDownstream) for (JsonNode requirement : input.path("sourceRequirements")) {
                        if (!Arrays.asList("Gateway.java", "Service.java", "Selectors.java").contains(requirement.path("file").asText())) continue;
                        Map<String, Object> request = new LinkedHashMap<String, Object>(); request.put("path", requirement.path("file").asText());
                        request.put("methodName", requirement.path("methodName").asText()); request.put("anchorLine", requirement.path("anchorLine").asInt());
                        reads.add(new AuditLlmToolCall("callee-" + calls.get() + "-" + reads.size(), "read_source_file", mapper.writeValueAsString(request)));
                    }
                }
                result.setToolCalls(reads);
            } else {
                List<String> receipts = messages.stream().filter(message -> AuditLlmMessage.ROLE_TOOL.equals(message.getRole()))
                        .map(message -> com.alibaba.fastjson2.JSON.parseObject(message.getContent()).getString("deliveryReceiptId"))
                        .collect(java.util.stream.Collectors.toList());
                assertFalse(receipts.isEmpty()); assertFalse(receipts.contains(null));
                if (pythonWriteFixture) for (JsonNode observation : input.path("flow").path("observations")) {
                    for (String field : Arrays.asList("pythonModuleDependencyRecheck", "pythonDependencyOverrideRecheck", "pythonApplicationAssemblyRecheck", "pythonEntryDiscoveryRecheck", "pythonInitializationRecheck", "pythonInitializationControlState")) for (JsonNode source : sourceFact(input, observation, field).path("moduleSources")) {
                        String file = source.path("file").asText();
                        String expectedSource = new String(Files.readAllBytes(workerFixture.resolve("project").resolve(file)), StandardCharsets.UTF_8);
                        assertTrue(messages.stream().filter(message -> AuditLlmMessage.ROLE_TOOL.equals(message.getRole())).anyMatch(message -> {
                            com.alibaba.fastjson2.JSONObject delivered = com.alibaba.fastjson2.JSON.parseObject(message.getContent());
                            return file.equals(delivered.getString("file")) && expectedSource.equals(delivered.getString("content")) && source.path("sourceSha256").asText().equals(delivered.getString("sourceSha256"));
                        }), "Complete frozen module must actually reach each review: " + file);
                    }
                }
                AuditUnitAssessment proposal = new AuditUnitAssessment();
                proposal.setRunFingerprint(input.path("runFingerprint").asText());
                proposal.setScope(input.path("scope").asText());
                for (JsonNode row : input.path("requiredClaims")) {
                    AuditUnitAssessment.Claim claim = mapper.treeToValue(row, AuditUnitAssessment.Claim.class);
                    claim.setResult(businessFixture ? AuditUnitAssessment.ClaimResult.SATISFIED : AuditUnitAssessment.ClaimResult.UNKNOWN);
                    claim.setReason("scripted evidence boundary: policy and resource relation not established");
                    claim.getEvidenceRefs().addAll(receipts);
                    proposal.getClaims().add(claim);
                }
                if (sourceGapRef != null) {
                    AuditUnitAssessment.Debt gap = new AuditUnitAssessment.Debt(); gap.setKind("RELATION_SOURCE_REQUIRED");
                    gap.setTargetRef(sourceGapRef); gap.setRequestedAction("read_source_file"); proposal.getDebts().add(gap);
                }
                result.setFullAnswer(mapper.writeValueAsString(proposal));
            }
            result.setPromptTokens(10L); result.setCompletionTokens(5L);
            return result;
        });
        AuditUnitExecutionService execution = new AuditUnitExecutionService(evidence, planService,
                new AssessmentValidator(), invoker, mapper, budgets);
        com.codeaudit.code_audit_backend.audit.patrol.coverage.AuthzCoverageFactsService coverageFacts =
                new com.codeaudit.code_audit_backend.audit.patrol.coverage.AuthzCoverageFactsService();
        ReflectionTestUtils.setField(coverageFacts, "factsInjectionEnabled", true);
        ReflectionTestUtils.setField(coverageFacts, "snapshots", evidence);
        ReflectionTestUtils.setField(execution, "coverageFacts", coverageFacts);
        ProjectConfigRepository configurations = mock(ProjectConfigRepository.class);
        ProjectConfig configuration = new ProjectConfig();
        configuration.setAiAuditContractMode("SHADOW_V2"); configuration.setAiAuditShadowTokenBudget(2000000L);
        configuration.setFileUuid("source.zip");
        when(configurations.findByProjectId(7L)).thenReturn(configuration);
        AiAuditConcurrencyGovernor governor = mock(AiAuditConcurrencyGovernor.class);
        when(governor.onBatchStart(7L, "entry-patrol-v2:11", 1)).thenReturn(new Semaphore(1));
        AssessmentPublicationDispatcher publisher = mock(AssessmentPublicationDispatcher.class);
        EntryPatrolV2Coordinator coordinator = new EntryPatrolV2Coordinator(configurations, snapshots, evidence,
                plans, units, planService, execution, publisher, invoker, governor, mapper);
        ReflectionTestUtils.setField(coordinator, "uploadFilePath", directory.toString());
        // 手工构造时 @Value 不生效：墙钟按生产默认值补上，否则执行策略校验会拒绝（INVALID_EXECUTION_POLICY）
        ReflectionTestUtils.setField(coordinator, "unitWallSeconds", 120);
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, null, cap);
        assertEquals(snapshot.getId(), frozen.getContext().getSnapshotId());
        List<AuditPlanUnitEntity> population = units.findByPlanIdOrderByIdAsc(frozen.getContext().getPlanId());
        int expectedUnits = javaSingleton ? 3 : nativeFixture ? population.size() : goFixture ? 5 : 4;
        assertEquals(expectedUnits, population.size());
        if (nativeFixture) assertEquals(expectedEntries, population.stream().filter(unit -> !unit.getUnitKey().startsWith("flow:")).count());
        AuditPlanUnitEntity flow = population.stream().filter(unit -> unit.getUnitKey().startsWith("flow:"))
                .filter(unit -> !goFixture || Optional.ofNullable(planService.frozenScope(frozen.getContext(), unit.getId(), unit.getUnitKey()).getResourceCandidate()).orElse("").startsWith("go-sql:"))
                .filter(unit -> !nativeFixture || Optional.ofNullable(planService.frozenScope(frozen.getContext(), unit.getId(), unit.getUnitKey()).getResourceCandidate()).orElse("").startsWith(nativePrefix))
                .filter(unit -> !javaSingleton || Optional.ofNullable(planService.frozenScope(frozen.getContext(), unit.getId(), unit.getUnitKey()).getResourceCandidate()).orElse("").startsWith("entity-candidate:"))
                .findFirst().get();
        AuditScopeDefinition scope = planService.frozenScope(frozen.getContext(), flow.getId(), flow.getUnitKey());
        assertEquals((nativeFixture || javaSingleton) && expectedEntries == 1 ? "FLOW_DISCOVERY" : "FLOW", scope.getKind()); assertEquals(expectedEntries, scope.getEntryKeys().size());
        assertTrue(scope.getObservations().stream().allMatch(row -> (javaSingletonDownstream ? "Service.java" : nativeFixture ? handlerFile : goFixture ? "orders.go" : callsFixture ? "Service.java" : businessFixture ? "Handler.java" : "Store.java").equals(row.get("file"))));
        if (!businessFixture) assertTrue(scope.getObservations().stream().allMatch(row -> row.get("callPath") instanceof List));
        if (workerFixture != null) {
            AuditPlanUnitEntity discovery = population.stream().filter(unit -> unit.getUnitKey().startsWith("flow:"))
                    .filter(unit -> "FLOW_DISCOVERY".equals(planService.frozenScope(
                            frozen.getContext(), unit.getId(), unit.getUnitKey()).getKind()))
                    .filter(unit -> !javaSingleton || planService.frozenScope(frozen.getContext(), unit.getId(), unit.getUnitKey()).getResourceCandidate() == null).findFirst().get();
            AuditScopeDefinition discoveryScope = planService.frozenScope(frozen.getContext(), discovery.getId(), discovery.getUnitKey());
            assertTrue(discoveryScope.getDiscoveryDebts().stream().anyMatch(reason -> reason.contains(nativeFixture ? nativeDebt : goFixture ? "GO_SQL_" : businessFixture
                    ? "BUSINESS_RELATION_GRAPH_PARTIAL" : "FLOW_WORKER_GRAPH:CALL_TARGET_UNRESOLVED")));
        }
        Map<String, Object> summary = coordinator.run(frozen, 7L, 11L, new AtomicBoolean(), () -> false,
                (processed, total) -> assertEquals(expectedUnits, total));
        assertEquals("PARTIAL", summary.get("status")); assertEquals(expectedUnits, summary.get("totalUnits"));
        if (pythonOperationUseSample) {
            mapper.writerWithDefaultPrettyPrinter().writeValue(workerFixture.resolve("database-execution-diagnostic-scope.json").toFile(), scope);
            Files.write(workerFixture.resolve("database-execution-diagnostic-assessment.json"), assessments.findById(units.findById(flow.getId()).get().getCurrentAssessmentId()).get().getAssessmentJson().getBytes(StandardCharsets.UTF_8));
        }
        assertTrue(flowPasses.get() >= 2);
        if (pythonRequestSample) assertTrue(requestReplacementPasses.get() >= 2, "replacement child graph must reach main and independent review, not just DTO fields");
        if (pythonOperationUseSample) assertTrue(operationDependencyPasses.get() >= 2, "operation-time origin and selected dependency must reach both reviews");
        AuditUnitAssessmentEntity record = assessments.findById(units.findById(flow.getId()).get().getCurrentAssessmentId()).get();
        AuditUnitAssessment assessment = mapper.readValue(record.getAssessmentJson(), AuditUnitAssessment.class);
        assertEquals(AuditUnitAssessment.ExecutionState.COMPLETED, assessment.getExecutionState());
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, assessment.getSemanticCoverage());
        assertEquals(expectedClaims, assessment.getClaims().size()); assertTrue(assessment.getFindings().isEmpty());
        if (javaSingleton) {
            assertTrue(AuditJavaBusinessScopePlanner.executableDiscovery(scope));
            mapper.writerWithDefaultPrettyPrinter().writeValue(workerFixture.resolve("database-scope.json").toFile(), scope);
            mapper.writerWithDefaultPrettyPrinter().writeValue(workerFixture.resolve("database-assessment.json").toFile(), assessment);
        }
        if (nodeQueryFixture) {
            assertTrue(AuditNodeAuthorizationPlanner.executableDiscovery(scope));
            mapper.writerWithDefaultPrettyPrinter().writeValue(workerFixture.resolve("database-scope.json").toFile(), scope);
        }
        if (pythonValueFixture) mapper.writerWithDefaultPrettyPrinter().writeValue(workerFixture.resolve("database-scope.json").toFile(), scope);
        String relationActualDir = System.getProperty("authz.java.relations.actualDir");
        if (relationActualDir != null && workerFixture != null && System.getProperty("authz.java.inputs.fixtureDir") != null
                && workerFixture.equals(Paths.get(System.getProperty("authz.java.inputs.fixtureDir")))) {
            Path target = Files.createDirectories(Paths.get(relationActualDir));
            mapper.writerWithDefaultPrettyPrinter().writeValue(target.resolve("database-scope.json").toFile(), scope);
            mapper.writerWithDefaultPrettyPrinter().writeValue(target.resolve("database-assessment.json").toFile(), assessment);
        }
        assertFalse(assessment.getEvidenceMetadata().isEmpty()); assertFalse(assessment.getDebts().isEmpty());
        int expectedTargets = javaSingleton ? javaSingletonDownstream ? 4 : 3 : csharpFixture ? expectedEntries == 4 ? 13 : 12 : phpFixture ? expectedEntries == 4 ? 12 : 6 : pythonFixture ? expectedEntries == 4 ? 11 : expectedEntries == 1 ? 8 : 10 : nativeFixture ? expectedEntries == 4 ? 12 : 6 : goFixture ? goDownstream ? 6 : 3 : returnsFixture ? 11 : callsFixture ? 9 : businessFixture || workerFixture == null ? 5 : 4;
        if (sourceGapRef != null) expectedTargets++;
        if (pythonDependencyFixture) expectedTargets = pythonDependencySample || pythonWriteSample || pythonControlSample || pythonExceptionSample || pythonAsyncSample ? 12 : expectedTargets + 1;
        if (pythonModuleSample) expectedTargets = Arrays.asList("relative-package", "reexport-chain", "nested-module").contains(workerFixture.getFileName().toString()) ? 8 : 7;
        if (pythonOverrideSample) expectedTargets = "bootstrap-module".equals(workerFixture.getFileName().toString()) ? 10 : 9;
        if (pythonAssemblySample) expectedTargets = "application-override".equals(workerFixture.getFileName().toString()) ? 10 : 9;
        if (pythonWriteFixture && !pythonModuleSample && !pythonOverrideSample && !pythonAssemblySample) expectedTargets = sourceGapRef != null ? 8 : "base".equals(workerFixture.getFileName().toString()) ? 7 : 6;
        if (pythonDiscoverySample) expectedTargets = 9;
        if (pythonRequestSample) expectedTargets = 10;
        if (pythonOperationUseSample) expectedTargets = 10;
        assertEquals(expectedTargets, assessment.getSourceRequirements().size()); assertEquals(expectedClaims, assessment.getClaimSourceRequirements().size());
        assertEquals(businessFixture ? assessment.getSourceRequirements().size() : 4,
                assessment.getSourceRequirements().values().stream().filter(target -> "RESOLVED".equals(target.getResolution())).count());
        String returnedReadEntry = returnsFixture ? scope.getCallBindings().stream().filter(binding -> "read".equals(binding.getCaller().getMethodName())).findFirst().get().getEntryKey() : null;
        for (AuditUnitAssessment.Claim claim : assessment.getClaims()) {
            int expectedMemberTargets = javaSingleton ? expectedTargets : pythonFixture ? expectedEntries == 1 ? 8 : 9 : nativeFixture ? expectedEntries == 4 ? 9 : 6 : goFixture ? 2 : callsFixture ? 5 : businessFixture || workerFixture == null ? 3 : 2;
            if (pythonDependencyFixture) expectedMemberTargets = pythonDependencySample || pythonWriteSample || pythonControlSample || pythonExceptionSample || pythonAsyncSample ? expectedTargets : expectedMemberTargets + 1;
            if (pythonModuleSample) expectedMemberTargets = expectedTargets;
            if (pythonOverrideSample) expectedMemberTargets = expectedTargets;
            if (pythonAssemblySample) expectedMemberTargets = expectedTargets;
            if (pythonWriteFixture && !pythonModuleSample && !pythonOverrideSample && !pythonAssemblySample) expectedMemberTargets = "base".equals(workerFixture.getFileName().toString()) ? 6 : expectedTargets;
            if (pythonDiscoverySample) expectedMemberTargets = expectedEntries == 2 ? 9 : expectedTargets;
            if (pythonRequestSample) expectedMemberTargets = expectedTargets;
            if (pythonOperationUseSample) expectedMemberTargets = expectedTargets;
            if ((phpFixture || csharpFixture) && claim.getSubjectRef().startsWith("entry:")) {
                EntryVariant owner = Arrays.stream(mapper.readValue(snapshot.getEntriesJson(), EntryVariant[].class))
                        .filter(entry -> ("entry:" + entry.getEntryKey()).equals(claim.getSubjectRef())).findFirst().get();
                List<String> requirements = assessment.getClaimSourceRequirements().get(claim.getClaimId());
                assertTrue(requirements.size() >= 6 && requirements.size() <= expectedTargets);
                Set<String> sourceFiles = new TreeSet<String>();
                for (String target : requirements) sourceFiles.add(assessment.getSourceRequirements().get(target).getFile());
                assertEquals(new TreeSet<String>(csharpFixture ? Arrays.asList(handlerFile, "Models/Order.cs", "Data/AppDb.cs") : Arrays.asList(handlerFile, "app/Models/Order.php", "routes/web.php")), sourceFiles);
                assertTrue(requirements.stream().map(assessment.getSourceRequirements()::get)
                        .anyMatch(target -> owner.getLegacyEntry().getMethodName().equals(target.getMethodName())));
                continue;
            }
            if (goDownstream && claim.getSubjectRef().startsWith("entry:")) {
                EntryVariant owner = mapper.readValue(snapshot.getEntriesJson(), EntryVariant[].class)[0];
                for (EntryVariant candidate : mapper.readValue(snapshot.getEntriesJson(), EntryVariant[].class)) if (("entry:" + candidate.getEntryKey()).equals(claim.getSubjectRef())) owner = candidate;
                expectedMemberTargets = "ReadEntry".equals(owner.getLegacyEntry().getMethodName()) ? 4 : 3;
            }
            if (returnsFixture && ("entry:" + returnedReadEntry).equals(claim.getSubjectRef())) expectedMemberTargets = 7;
            if (sourceGapRef != null) expectedMemberTargets++;
            assertEquals("flow-execution-subjects".equals(claim.getSubjectRef()) ? expectedTargets : expectedMemberTargets,
                    assessment.getClaimSourceRequirements().get(claim.getClaimId()).size());
        }
        if (nativeFixture) {
            assertTrue(scope.getObservations().stream().allMatch(row -> (csharpFixture ? AuditCsharpAuthorizationPlanner.KIND : phpFixture ? AuditPhpAuthorizationPlanner.KIND : pythonFixture ? AuditPythonAuthorizationPlanner.KIND : AuditNodeAuthorizationPlanner.KIND).equals(row.get("kind"))));
            assertFalse(mapper.writeValueAsString(scope).contains("AST_RECHECKED"));
            assertTrue(assessment.getClaims().stream().allMatch(claim -> claim.getResult() == AuditUnitAssessment.ClaimResult.SATISFIED));
            assertFalse(assessment.getDebts().stream().anyMatch(debt -> "CLAIM_SOURCE_SCOPE_GAP".equals(debt.getKind())));
            assertTrue(assessment.getDebts().stream().anyMatch(debt -> debt.getKind().startsWith(nativeDebt)));
            assertFalse(assessment.getReview().getIndependentAssessment().getReceipts().isEmpty(),
                    mapper.writeValueAsString(assessment.getReview().getIndependentAssessment()));
            if (sourceGapRef != null) {
                assertEquals(1, assessment.getEvidenceGapTargets().size()); assertEquals("DELIVERED", assessment.getEvidenceGapTargets().get(0).getDisposition());
                AuditUnitAssessment reviewer = assessment.getReview().getIndependentAssessment();
                assertEquals(1, reviewer.getEvidenceGapTargets().size()); assertEquals("DELIVERED", reviewer.getEvidenceGapTargets().get(0).getDisposition());
                assertFalse(reviewer.getEvidenceGapTargets().get(0).getReceiptIds().isEmpty());
                assertTrue(reviewer.getEvidenceMetadata().keySet().containsAll(reviewer.getEvidenceGapTargets().get(0).getReceiptIds()));
                assertFalse(assessment.getDebts().stream().anyMatch(debt -> "RELATION_SOURCE_REQUIRED".equals(debt.getKind())));
            }
            mapper.writerWithDefaultPrettyPrinter().writeValue(workerFixture.resolve(sourceGapRef == null ? "database-assessment.json" : "database-gap-assessment.json").toFile(), assessment);
        } else if (goFixture) {
            assertTrue(scope.getResourceCandidate().startsWith("go-sql:")); assertNull(scope.getCallBindings());
            assertTrue(scope.getObservations().stream().allMatch(row -> row.get("goSqlCallPath") instanceof List));
            assertFalse(mapper.writeValueAsString(scope).contains("AST_RECHECKED"));
            assertTrue(assessment.getClaims().stream().allMatch(claim -> claim.getResult() == AuditUnitAssessment.ClaimResult.SATISFIED));
            assertFalse(assessment.getDebts().stream().anyMatch(debt -> "CLAIM_SOURCE_SCOPE_GAP".equals(debt.getKind())));
            assertTrue(assessment.getDebts().stream().anyMatch(debt -> debt.getKind().contains("POLICY_AND_EXECUTION_UNRESOLVED")));
            assertEquals(assessment.getSourceRequirements().size(), assessment.getReview().getIndependentAssessment().getSourceRequirements().size());
            assertFalse(assessment.getReview().getIndependentAssessment().getReceipts().isEmpty());
            assertTrue(assessment.getEvidenceMetadata().values().stream().anyMatch(metadata -> metadata.getFile().endsWith(".go")));
        } else if (businessFixture) {
            assertTrue(scope.getResourceCandidate().startsWith("entity-candidate:"));
            assertTrue(assessment.getClaims().stream().allMatch(claim -> claim.getResult() == (deliverDeclarations
                    ? AuditUnitAssessment.ClaimResult.SATISFIED : AuditUnitAssessment.ClaimResult.UNKNOWN)));
            assertEquals(!deliverDeclarations, assessment.getDebts().stream().anyMatch(debt -> "CLAIM_SOURCE_SCOPE_GAP".equals(debt.getKind())));
            assertEquals(deliverDeclarations ? javaSingletonDownstream ? 4 : returnsFixture ? 6 : callsFixture ? 5 : 3 : 1, assessment.getEvidenceMetadata().values().stream()
                    .map(SourceEvidenceBundle::getFile).distinct().count());
            if (deliverDeclarations) assertTrue(assessment.getEvidenceMetadata().values().stream()
                    .filter(metadata -> Arrays.asList("Order.java", "Repositories.java").contains(metadata.getFile()))
                    .allMatch(metadata -> "WINDOW".equals(metadata.getExtent()) && !metadata.isTruncated()));
            if (callsFixture) {
                assertEquals(returnsFixture ? 6 : 4, scope.getCallBindings().size());
                assertTrue(assessment.getEvidenceMetadata().values().stream().filter(metadata -> Arrays.asList("Gateway.java", "Service.java", "Selectors.java").contains(metadata.getFile()))
                        .allMatch(metadata -> "METHOD_COMPLETE".equals(metadata.getExtent()) && !metadata.isTruncated()));
                assertTrue(assessment.getDebts().stream().anyMatch(debt -> "BUSINESS_RESOURCE_CALL_MAPPING_NOT_RUNTIME_POLICY_OR_VALUE_EQUALITY_PROOF".equals(debt.getKind())));
            }
            if (BusinessRelationFacts.VALUE_VERSION.equals(workerResult.getBusinessRelationFacts().get("schemaVersion"))) {
                assertEquals(4, scope.getValues().size()); assertEquals(2, scope.getKeyBindings().size());
                assertTrue(scope.getValues().stream().allMatch(value -> "TRACKED".equals(value.getResolution())));
                assertTrue(scope.getValues().stream().anyMatch(value -> "COPY".equals(value.getKind())));
                assertTrue(scope.getObservations().stream().filter(row -> "DECLARED_REPOSITORY_ENTITY_OPERATION".equals(row.get("kind")))
                        .allMatch(row -> ((List<?>) row.get("valueRefs")).size() == 2 && ((List<?>) row.get("bindingRefs")).size() == 1));
                assertTrue(assessment.getDebts().stream().anyMatch(debt -> "BUSINESS_RESOURCE_VALUE_FLOW_WORKER_REPORTED_NOT_POLICY_OR_EXECUTION_PROOF".equals(debt.getKind())));
            }
            if (BusinessRelationFacts.CONTROL_VERSION.equals(workerResult.getBusinessRelationFacts().get("schemaVersion"))) {
                assertEquals(2, scope.getPredicates().size()); assertEquals(2, scope.getControlBindings().size());
                assertTrue(scope.getPredicates().stream().allMatch(predicate -> "UNRESOLVED".equals(predicate.getInputResolution())));
                assertTrue(scope.getControlBindings().stream().allMatch(binding -> "AST_RECHECKED_STRUCTURAL".equals(binding.getResolution())));
                assertTrue(scope.getObservations().stream().filter(row -> "DECLARED_REPOSITORY_ENTITY_OPERATION".equals(row.get("kind")))
                        .allMatch(row -> ((List<?>) row.get("controlRefs")).size() == 1));
                assertTrue(assessment.getDebts().stream().anyMatch(debt -> "BUSINESS_RESOURCE_PREDICATE_INPUT_POLICY_AND_EXECUTION_UNRESOLVED".equals(debt.getKind())));
            }
            if (BusinessRelationFacts.INPUT_VERSION.equals(workerResult.getBusinessRelationFacts().get("schemaVersion"))) {
                assertEquals(exitBranchOrFixture ? 3 : constraintsFixture ? 2 : javaSingleton ? 1 : returnsFixture ? 5 : callsFixture ? 4 : 6, scope.getValues().size());
                assertTrue(scope.getPredicates().stream().allMatch(predicate -> "AST_RECHECKED_LEXICAL".equals(predicate.getInputResolution())));
                assertTrue(assessment.getDebts().stream().anyMatch(debt -> "BUSINESS_RESOURCE_LEXICAL_BINDINGS_NOT_POLICY_KEY_OR_RUNTIME_VALUE_EQUALITY_PROOF".equals(debt.getKind())));
                assertTrue(assessment.getDebts().stream().anyMatch(debt -> "BUSINESS_RESOURCE_PREDICATE_VALUE_SEMANTICS_POLICY_AND_EXECUTION_UNRESOLVED".equals(debt.getKind())));
            }
            assertTrue(assessment.getDebts().stream().anyMatch(debt -> "BUSINESS_RESOURCE_CONNECTION_KEY_AND_POLICY_UNRESOLVED".equals(debt.getKind())));
        }
        assertTrue(assessment.getReview().isSelected()); assertEquals(1.0, assessment.getReview().getInclusionProbability());
        assertNotNull(assessment.getReview().getIndependentAssessment());
        assertEquals(assessment.getSourceRequirements(), assessment.getReview().getIndependentAssessment().getSourceRequirements());
        if (cap != null) for (AuditPlanUnitEntity unit : population) {
            if (unit.getUnitKey().startsWith("flow:")) continue;
            AuditUnitAssessmentEntity blocked = assessments.findById(units.findById(unit.getId()).get().getCurrentAssessmentId()).get();
            AuditUnitAssessment disposition = mapper.readValue(blocked.getAssessmentJson(), AuditUnitAssessment.class);
            assertEquals(AuditUnitAssessment.ExecutionState.BLOCKED, disposition.getExecutionState());
            assertTrue(disposition.getDebts().stream().anyMatch(debt -> "ENTRY_CAP_REACHED".equals(debt.getKind())));
            assertEquals(0, disposition.getLlmCalls());
        }
        int previousCalls = calls.get(); Long previousAssessment = record.getId();
        coordinator.forget(11L);
        EntryPatrolV2Coordinator.FrozenJob recovered = mapper.readValue(mapper.writeValueAsString(frozen),
                EntryPatrolV2Coordinator.FrozenJob.class);
        coordinator.run(recovered, 7L, 11L, new AtomicBoolean(), () -> false, (processed, total) -> {});
        assertEquals(previousCalls, calls.get());
        assertEquals(previousAssessment, units.findById(flow.getId()).get().getCurrentAssessmentId());
        AuditUnitAssessment restored = mapper.readValue(assessments.findById(units.findById(flow.getId()).get().getCurrentAssessmentId()).get().getAssessmentJson(), AuditUnitAssessment.class);
        assertEquals(assessment.getEvidenceGapTargets(), restored.getEvidenceGapTargets());
        assertEquals(assessment.getReview().getIndependentAssessment().getEvidenceGapTargets(), restored.getReview().getIndependentAssessment().getEvidenceGapTargets());
        assertEquals(scope, planService.frozenScope(recovered.getContext(), flow.getId(), flow.getUnitKey()));
        verifyNoInteractions(publisher);
    }

    private void assertInvariantContractDelivered(JsonNode input) throws Exception {
        JsonNode flow = input.path("flow");
        JsonNode relations = flow.path("businessInvariants");
        assertEquals(AuditBusinessInvariantRelations.VERSION, relations.path("version").asText());
        assertEquals(AuditBusinessInvariantRelations.BOUNDARY, relations.path("boundary").asText());
        assertEquals("PARTIAL", relations.path("status").asText());
        assertEquals(6, relations.path("invariantObligations").size());
        assertTrue(relations.path("counterexamples").isEmpty());
        Map<String, Object> original = mapper.convertValue(flow, Map.class);
        original.remove("factPresentationVersion"); original.remove("factReferenceContract"); original.remove("sourceFactTable");
        List<Map<String, Object>> observations = (List<Map<String, Object>>) original.get("observations");
        for (int index = 0; index < observations.size(); index++) {
            for (String field : new ArrayList<String>(observations.get(index).keySet())) {
                Object raw = observations.get(index).get(field);
                if (raw instanceof Map && ((Map<?, ?>) raw).containsKey("sourceFactRef"))
                    observations.get(index).put(field, mapper.convertValue(sourceFact(input, flow.path("observations").get(index), field), Object.class));
            }
        }
        AuditScopeDefinition reconstructed = mapper.convertValue(original, AuditScopeDefinition.class);
        reconstructed.validate(reconstructed.getSnapshotId());
        assertEquals(input.path("scope").asText(), reconstructed.unitKey());
        assertTrue(mapper.writeValueAsBytes(reconstructed.getBusinessInvariants()).length <= AuditBusinessInvariantRelations.MAX_BYTES);
        assertEquals(AuditClaimSourceRequirements.INVARIANT_VERSION, input.path("businessInvariantSourceReferenceVersion").asText());
        for (AuditBusinessInvariantRelations.Relation relation : reconstructed.getBusinessInvariants().allRelations()) {
            JsonNode pointer = input.path("businessInvariantSourceRequirements").path(relation.getRelationId());
            assertTrue(pointer.isTextual());
            JsonNode sources = input.at(pointer.asText());
            assertFalse(sources.isMissingNode()); assertFalse(sources.isEmpty());
            if (sources.isArray()) for (JsonNode source : sources) assertTrue(input.path("sourceRequirements").has(source.asText()));
            else assertEquals(input.path("sourceRequirements"), sources);
            assertEquals("UNRESOLVED", relation.getRelation());
            assertEquals("STATIC_CANDIDATE", relation.getStage());
        }
        Set<String> actions = new HashSet<String>();
        int relationshipClaims = 0;
        for (JsonNode claim : input.path("requiredClaims")) if ("flow-execution-subjects".equals(claim.path("subjectRef").asText())) {
            relationshipClaims++; assertTrue(actions.add(claim.path("actionRef").asText()));
        }
        assertEquals(6, relationshipClaims);
    }

    private JsonNode sourceFact(JsonNode input, JsonNode observation, String field) {
        JsonNode fact = observation.path(field);
        if (!fact.has("sourceFactRef")) return fact;
        assertTrue(field.startsWith("python") && field.endsWith("Recheck"));
        JsonNode flow = input.path("flow");
        boolean declarations = AuditPythonFactPresentation.DECLARATION_VERSION.equals(flow.path("factPresentationVersion").asText());
        assertEquals(declarations ? AuditPythonFactPresentation.DECLARATION_VERSION : AuditPythonFactPresentation.VERSION, flow.path("factPresentationVersion").asText());
        assertEquals(declarations ? AuditPythonFactPresentation.DECLARATION_CONTRACT : AuditPythonFactPresentation.CONTRACT, flow.path("factReferenceContract").asText());
        JsonNode complete = flow.path("sourceFactTable").path(fact.path("sourceFactRef").asText());
        assertFalse(complete.isMissingNode()); assertFalse(complete.has("sourceFactRef"));
        assertEquals(fact.path("sourceFactDigest").asText(), AuditRunContext.digest(mapper.convertValue(complete, Map.class)));
        assertEquals(fact.path("version"), complete.path("version")); assertEquals(fact.path("status"), complete.path("status"));
        return complete;
    }

    private void assertFrozenBindingDelivered(JsonNode input, AuditEvidenceSnapshot snapshot) throws Exception {
        Map<String, JsonNode> frozen = new TreeMap<String, JsonNode>();
        for (JsonNode entry : mapper.readTree(snapshot.getEntriesJson())) frozen.put(entry.path("entryKey").asText(), entry);
        List<JsonNode> delivered = new ArrayList<JsonNode>();
        if (input.has("entry")) { delivered.add(input.path("entry")); assertEquals(input.path("scope").asText(), input.path("entry").path("entryKey").asText()); }
        else for (JsonNode entry : input.path("entries")) delivered.add(entry);
        Set<String> keys = new TreeSet<String>();
        for (JsonNode entry : delivered) {
            String key = entry.path("entryKey").asText(); assertTrue(keys.add(key)); assertTrue(frozen.containsKey(key));
            for (String field : Arrays.asList("handlerRef", "sourceFile", "startLine", "entryKind", "transportBinding", "mountChain", "controlBindings", "resolution"))
                assertEquals(frozen.get(key).path(field), entry.path(field), "Native must receive frozen binding without loss: " + key + ":" + field);
        }
        if (input.has("flow")) {
            Set<String> expected = new TreeSet<String>(); for (JsonNode key : input.path("flow").path("entryKeys")) expected.add(key.asText()); assertEquals(expected, keys);
        }
    }

    private AuditLlmResult discoverySourceReply(List<AuditLlmMessage> messages, JsonNode input, int sequence, Path fixture) throws Exception {
        assertEquals(0, input.path("entries").size());
        assertEquals(6, input.path("requiredClaims").size());
        AuditLlmResult result = new AuditLlmResult(); result.setPromptTokens(20L); result.setCompletionTokens(20L);
        if (messages.stream().noneMatch(message -> AuditLlmMessage.ROLE_TOOL.equals(message.getRole()))) {
            List<AuditLlmToolCall> reads = new ArrayList<AuditLlmToolCall>();
            for (JsonNode target : input.path("sourceRequirements")) {
                assertEquals("RESOLVED", target.path("resolution").asText());
                reads.add(new AuditLlmToolCall("discovery-" + sequence + "-" + reads.size(), "read_source_file", declarationRead(input, target.path("file").asText())));
            }
            assertFalse(reads.isEmpty()); result.setToolCalls(reads); return result;
        }
        List<String> receipts = new ArrayList<String>();
        for (AuditLlmMessage message : messages) if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole())) {
            JsonNode delivered = mapper.readTree(message.getContent()); receipts.add(delivered.path("deliveryReceiptId").asText());
        }
        for (JsonNode target : input.path("sourceRequirements")) {
            String file = target.path("file").asText();
            String expected = new String(Files.readAllBytes(fixture.resolve("project").resolve(file)), StandardCharsets.UTF_8);
            boolean found = false;
            for (AuditLlmMessage message : messages) if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole())) {
                JsonNode delivered = mapper.readTree(message.getContent());
                if (file.equals(delivered.path("file").asText()) && expected.equals(delivered.path("content").asText())
                        && target.path("sourceSha256").asText().equals(delivered.path("sourceSha256").asText())) found = true;
            }
            assertTrue(found, "Frozen module must reach discovery review: " + file);
        }
        AuditUnitAssessment proposal = new AuditUnitAssessment(); proposal.setRunFingerprint(input.path("runFingerprint").asText()); proposal.setScope(input.path("scope").asText());
        for (JsonNode raw : input.path("requiredClaims")) {
            AuditUnitAssessment.Claim claim = mapper.treeToValue(raw, AuditUnitAssessment.Claim.class); claim.setResult(AuditUnitAssessment.ClaimResult.SATISFIED);
            claim.setReason("Scripted source receipt check does not establish deployment or policy"); claim.getEvidenceRefs().addAll(receipts); proposal.getClaims().add(claim);
        }
        result.setFullAnswer(mapper.writeValueAsString(proposal)); return result;
    }

    private String declarationRead(JsonNode input, String file) throws Exception {
        int startLine = Integer.MAX_VALUE; int startColumn = Integer.MAX_VALUE; int endLine = 0;
        for (JsonNode target : input.path("sourceRequirements")) {
            if (!file.equals(target.path("file").asText())) continue;
            assertEquals("DECLARATION", target.path("rangeKind").asText());
            JsonNode range = target.path("requiredRange");
            int line = range.path("startLine").asInt(); int column = range.path("startColumn").asInt();
            if (line < startLine || line == startLine && column < startColumn) { startLine = line; startColumn = column; }
            endLine = Math.max(endLine, range.path("endLine").asInt());
        }
        assertTrue(startLine > 0 && startLine < Integer.MAX_VALUE && endLine >= startLine);
        Map<String, Object> request = new LinkedHashMap<String, Object>(); request.put("path", file);
        request.put("startLine", startLine); request.put("startColumn", startColumn); request.put("endLine", endLine);
        return mapper.writeValueAsString(request);
    }

    private Map<String, Object> node(String file, String name, int line) {
        Map<String, Object> node = new LinkedHashMap<String, Object>(); node.put("logicalId", file + "#" + name);
        node.put("file", file); node.put("name", name); node.put("className", file.replace(".java", ""));
        node.put("startLine", line); node.put("endLine", line); return node;
    }

    private Map<String, Object> edge(String caller, String callee) {
        Map<String, Object> edge = new LinkedHashMap<String, Object>();
        edge.put("callerId", caller); edge.put("calleeId", callee); return edge;
    }

    private EntryRecord entry(String method, String verb, int line) {
        EntryRecord entry = new EntryRecord(); entry.setFilePath("Orders.java"); entry.setClassName("Orders");
        entry.setLogicalId("Orders.java#" + method); entry.setMethodName(method); entry.setLine(line);
        entry.setLanguage("java"); entry.setEntryKind(EntryRecord.EntryKind.ANNOTATION_ROUTE);
        entry.setRoute("/orders/{id}"); entry.setHttpMethod(verb); return entry;
    }

    private SkillEngineInvoker.FrozenAuditModel frozenModel() {
        SkillEngineConfigService configurations = mock(SkillEngineConfigService.class);
        SkillEngineConfig parameters = new SkillEngineConfig(); parameters.setSkillMaxTokens(1000);
        when(configurations.get()).thenReturn(parameters);
        SharedModelConfigResolver resolver = mock(SharedModelConfigResolver.class);
        SharedModelConfig resolved = new SharedModelConfig(); resolved.setOk(true);
        resolved.setProtocol(LlmProtocol.OPENAI_COMPATIBLE); resolved.setModel("scripted-model");
        when(resolver.resolve(null, null, null)).thenReturn(resolved);
        return new SkillEngineInvoker(configurations, null, resolver).freezeAuditModel(null, null, null);
    }

    @SuppressWarnings("unchecked")
    private <ServiceType> ServiceType proxy(ServiceType target, JpaTransactionManager transactionManager) {
        ProxyFactory proxy = new ProxyFactory(target);
        proxy.addAdvice(new TransactionInterceptor(transactionManager, new AnnotationTransactionAttributeSource()));
        return (ServiceType) proxy.getProxy();
    }
}
