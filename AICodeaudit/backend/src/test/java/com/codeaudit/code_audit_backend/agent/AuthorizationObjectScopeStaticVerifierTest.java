package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.SastCallChainQueryService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AuthorizationObjectScopeStaticVerifierTest {

    @TempDir
    Path tempDir;

    private final AuthorizationObjectScopeStaticVerifier verifier =
            new AuthorizationObjectScopeStaticVerifier();

    @Test
    void verifiesDirectControllerToServiceSinkWithoutGuard() throws Exception {
        Path artifact = artifact("authz-verified.zip",
                "src/demo/ProjectController.java", ""
                        + "package demo;\n"
                        + "import org.springframework.web.bind.annotation.*;\n"
                        + "@RestController\n"
                        + "class ProjectController {\n"
                        + "  private ProjectService projectService;\n"
                        + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                        + "  public void delete(@PathVariable Long projectId) {\n"
                        + "    projectService.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectService.java", ""
                        + "package demo;\n"
                        + "class ProjectService {\n"
                        + "  private ProjectRepository projectRepository;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    projectRepository.deleteById(projectId);\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentCandidate candidate = candidate(artifact, 8);

        SecurityAgentVerifyResult result = verifier.verify(context(artifact), candidate);

        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals(SecurityAgentEvidenceLevel.E3.value(), result.getEvidenceLevel());
        assertEquals("SERVICE_SINK_WITHOUT_RESOURCE_GUARD", result.getReasonCode());
        assertEquals(Boolean.TRUE, result.getFacts().get("callChainResolved"));
        assertEquals(Boolean.FALSE, result.getFacts().get("guardDominatesSink"));
        assertTrue(result.getPath().size() >= 3);
    }

    @Test
    void disprovesCandidateWhenServiceGuardPrecedesSink() throws Exception {
        Path artifact = artifact("authz-disproved.zip",
                "src/demo/ProjectController.java", ""
                        + "package demo;\n"
                        + "import org.springframework.web.bind.annotation.*;\n"
                        + "@RestController\n"
                        + "class ProjectController {\n"
                        + "  private ProjectService projectService;\n"
                        + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                        + "  public void delete(@PathVariable Long projectId) {\n"
                        + "    projectService.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectService.java", ""
                        + "package demo;\n"
                        + "class ProjectService {\n"
                        + "  private ProjectRepository projectRepository;\n"
                        + "  private AuthorizationService authorizationService;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    authorizationService.checkPermission(projectId);\n"
                        + "    projectRepository.deleteById(projectId);\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentVerifyResult result = verifier.verify(context(artifact), candidate(artifact, 8));

        assertEquals(SecurityAgentVerificationStatus.DISPROVED.value(), result.getStatus());
        assertEquals(SecurityAgentEvidenceLevel.E3.value(), result.getEvidenceLevel());
        assertEquals("SERVICE_GUARD_BEFORE_SINK", result.getReasonCode());
        assertEquals(Boolean.TRUE, result.getFacts().get("guardDominatesSink"));
    }

    @Test
    void doesNotDisproveWhenGuardIsOnlyInsideConditionalBranch() throws Exception {
        Path artifact = artifact("authz-conditional-guard.zip",
                "src/demo/ProjectController.java", ""
                        + "package demo;\n"
                        + "import org.springframework.web.bind.annotation.*;\n"
                        + "@RestController\n"
                        + "class ProjectController {\n"
                        + "  private ProjectService projectService;\n"
                        + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                        + "  public void delete(@PathVariable Long projectId) {\n"
                        + "    projectService.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectService.java", ""
                        + "package demo;\n"
                        + "class ProjectService {\n"
                        + "  private ProjectRepository projectRepository;\n"
                        + "  private AuthorizationService authorizationService;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    if (authorizationService.canDelete(projectId)) {\n"
                        + "      auditAllowed(projectId);\n"
                        + "    }\n"
                        + "    projectRepository.deleteById(projectId);\n"
                        + "  }\n"
                        + "  private void auditAllowed(Long projectId) {}\n"
                        + "}\n");

        SecurityAgentVerifyResult result = verifier.verify(context(artifact), candidate(artifact, 8));

        assertEquals(SecurityAgentVerificationStatus.INCONCLUSIVE.value(), result.getStatus());
        assertEquals("GUARD_NOT_DOMINATING_ALL_PATHS", result.getReasonCode());
    }

    @Test
    void disprovesWhenConditionalGuardFailsClosedBeforeSink() throws Exception {
        Path artifact = artifact("authz-fail-closed-guard.zip",
                "src/demo/ProjectController.java", ""
                        + "package demo;\n"
                        + "import org.springframework.web.bind.annotation.*;\n"
                        + "@RestController\n"
                        + "class ProjectController {\n"
                        + "  private ProjectService projectService;\n"
                        + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                        + "  public void delete(@PathVariable Long projectId) {\n"
                        + "    projectService.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectService.java", ""
                        + "package demo;\n"
                        + "class ProjectService {\n"
                        + "  private ProjectRepository projectRepository;\n"
                        + "  private AuthorizationService authorizationService;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    if (!authorizationService.canDelete(projectId)) {\n"
                        + "      throw new AccessDeniedException(\"denied\");\n"
                        + "    }\n"
                        + "    projectRepository.deleteById(projectId);\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentVerifyResult result = verifier.verify(context(artifact), candidate(artifact, 8));

        assertEquals(SecurityAgentVerificationStatus.DISPROVED.value(), result.getStatus());
        assertEquals("SERVICE_GUARD_FAIL_CLOSED", result.getReasonCode());
        assertEquals(Boolean.TRUE, result.getFacts().get("guardDominatesSink"));
    }

    @Test
    void doesNotTreatPositiveGuardThrowBranchAsFailClosed() throws Exception {
        Path artifact = artifact("authz-positive-throw-branch.zip",
                "src/demo/ProjectController.java", ""
                        + "package demo;\n"
                        + "import org.springframework.web.bind.annotation.*;\n"
                        + "@RestController\n"
                        + "class ProjectController {\n"
                        + "  private ProjectService projectService;\n"
                        + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                        + "  public void delete(@PathVariable Long projectId) {\n"
                        + "    projectService.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectService.java", ""
                        + "package demo;\n"
                        + "class ProjectService {\n"
                        + "  private ProjectRepository projectRepository;\n"
                        + "  private AuthorizationService authorizationService;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    if (authorizationService.canDelete(projectId)) {\n"
                        + "      throw new AccessDeniedException(\"denied\");\n"
                        + "    }\n"
                        + "    projectRepository.deleteById(projectId);\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentVerifyResult result = verifier.verify(context(artifact), candidate(artifact, 8));

        assertEquals(SecurityAgentVerificationStatus.INCONCLUSIVE.value(), result.getStatus());
        assertEquals("GUARD_NOT_DOMINATING_ALL_PATHS", result.getReasonCode());
    }

    @Test
    void disprovesWhenFrameworkObjectGuardAnnotationPrecedesSink() throws Exception {
        Path artifact = artifact("authz-framework-object-guard.zip",
                "src/demo/ProjectController.java", ""
                        + "package demo;\n"
                        + "import org.springframework.security.access.prepost.PreAuthorize;\n"
                        + "import org.springframework.web.bind.annotation.*;\n"
                        + "@RestController\n"
                        + "class ProjectController {\n"
                        + "  private ProjectService projectService;\n"
                        + "  @PreAuthorize(\"hasPermission(#projectId, 'project', 'delete')\")\n"
                        + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                        + "  public void delete(@PathVariable Long projectId) {\n"
                        + "    projectService.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectService.java", ""
                        + "package demo;\n"
                        + "class ProjectService {\n"
                        + "  private ProjectRepository projectRepository;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    projectRepository.deleteById(projectId);\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentVerifyResult result = verifier.verify(context(artifact), candidate(artifact, 10));

        assertEquals(SecurityAgentVerificationStatus.DISPROVED.value(), result.getStatus());
        assertEquals("CONTROLLER_GUARD_BEFORE_SINK", result.getReasonCode());
        assertEquals(Boolean.TRUE, result.getFacts().get("guardDominatesSink"));
        assertTrue(JSON.toJSONString(result.getPath()).contains("@preauthorize"));
    }

    @Test
    void keepsVerifyingWhenFrameworkRoleAnnotationDoesNotProveObjectScope() throws Exception {
        Path artifact = artifact("authz-framework-role-guard.zip",
                "src/demo/ProjectController.java", ""
                        + "package demo;\n"
                        + "import org.springframework.security.access.prepost.PreAuthorize;\n"
                        + "import org.springframework.web.bind.annotation.*;\n"
                        + "@RestController\n"
                        + "class ProjectController {\n"
                        + "  private ProjectService projectService;\n"
                        + "  @PreAuthorize(\"hasAuthority('project:delete')\")\n"
                        + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                        + "  public void delete(@PathVariable Long projectId) {\n"
                        + "    projectService.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectService.java", ""
                        + "package demo;\n"
                        + "class ProjectService {\n"
                        + "  private ProjectRepository projectRepository;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    projectRepository.deleteById(projectId);\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentVerifyResult result = verifier.verify(context(artifact), candidate(artifact, 10));

        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("SERVICE_SINK_WITHOUT_RESOURCE_GUARD", result.getReasonCode());
    }

    @Test
    void returnsInconclusiveWhenGlobalInterceptorChecksResourceScope() throws Exception {
        Path artifact = artifact("authz-global-interceptor.zip",
                "src/demo/ProjectController.java", ""
                        + "package demo;\n"
                        + "import org.springframework.web.bind.annotation.*;\n"
                        + "@RestController\n"
                        + "class ProjectController {\n"
                        + "  private ProjectService projectService;\n"
                        + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                        + "  public void delete(@PathVariable Long projectId) {\n"
                        + "    projectService.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectService.java", ""
                        + "package demo;\n"
                        + "class ProjectService {\n"
                        + "  private ProjectRepository projectRepository;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    projectRepository.deleteById(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectGuardInterceptor.java", ""
                        + "package demo;\n"
                        + "import org.springframework.web.servlet.HandlerInterceptor;\n"
                        + "class ProjectGuardInterceptor implements HandlerInterceptor {\n"
                        + "  public boolean preHandle(Object request, Object response, Object handler) {\n"
                        + "    authorizationService.checkPermission(projectIdFromRequest(request));\n"
                        + "    return true;\n"
                        + "  }\n"
                        + "  private String projectIdFromRequest(Object request) { return \"projectId\"; }\n"
                        + "}\n");

        SecurityAgentVerifyResult result = verifier.verify(context(artifact), candidate(artifact, 8));

        assertEquals(SecurityAgentVerificationStatus.INCONCLUSIVE.value(), result.getStatus());
        assertEquals("GLOBAL_OBJECT_GUARD_POSSIBLE", result.getReasonCode());
        assertTrue(JSON.toJSONString(result.getPath()).contains("GLOBAL_GUARD"));
    }

    @Test
    void doesNotTreatAuthenticationFilterAsObjectScopeGuard() throws Exception {
        Path artifact = artifact("authz-token-filter.zip",
                "src/demo/ProjectController.java", ""
                        + "package demo;\n"
                        + "import org.springframework.web.bind.annotation.*;\n"
                        + "@RestController\n"
                        + "class ProjectController {\n"
                        + "  private ProjectService projectService;\n"
                        + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                        + "  public void delete(@PathVariable Long projectId) {\n"
                        + "    projectService.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectService.java", ""
                        + "package demo;\n"
                        + "class ProjectService {\n"
                        + "  private ProjectRepository projectRepository;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    projectRepository.deleteById(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/AuthTokenFilter.java", ""
                        + "package demo;\n"
                        + "import org.springframework.web.filter.OncePerRequestFilter;\n"
                        + "class AuthTokenFilter extends OncePerRequestFilter {\n"
                        + "  protected void doFilterInternal(Object request, Object response, Object chain) {\n"
                        + "    securityContextHolder.getContext();\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentVerifyResult result = verifier.verify(context(artifact), candidate(artifact, 8));

        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("SERVICE_SINK_WITHOUT_RESOURCE_GUARD", result.getReasonCode());
    }

    @Test
    void ignoresUnrelatedBusinessBranchBeforeSink() throws Exception {
        Path artifact = artifact("authz-unrelated-branch.zip",
                "src/demo/ProjectController.java", ""
                        + "package demo;\n"
                        + "import org.springframework.web.bind.annotation.*;\n"
                        + "@RestController\n"
                        + "class ProjectController {\n"
                        + "  private ProjectService projectService;\n"
                        + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                        + "  public void delete(@PathVariable Long projectId) {\n"
                        + "    projectService.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectService.java", ""
                        + "package demo;\n"
                        + "class ProjectService {\n"
                        + "  private ProjectRepository projectRepository;\n"
                        + "  private AuditService auditService;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    if (auditService.isEnabled()) {\n"
                        + "      auditService.record(projectId);\n"
                        + "    }\n"
                        + "    projectRepository.deleteById(projectId);\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentVerifyResult result = verifier.verify(context(artifact), candidate(artifact, 8));

        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("SERVICE_SINK_WITHOUT_RESOURCE_GUARD", result.getReasonCode());
        assertTrue(JSON.toJSONString(result.getFacts()).contains("guardDominatesSink"));
    }

    @Test
    void verifiesMultiHopServiceChainToRepositorySink() throws Exception {
        Path artifact = artifact("authz-multihop-service.zip",
                "src/demo/ProjectController.java", ""
                        + "package demo;\n"
                        + "import org.springframework.web.bind.annotation.*;\n"
                        + "@RestController\n"
                        + "class ProjectController {\n"
                        + "  private ProjectFacade projectFacade;\n"
                        + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                        + "  public void delete(@PathVariable Long projectId) {\n"
                        + "    projectFacade.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectFacade.java", ""
                        + "package demo;\n"
                        + "class ProjectFacade {\n"
                        + "  private ProjectService projectService;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    projectService.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectService.java", ""
                        + "package demo;\n"
                        + "class ProjectService {\n"
                        + "  private ProjectRepository projectRepository;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    projectRepository.deleteById(projectId);\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentVerifyResult result = verifier.verify(context(artifact), candidate(artifact, 8));

        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("SERVICE_CHAIN_SINK_WITHOUT_RESOURCE_GUARD", result.getReasonCode());
        assertTrue(JSON.toJSONString(result.getPath()).contains("ProjectService"));
    }

    @Test
    void disprovesMultiHopServiceChainWhenNestedServiceEnforcesGuard() throws Exception {
        Path artifact = artifact("authz-multihop-nested-guard.zip",
                "src/demo/ProjectController.java", ""
                        + "package demo;\n"
                        + "import org.springframework.web.bind.annotation.*;\n"
                        + "@RestController\n"
                        + "class ProjectController {\n"
                        + "  private ProjectFacade projectFacade;\n"
                        + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                        + "  public void delete(@PathVariable Long projectId) {\n"
                        + "    projectFacade.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectFacade.java", ""
                        + "package demo;\n"
                        + "class ProjectFacade {\n"
                        + "  private ProjectService projectService;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    projectService.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectService.java", ""
                        + "package demo;\n"
                        + "class ProjectService {\n"
                        + "  private ProjectRepository projectRepository;\n"
                        + "  private AuthorizationService authorizationService;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    authorizationService.checkPermission(projectId);\n"
                        + "    projectRepository.deleteById(projectId);\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentVerifyResult result = verifier.verify(context(artifact), candidate(artifact, 8));

        assertEquals(SecurityAgentVerificationStatus.DISPROVED.value(), result.getStatus());
        assertEquals("SERVICE_GUARD_BEFORE_SINK", result.getReasonCode());
        assertTrue(JSON.toJSONString(result.getPath()).contains("ProjectService"));
    }

    @Test
    void returnsInconclusiveWhenServiceSourceIsMissing() throws Exception {
        Path artifact = artifact("authz-inconclusive.zip",
                "src/demo/ProjectController.java", ""
                        + "package demo;\n"
                        + "import org.springframework.web.bind.annotation.*;\n"
                        + "@RestController\n"
                        + "class ProjectController {\n"
                        + "  private ProjectService projectService;\n"
                        + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                        + "  public void delete(@PathVariable Long projectId) {\n"
                        + "    projectService.delete(projectId);\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentVerifyResult result = verifier.verify(context(artifact), candidate(artifact, 8));

        assertEquals(SecurityAgentVerificationStatus.INCONCLUSIVE.value(), result.getStatus());
        assertEquals(SecurityAgentEvidenceLevel.E2.value(), result.getEvidenceLevel());
        assertEquals("SERVICE_SOURCE_NOT_FOUND", result.getReasonCode());
    }

    @Test
    void usesCallGraphFactsWhenControllerFieldTypeIsTooGeneric() throws Exception {
        Path artifact = artifact("authz-callgraph.zip",
                "src/demo/ProjectController.java", ""
                        + "package demo;\n"
                        + "import org.springframework.web.bind.annotation.*;\n"
                        + "@RestController\n"
                        + "class ProjectController {\n"
                        + "  private Object projectService;\n"
                        + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                        + "  public void delete(@PathVariable Long projectId) {\n"
                        + "    projectService.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectService.java", ""
                        + "package demo;\n"
                        + "class ProjectService {\n"
                        + "  private ProjectRepository projectRepository;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    projectRepository.deleteById(projectId);\n"
                        + "  }\n"
                        + "}\n");
        SastCallChainQueryService callChainQueryService = mock(SastCallChainQueryService.class);
        when(callChainQueryService.queryCallChains(anyInt(), anyString(), anyInt()))
                .thenReturn(Collections.singletonList(callGraphRow()));
        AuthorizationObjectScopeStaticVerifier graphVerifier =
                new AuthorizationObjectScopeStaticVerifier(
                        new AuthorizationCallGraphFactService(callChainQueryService));

        SecurityAgentVerifyResult result = graphVerifier.verify(context(artifact), candidate(artifact, 8));

        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("SERVICE_SINK_WITHOUT_RESOURCE_GUARD", result.getReasonCode());
        assertEquals("NEO4J_CALLS", result.getFacts().get("callGraphFactSource"));
        assertEquals(Integer.valueOf(2), result.getFacts().get("callGraphDepth"));
        assertTrue(JSON.toJSONString(result.getPath()).contains("CALL_GRAPH_SINK"));
    }

    @Test
    void resolvesServiceInterfaceThroughConcreteImplementation() throws Exception {
        Path artifact = artifact("authz-interface-dispatch.zip",
                "src/demo/ProjectController.java", ""
                        + "package demo;\n"
                        + "import org.springframework.web.bind.annotation.*;\n"
                        + "@RestController\n"
                        + "class ProjectController {\n"
                        + "  private ProjectService projectService;\n"
                        + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                        + "  public void delete(@PathVariable Long projectId) {\n"
                        + "    projectService.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectService.java", ""
                        + "package demo;\n"
                        + "interface ProjectService {\n"
                        + "  void delete(Long projectId);\n"
                        + "}\n",
                "src/demo/ProjectServiceImpl.java", ""
                        + "package demo;\n"
                        + "class ProjectServiceImpl implements ProjectService {\n"
                        + "  private ProjectRepository projectRepository;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    projectRepository.deleteById(projectId);\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentVerifyResult result = verifier.verify(context(artifact), candidate(artifact, 8));

        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), result.getStatus());
        assertEquals("SERVICE_SINK_WITHOUT_RESOURCE_GUARD", result.getReasonCode());
        assertTrue(JSON.toJSONString(result.getPath()).contains("ProjectServiceImpl"));
    }

    @Test
    void returnsInconclusiveWhenInterfaceHasMultipleCandidateImplementations() throws Exception {
        Path artifact = artifact("authz-interface-ambiguous.zip",
                "src/demo/ProjectController.java", ""
                        + "package demo;\n"
                        + "import org.springframework.web.bind.annotation.*;\n"
                        + "@RestController\n"
                        + "class ProjectController {\n"
                        + "  private ProjectService projectService;\n"
                        + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                        + "  public void delete(@PathVariable Long projectId) {\n"
                        + "    projectService.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectService.java", ""
                        + "package demo;\n"
                        + "interface ProjectService {\n"
                        + "  void delete(Long projectId);\n"
                        + "}\n",
                "src/demo/ProjectServiceImpl.java", ""
                        + "package demo;\n"
                        + "class ProjectServiceImpl implements ProjectService {\n"
                        + "  private ProjectRepository projectRepository;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    projectRepository.deleteById(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectServiceProxy.java", ""
                        + "package demo;\n"
                        + "class ProjectServiceProxy implements ProjectService {\n"
                        + "  private ProjectRepository projectRepository;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    projectRepository.deleteById(projectId);\n"
                        + "  }\n"
                        + "}\n");

        SecurityAgentVerifyResult result = verifier.verify(context(artifact), candidate(artifact, 8));

        assertEquals(SecurityAgentVerificationStatus.INCONCLUSIVE.value(), result.getStatus());
        assertEquals("SERVICE_IMPLEMENTATION_AMBIGUOUS", result.getReasonCode());
        assertTrue(JSON.toJSONString(result.getFacts()).contains("candidateImplementations"));
    }

    @Test
    void plannerMergesVerificationResultIntoEvidenceBundle() throws Exception {
        Path artifact = artifact("authz-planner.zip",
                "src/demo/ProjectController.java", ""
                        + "package demo;\n"
                        + "import org.springframework.web.bind.annotation.*;\n"
                        + "@RestController\n"
                        + "class ProjectController {\n"
                        + "  private ProjectService projectService;\n"
                        + "  @DeleteMapping(\"/projects/{projectId}\")\n"
                        + "  public void delete(@PathVariable Long projectId) {\n"
                        + "    projectService.delete(projectId);\n"
                        + "  }\n"
                        + "}\n",
                "src/demo/ProjectService.java", ""
                        + "package demo;\n"
                        + "class ProjectService {\n"
                        + "  private ProjectRepository projectRepository;\n"
                        + "  public void delete(Long projectId) {\n"
                        + "    projectRepository.deleteById(projectId);\n"
                        + "  }\n"
                        + "}\n");
        SecurityAgentVerificationPlanner planner =
                new SecurityAgentVerificationPlanner(Collections.<SecurityAgentStaticVerifier>singletonList(verifier));

        SecurityAgentVerificationPlanResult plan = planner.verify(
                context(artifact), Collections.singletonList(candidate(artifact, 8)));

        assertEquals(1, plan.getVerifiedCount());
        SecurityAgentCandidate updated = plan.getCandidates().get(0);
        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), updated.getVerificationStatus());
        assertEquals(SecurityAgentEvidenceLevel.E3.value(), updated.getEvidenceLevel());
        JSONObject bundle = JSON.parseObject(updated.getEvidenceJson());
        JSONObject facts = bundle.getJSONObject("facts");
        assertEquals(AuthorizationObjectScopeStaticVerifier.QUERY_KEY,
                facts.getString("verificationQuery"));
        assertTrue(facts.getJSONArray("verificationPath").size() >= 3);
    }

    private SecurityAgentAnalysisContext context(Path artifact) {
        return SecurityAgentAnalysisContext.builder()
                .projectId(7L)
                .auditTaskId(9L)
                .artifactPath(artifact)
                .artifactSha256("abc")
                .build();
    }

    private SecurityAgentCandidate candidate(Path artifact, int sinkLine) {
        SecurityAgentAnalysisContext context = context(artifact);
        java.util.Map<String, Object> evidence = SecurityAgentCandidateSupport.evidence(
                "resource-id-without-scope-check", sinkLine);
        evidence.put("method", "delete");
        evidence.put("mapping", "DELETE");
        evidence.put("entryLine", 6);
        evidence.put("sinkLine", sinkLine);
        evidence.put("resourceParameter", "projectId");
        evidence.put("detectedSink", "service.delete");
        return SecurityAgentCandidateSupport.candidate(
                context,
                SecurityAgentModules.AUTHZ,
                "AUTHZ_OBJECT_SCOPE_NOT_ENFORCED",
                "src/demo/ProjectController.java",
                sinkLine,
                "delete|projectId",
                "资源标识直接进入业务操作但未观察到对象级授权",
                "HIGH",
                0.92D,
                "description",
                "recommendation",
                evidence);
    }

    private Path artifact(String name, String... entries) throws Exception {
        Path path = tempDir.resolve(name);
        List<String> values = Arrays.asList(entries);
        try (OutputStream output = Files.newOutputStream(path);
             ZipOutputStream zip = new ZipOutputStream(output)) {
            for (int i = 0; i + 1 < values.size(); i += 2) {
                zip.putNextEntry(new ZipEntry(values.get(i)));
                zip.write(values.get(i + 1).getBytes(StandardCharsets.UTF_8));
                zip.closeEntry();
            }
        }
        return path;
    }

    private Map<String, Object> callGraphRow() {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("relationship", "a->b->c");
        row.put("a", methodNode("demo.ProjectController", "delete",
                "demo.ProjectController.delete(Ljava/lang/Long;)V"));
        row.put("b", methodNode("demo.ProjectService", "delete",
                "demo.ProjectService.delete(Ljava/lang/Long;)V"));
        row.put("c", methodNode("demo.ProjectRepository", "deleteById",
                "demo.ProjectRepository.deleteById(Ljava/lang/Long;)V"));
        return row;
    }

    private Map<String, Object> methodNode(String className, String name, String logicalId) {
        Map<String, Object> props = new LinkedHashMap<String, Object>();
        props.put("className", className);
        props.put("name", name);
        props.put("logicalId", logicalId);
        Map<String, Object> node = new LinkedHashMap<String, Object>();
        node.put("name", name);
        node.put("properties", props);
        return node;
    }
}
