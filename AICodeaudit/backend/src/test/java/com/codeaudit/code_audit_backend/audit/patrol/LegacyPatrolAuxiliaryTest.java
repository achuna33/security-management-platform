package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.SkillEngineStreamingTurnRunner;
import com.codeaudit.code_audit_backend.audit.ai.engine.*;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.audit.patrol.coverage.*;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelQueryService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class LegacyPatrolAuxiliaryTest {
    @TempDir Path directory;
    EntryInventoryService inventory = mock(EntryInventoryService.class);
    ProjectConfigService configurations = mock(ProjectConfigService.class);
    SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
    EntryPatrolResultRepository results = mock(EntryPatrolResultRepository.class);
    FindingEvidencePersistenceService findings = mock(FindingEvidencePersistenceService.class);
    EntryPatrolOrchestrator orchestrator;
    ProjectConfigDTO config = new ProjectConfigDTO();
    List<EntryRecord> entries;
    List<EntryPatrolResult> saved = Collections.synchronizedList(new ArrayList<EntryPatrolResult>());

    @BeforeEach
    void setup() throws Exception {
        writeArchive("original"); config.setFileUuid("source.zip");
        entries = Arrays.asList(entry("/api/a", "app-a"), entry("/api/b", "app-b"));
        when(configurations.getProjectConfigByProjectId(7L)).thenReturn(config);
        when(inventory.loadEntries(7L)).thenReturn(entries);
        when(results.save(any(EntryPatrolResult.class))).thenAnswer(invocation -> {
            EntryPatrolResult row = invocation.getArgument(0); saved.add(row); return row;
        });
        orchestrator = new EntryPatrolOrchestrator(inventory, configurations, findings, invoker, results,
                mock(VulnerabilityRepository.class), mock(VulnIntelQueryService.class));
        ReflectionTestUtils.setField(orchestrator, "uploadFilePath", directory.toString());
        ReflectionTestUtils.setField(orchestrator, "enabled", true);
        ReflectionTestUtils.setField(orchestrator, "coverageFactsInjectionEnabled", true);
        ReflectionTestUtils.setField(orchestrator, "maxTurns", 1);
    }

    @Test
    void actualBatchDispatchesBothVariantsWithTheirOwnFactsAndKnownAssembly() throws Exception {
        Set<String> observed = ConcurrentHashMap.newKeySet();
        when(invoker.completeTurn(anyList(), any(), isNull(), eq(false), isNull(), isNull(), isNull())).thenAnswer(invocation -> {
            List<AuditLlmMessage> messages = invocation.getArgument(0);
            String prompt = messages.get(1).getContent();
            assertTrue(prompt.contains("sourceBinding=SOURCE_ONLY"));
            assertTrue(prompt.contains("applicability=UNRESOLVED"));
            assertFalse(prompt.contains("存在性与层级"));
            EntryRecord entry = prompt.contains("路由: /api/a") ? entries.get(0) : entries.get(1);
            assertTrue(prompt.contains("observedEntry=" + LegacyEntryIdentity.key(entry)));
            assertTrue(prompt.contains((String) entry.getTransportBinding().get("applicationRef")));
            observed.add(LegacyEntryIdentity.key(entry));
            return reply("需要人工复核");
        });
        batch();
        assertEquals(2, observed.size()); assertEquals(2, saved.size());
        assertTrue(saved.stream().allMatch(row -> "review".equals(row.getVerdict())));
        verifyNoInteractions(findings);
    }

    @Test
    void sameLogicalIdFailuresAreRetriedIndependentlyAndDoNotDeleteOtherVariantRows() throws Exception {
        ReflectionTestUtils.setField(orchestrator, "failedEntryRetry", 1);
        Map<String, AtomicInteger> calls = new ConcurrentHashMap<String, AtomicInteger>();
        when(invoker.completeTurn(anyList(), any(), isNull(), eq(false), isNull(), isNull(), isNull())).thenAnswer(invocation -> {
            List<AuditLlmMessage> messages = invocation.getArgument(0);
            String route = messages.get(1).getContent().contains("路由: /api/a") ? "/api/a" : "/api/b";
            if (calls.computeIfAbsent(route, ignored -> new AtomicInteger()).incrementAndGet() == 1) {
                AuditLlmResult failed = new AuditLlmResult(); failed.setError("controlled provider failure"); return failed;
            }
            return reply("需要人工复核");
        });
        batch();
        assertEquals(2, calls.size());
        for (AtomicInteger count : calls.values()) assertEquals(2, count.get());
        assertEquals(2, saved.stream().filter(row -> "failed".equals(row.getVerdict())).count());
        assertEquals(2, saved.stream().filter(row -> "review".equals(row.getVerdict())).count());
        // 同一文件下同逻辑键的两个变体：谁补跑成功都不清理旧行（清了会连带删掉另一个变体的失败行）
        verify(results, never()).deleteSupersededFailedRows(anyLong(), anyString(), any());
    }

    @Test
    void actualSourceReplacementAfterModelCallCannotPublishSafeOrFinding() throws Exception {
        when(invoker.completeTurn(anyList(), any(), isNull(), eq(false), isNull(), isNull(), isNull())).thenAnswer(invocation -> {
            writeArchive("replaced while model was running"); return reply("不是漏洞");
        });
        batch();
        assertEquals(2, saved.size()); assertTrue(saved.stream().allMatch(row -> "failed".equals(row.getVerdict())));
        verifyNoInteractions(findings);
    }

    @Test
    void auxiliaryBatchRejectsAnotherSourceBeforeAnyModelCall() throws Exception {
        EntryPatrolOrchestrator.BatchAuxFacts auxiliary = ReflectionTestUtils.invokeMethod(orchestrator,
                "computeAuxFacts", 7L, config, entries);
        assertNotNull(auxiliary); assertEquals(2, auxiliary.coverage.size());
        writeArchive("changed after auxiliary capture");
        EntryPatrolOrchestrator.PatrolEntryResult result = ReflectionTestUtils.invokeMethod(orchestrator, "patrolOne",
                new DefaultCodeParser(), config, 7L, entries.get(0), "neutral task", auxiliary);
        assertNotNull(result); assertEquals("failed", result.verdict);
        verifyNoInteractions(invoker, findings);
    }

    @Test
    void scopedMemoryKeysSeparateEntriesSourcesAndExcludeNullSourceHashes() throws Exception {
        PatrolMemoryService memory = mock(PatrolMemoryService.class); when(memory.isEnabled()).thenReturn(true);
        ReflectionTestUtils.setField(orchestrator, "patrolMemoryService", memory);
        EntryPatrolOrchestrator.BatchAuxFacts auxiliary = ReflectionTestUtils.invokeMethod(orchestrator,
                "computeAuxFacts", 7L, config, entries);
        assertNotNull(auxiliary); assertEquals(2, auxiliary.controlsByEntry.size());
        EntryPatrolOrchestrator.AuxControl first = auxiliary.controlsByEntry.get(LegacyEntryIdentity.key(entries.get(0))).get(0);
        EntryPatrolOrchestrator.AuxControl second = auxiliary.controlsByEntry.get(LegacyEntryIdentity.key(entries.get(1))).get(0);
        assertNotEquals(first.controlKey, second.controlKey); assertTrue(first.fileHash.matches("[a-f0-9]{64}"));
        assertTrue(first.controlKey.startsWith("patrol-memory/2:"));
        try (ProjectArchiveSession session = ProjectArchiveSession.open(directory.toString(), "source.zip", null)) {
            auxiliary.requireSource(session);
            AuthzControlRegistry.Registration registration = AuthzControlRegistry.extract(session).registrations().get(0);
            assertNotEquals(first.controlKey, PatrolMemoryService.scopedControlKey("another-source", LegacyEntryIdentity.key(entries.get(0)), registration));
        }
    }

    @Test
    void allAuxiliaryFlagsOffHasNoNewSourceRequirement() throws Exception {
        ReflectionTestUtils.setField(orchestrator, "coverageFactsInjectionEnabled", false);
        EntryPatrolOrchestrator.BatchAuxFacts auxiliary = ReflectionTestUtils.invokeMethod(orchestrator,
                "computeAuxFacts", 7L, config, entries);
        assertNotNull(auxiliary); assertNull(auxiliary.sourceFingerprint);
        ProjectArchiveSession session = mock(ProjectArchiveSession.class); auxiliary.requireSource(session);
        verifyNoInteractions(session);
    }

    @Test
    void boundAdversarialReviewRejectsAnotherArchiveWithoutCallingTheModel() throws Exception {
        String fingerprint;
        try (ProjectArchiveSession session = ProjectArchiveSession.open(directory.toString(), "source.zip", null)) {
            fingerprint = session.verifySourceIdentity().fingerprint();
        }
        AdversarialRecheckService recheck = new AdversarialRecheckService();
        ReflectionTestUtils.setField(recheck, "uploadFilePath", directory.toString());
        ReflectionTestUtils.setField(recheck, "skillEngineInvoker", invoker);
        writeArchive("new source");
        AdversarialRecheckService.RecheckResult result = recheck.recheck(config, entries.get(0), "{}", "[]", "observations", fingerprint);
        assertEquals(AdversarialRecheckService.VERDICT_UNCERTAIN, result.verdict);
        assertEquals("RECHECK_SOURCE_CHANGED", result.refutationEvidence);
        verifyNoInteractions(invoker);
    }

    private void batch() {
        orchestrator.patrolBatch(EntryPatrolOrchestrator.EntryPatrolOptions.builder().projectId(7L).jobId(11L)
                .concurrency(1).priorityFloor(0).maxEntries(10).build(), mock(EntryPatrolOrchestrator.ProgressReporter.class));
    }

    private AuditLlmResult reply(String verdict) {
        AuditLlmResult reply = new AuditLlmResult(); reply.setFullAnswer("{\"verdict\":\"" + verdict + "\"}"); return reply;
    }

    private EntryRecord entry(String route, String application) {
        EntryRecord entry = new EntryRecord(); entry.setLogicalId("Orders.java#read#1"); entry.setFilePath("Orders.java");
        entry.setClassName("Orders"); entry.setMethodName("read"); entry.setLine(1); entry.setRoute(route);
        entry.setHttpMethod("GET"); entry.setPriorityScore(5); entry.getTransportBinding().put("applicationRef", application);
        return entry;
    }

    private void writeArchive(String marker) throws Exception {
        Map<String, String> files = new LinkedHashMap<String, String>();
        files.put("Orders.java", "class Orders { void read() {} } // " + marker);
        files.put("Security.java", "class Security { void register() { registry.addInterceptor(control).addPathPatterns(\"/api/**\"); } }");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(directory.resolve("source.zip")))) {
            for (Map.Entry<String, String> file : files.entrySet()) {
                output.putNextEntry(new ZipEntry(file.getKey())); output.write(file.getValue().getBytes(StandardCharsets.UTF_8)); output.closeEntry();
            }
        }
    }
}
