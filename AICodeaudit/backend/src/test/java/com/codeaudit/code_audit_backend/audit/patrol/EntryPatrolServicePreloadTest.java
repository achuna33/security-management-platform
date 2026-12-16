package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelQueryService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Service 预加载（{@code EntryPatrolOrchestrator.preloadCalledServices}）：入口按字段名调用
 * （{@code batchOrderService.loadDetail(id)}）时，正则抓到的是字段名，而归档里的文件名是类名
 * （{@code BatchOrderServiceImpl.java}）——首字母大小写不同。查找若区分大小写就永远对不上，
 * 预加载段静默为空（深链基准第 4 轮「加上它之后分数没变」的原因）。
 * 同名类分散在多个包时取入口同目录的，歧义则不注入（注错源码会误导审计）。
 */
class EntryPatrolServicePreloadTest {

    private static final String PRELOAD_SECTION = "【预加载：该入口调用的 Service/DAO 层源码";

    @TempDir
    Path directory;

    private final AtomicReference<String> userPrompt = new AtomicReference<String>();

    /** 入口在归档根；Service 文件按给定路径放入，正文带各自的标记供断言「预读到的是哪个文件」。 */
    private void archive(String entrySource, String... serviceEntries) throws Exception {
        archiveAt("Orders.java", entrySource, serviceEntries);
    }

    /** 入口按给定路径放入归档（同名类分散在多个目录的用例需要入口带目录）。 */
    private void archiveAt(String entryPath, String entrySource, String... serviceEntries) throws Exception {
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(directory.resolve("source.zip")))) {
            output.putNextEntry(new ZipEntry(entryPath));
            output.write(entrySource.getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
            for (String serviceEntry : serviceEntries) {
                output.putNextEntry(new ZipEntry(serviceEntry));
                output.write(("class Impl { Object create(long id) { return null; } } // service-marker:" + serviceEntry)
                        .getBytes(StandardCharsets.UTF_8));
                output.closeEntry();
            }
        }
    }

    private void patrol() throws Exception {
        patrol("Orders.java");
    }

    private void patrol(String entryPath) throws Exception {
        EntryInventoryService inventory = mock(EntryInventoryService.class);
        ProjectConfigService configurations = mock(ProjectConfigService.class);
        SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid("source.zip");
        when(configurations.getProjectConfigByProjectId(7L)).thenReturn(config);
        when(inventory.loadEntries(7L)).thenReturn(Collections.singletonList(entry(entryPath)));
        EntryPatrolResultRepository results = mock(EntryPatrolResultRepository.class);
        when(results.save(any(EntryPatrolResult.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(invoker.completeTurn(anyList(), any(), isNull(), eq(false), isNull(), isNull(), isNull()))
                .thenAnswer(invocation -> {
                    AuditLlmMessage user = ((java.util.List<AuditLlmMessage>) invocation.getArgument(0)).get(1);
                    userPrompt.set(user.getContent());
                    AuditLlmResult reply = new AuditLlmResult();
                    reply.setFullAnswer("{\"verdict\":\"需要人工复核\"}");
                    return reply;
                });
        EntryPatrolOrchestrator built = new EntryPatrolOrchestrator(inventory, configurations,
                mock(FindingEvidencePersistenceService.class), invoker, results,
                mock(VulnerabilityRepository.class), mock(VulnIntelQueryService.class));
        ReflectionTestUtils.setField(built, "uploadFilePath", directory.toString());
        ReflectionTestUtils.setField(built, "enabled", true);
        ReflectionTestUtils.setField(built, "intelPassEnabled", false);
        ReflectionTestUtils.setField(built, "maxTurns", 1);
        built.patrolBatch(EntryPatrolOrchestrator.EntryPatrolOptions.builder()
                .projectId(7L).jobId(11L).concurrency(1).priorityFloor(0).maxEntries(10).build(),
                mock(EntryPatrolOrchestrator.ProgressReporter.class));
    }

    @Test
    void 字段名调用按类文件名忽略大小写预读到实现类() throws Exception {
        archive("class Orders { Object read(long id) { return batchOrderService.loadDetail(id); } }",
                "src/main/java/app/BatchOrderServiceImpl.java");

        patrol();

        assertTrue(userPrompt.get().contains("service-marker:src/main/java/app/BatchOrderServiceImpl.java"),
                "字段名 batchOrderService 应对上 BatchOrderServiceImpl.java:\n" + userPrompt.get());
    }

    @Test
    void 无实现类时预读同名Service类() throws Exception {
        archive("class Orders { Object read(long id) { return orderService.find(id); } }",
                "src/main/java/app/OrderService.java");

        patrol();

        assertTrue(userPrompt.get().contains("service-marker:src/main/java/app/OrderService.java"),
                "无 Impl 时回落同名类 OrderService.java:\n" + userPrompt.get());
    }

    @Test
    void 实现类优先于同名类() throws Exception {
        archive("class Orders { Object read(long id) { return batchOrderService.loadDetail(id); } }",
                "src/main/java/app/BatchOrderService.java",
                "src/main/java/app/BatchOrderServiceImpl.java");

        patrol();

        assertTrue(userPrompt.get().contains("service-marker:src/main/java/app/BatchOrderServiceImpl.java"),
                userPrompt.get());
        assertFalse(userPrompt.get().contains("service-marker:src/main/java/app/BatchOrderService.java"),
                "有 Impl 时不预读同名类:\n" + userPrompt.get());
    }

    @Test
    void 静态调用类名仍可预读() throws Exception {
        archive("class Orders { Object create() { return OrderService.create(1L); } }",
                "src/main/java/app/OrderService.java");

        patrol();

        assertTrue(userPrompt.get().contains("service-marker:src/main/java/app/OrderService.java"),
                "静态调用（类名原样）是修复前就命中的路径，不得回退:\n" + userPrompt.get());
    }

    @Test
    void 归档内没有对应类时不出现预加载段() throws Exception {
        archive("class Orders { Object read(long id) { return batchOrderService.loadDetail(id); } }");

        patrol();

        assertFalse(userPrompt.get().contains(PRELOAD_SECTION), userPrompt.get());
    }

    @Test
    void 同名Service分散在多个目录时取入口同目录的() throws Exception {
        // 归档顺序上 Alpha 在前：只按文件基名取第一个会认错包
        archiveAt("Beta/PaymentController.java",
                "class PaymentController { Object create() { return paymentService.create(1L); } }",
                "Alpha/PaymentService.java", "Beta/PaymentService.java");

        patrol("Beta/PaymentController.java");

        assertTrue(userPrompt.get().contains("service-marker:Beta/PaymentService.java"),
                "入口在 Beta/ 下，应预读 Beta/PaymentService.java:\n" + userPrompt.get());
        assertFalse(userPrompt.get().contains("service-marker:Alpha/PaymentService.java"),
                "不得注入别的包里的同名类:\n" + userPrompt.get());
    }

    @Test
    void 入口路径被剥掉顶层目录时仍按目录对上() throws Exception {
        // 平台解包会剥 zip 顶层目录：入口记作 Beta/…，归档条目却在 app/Beta/…
        archiveAt("Beta/PaymentController.java",
                "class PaymentController { Object create() { return paymentService.create(1L); } }",
                "app/Alpha/PaymentService.java", "app/Beta/PaymentService.java");

        patrol("Beta/PaymentController.java");

        assertTrue(userPrompt.get().contains("service-marker:app/Beta/PaymentService.java"), userPrompt.get());
        assertFalse(userPrompt.get().contains("service-marker:app/Alpha/PaymentService.java"), userPrompt.get());
    }

    @Test
    void 同名Service无法按目录区分时不预读() throws Exception {
        archiveAt("Gamma/PaymentController.java",
                "class PaymentController { Object create() { return paymentService.create(1L); } }",
                "Alpha/PaymentService.java", "Beta/PaymentService.java");

        patrol("Gamma/PaymentController.java");

        assertFalse(userPrompt.get().contains(PRELOAD_SECTION),
                "两个同名类都不在入口目录下，猜错会误导审计（提示词还让模型不必再读），应不注入:\n" + userPrompt.get());
    }

    private static EntryRecord entry() {
        return entry("Orders.java");
    }

    private static EntryRecord entry(String filePath) {
        EntryRecord entry = new EntryRecord();
        entry.setLogicalId("Orders.java#read#1");
        entry.setFilePath(filePath);
        entry.setClassName("Orders");
        entry.setMethodName("read");
        entry.setLine(1);
        entry.setRoute("/api/orders");
        entry.setHttpMethod("GET");
        entry.setPriorityScore(5);
        return entry;
    }
}
