package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.ai.EntryPatrolAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelQueryService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * round2 修复（2026-11-17，miss-analysis 杠杆 4）单测：巡检 finding 拆分的二级文件提示提取。
 *
 * <p>背景：xxljob /jobinfo/update 的 confirmed 论证已覆盖 childJobId 服务层语义，但行锚在
 * JobInfoController.java——台账按文件对账时服务层锚点错位判 FN。修复从 riskEvidence 提取
 * 显式文件名与 类.方法( 调用形态（按入口扩展名合成文件名），供关联行拆分。</p>
 */
class EntryPatrolSecondaryHintsTest {

    @TempDir
    Path directory;

    @Test
    void explicitFileNameAndClassMethodCallBothExtracted() {
        String evidence = "登录门有效；但 /jobinfo/update 全链无属主/授权校验：Controller 不调用已存在的 "
                + "validPermission，XxlJobServiceImpl.update(XxlJobInfo) 签名无用户上下文，"
                + "loadById 后按主键整字段覆盖写回（见 JobInfoController.java:118）。"
                + "普通用户提交任意 id/jobGroup 即可修改 childJobId，升级为对执行器侧执行的操控。";
        List<String> hints = EntryPatrolOrchestrator.secondaryFileHints(evidence,
                "xxl-job-admin/src/main/java/com/xxl/job/admin/controller/JobInfoController.java", 8);
        assertTrue(hints.contains("JobInfoController.java") == false,
                "入口自身文件应被排除: " + hints);
        assertTrue(hints.contains("XxlJobServiceImpl.java"),
                "类.方法( 形态应按入口扩展名合成: " + hints);
    }

    @Test
    void explicitPathHintKeptAsIs() {
        String evidence = "追踪到服务层 ruoyi-quartz/src/main/java/com/ruoyi/quartz/util/ScheduleUtils.java "
                + "的白名单校验逻辑。";
        List<String> hints = EntryPatrolOrchestrator.secondaryFileHints(evidence,
                "ruoyi-admin/src/main/java/com/ruoyi/web/controller/monitor/SysJobController.java", 8);
        assertEquals(1, hints.size());
        assertEquals("ruoyi-quartz/src/main/java/com/ruoyi/quartz/util/ScheduleUtils.java", hints.get(0));
    }

    @Test
    void noHintYieldsEmptyAndCapped() {
        assertTrue(EntryPatrolOrchestrator.secondaryFileHints(null, "a/B.java", 8).isEmpty());
        assertTrue(EntryPatrolOrchestrator.secondaryFileHints("普通文本无文件引用", "a/B.java", 8).isEmpty());
        StringBuilder many = new StringBuilder();
        for (int i = 0; i < 20; i++) {
            many.append("引用 FooService").append(i).append(".doSomething(x); ");
        }
        assertTrue(EntryPatrolOrchestrator.secondaryFileHints(many.toString(), "a/B.java", 8).size() <= 8,
                "提示数受上限约束");
    }

    /**
     * 关联行拆分从未生效：存在性校验用 256 字节上限整读源码文件，真实源码都超限而恒判「不存在」
     * （日志：读取文本条目失败 … class entry exceeds max size: 256）。制品内存在的文件应落关联行，
     * 论证里点名但制品内不存在的文件仍丢弃。
     */
    @Test
    void existingSourceFileLargerThan256BytesGetsARelatedRowAndMissingFileIsDropped() throws IOException {
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(directory.resolve("source.zip")))) {
            output.putNextEntry(new ZipEntry("src/main/java/com/acme/shop/order/OrderController.java"));
            output.write("class OrderController { void detail() {} }".getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
            output.putNextEntry(new ZipEntry("src/main/java/com/acme/shop/order/OrderService.java"));
            byte[] service = new byte[900];
            Arrays.fill(service, (byte) 'a');
            output.write(service);
            output.closeEntry();
        }
        FindingEvidencePersistenceService persistence = mock(FindingEvidencePersistenceService.class);
        EntryPatrolOrchestrator orchestrator = new EntryPatrolOrchestrator(mock(EntryInventoryService.class),
                mock(ProjectConfigService.class), persistence, mock(SkillEngineInvoker.class),
                mock(EntryPatrolResultRepository.class), mock(VulnerabilityRepository.class),
                mock(VulnIntelQueryService.class));
        EntryRecord entry = new EntryRecord();
        entry.setLogicalId("src/main/java/com/acme/shop/order/OrderController.java#detail#42");
        entry.setFilePath("src/main/java/com/acme/shop/order/OrderController.java");
        entry.setMethodName("detail");
        entry.setLine(42);
        EntryPatrolAnswerParser.Parsed parsed = EntryPatrolAnswerParser.parse("{\"verdict\":\"存在漏洞\","
                + "\"vuln_category\":\"IDOR\",\"risk_evidence\":\"detail 直接调用 OrderService.java 的主键查询，"
                + "归属比对只在 GhostService.java 的注释里提及；入口整单返回他人订单。\"}");

        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                directory.toString(), "source", new DefaultCodeParser())) {
            ReflectionTestUtils.invokeMethod(orchestrator, "persistSecondaryRefs", session, 7L, entry, parsed, 1L);
        }

        ArgumentCaptor<UnifiedFinding> related = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(persistence, times(1)).persist(eq("entry-patrol"), related.capture(), isNull(), eq(true));
        assertEquals("OrderService.java", related.getValue().getFile(), "制品内存在的文件落关联行");
        assertEquals("ai-patrol|" + entry.getLogicalId() + "|IDOR|ref:OrderService.java",
                related.getValue().getFindingKey());
        assertEquals("detail", related.getValue().getMethodName());
    }
}
