package com.codeaudit.code_audit_backend.audit.ai.skill;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SkillPackageServiceTest {

    @TempDir
    Path tempDir;

    private SkillPackageService service;

    @BeforeEach
    void setUp() {
        service = new SkillPackageService();
        ReflectionTestUtils.setField(service, "packageDir", tempDir.toString());
    }

    private static byte[] zipOf(String... entries) throws Exception {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(buffer)) {
            for (int i = 0; i < entries.length; i += 2) {
                zip.putNextEntry(new ZipEntry(entries[i]));
                zip.write(entries[i + 1].getBytes(StandardCharsets.UTF_8));
                zip.closeEntry();
            }
        }
        return buffer.toByteArray();
    }

    private static final String MANIFEST_YML = String.join("\n",
            "id: demo-pkg",
            "name: 示例导入技能",
            "tier: TOOL",
            "author: 安全团队",
            "promptSection: |",
            "  导入技能规则",
            "scripts:",
            "  - name: enrich",
            "    entry: scripts/enrich.py",
            "    hook: pre_audit",
            "    timeoutSeconds: 30");

    private static final String PY_SCRIPT = "import json\n";

    @Test
    void importZipInstallsPackageAndLoadsImported() throws Exception {
        byte[] zip = zipOf(
                "skill.yml", MANIFEST_YML,
                "scripts/enrich.py", "import json\nctx=json.load(__import__('sys').stdin)\nprint(json.dumps({'status':'success','hints':['ok']}))");
        SkillManifest manifest = service.importZip(new MockMultipartFile(
                "file", "demo.zip", "application/zip", zip), false);

        assertEquals("demo-pkg", manifest.getId());
        assertEquals("安全团队", manifest.getAuthor());
        assertEquals(1, manifest.getScripts().size());
        assertTrue(manifest.getScripts().get(0).isPreAuditHook());
        assertTrue(Files.isRegularFile(tempDir.resolve("demo-pkg/skill.yml")));
        assertTrue(Files.isRegularFile(tempDir.resolve("demo-pkg/scripts/enrich.py")));
        assertTrue(Files.isRegularFile(tempDir.resolve("demo-pkg/skill-import-meta.json")));

        List<SkillManifest> imported = service.loadImported();
        assertEquals(1, imported.size());
        assertEquals("demo-pkg", imported.get(0).getId());
        assertEquals("demo-pkg", service.readMeta("demo-pkg").getSkillId());
    }

    @Test
    void importZipSupportsSingleRootDirLayout() throws Exception {
        byte[] zip = zipOf("demo-pkg/skill.yml", MANIFEST_YML, "demo-pkg/scripts/enrich.py", PY_SCRIPT);
        SkillManifest manifest = service.importZip(new MockMultipartFile(
                "file", "demo.zip", "application/zip", zip), false);
        assertEquals("demo-pkg", manifest.getId());
        assertTrue(Files.isRegularFile(tempDir.resolve("demo-pkg/skill.yml")));
    }

    @Test
    void importZipRejectsZipSlip() throws Exception {
        byte[] zip = zipOf("../evil.txt", "x");
        assertThrows(IllegalArgumentException.class, () -> service.importZip(
                new MockMultipartFile("file", "evil.zip", "application/zip", zip), false));
        assertFalse(Files.exists(tempDir.getParent().resolve("evil.txt")));
    }

    @Test
    void importZipRejectsMissingManifest() throws Exception {
        byte[] zip = zipOf("readme.txt", "hello");
        assertThrows(IllegalArgumentException.class, () -> service.importZip(
                new MockMultipartFile("file", "no-manifest.zip", "application/zip", zip), false));
    }

    @Test
    void importZipConvertsSkillMdWithoutManifest() throws Exception {
        String skillMd = String.join("\n",
                "---",
                "name: md-skill",
                "description: SKILL.md 格式技能",
                "---",
                "",
                "# 技能正文",
                "",
                "规则第一条。");
        byte[] zip = zipOf("md-skill/SKILL.md", skillMd);
        SkillManifest manifest = service.importZip(new MockMultipartFile(
                "file", "md.zip", "application/zip", zip), false);
        assertEquals("md-skill", manifest.getId());
        assertEquals("SKILL.md 格式技能", manifest.getDescription());
        assertTrue(manifest.hasPromptSection());
        assertTrue(manifest.getPromptSection().contains("技能正文"));
        assertTrue(Files.isRegularFile(tempDir.resolve("md-skill/skill.yml")));
        assertTrue(Files.isRegularFile(tempDir.resolve("md-skill/SKILL.md")));
    }

    @Test
    void importZipRejectsSkillMdWithoutFrontmatter() throws Exception {
        byte[] zip = zipOf("SKILL.md", "# 只是正文，没有 frontmatter");
        assertThrows(IllegalArgumentException.class, () -> service.importZip(
                new MockMultipartFile("file", "bad-md.zip", "application/zip", zip), false));
    }

    /** dependency-vuln-scan 实包 description（截取触发场景段），转换器提取的验收样例。 */
    private static final String DEP_VULN_DESCRIPTION = "扫描项目依赖中的已知漏洞（SCA/软件成分分析），"
            + "支持 npm/pnpm/yarn、Maven 等多语言生态。当用户要求扫描依赖漏洞、第三方库安全漏洞，"
            + "跑 npm audit/pip-audit、查依赖的 CVE/GHSA/OSV 编号、做依赖安全审计、"
            + "评估依赖是否需要升级时使用——即使用户只说\"依赖安全吗\"也要触发。";

    @Test
    void importZipConvertsSkillMdWithTriggersAndScripts() throws Exception {
        String skillMd = String.join("\n",
                "---",
                "name: dependency-vuln-scan",
                "description: " + DEP_VULN_DESCRIPTION,
                "---",
                "",
                "# 依赖漏洞扫描",
                "",
                "扫描工作流正文。");
        byte[] zip = zipOf(
                "dependency-vuln-scan/SKILL.md", skillMd,
                "dependency-vuln-scan/scripts/osv_scan.py", "print('report')");
        SkillManifest manifest = service.importZip(new MockMultipartFile(
                "file", "dep-vuln.zip", "application/zip", zip), false);
        // 对话触发词已生成：能命中"审计项目依赖"这类短消息
        assertTrue(manifest.getTriggers() != null
                        && !manifest.getTriggers().getDefectTypes().isEmpty(),
                "triggers.defectTypes 应自动生成");
        assertTrue(manifest.getTriggers().getDefectTypes().contains("依赖"),
                "触发词应含短词「依赖」，实际: " + manifest.getTriggers().getDefectTypes());
        assertTrue(manifest.getTriggers().chatMatchedKeywords("审计项目依赖").contains("依赖"));
        // scripts 已注册：首个挂 chat 钩子，cli 形态 + projectSourcePath 占位
        assertTrue(manifest.hasScripts());
        SkillScriptDecl chatScript = manifest.getScripts().get(0);
        assertEquals("osv_scan", chatScript.getName());
        assertTrue(chatScript.isChatHook());
        assertTrue(chatScript.isCliMode());
        assertFalse(chatScript.isJsonOutput());
        assertEquals(java.util.Collections.singletonList("{projectSourcePath}"), chatScript.getArgs());
    }

    @Test
    void extractChatKeywordsFiltersFrameworkAndKeepsShortTerms() {
        List<String> keywords = SkillPackageService.extractChatKeywords(DEP_VULN_DESCRIPTION);
        // 场景段短语 + 中文长短语的前 2 字短词（消息包含即命中，短词负责召回）
        assertTrue(keywords.contains("依赖漏洞"), "应含完整短语，实际: " + keywords);
        assertTrue(keywords.contains("依赖"), "应含前 2 字短词，实际: " + keywords);
        assertTrue(keywords.contains("npm audit"), "应保留英文工具名，实际: " + keywords);
        assertFalse(keywords.contains("当用户"));
        assertFalse(keywords.contains("扫描"));
        // 无场景段的描述同样产出关键词
        assertFalse(SkillPackageService.extractChatKeywords("描述").isEmpty());
        assertTrue(SkillPackageService.extractChatKeywords("").isEmpty());
    }

    @Test
    void importZipRejectsMissingScriptEntry() throws Exception {
        String manifestWithoutScript = String.join("\n",
                "id: no-script",
                "promptSection: r",
                "scripts:",
                "  - name: enrich",
                "    entry: scripts/missing.py");
        byte[] zip = zipOf("skill.yml", manifestWithoutScript);
        assertThrows(IllegalArgumentException.class, () -> service.importZip(
                new MockMultipartFile("file", "no-script.zip", "application/zip", zip), false));
    }

    @Test
    void duplicateIdRequiresForce() throws Exception {
        byte[] zip = zipOf("skill.yml", MANIFEST_YML, "scripts/enrich.py", PY_SCRIPT);
        MockMultipartFile file = new MockMultipartFile("file", "demo.zip", "application/zip", zip);
        service.importZip(file, false);
        assertThrows(IllegalArgumentException.class, () -> service.importZip(file, false));
        assertEquals(1, service.loadImported().size());
        service.importZip(file, true);
        assertEquals(1, service.loadImported().size());
    }

    @Test
    void uninstallRemovesPackage() throws Exception {
        byte[] zip = zipOf("skill.yml", MANIFEST_YML, "scripts/enrich.py", PY_SCRIPT);
        service.importZip(new MockMultipartFile("file", "demo.zip", "application/zip", zip), false);
        assertTrue(service.uninstall("demo-pkg"));
        assertFalse(Files.exists(tempDir.resolve("demo-pkg")));
        assertTrue(service.loadImported().isEmpty());
        assertFalse(service.uninstall("demo-pkg"));
    }

    @Test
    void importRejectsManifestIdThatEscapesPackageRoot() throws Exception {
        String unsafeManifest = "id: ../outside\npromptSection: r";
        byte[] zip = zipOf("skill.yml", unsafeManifest);
        assertThrows(IllegalArgumentException.class, () -> service.importZip(
                new MockMultipartFile("file", "unsafe.zip", "application/zip", zip), false));
        assertFalse(Files.exists(tempDir.getParent().resolve("outside")));
    }

    @Test
    void importLandsPendingUntilManualConfirm() throws Exception {
        byte[] zip = zipOf("skill.yml", MANIFEST_YML, "scripts/enrich.py", PY_SCRIPT);
        service.importZip(new MockMultipartFile("file", "demo.zip", "application/zip", zip), false);

        // 导入即待审核——无论清单如何声明
        assertEquals(SkillPackageService.ImportMeta.REVIEW_PENDING,
                service.readMeta("demo-pkg").getReviewStatus());
        assertTrue(service.loadPendingReviewIds().contains("demo-pkg"));

        // 人工确认放行
        SkillPackageService.ImportMeta reviewed = service.markReviewed("demo-pkg", "admin");
        assertEquals(SkillPackageService.ImportMeta.REVIEW_CONFIRMED, reviewed.getReviewStatus());
        assertEquals("admin", reviewed.getReviewedBy());
        assertTrue(service.loadPendingReviewIds().isEmpty());
    }

    @Test
    void markReviewedRejectsUnknownOrMissingMeta() {
        assertThrows(IllegalArgumentException.class, () -> service.markReviewed("ghost", "admin"));
    }

    @Test
    void forceOverwriteSameContentKeepsConfirmation() throws Exception {
        byte[] zip = zipOf("skill.yml", MANIFEST_YML, "scripts/enrich.py", PY_SCRIPT);
        MockMultipartFile file = new MockMultipartFile("file", "demo.zip", "application/zip", zip);
        service.importZip(file, false);
        service.markReviewed("demo-pkg", "admin");

        service.importZip(file, true);
        SkillPackageService.ImportMeta meta = service.readMeta("demo-pkg");
        assertEquals(SkillPackageService.ImportMeta.REVIEW_CONFIRMED, meta.getReviewStatus());
        assertEquals("admin", meta.getReviewedBy());
    }

    @Test
    void forceOverwriteChangedContentResetsToPending() throws Exception {
        byte[] zip1 = zipOf("skill.yml", MANIFEST_YML, "scripts/enrich.py", PY_SCRIPT);
        service.importZip(new MockMultipartFile("file", "demo.zip", "application/zip", zip1), false);
        service.markReviewed("demo-pkg", "admin");

        // 内容变化（新增条目 → sha256 不同）的覆盖导入：旧确认作废
        byte[] zip2 = zipOf("skill.yml", MANIFEST_YML.replace("示例导入技能", "示例导入技能v2"),
                "scripts/enrich.py", PY_SCRIPT);
        service.importZip(new MockMultipartFile("file", "demo-v2.zip", "application/zip", zip2), true);
        SkillPackageService.ImportMeta meta = service.readMeta("demo-pkg");
        assertEquals(SkillPackageService.ImportMeta.REVIEW_PENDING, meta.getReviewStatus());
        assertTrue(service.loadPendingReviewIds().contains("demo-pkg"));
    }

    @Test
    void uninstallRejectsPathTraversalAndKeepsSiblingFiles() throws Exception {
        Path sentinel = tempDir.resolveSibling("skill-uninstall-sentinel.txt");
        Files.write(sentinel, "keep".getBytes(StandardCharsets.UTF_8));
        assertThrows(IllegalArgumentException.class, () -> service.uninstall("../" + tempDir.getFileName()));
        assertTrue(Files.exists(sentinel));
    }
}
