package com.codeaudit.code_audit_backend.audit.patrol.coverage;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-212/PR-I（TODO-221）：已验证防护论证记忆回归——命中/失效纪律/文件背书/差量论证文案。
 * 用独立 projectId 隔离（测试后清理记忆文件）。
 */
class PatrolMemoryServiceTest {

    private static final long PROJECT_ID = 999_000_213L;

    private final PatrolMemoryService service = new PatrolMemoryService();

    @AfterEach
    void cleanup() throws Exception {
        Path file = memoryFile();
        if (Files.isRegularFile(file)) {
            Files.delete(file);
        }
    }

    private Path memoryFile() {
        return com.codeaudit.code_audit_backend.utils.RepoRootResolver.resolveRepoRoot()
                .resolve("data").resolve("patrol-memory").resolve(PROJECT_ID + ".json");
    }

    @Test
    void 开关关_记录与查询皆空操作() {
        PatrolMemoryService.MemoryEntry hit = service.validHit(PROJECT_ID, "k", "h");
        assertNull(hit);
        service.record(PROJECT_ID, "k", "s:L1", "h", "摘要", "lid");
        assertNull(service.validHit(PROJECT_ID, "k", "h"));
    }

    @Test
    void 记录命中与指纹失效纪律() {
        service.setEnabled(true);
        service.record(PROJECT_ID, "cfg.java:L12|[/api/**]|[]", "cfg.java:L12", "hash-1",
                "拦截器核验 JWT 且 fail-closed", "lid-a");

        PatrolMemoryService.MemoryEntry hit = service.validHit(PROJECT_ID, "cfg.java:L12|[/api/**]|[]", "hash-1");
        assertNotNull(hit, "同键同指纹应命中");
        assertEquals("lid-a", hit.entryLogicalId);

        assertNull(service.validHit(PROJECT_ID, "cfg.java:L12|[/api/**]|[]", "hash-2"),
                "源文件指纹变化（实现可能已改）——记忆失效");
        assertNull(service.validHit(PROJECT_ID, "absent-key", "hash-1"), "未记录键不命中");
    }

    @Test
    void 文件背书_新实例可复载() throws Exception {
        service.setEnabled(true);
        service.record(PROJECT_ID, "cfg.java:L5|[/x/**]|[]", "cfg.java:L5", "hash-9",
                "Service 层属主校验存在", "lid-b");
        assertTrue(Files.isRegularFile(memoryFile()), "记忆须文件背书（重启不失）");

        PatrolMemoryService fresh = new PatrolMemoryService();
        fresh.setEnabled(true);
        PatrolMemoryService.MemoryEntry hit = fresh.validHit(PROJECT_ID, "cfg.java:L5|[/x/**]|[]", "hash-9");
        assertNotNull(hit, "新实例从文件复载后应命中");
        assertEquals("Service 层属主校验存在", hit.summary);
    }

    @Test
    void 提示文案_差量论证纪律显式声明() {
        service.setEnabled(true);
        service.record(PROJECT_ID, "cfg.java:L7|[/y/**]|[]", "cfg.java:L7", "hash-7", "控制有效", "lid-c");
        PatrolMemoryService.MemoryEntry hit = service.validHit(PROJECT_ID, "cfg.java:L7|[/y/**]|[]", "hash-7");
        assertNotNull(hit);
        String hint = PatrolMemoryService.hintText(hit);
        assertTrue(hint.contains("记忆只加速不裁决"), "纪律一：只加速不裁决须显式: " + hint);
        assertTrue(hint.contains("差量论证"), "纪律二：差量论证仍须完成: " + hint);
        assertTrue(hint.contains("control_effective"));
        assertTrue(hint.contains("不得仅凭记忆"), "纪律三：禁止仅凭记忆判非漏洞");
        assertTrue(hint.contains("历史控制调查线索"));
        assertTrue(hint.contains("不是当前控制或政策证明"));
        assertFalse(hint.contains("已被入口"));
    }

    @Test
    void 缺失任一指纹不能取得记忆命中资格() {
        service.setEnabled(true);
        service.record(PROJECT_ID, "no-hash", "config.java:L1", null, "历史摘要", "lid");
        service.record(PROJECT_ID, "has-hash", "config.java:L1", "sha", "历史摘要", "lid");
        assertNull(service.validHit(PROJECT_ID, "no-hash", "sha"));
        assertNull(service.validHit(PROJECT_ID, "has-hash", null));
        assertNull(service.validHit(PROJECT_ID, "has-hash", " "));
    }
}
