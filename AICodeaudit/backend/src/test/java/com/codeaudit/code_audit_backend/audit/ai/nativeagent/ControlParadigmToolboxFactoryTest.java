package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-212/PR-A（TODO-213）：控制范式工具箱派生工厂回归。
 * 核心契约：三条件（开关/范式标记/归档会话）全满足才派生；派生视图注册不回写共享工具箱
 * （污点类缺陷与非审计场景工具面零变化）；默认路径返回原实例（零开销零漂移）。
 */
class ControlParadigmToolboxFactoryTest {

    @TempDir
    Path tempDir;

    private static AgentToolbox baseToolbox() {
        return new AgentToolbox().register(new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "supplement_methods";
            }

            @Override
            public String description() {
                return "测试桩：补码工具";
            }

            @Override
            public String execute(Map<String, Object> args) {
                return "ok";
            }
        });
    }

    /** 打开一个不可用归档会话（路径不存在→非 zip 形态）——工厂只校验非空，不校验可用性。 */
    private static NativeAgentAuditContext contextWithSession(Path dir, boolean controlParadigm) {
        ProjectArchiveSession session = ProjectArchiveSession.open(
                dir.resolve("missing-artifact").toString(), "artifact.zip", null);
        assertNotNull(session, "不可用会话也应返回对象（非 zip 形态）");
        NativeAgentAuditContext ctx = new NativeAgentAuditContext();
        ctx.setControlParadigm(controlParadigm);
        ctx.setArchiveSession(session);
        return ctx;
    }

    @Test
    void 三条件满足_派生视图挂载共享调查工具() {
        AgentToolbox base = baseToolbox();
        NativeAgentAuditContext ctx = contextWithSession(tempDir, true);

        AgentToolbox derived = ControlParadigmToolboxFactory.derive(base, ctx, true);

        assertNotNull(derived);
        assertNotSame(base, derived, "派生必须是 scoped 视图，不得复用共享实例");
        assertTrue(derived.has("supplement_methods"), "基础工具必须在派生视图中保留");
        assertTrue(derived.has("search_security_config"), "控制范式缺陷须能检索安全配置");
        assertTrue(derived.has("read_source_file"), "控制范式缺陷须能读取制品源文件");
        assertTrue(derived.has("grep_source"));
        assertTrue(derived.has("discover_source"));
        assertEquals(5, derived.toolNames().size());
    }

    @Test
    void 派生视图注册不回写共享工具箱() {
        AgentToolbox base = baseToolbox();
        NativeAgentAuditContext ctx = contextWithSession(tempDir, true);

        ControlParadigmToolboxFactory.derive(base, ctx, true);

        assertFalse(base.has("search_security_config"), "共享 Bean 工具箱不得被污染");
        assertFalse(base.has("read_source_file"), "共享 Bean 工具箱不得被污染");
        assertEquals(1, base.toolNames().size());
    }

    @Test
    void 开关关闭_返回原实例_行为零漂移() {
        AgentToolbox base = baseToolbox();
        NativeAgentAuditContext ctx = contextWithSession(tempDir, true);
        assertSame(base, ControlParadigmToolboxFactory.derive(base, ctx, false));
    }

    @Test
    void 污点类缺陷_返回原实例() {
        AgentToolbox base = baseToolbox();
        NativeAgentAuditContext ctx = contextWithSession(tempDir, false);
        assertSame(base, ControlParadigmToolboxFactory.derive(base, ctx, true));
    }

    @Test
    void 归档会话缺席_返回原实例() {
        AgentToolbox base = baseToolbox();
        NativeAgentAuditContext ctx = new NativeAgentAuditContext();
        ctx.setControlParadigm(true);
        assertSame(base, ControlParadigmToolboxFactory.derive(base, ctx, true));
    }

    @Test
    void 上下文或基础工具箱为空_原样返回() {
        assertNull(ControlParadigmToolboxFactory.derive(null, null, true), "图设施缺席时基础工具箱可为 null");
        AgentToolbox base = baseToolbox();
        assertSame(base, ControlParadigmToolboxFactory.derive(base, null, true));
    }

    @Test
    void 派生工具可执行_非zip会话返回引导语() {
        AgentToolbox base = baseToolbox();
        NativeAgentAuditContext ctx = contextWithSession(tempDir, true);
        AgentToolbox derived = ControlParadigmToolboxFactory.derive(base, ctx, true);

        String out = derived.dispatch("search_security_config", new HashMap<String, Object>());
        assertNotNull(out);
        assertTrue(out.contains("制品归档不可用"), "非 zip 会话须引导按证据不足处理，实际: " + out);
    }

    // ── TODO-222：秘密范式（硬编码凭证族）工具面分支 ──

    /** 打开不可用归档会话并按范式打标（secret=true 时 control 恒 false——互斥）。 */
    private static NativeAgentAuditContext secretContextWithSession(Path dir) {
        ProjectArchiveSession session = ProjectArchiveSession.open(
                dir.resolve("missing-artifact").toString(), "artifact.zip", null);
        NativeAgentAuditContext ctx = new NativeAgentAuditContext();
        ctx.setSecretParadigm(true);
        ctx.setArchiveSession(session);
        return ctx;
    }

    @Test
    void 秘密范式开关开_派生视图挂载读取与检索工具() {
        AgentToolbox base = baseToolbox();
        NativeAgentAuditContext ctx = secretContextWithSession(tempDir);

        AgentToolbox derived = ControlParadigmToolboxFactory.derive(
                base, ctx, false, null, true);

        assertNotNull(derived);
        assertNotSame(base, derived);
        assertTrue(derived.has("supplement_methods"), "基础工具保留");
        assertTrue(derived.has("read_source_file"), "秘密范式须能读取制品源文件（配置覆盖核查）");
        assertTrue(derived.has("grep_source"), "秘密范式须能正则检索（常量用途追踪）");
        assertFalse(derived.has("search_security_config"), "秘密范式不需要 authz 检索工具");
        assertEquals(3, derived.toolNames().size());
    }

    @Test
    void 秘密范式开关关_返回原实例_零漂移() {
        AgentToolbox base = baseToolbox();
        NativeAgentAuditContext ctx = secretContextWithSession(tempDir);
        assertSame(base, ControlParadigmToolboxFactory.derive(base, ctx, true, null, false));
    }

    @Test
    void 秘密范式派生_不回写共享工具箱() {
        AgentToolbox base = baseToolbox();
        NativeAgentAuditContext ctx = secretContextWithSession(tempDir);

        ControlParadigmToolboxFactory.derive(base, ctx, false, null, true);

        assertFalse(base.has("read_source_file"), "共享 Bean 工具箱不得被污染");
        assertFalse(base.has("grep_source"), "共享 Bean 工具箱不得被污染");
        assertEquals(1, base.toolNames().size());
    }

    @Test
    void 双范式未命中_返回原实例() {
        AgentToolbox base = baseToolbox();
        NativeAgentAuditContext ctx = contextWithSession(tempDir, false);
        ctx.setSecretParadigm(false);
        // 两开关全开但范式均未命中：原实例返回（污点类缺陷工具面零变化）
        assertSame(base, ControlParadigmToolboxFactory.derive(base, ctx, true, null, true));
    }

    @Test
    void 秘密范式派生工具可执行_非zip会话返回引导语() {
        AgentToolbox base = baseToolbox();
        NativeAgentAuditContext ctx = secretContextWithSession(tempDir);
        AgentToolbox derived = ControlParadigmToolboxFactory.derive(base, ctx, false, null, true);

        String out = derived.dispatch("grep_source", new HashMap<String, Object>());
        assertNotNull(out);
        assertTrue(out.contains("参数 pattern 必填") || out.contains("制品归档不可用"),
                "grep_source 须可分发执行，实际: " + out);
    }

    // ── TODO-224：通用归档读分支（read_source_file/grep_source 全缺陷常驻挂载） ──

    @Test
    void 通用归档读开_污点缺陷挂载读取与检索工具() {
        AgentToolbox base = baseToolbox();
        NativeAgentAuditContext ctx = contextWithSession(tempDir, false); // 非范式（常规污点缺陷）

        AgentToolbox derived = ControlParadigmToolboxFactory.derive(base, ctx, false, null, false, true);

        assertNotNull(derived);
        assertNotSame(base, derived, "通用分支必须派生 scoped 视图");
        assertTrue(derived.has("supplement_methods"), "基础工具保留");
        assertTrue(derived.has("read_source_file"), "常规污点缺陷须能读制品源文件（链外事实）");
        assertTrue(derived.has("grep_source"), "常规污点缺陷须能正则检索（链外事实）");
        assertFalse(derived.has("search_security_config"), "authz 检索仍限控制范式");
        assertTrue(derived.has("discover_source"));
        assertEquals(4, derived.toolNames().size());
    }

    @Test
    void 通用归档读关_污点缺陷返回原实例_零漂移() {
        AgentToolbox base = baseToolbox();
        NativeAgentAuditContext ctx = contextWithSession(tempDir, false);
        assertSame(base, ControlParadigmToolboxFactory.derive(base, ctx, true, null, true, false));
    }

    @Test
    void 通用归档读开_控制范式叠加_search仍在grep常驻() {
        AgentToolbox base = baseToolbox();
        NativeAgentAuditContext ctx = contextWithSession(tempDir, true);

        AgentToolbox derived = ControlParadigmToolboxFactory.derive(base, ctx, true, null, false, true);

        assertNotNull(derived);
        assertNotSame(base, derived);
        assertTrue(derived.has("search_security_config"), "控制范式专属工具仍在");
        assertTrue(derived.has("read_source_file"));
        assertTrue(derived.has("grep_source"), "通用分支的 grep 在控制范式叠加时不丢失");
        assertTrue(derived.has("discover_source"));
        assertEquals(5, derived.toolNames().size());
    }

    @Test
    void 通用归档读开_秘密范式复用通用分支() {
        AgentToolbox base = baseToolbox();
        NativeAgentAuditContext ctx = secretContextWithSession(tempDir);

        AgentToolbox derived = ControlParadigmToolboxFactory.derive(base, ctx, false, null, true, true);

        assertNotNull(derived);
        assertNotSame(base, derived);
        assertTrue(derived.has("read_source_file"));
        assertTrue(derived.has("grep_source"));
        assertFalse(derived.has("search_security_config"));
        assertTrue(derived.has("discover_source"));
        assertEquals(4, derived.toolNames().size(), "secret 分支工具集与通用分支重合，直接复用");
    }

    @Test
    void 通用归档读派生_不回写共享工具箱() {
        AgentToolbox base = baseToolbox();
        NativeAgentAuditContext ctx = contextWithSession(tempDir, false);

        ControlParadigmToolboxFactory.derive(base, ctx, false, null, false, true);

        assertFalse(base.has("read_source_file"), "共享 Bean 工具箱不得被污染");
        assertFalse(base.has("grep_source"), "共享 Bean 工具箱不得被污染");
        assertEquals(1, base.toolNames().size());
    }

    @Test
    void 通用归档读开_归档会话缺席_原样返回() {
        AgentToolbox base = baseToolbox();
        NativeAgentAuditContext ctx = new NativeAgentAuditContext(); // 无归档会话
        assertSame(base, ControlParadigmToolboxFactory.derive(base, ctx, true, null, true, true));
    }
}
