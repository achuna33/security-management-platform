package com.codeaudit.code_audit_backend.analysis.framework;

import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FrameworkModelGraphWriterTest {

    @Test
    void edgeParamsCarryModelIdentity() {
        JavaFrameworkModelPackService service = new JavaFrameworkModelPackService();
        FrameworkModelPack pack = service.getPack();
        FrameworkModelEntry source = entry(pack, "jfinal-controller");
        Map<String, Object> params = FrameworkModelGraphWriter.edgeParams(7L, pack, source);
        assertEquals(7L, params.get("projectId"));
        assertEquals("java-framework-models", params.get("modelId"));
        assertEquals("1.5.0", params.get("modelVersion"));
        assertEquals("framework:java-framework-models:jfinal-controller", params.get("callerId"));
        assertTrue(String.valueOf(params.get("reason")).startsWith("framework-model:"));
        assertNotNull(params.get("signaturePattern"));
    }

    /**
     * 只有 source 条目（由框架调入的入口）配得上合成调用者节点。sink 此前也写调用者边，
     * runtime-exec 于是"调用"了 Runtime.exec 自身，只产出一条以合成节点开头的噪声链。
     */
    @Test
    void onlySourceEntriesGetSyntheticCallers() {
        FrameworkModelPack pack = new JavaFrameworkModelPackService().getPack();
        assertTrue(FrameworkModelGraphWriter.isSyntheticSourceEntry(entry(pack, "jfinal-controller")));
        assertFalse(FrameworkModelGraphWriter.isSyntheticSourceEntry(entry(pack, "runtime-exec")));
        for (FrameworkModelEntry candidate : pack.getEntries()) {
            assertEquals("source".equalsIgnoreCase(candidate.getKind()),
                    FrameworkModelGraphWriter.isSyntheticSourceEntry(candidate),
                    "kind=" + candidate.getKind() + " id=" + candidate.getId());
        }
    }

    /**
     * 被调方按"条目签名作为完整标识出现"定位。旧实现取签名最后一段做 CONTAINS：
     * jfinal-controller 的针是 Controller，Spring 的 ToolsController 被当成 JFinal 入口。
     *
     * <p>正则按 Neo4j 口径书写：{@code =~} 是整串全匹配且不支持环视（Neo4j 5.26 实机验证），
     * 所以边界是可选前后缀而非 lookaround；这里用 Java 正则按全匹配校验同一语义。</p>
     */
    @Test
    void signaturePatternAnchorsOnTheQualifiedSignature() {
        Pattern jfinal = Pattern.compile(
                FrameworkModelGraphWriter.signaturePattern("com.jfinal.core.Controller"));
        assertTrue(jfinal.matcher("com.x.Base.render(com.jfinal.core.Controller)").matches());
        assertTrue(jfinal.matcher("com.jfinal.core.Controller.getIndex()").matches());
        // 2026-11-27 靶场项目 239：Spring Boot 的控制器不是 JFinal 入口
        assertFalse(jfinal.matcher("com.example.opstoolkit.web.ToolsController.ping(Ljava/lang/String;)").matches());
        // 限定名必须完整出现：前粘标识符、后粘标识符、嵌套类都不算
        assertFalse(jfinal.matcher("com.foo.xcom.jfinal.core.Controller.handle()").matches());
        assertFalse(jfinal.matcher("com.jfinal.core.ControllerX.handle()").matches());
        assertFalse(jfinal.matcher("com.jfinal.core.Controller$Index.action()").matches());

        // 方法型 source 签名同理：只认完整限定方法名
        Pattern readObject = Pattern.compile(FrameworkModelGraphWriter.signaturePattern(
                "java.io.ObjectInputStream.readObject()Ljava/lang/Object;"));
        assertTrue(readObject.matcher("java.io.ObjectInputStream.readObject()").matches());
        assertFalse(readObject.matcher("com.example.entity.Config.readObject()").matches());
    }

    /** 签名不是限定名、或含无法在图上可靠定位的字符时不写合成边，也不产出查询参数。 */
    @Test
    void unlocatableSignaturesProduceNoPatternAndNoParams() {
        FrameworkModelPack pack = new JavaFrameworkModelPackService().getPack();
        assertNull(FrameworkModelGraphWriter.signaturePattern(null));
        assertNull(FrameworkModelGraphWriter.signaturePattern("   "));
        assertNull(FrameworkModelGraphWriter.signaturePattern("Controller"));
        assertNull(FrameworkModelGraphWriter.signaturePattern("java.util.Map<String,Object>"));

        FrameworkModelEntry unqualified = new FrameworkModelEntry();
        unqualified.setId("bare-type");
        unqualified.setKind("source");
        unqualified.setSignature("Controller");
        assertNull(FrameworkModelGraphWriter.edgeParams(7L, pack, unqualified));
        assertNull(FrameworkModelGraphWriter.edgeParams(7L, pack, null));
    }

    @Test
    void persistIsNoopWithoutDriver() {
        FrameworkModelGraphWriter writer = new FrameworkModelGraphWriter(
                new JavaFrameworkModelPackService(), null);
        assertEquals(0, writer.persist(1L));
    }

    private static FrameworkModelEntry entry(FrameworkModelPack pack, String id) {
        for (FrameworkModelEntry candidate : pack.getEntries()) {
            if (id.equals(candidate.getId())) {
                return candidate;
            }
        }
        throw new IllegalStateException("框架模型包缺少条目: " + id);
    }
}
