package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SourceClassifierTest {

    @Test
    void webSourcesTakePriority() {
        Map<String, String> webSources = new HashMap<String, String>();
        webSources.put("request", "javax.servlet.http.HttpServletRequest");

        assertEquals(SourceClassifier.SourceKind.WEB_REQUEST, SourceClassifier.classify(
                webSources, Collections.<CodeParser.ParameterInfo>emptyList(), null, false));
    }

    @Test
    void multipartParamIsFileUpload() {
        assertEquals(SourceClassifier.SourceKind.FILE_UPLOAD, SourceClassifier.classify(
                null,
                Collections.singletonList(param("file", "org.springframework.web.multipart.MultipartFile")),
                null, false));
    }

    @Test
    void annotationsDriveRpcMqScheduled() {
        assertEquals(SourceClassifier.SourceKind.MQ, SourceClassifier.classify(
                null, Collections.singletonList(param("msg", "String")),
                "@KafkaListener(topics=\"t\")\npublic void onMessage(String msg) {}", true));
        assertEquals(SourceClassifier.SourceKind.RPC, SourceClassifier.classify(
                null, Collections.singletonList(param("req", "String")),
                "@FeignClient(name=\"s\")\npublic interface S {}", true));
        assertEquals(SourceClassifier.SourceKind.SCHEDULED, SourceClassifier.classify(
                null, Collections.<CodeParser.ParameterInfo>emptyList(),
                "@Scheduled(cron=\"0 0 * * * ?\")\npublic void nightly() {}", true));
        assertEquals(SourceClassifier.SourceKind.DESERIALIZATION, SourceClassifier.classify(
                null, Collections.singletonList(param("input", "java.io.InputStream")),
                "void load(java.io.InputStream input) { new java.io.ObjectInputStream(input); }", false));
        assertEquals(SourceClassifier.SourceKind.MQ, SourceClassifier.classify(
                null, Collections.singletonList(param("msg", "String")),
                "@org.springframework.kafka.annotation.KafkaListener(topics=\"t\") void onMessage(String msg) {}",
                false));
        assertTrue(SourceClassifier.isIdentifiedUntrustedEntry(SourceClassifier.SourceKind.MQ));
        assertTrue(SourceClassifier.isIdentifiedUntrustedEntry(SourceClassifier.SourceKind.DESERIALIZATION));
        assertFalse(SourceClassifier.isIdentifiedUntrustedEntry(SourceClassifier.SourceKind.ASSUMED_ALL_PARAMS));
    }

    @Test
    void authenticationPrincipalParamIsWebRequest() {
        assertEquals(SourceClassifier.SourceKind.WEB_REQUEST, SourceClassifier.classify(
                null,
                Collections.singletonList(param("user",
                        "org.springframework.security.core.Authentication")),
                null, false));
    }

    @Test
    void jpaPostLoadPackMarkerIsNotAssumedKind() {
        com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry jpa =
                new com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry();
        jpa.setKind("source");
        jpa.setSourceKind("WEB_REQUEST");
        jpa.setMarkers(java.util.Collections.singletonList("@PostLoad"));
        assertEquals(SourceClassifier.SourceKind.WEB_REQUEST, SourceClassifier.classify(
                null, Collections.singletonList(param("entity", "User")),
                "@PostLoad\nvoid hydrate(User entity) {}", false,
                java.util.Collections.singletonList(jpa)));
        assertEquals(SourceClassifier.SourceKind.ASSUMED_ALL_PARAMS, SourceClassifier.classify(
                null, Collections.singletonList(param("entity", "User")),
                "void hydrate(User entity) {}", true));
    }

    @Test
    void webFluxExchangeParamIsWebRequest() {
        assertEquals(SourceClassifier.SourceKind.WEB_REQUEST, SourceClassifier.classify(
                null,
                Collections.singletonList(param("exchange",
                        "org.springframework.web.server.ServerWebExchange")),
                null, false));
        assertEquals(SourceClassifier.SourceKind.WEB_REQUEST, SourceClassifier.classify(
                null,
                Collections.singletonList(param("request",
                        "org.springframework.http.server.reactive.ServerHttpRequest")),
                null, false));
    }

    @Test
    void fallbackTiers() {
        // 全参回退
        assertEquals(SourceClassifier.SourceKind.ASSUMED_ALL_PARAMS, SourceClassifier.classify(
                null, Collections.singletonList(param("input", "String")), null, true));
        // 无参方法完全未知
        assertEquals(SourceClassifier.SourceKind.UNKNOWN, SourceClassifier.classify(
                null, Collections.<CodeParser.ParameterInfo>emptyList(), null, false));
    }

    @Test
    void strutsAndJaxrsBuiltinMarkersAreWebRequest() {
        // Struts2 动作类（TODO-176 内置回落，包禁用场景同判定）
        assertEquals(SourceClassifier.SourceKind.WEB_REQUEST, SourceClassifier.classify(
                null, Collections.singletonList(param("ip", "String")),
                "public class PingAction extends ActionSupport {\n"
                        + "  public void setIp(String ip) { this.ip = ip; }\n"
                        + "  public String execute() { return run(); } }", false));
        // JAX-RS 资源（TODO-175）
        assertEquals(SourceClassifier.SourceKind.WEB_REQUEST, SourceClassifier.classify(
                null, Collections.singletonList(param("q", "String")),
                "@Path(\"/s\")\npublic class S { @GET public String find(@QueryParam(\"q\") String q)"
                        + " { return q; } }", false));
        // Swing/AWT 监听器不因 implements ActionListener 误判为 Web 入口
        assertEquals(SourceClassifier.SourceKind.ASSUMED_ALL_PARAMS, SourceClassifier.classify(
                null, Collections.singletonList(param("e", "java.awt.event.ActionEvent")),
                "public class UiListener implements ActionListener {\n"
                        + "  public void actionPerformed(java.awt.event.ActionEvent e) { } }", true));
    }

    @Test
    void nettyVertxSolonJfinalBuiltinMarkersAreWebRequest() {
        // Netty 入站处理器（J04-1）
        assertEquals(SourceClassifier.SourceKind.WEB_REQUEST, SourceClassifier.classify(
                null, Collections.singletonList(param("msg", "Object")),
                "public class TelnetHandler extends SimpleChannelInboundHandler<String> {\n"
                        + "  protected void channelRead(ChannelHandlerContext ctx, Object msg) { } }",
                false));
        // Vert.x：RoutingContext 形参即 Web 入口载体
        assertEquals(SourceClassifier.SourceKind.WEB_REQUEST, SourceClassifier.classify(
                null, Collections.singletonList(param("ctx", "io.vertx.ext.web.RoutingContext")),
                null, false));
        // Solon / JFinal
        assertEquals(SourceClassifier.SourceKind.WEB_REQUEST, SourceClassifier.classify(
                null, Collections.singletonList(param("q", "String")),
                "import org.noear.solon.annotation.Mapping;\n@Mapping(\"/s\")\npublic class S { }", false));
        assertEquals(SourceClassifier.SourceKind.WEB_REQUEST, SourceClassifier.classify(
                null, Collections.<CodeParser.ParameterInfo>emptyList(),
                "import com.jfinal.core.Controller;\npublic class HostController extends Controller {"
                        + " public void ping() { String ip = getPara(\"ip\"); } }", false));
    }

    @Test
    void methodScopedMarkersDoNotLeakFromSiblingMethods() {
        // 各语言 Web 输入源判定调研 §10-1：类内兄弟方法出现 ObjectInputStream，本方法（链首）
        // 方法块干净 → 不再误判 DESERIALIZATION（此前整类 contains，该档 allowsAllParameterTaint
        // =true，会把全参当权威污点产出 PROVEN——确定性误报）
        String loaderClass = "public class Loader {\n"
                + "  private Object readLegacy(InputStream in) throws Exception {\n"
                + "    return new java.io.ObjectInputStream(in).readObject(); }\n"
                + "  public String render(String tpl) { return tpl; } }";
        assertEquals(SourceClassifier.SourceKind.ASSUMED_ALL_PARAMS, SourceClassifier.classify(
                null, Collections.singletonList(param("tpl", "String")),
                loaderClass, true, null,
                "public String render(String tpl) { return tpl; }"));
        // 本方法自身方法块含反序列化用法 → 仍判 DESERIALIZATION
        assertEquals(SourceClassifier.SourceKind.DESERIALIZATION, SourceClassifier.classify(
                null, Collections.singletonList(param("in", "java.io.InputStream")),
                loaderClass, false, null,
                "private Object readLegacy(InputStream in) throws Exception {\n"
                        + "  return new java.io.ObjectInputStream(in).readObject(); }"));
        // 兄弟方法的方法级注解（@KafkaListener）不再给本方法 MQ 档（同为全参权威污点误报面）
        String mqClass = "public class Mq {\n"
                + "  @KafkaListener(topics=\"t\") public void onMessage(String msg) { }\n"
                + "  public String format(String v) { return v; } }";
        assertEquals(SourceClassifier.SourceKind.ASSUMED_ALL_PARAMS, SourceClassifier.classify(
                null, Collections.singletonList(param("v", "String")),
                mqClass, true, null,
                "public String format(String v) { return v; }"));
        // 类域标记不受收窄影响：类级 @RocketMQMessageListener 仍给类内方法 MQ 档
        assertEquals(SourceClassifier.SourceKind.MQ, SourceClassifier.classify(
                null, Collections.singletonList(param("v", "String")),
                "@RocketMQMessageListener(topic=\"t\")\npublic class Mq2 {\n"
                        + "  public String format(String v) { return v; } }",
                true, null,
                "public String format(String v) { return v; }"));
        // JAX-RS 动词/参数注解同为方法域：兄弟资源方法的 @GET 不再给本方法 WEB 档；
        // 本方法自身带 @GET/@QueryParam 时照常 WEB_REQUEST
        String verbsClass = "public class S {\n"
                + "  @GET public String find(@QueryParam(\"q\") String q) { return q; }\n"
                + "  public String util(String v) { return v; } }";
        assertEquals(SourceClassifier.SourceKind.ASSUMED_ALL_PARAMS, SourceClassifier.classify(
                null, Collections.singletonList(param("v", "String")),
                verbsClass, true, null,
                "public String util(String v) { return v; }"));
        assertEquals(SourceClassifier.SourceKind.WEB_REQUEST, SourceClassifier.classify(
                null, Collections.singletonList(param("q", "String")),
                verbsClass, true, null,
                "@GET public String find(@QueryParam(\"q\") String q) { return q; }"));
        // 方法文本缺失（null）回落整类文本（旧行为回归闸）
        assertEquals(SourceClassifier.SourceKind.DESERIALIZATION, SourceClassifier.classify(
                null, Collections.singletonList(param("tpl", "String")),
                loaderClass, true, null, null));
    }

    private static CodeParser.ParameterInfo param(String name, String type) {
        CodeParser.ParameterInfo p = new CodeParser.ParameterInfo();
        p.setName(name);
        p.setType(type);
        return p;
    }

    @Test
    void frameworkPackEntriesDriveClassificationWithBuiltinFallback() {
        com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry mq =
                new com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry();
        mq.setKind("source");
        mq.setSourceKind("MQ");
        mq.setMarkers(java.util.Arrays.asList("@ServiceActivator"));
        // 包内新框架标记（内置数组没有 @ServiceActivator）→ 包命中生效
        assertEquals(SourceClassifier.SourceKind.MQ, SourceClassifier.classify(
                null, Collections.singletonList(param("msg", "String")),
                "@ServiceActivator(inputChannel = \"ch\")\nclass A {}",
                true,
                java.util.Collections.singletonList(mq)));
        // 包为空时同一份代码回落内置标记 → 内置无此标记，不识别（保持既有行为），走全参回退
        assertEquals(SourceClassifier.SourceKind.ASSUMED_ALL_PARAMS, SourceClassifier.classify(
                null, Collections.singletonList(param("msg", "String")),
                "@ServiceActivator(inputChannel = \"ch\")\nclass A {}",
                true,
                java.util.Collections.<com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry>emptyList()));
        // 包与内置同标记（@KafkaListener）→ 同一判定，证明超集一致性
        assertEquals(SourceClassifier.SourceKind.MQ, SourceClassifier.classify(
                null, Collections.singletonList(param("msg", "String")),
                "@KafkaListener(topics=\"t\")\npublic void onMessage(String msg) {}",
                true,
                java.util.Collections.singletonList(mq)));
    }
}
