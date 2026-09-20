package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import org.junit.jupiter.api.Test;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SingleMethodTaintAnalyzerPackTest {

    private static final String RUNTIME_SINK = "(?:java\\.lang\\.Runtime\\.exec).*";

    @Test
    void packOnlyMarkerIsNotAssumedAndCanProve() {
        FrameworkModelEntry packOnly = new FrameworkModelEntry();
        packOnly.setKind("source");
        packOnly.setSourceKind("MQ");
        packOnly.setMarkers(Collections.singletonList("@ServiceActivator"));
        String code = "class DemoPack {\n"
                + "  @ServiceActivator(inputChannel = \"ch\")\n"
                + "  void onMessage(String command) throws Exception {\n"
                + "    Runtime.getRuntime().exec(command);\n"
                + "  }\n"
                + "}";
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(code);
        TaintSinkSpec spec = new TaintSinkSpec(11L, RUNTIME_SINK, null,
                "java.lang.Runtime.exec(Ljava/lang/String;)V");

        SingleMethodTaintAnalyzer.Result withoutPack =
                SingleMethodTaintAnalyzer.analyze(parsed, code, "DemoPack.onMessage", spec);
        assertTrue(withoutPack.isAssumedSource());

        SingleMethodTaintAnalyzer.Result withPack =
                SingleMethodTaintAnalyzer.analyze(parsed, code, "DemoPack.onMessage", spec,
                        Collections.singletonList(packOnly));
        assertEquals(FindingVerdict.PROVEN, withPack.getVerdict());
        assertFalse(withPack.isAssumedSource(), "仅包内标记的入口不得 ASSUMED");
    }

    @Test
    void webFluxExchangeIsNotAssumed() {
        String code = "class DemoFlux {\n"
                + "  void handle(org.springframework.web.server.ServerWebExchange exchange) throws Exception {\n"
                + "    Runtime.getRuntime().exec(exchange.getRequest().getURI().getQuery());\n"
                + "  }\n"
                + "}";
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(code);
        TaintSinkSpec spec = new TaintSinkSpec(11L, RUNTIME_SINK, null,
                "java.lang.Runtime.exec(Ljava/lang/String;)V");
        SingleMethodTaintAnalyzer.Result result =
                SingleMethodTaintAnalyzer.analyze(parsed, code, "DemoFlux.handle", spec);
        assertFalse(result.isAssumedSource(), "WebFlux 入口不得 ASSUMED");
        assertEquals("WEB_REQUEST", result.getSourceKind());
    }

    @Test
    void authenticationSiblingStringMustNotBeProven() {
        String code = "class DemoSec {\n"
                + "  void run(org.springframework.security.core.Authentication user, String command) throws Exception {\n"
                + "    Runtime.getRuntime().exec(command);\n"
                + "  }\n"
                + "}";
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(code);
        TaintSinkSpec spec = new TaintSinkSpec(11L, RUNTIME_SINK, null,
                "java.lang.Runtime.exec(Ljava/lang/String;)V");
        SingleMethodTaintAnalyzer.Result result =
                SingleMethodTaintAnalyzer.analyze(parsed, code, "DemoSec.run", spec);
        assertNotEquals(FindingVerdict.PROVEN, result.getVerdict(),
                "extra String next to Authentication must not be false PROVEN: " + result.getReason());
    }

    @Test
    void sanitizerAfterSinkDoesNotCountAsDominating() {
        String code = "import javax.servlet.http.HttpServletRequest;\n"
                + "class Demo {\n"
                + "  void run(HttpServletRequest request) throws Exception {\n"
                + "    String command = request.getParameter(\"cmd\");\n"
                + "    Runtime.getRuntime().exec(command);\n"
                + "    command = org.springframework.web.util.HtmlUtils.htmlEscape(command);\n"
                + "  }\n"
                + "}";
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(code);
        TaintSinkSpec spec = new TaintSinkSpec(11L, RUNTIME_SINK,
                "HtmlUtils\\.htmlEscape",
                "java.lang.Runtime.exec(Ljava/lang/String;)V");
        SingleMethodTaintAnalyzer.Result result =
                SingleMethodTaintAnalyzer.analyze(parsed, code, "Demo.run", spec);
        assertEquals(FindingVerdict.PROVEN, result.getVerdict(),
                "sanitizer after sink must not rewrite hit to SANITIZED: " + result.getReason());
    }
}
