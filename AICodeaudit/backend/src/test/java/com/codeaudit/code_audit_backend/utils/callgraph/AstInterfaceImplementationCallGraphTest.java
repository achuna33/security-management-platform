package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AstInterfaceImplementationCallGraphTest {

    @Test
    void interfaceFieldCallAlsoLinksToSingleImplementationMethod() {
        String source = "package com.demo;\n"
                + "@interface Service {}\n"
                + "interface BillingService { void charge(String cmd); }\n"
                + "@Service class BillingServiceImpl implements BillingService {\n"
                + "  public void charge(String cmd) { Runtime.getRuntime().exec(cmd); }\n"
                + "}\n"
                + "class BillingController {\n"
                + "  private BillingService billingService;\n"
                + "  public void run(String cmd) { billingService.charge(cmd); }\n"
                + "}\n";

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        preScan.preScanDeclarations(source, "com.demo.BillingController");

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> graph = generator.analyzeFile(
                source.getBytes(StandardCharsets.UTF_8), "com.demo.BillingController");

        String caller = "com.demo.BillingController.run(Ljava/lang/String;)";
        assertTrue(graph.containsKey(caller), "graph keys=" + graph.keySet());
        Set<String> callees = graph.get(caller);
        assertTrue(callees.contains("com.demo.BillingService.charge(Ljava/lang/String;)"),
                "应保留接口方法边: " + callees);
        assertTrue(callees.contains("com.demo.BillingServiceImpl.charge(Ljava/lang/String;)"),
                "应补实现类方法边: " + callees);
    }

    @Test
    void implementationTargetResolutionStopsWhenCandidateCountExceedsLimit() {
        Map<String, String> index = new HashMap<String, String>();
        index.put("\u0001impl:com.demo.Service",
                "com.demo.Impl1\ncom.demo.Impl2\ncom.demo.Impl3");
        index.put("com.demo.Impl1.run#0", "com.demo.Impl1.run()V");
        index.put("com.demo.Impl2.run#0", "com.demo.Impl2.run()V");
        index.put("com.demo.Impl3.run#0", "com.demo.Impl3.run()V");

        List<String> targets = MethodCallGraphGenerator.findImplementationMethodTargets(
                index, "com.demo.Service", "run", 0, 2);

        assertFalse(targets.contains("com.demo.Impl1.run()V"));
        assertTrue(targets.isEmpty());
    }
}
