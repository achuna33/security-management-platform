package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.neo4j.service.CallGraphFilePayload;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphProjectAccumulator;
import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;

class InterfaceImplementationBridgeAugmenterTest {

    @Test
    void augmentAddsMissingControllerToImplementationBridgeAcrossFiles() {
        String contract = "package com.bridge;\n"
                + "public interface UserService { void save(String value); }\n";
        String implementation = "package com.bridge;\n"
                + "public class UserServiceImpl implements UserService {\n"
                + "  public void save(String value) { Runtime.getRuntime().exec(value); }\n"
                + "}\n";
        String controller = "package com.bridge;\n"
                + "public class UserController {\n"
                + "  private UserService userService;\n"
                + "  public void run(String value) { userService.save(value); }\n"
                + "}\n";

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        preScan.preScanDeclarations(contract, "com.bridge.UserService");
        preScan.preScanDeclarations(implementation, "com.bridge.UserServiceImpl");
        preScan.preScanDeclarations(controller, "com.bridge.UserController");
        Map<String, String> globalIndex = preScan.getGlobalDeclarationIndex();

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(globalIndex);
        Map<String, java.util.Set<String>> graph = generator.analyzeFile(
                controller.getBytes(StandardCharsets.UTF_8), "com.bridge.UserController");

        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        List<Map<String, Object>> relationships = new ArrayList<Map<String, Object>>();
        String caller = "com.bridge.UserController.run(Ljava/lang/String;)";
        String interfaceMethod = "com.bridge.UserService.save(Ljava/lang/String;)";
        for (String callee : graph.get(caller)) {
            Map<String, Object> rel = new HashMap<String, Object>();
            rel.put("callerId", "1\u001f" + caller);
            rel.put("calleeId", "1\u001f" + callee);
            rel.put("sources", Collections.singletonList("SOURCE"));
            relationships.add(rel);
        }
        List<Map<String, Object>> nodes = new ArrayList<Map<String, Object>>();
        nodes.add(methodNode(1L, caller));
        nodes.add(methodNode(1L, interfaceMethod));
        accumulator.merge(new CallGraphFilePayload(
                "src/UserController.java", "com.bridge.UserController", nodes, relationships));

        int added = InterfaceImplementationBridgeAugmenter.augment(accumulator, globalIndex, 1L);
        assertTrue(added > 0, "应补 Controller/接口 -> 实现类 的桥接边");

        boolean hasImplEdge = false;
        for (Map<String, Object> rel : accumulator.getRelationshipsList()) {
            String callee = String.valueOf(rel.get("calleeId"));
            if (callee.contains("UserServiceImpl.save")) {
                hasImplEdge = true;
                break;
            }
        }
        assertTrue(hasImplEdge, "补边后应存在 UserServiceImpl.save 目标");
    }

    @Test
    void augmentHonorsExplicitBindingHintAndDoesNotExpandToOtherImplementation() {
        String contract = "package com.bridge;\n"
                + "public interface UserService { void save(String value); }\n";
        String first = "package com.bridge;\n"
                + "import org.springframework.stereotype.Service;\n"
                + "@Service(\"userService\") public class UserServiceImpl implements UserService {\n"
                + "  public void save(String value) {}\n"
                + "}\n";
        String second = "package com.bridge;\n"
                + "import org.springframework.stereotype.Service;\n"
                + "@Service(\"otherService\") public class OtherServiceImpl implements UserService {\n"
                + "  public void save(String value) {}\n"
                + "}\n";

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        preScan.preScanDeclarations(contract, "com.bridge.UserService");
        preScan.preScanDeclarations(first, "com.bridge.UserServiceImpl");
        preScan.preScanDeclarations(second, "com.bridge.OtherServiceImpl");
        Map<String, String> index = preScan.getGlobalDeclarationIndex();

        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        String caller = "com.bridge.UserController.run(Ljava/lang/String;)";
        String dispatch = "com.bridge.UserService.save(Ljava/lang/String;)";
        Map<String, Object> rel = new HashMap<String, Object>();
        rel.put("callerId", "1\u001f" + caller);
        rel.put("calleeId", "1\u001f" + dispatch);
        rel.put("sources", Collections.singletonList("SOURCE"));
        rel.put("bindingBeanName", "userService");
        rel.put("bindingSource", "RESOURCE_NAME");
        rel.put("bindingStrong", true);
        rel.put("bindingResolution", "RESOLVED");
        accumulator.merge(new CallGraphFilePayload(
                "UserController.java", "com.bridge.UserController",
                Collections.singletonList(methodNode(1L, caller)),
                Collections.singletonList(rel)));

        InterfaceImplementationBridgeAugmenter.augment(accumulator, index, 1L);

        boolean firstFound = false;
        boolean secondFound = false;
        for (Map<String, Object> relationship : accumulator.getRelationshipsList()) {
            String callee = String.valueOf(relationship.get("calleeId"));
            firstFound |= callee.contains("UserServiceImpl.save");
            secondFound |= callee.contains("OtherServiceImpl.save");
        }
        assertTrue(firstFound, "应补到显式 Bean 指定的实现类");
        assertFalse(secondFound, "不得补到其他 Bean 实现类");
    }

    private static Map<String, Object> methodNode(Long projectId, String logicalId) {
        Map<String, Object> node = new HashMap<String, Object>();
        node.put("id", projectId + "\u001f" + logicalId);
        node.put("logicalId", logicalId);
        node.put("className", logicalId.substring(0, logicalId.indexOf('.')));
        node.put("name", "method");
        node.put("signature", logicalId.substring(logicalId.indexOf('(')));
        node.put("projectId", projectId);
        return node;
    }
}
