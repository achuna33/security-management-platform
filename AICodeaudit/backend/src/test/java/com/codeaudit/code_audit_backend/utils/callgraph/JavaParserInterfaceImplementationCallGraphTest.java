package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JavaParserInterfaceImplementationCallGraphTest {

    @Test
    void wildcardImportedInterfaceIsResolvedAfterTypeRelationReconciliation() {
        String contract = "package com.demo.service;\n"
                + "public interface IUserService { void save(String value); }\n";
        String implementation = "package com.demo.service.impl;\n"
                + "import com.demo.service.*;\n"
                + "public class UserServiceImpl implements IUserService {\n"
                + "  public void save(String value) { Runtime.getRuntime().exec(value); }\n"
                + "}\n";
        String controller = "package com.demo.service.impl;\n"
                + "import com.demo.service.*;\n"
                + "public class UserFacade {\n"
                + "  private IUserService userService;\n"
                + "  public void run(String value) { userService.save(value); }\n"
                + "}\n";

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        // 模拟 ZIP/Map 遍历时实现类先于接口出现的顺序。
        preScan.preScanDeclarations(implementation, "com.demo.service.impl.UserServiceImpl");
        preScan.preScanDeclarations(contract, "com.demo.service.IUserService");
        preScan.preScanDeclarations(controller, "com.demo.service.impl.UserFacade");
        preScan.preScanSourceTypeRelations(
                implementation.getBytes(StandardCharsets.UTF_8), "com.demo.service.impl.UserServiceImpl");
        preScan.preScanSourceTypeRelations(
                controller.getBytes(StandardCharsets.UTF_8), "com.demo.service.impl.UserFacade");

        MethodCallGraphGenerator generator =
                new MethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> graph = generator.analyzeJavaSource(
                controller.getBytes(StandardCharsets.UTF_8), "com.demo.service.impl.UserFacade");

        String caller = "com.demo.service.impl.UserFacade.run(Ljava/lang/String;)";
        String interfaceMethod = "com.demo.service.IUserService.save(Ljava/lang/String;)";
        String implementationMethod = "com.demo.service.impl.UserServiceImpl.save(Ljava/lang/String;)";
        assertTrue(graph.get(caller).contains(interfaceMethod), "调用边=" + graph.get(caller));
        assertTrue(graph.get(caller).contains(implementationMethod), "调用边=" + graph.get(caller));
        assertTrue(graph.get(interfaceMethod).contains(implementationMethod),
                "接口桥接边=" + graph.get(interfaceMethod));
        assertFalse(graph.get(caller).contains("com.demo.service.impl.IUserService.save(Ljava/lang/String;)"),
                "不能生成 impl 包下的接口幻影节点: " + graph.get(caller));
    }

    @Test
    void parserAlgorithmUsesTheSameInheritedDefaultMethodFallback() {
        String parent = "package com.parser;\n"
                + "public interface ParentService {\n"
                + "  default void run(String value) { Runtime.getRuntime().exec(value); }\n"
                + "}\n";
        String child = "package com.parser;\n"
                + "public interface ChildService extends ParentService {}\n";
        String controller = "package com.parser;\n"
                + "public class Controller {\n"
                + "  private ChildService service;\n"
                + "  public void invoke(String value) { service.run(value); }\n"
                + "}\n";

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        preScan.preScanDeclarations(parent, "com.parser.ParentService");
        preScan.preScanDeclarations(child, "com.parser.ChildService");
        preScan.preScanDeclarations(controller, "com.parser.Controller");

        MethodCallGraphGenerator generator =
                new MethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> graph = generator.analyzeJavaSource(
                controller.getBytes(StandardCharsets.UTF_8), "com.parser.Controller");

        String caller = "com.parser.Controller.invoke(Ljava/lang/String;)";
        assertTrue(graph.containsKey(caller), "graph keys=" + graph.keySet());
        assertTrue(graph.get(caller).contains("com.parser.ParentService.run(Ljava/lang/String;)"),
                "JavaParser 引擎也应补父接口 default 方法: " + graph.get(caller));
        assertTrue(graph.entrySet().stream().anyMatch(entry ->
                        entry.getKey().startsWith("com.parser.ChildService.run(")
                                && entry.getValue().contains("com.parser.ParentService.run(Ljava/lang/String;)")),
                "JavaParser 引擎应保留子接口到父接口 default 方法的桥接边: " + graph);
    }

    @Test
    void astAlgorithmBridgesSingleCandidateDespiteImpreciseArgumentTypeInference() {
        // 复现 Tmall_demo OrderController 断链问题：AST 算法对 null 字面量等实参的类型
        // 推断不精确（推断为 Object），导致调用点生成的描述符与接口声明的真实描述符
        // 不一致。当该方法名+参数个数在接口中只有唯一声明（无重载歧义）时，仍应完成
        // 接口->实现的桥接，而不能因为描述符不匹配就整体放弃。
        String contract = "package com.demo.order;\n"
                + "public interface OrderService {\n"
                + "  java.util.List<String> getList(String code, Byte[] statusArray);\n"
                + "}\n";
        String implementation = "package com.demo.order.impl;\n"
                + "import com.demo.order.*;\n"
                + "public class OrderServiceImpl implements OrderService {\n"
                + "  public java.util.List<String> getList(String code, Byte[] statusArray) { return null; }\n"
                + "}\n";
        String controller = "package com.demo.order.impl;\n"
                + "import com.demo.order.*;\n"
                + "public class OrderController {\n"
                + "  private OrderService orderService;\n"
                + "  public void run() { orderService.getList(null, null); }\n"
                + "}\n";

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        preScan.preScanDeclarations(implementation, "com.demo.order.impl.OrderServiceImpl");
        preScan.preScanDeclarations(contract, "com.demo.order.OrderService");
        preScan.preScanDeclarations(controller, "com.demo.order.impl.OrderController");
        preScan.preScanSourceTypeRelations(
                implementation.getBytes(StandardCharsets.UTF_8), "com.demo.order.impl.OrderServiceImpl");
        preScan.preScanSourceTypeRelations(
                controller.getBytes(StandardCharsets.UTF_8), "com.demo.order.impl.OrderController");

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> graph = generator.analyzeFile(
                controller.getBytes(StandardCharsets.UTF_8), "com.demo.order.impl.OrderController");

        String caller = "com.demo.order.impl.OrderController.run()";
        Set<String> callees = graph.get(caller);
        assertTrue(callees != null && callees.stream()
                        .anyMatch(callee -> callee.startsWith("com.demo.order.impl.OrderServiceImpl.getList(")),
                "AST 算法应把唯一候选方法桥接到实现类，即使实参类型推断不精确: " + callees);
    }
}
