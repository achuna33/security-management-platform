package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
        String interfaceMethod = "com.demo.BillingService.charge(Ljava/lang/String;)";
        assertTrue(graph.containsKey(interfaceMethod), "接口方法节点应保留: " + graph.keySet());
        assertTrue(graph.get(interfaceMethod).contains("com.demo.BillingServiceImpl.charge(Ljava/lang/String;)"),
                "接口方法应继续连接实现类，避免 Neo4j 图遍历在接口节点断链: "
                        + graph.get(interfaceMethod));
    }

    @Test
    void resourceNameSelectsOnlyMatchingServiceBean() {
        String source = "package com.resource;\n"
                + "import javax.annotation.Resource;\n"
                + "import org.springframework.stereotype.Service;\n"
                + "interface UserService { void run(String value); }\n"
                + "@Service(\"userService\") class UserServiceImpl implements UserService {\n"
                + "  public void run(String value) { Runtime.getRuntime().exec(value); }\n"
                + "}\n"
                + "@Service(\"otherService\") class OtherServiceImpl implements UserService {\n"
                + "  public void run(String value) { }\n"
                + "}\n"
                + "class Controller {\n"
                + "  @Resource(name = \"userService\") private UserService service;\n"
                + "  public void call(String value) { service.run(value); }\n"
                + "}\n";

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        preScan.preScanDeclarations(source, "com.resource.Controller");
        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> graph = generator.analyzeFile(
                source.getBytes(StandardCharsets.UTF_8), "com.resource.Controller");

        Set<String> callees = graph.get("com.resource.Controller.call(Ljava/lang/String;)");
        assertTrue(callees.contains("com.resource.UserServiceImpl.run(Ljava/lang/String;)"),
                "显式 Resource 名称应连接指定 Bean: " + callees);
        assertFalse(callees.contains("com.resource.OtherServiceImpl.run(Ljava/lang/String;)"),
                "显式 Resource 名称不得扩散到其他实现: " + callees);
    }

    @Test
    void missingExplicitResourceNameKeepsInterfaceEdgeWithoutTypeExpansion() {
        String source = "package com.resource;\n"
                + "import javax.annotation.Resource;\n"
                + "import org.springframework.stereotype.Service;\n"
                + "interface UserService { void run(String value); }\n"
                + "@Service(\"userService\") class UserServiceImpl implements UserService {\n"
                + "  public void run(String value) { }\n"
                + "}\n"
                + "class Controller {\n"
                + "  @Resource(name = \"missingService\") private UserService service;\n"
                + "  public void call(String value) { service.run(value); }\n"
                + "}\n";

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        preScan.preScanDeclarations(source, "com.resource.Controller");
        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> graph = generator.analyzeFile(
                source.getBytes(StandardCharsets.UTF_8), "com.resource.Controller");

        Set<String> callees = graph.get("com.resource.Controller.call(Ljava/lang/String;)");
        assertTrue(callees.contains("com.resource.UserService.run(Ljava/lang/String;)"),
                "名称未解析时仍应保留接口边: " + callees);
        assertFalse(callees.contains("com.resource.UserServiceImpl.run(Ljava/lang/String;)"),
                "名称未解析时不得退化为所有实现类: " + callees);
    }

    @Test
    void resourceFieldNameMatchesDefaultServiceBeanAndTypeFallsBackWhenNameMisses() {
        String source = "package com.resource;\n"
                + "import javax.annotation.Resource;\n"
                + "import org.springframework.stereotype.Service;\n"
                + "interface UserService { void run(String value); }\n"
                + "@Service class UserServiceImpl implements UserService {\n"
                + "  public void run(String value) { }\n"
                + "}\n"
                + "class Controller {\n"
                + "  @Resource private UserService userService;\n"
                + "  @Resource private UserService otherName;\n"
                + "  public void call(String value) {\n"
                + "    userService.run(value);\n"
                + "    otherName.run(value);\n"
                + "  }\n"
                + "}\n";

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        preScan.preScanDeclarations(source, "com.resource.Controller");
        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> graph = generator.analyzeFile(
                source.getBytes(StandardCharsets.UTF_8), "com.resource.Controller");

        Set<String> callees = graph.get("com.resource.Controller.call(Ljava/lang/String;)");
        String impl = "com.resource.UserServiceImpl.run(Ljava/lang/String;)";
        assertTrue(callees.contains(impl), "字段名匹配和按类型回退都应找到实现: " + callees);
        assertTrue(preScan.getGlobalDeclarationIndex().containsKey(
                MethodCallGraphGenerator.beanNameIndexKey("userServiceImpl")));
    }

    @Test
    void serviceValueAttributeAndAutowiredQualifierAreIndexedAsBeanNames() {
        String source = "package com.beans;\n"
                + "import org.springframework.beans.factory.annotation.Qualifier;\n"
                + "import org.springframework.stereotype.Service;\n"
                + "@Service(value = \"customUser\") class UserServiceImpl {}\n"
                + "@Service(\"otherUser\") class OtherServiceImpl {}\n"
                + "class Controller {\n"
                + "  @Qualifier(\"customUser\") Object value;\n"
                + "}\n";

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        preScan.preScanDeclarations(source, "com.beans.Controller");
        Map<String, String> index = preScan.getGlobalDeclarationIndex();

        assertTrue(index.containsKey(MethodCallGraphGenerator.beanNameIndexKey("customUser")));
        assertTrue(index.containsKey(MethodCallGraphGenerator.beanNameIndexKey("otherUser")));
        assertEquals("com.beans.UserServiceImpl",
                index.get(MethodCallGraphGenerator.beanNameIndexKey("customUser")));
        assertEquals("com.beans.OtherServiceImpl",
                index.get(MethodCallGraphGenerator.beanNameIndexKey("otherUser")));
    }

    @Test
    void wildcardImportedInterfaceFieldLinksToImplementationWithoutImplPackagePhantomNode() {
        String contract = "package com.demo.service;\n"
                + "public interface IUserService { void save(String value); }\n";
        String implementation = "package com.demo.service.impl;\n"
                + "import com.demo.service.*;\n"
                + "public class UserServiceImpl implements IUserService {\n"
                + "  public void save(String value) { Runtime.getRuntime().exec(value); }\n"
                + "}\n";
        String callerSource = "package com.demo.service.impl;\n"
                + "import com.demo.service.*;\n"
                + "public class UserFacade {\n"
                + "  private IUserService userService;\n"
                + "  public void run(String value) { userService.save(value); }\n"
                + "}\n";

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        preScan.preScanDeclarations(contract, "com.demo.service.IUserService");
        preScan.preScanDeclarations(implementation, "com.demo.service.impl.UserServiceImpl");
        preScan.preScanDeclarations(callerSource, "com.demo.service.impl.UserFacade");

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> graph = generator.analyzeFile(
                callerSource.getBytes(StandardCharsets.UTF_8), "com.demo.service.impl.UserFacade");

        String caller = "com.demo.service.impl.UserFacade.run(Ljava/lang/String;)";
        String interfaceMethod = "com.demo.service.IUserService.save(Ljava/lang/String;)";
        String implementationMethod = "com.demo.service.impl.UserServiceImpl.save(Ljava/lang/String;)";
        Set<String> callees = graph.get(caller);
        assertTrue(callees.contains(interfaceMethod),
                "通配符 import 的接口调用应解析到真实接口: " + callees);
        assertTrue(callees.contains(implementationMethod),
                "真实接口应补到实现类方法: " + callees);
        assertTrue(graph.get(interfaceMethod).contains(implementationMethod),
                "接口节点应继续连接实现类: " + graph.get(interfaceMethod));
        assertFalse(callees.contains("com.demo.service.impl.IUserService.save(Ljava/lang/String;)"),
                "不能生成 impl 包下的接口幻影节点: " + callees);
    }

    @Test
    void injectedChildInterfaceCallLinksToInheritedServiceImplementationAcrossFiles() {
        String baseInterface = "package com.framework;\n"
                + "public interface IService<T> { void save(T value); }\n";
        String childInterface = "package com.crm;\n"
                + "import com.framework.IService;\n"
                + "public interface ICrmBusinessService extends IService<String> {}\n";
        String baseImplementation = "package com.framework;\n"
                + "public class ServiceImpl<T> implements IService<T> {\n"
                + "  public void save(T value) { Runtime.getRuntime().exec(String.valueOf(value)); }\n"
                + "}\n";
        String implementation = "package com.crm;\n"
                + "import com.framework.ServiceImpl;\n"
                + "public class CrmBusinessServiceImpl extends ServiceImpl<String>\n"
                + "    implements ICrmBusinessService {}\n";
        String controller = "package com.crm;\n"
                + "public class CrmBusinessController {\n"
                + "  private ICrmBusinessService crmBusinessService;\n"
                + "  public void create(String value) { crmBusinessService.save(value); }\n"
                + "}\n";

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        preScan.preScanDeclarations(baseInterface, "com.framework.IService");
        preScan.preScanDeclarations(childInterface, "com.crm.ICrmBusinessService");
        preScan.preScanDeclarations(baseImplementation, "com.framework.ServiceImpl");
        preScan.preScanDeclarations(implementation, "com.crm.CrmBusinessServiceImpl");
        preScan.preScanDeclarations(controller, "com.crm.CrmBusinessController");

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> graph = generator.analyzeFile(
                controller.getBytes(StandardCharsets.UTF_8), "com.crm.CrmBusinessController");
        AstInstructionMethodCallGraphGenerator serviceGenerator =
                new AstInstructionMethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> serviceGraph = serviceGenerator.analyzeFile(
                baseImplementation.getBytes(StandardCharsets.UTF_8), "com.framework.ServiceImpl");

        String caller = "com.crm.CrmBusinessController.create(Ljava/lang/String;)";
        String inheritedTarget = "com.framework.ServiceImpl.save(LT;)";
        assertTrue(graph.containsKey(caller), "graph keys=" + graph.keySet());
        Set<String> callees = graph.get(caller);
        assertTrue(callees.contains("com.crm.ICrmBusinessService.save(Ljava/lang/String;)"),
                "应保留注入接口的调用边: " + callees);
        assertTrue(callees.contains(inheritedTarget),
                "应穿过子接口和实现类找到继承的方法体: " + callees);
        assertTrue(serviceGraph.containsKey(inheritedTarget),
                "补边目标必须与父类方法的真实节点 ID 一致: " + serviceGraph.keySet());
        assertTrue(serviceGraph.get(inheritedTarget).stream().anyMatch(id -> id.contains(".exec(")),
                "真实父类方法节点应继续连到 sink: " + serviceGraph.get(inheritedTarget));
    }

    @Test
    void implementationTargetResolutionTruncatesWhenCandidateCountExceedsLimit() {
        Map<String, String> index = new HashMap<String, String>();
        index.put("\u0001impl:com.demo.Service",
                "com.demo.Impl1\ncom.demo.Impl2\ncom.demo.Impl3");
        index.put("com.demo.Impl1.run#0", "com.demo.Impl1.run()V");
        index.put("com.demo.Impl2.run#0", "com.demo.Impl2.run()V");
        index.put("com.demo.Impl3.run#0", "com.demo.Impl3.run()V");

        List<String> targets = MethodCallGraphGenerator.findImplementationMethodTargets(
                index, "com.demo.Service", "run", 0, 2);

        assertEquals(2, targets.size());
        assertTrue(targets.contains("com.demo.Impl1.run()V"));
        assertTrue(targets.contains("com.demo.Impl2.run()V"));
        assertFalse(targets.contains("com.demo.Impl3.run()V"));
    }

    @Test
    void inheritedDefaultInterfaceMethodLinksToParentBodyWithoutConcreteClass() {
        String parent = "package com.defaults;\n"
                + "public interface ParentService {\n"
                + "  default void ping(String value) { Runtime.getRuntime().exec(value); }\n"
                + "}\n";
        String child = "package com.defaults;\n"
                + "public interface ChildService extends ParentService {}\n";
        String controller = "package com.defaults;\n"
                + "public class Controller {\n"
                + "  private ChildService service;\n"
                + "  public void run(String value) { service.ping(value); }\n"
                + "}\n";

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        preScan.preScanDeclarations(parent, "com.defaults.ParentService");
        preScan.preScanDeclarations(child, "com.defaults.ChildService");
        preScan.preScanDeclarations(controller, "com.defaults.Controller");

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> graph = generator.analyzeFile(
                controller.getBytes(StandardCharsets.UTF_8), "com.defaults.Controller");

        String caller = "com.defaults.Controller.run(Ljava/lang/String;)";
        String inheritedDefault = "com.defaults.ParentService.ping(Ljava/lang/String;)";
        assertTrue(graph.containsKey(caller), "graph keys=" + graph.keySet());
        assertTrue(graph.get(caller).contains("com.defaults.ChildService.ping(Ljava/lang/String;)"),
                "应保留子接口调用入口: " + graph.get(caller));
        assertTrue(graph.get(caller).contains(inheritedDefault),
                "没有具体实现类时仍应连接父接口 default 方法: " + graph.get(caller));

        AstInstructionMethodCallGraphGenerator parentGenerator =
                new AstInstructionMethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> parentGraph = parentGenerator.analyzeFile(
                parent.getBytes(StandardCharsets.UTF_8), "com.defaults.ParentService");
        assertTrue(parentGraph.get(inheritedDefault).stream().anyMatch(id -> id.contains(".exec(")),
                "default 方法体应继续连接危险调用: " + parentGraph.get(inheritedDefault));
    }

    @Test
    void overloadedInterfaceMethodSelectsMatchingImplementationAcrossFiles() {
        String contract = "package com.overload;\n"
                + "public interface CommandService {\n"
                + "  void execute(String value);\n"
                + "  void execute(Integer value);\n"
                + "}\n";
        String implementation = "package com.overload;\n"
                + "public class CommandServiceImpl implements CommandService {\n"
                + "  public void execute(String value) { Runtime.getRuntime().exec(value); }\n"
                + "  public void execute(Integer value) { }\n"
                + "}\n";
        String controller = "package com.overload;\n"
                + "public class Controller {\n"
                + "  private CommandService service;\n"
                + "  public void run(String value) { service.execute(value); }\n"
                + "}\n";

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        preScan.preScanDeclarations(contract, "com.overload.CommandService");
        preScan.preScanDeclarations(implementation, "com.overload.CommandServiceImpl");
        preScan.preScanDeclarations(controller, "com.overload.Controller");

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> graph = generator.analyzeFile(
                controller.getBytes(StandardCharsets.UTF_8), "com.overload.Controller");
        String caller = "com.overload.Controller.run(Ljava/lang/String;)";
        Set<String> callees = graph.get(caller);
        assertTrue(callees.contains("com.overload.CommandServiceImpl.execute(Ljava/lang/String;)"),
                "String 重载应连接到对应实现: " + callees);
        assertFalse(callees.contains("com.overload.CommandServiceImpl.execute(Ljava/lang/Integer;)"),
                "不应把 Integer 重载误连到 String 调用: " + callees);
    }

    @Test
    void nestedInterfaceImportedAsBinaryTypeStillResolvesImplementation() {
        String implementation = "package com.nested;\n"
                + "import com.nested.Contracts.Service;\n"
                + "public class ServiceImpl implements Service {\n"
                + "  public void run(String value) { Runtime.getRuntime().exec(value); }\n"
                + "}\n";
        String contract = "package com.nested;\n"
                + "public class Contracts {\n"
                + "  public interface Service { void run(String value); }\n"
                + "}\n";
        String controller = "package com.nested;\n"
                + "import com.nested.Contracts.Service;\n"
                + "public class Controller {\n"
                + "  private Service service;\n"
                + "  public void run(String value) { service.run(value); }\n"
                + "}\n";

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        // 故意先登记实现类，验证类型别名在声明顺序变化时仍可归一化。
        preScan.preScanDeclarations(implementation, "com.nested.ServiceImpl");
        preScan.preScanDeclarations(contract, "com.nested.Contracts");
        preScan.preScanDeclarations(controller, "com.nested.Controller");

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> graph = generator.analyzeFile(
                controller.getBytes(StandardCharsets.UTF_8), "com.nested.Controller");
        String caller = "com.nested.Controller.run(Ljava/lang/String;)";
        Set<String> callees = graph.get(caller);
        assertTrue(callees.contains("com.nested.Contracts$Service.run(Ljava/lang/String;)"),
                "嵌套接口入口应使用二进制类名: " + callees);
        assertTrue(callees.contains("com.nested.ServiceImpl.run(Ljava/lang/String;)"),
                "嵌套接口应连接实现类: " + callees);
    }

    @Test
    void concreteOverrideDoesNotAlsoLinkOverriddenDefaultMethod() {
        String parent = "package com.override;\n"
                + "public interface ParentService { default void run(String value) {} }\n";
        String child = "package com.override;\n"
                + "public interface ChildService extends ParentService {}\n";
        String implementation = "package com.override;\n"
                + "public class ServiceImpl implements ChildService {\n"
                + "  public void run(String value) { Runtime.getRuntime().exec(value); }\n"
                + "}\n";
        String controller = "package com.override;\n"
                + "public class Controller {\n"
                + "  private ChildService service;\n"
                + "  public void invoke(String value) { service.run(value); }\n"
                + "}\n";

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        preScan.preScanDeclarations(parent, "com.override.ParentService");
        preScan.preScanDeclarations(child, "com.override.ChildService");
        preScan.preScanDeclarations(implementation, "com.override.ServiceImpl");
        preScan.preScanDeclarations(controller, "com.override.Controller");

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> graph = generator.analyzeFile(
                controller.getBytes(StandardCharsets.UTF_8), "com.override.Controller");
        Set<String> callees = graph.get("com.override.Controller.invoke(Ljava/lang/String;)");
        assertTrue(callees.contains("com.override.ServiceImpl.run(Ljava/lang/String;)"),
                "实现类覆盖方法应被连接: " + callees);
        assertFalse(callees.contains("com.override.ParentService.run(Ljava/lang/String;)"),
                "被覆盖的 default 方法不应作为并行目标: " + callees);
    }
}
