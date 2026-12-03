package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertTrue;

class BytecodeInterfaceImplementationCallGraphTest {

    // 期望值里的方法 id 与索引登记、源码侧节点同形：不带 ASM desc 的返回类型尾巴（JvmMethodIds.normalizeIndexId）。
    // 下面 ASM 字节构造用的描述符（如 "(Ljava/lang/Object;)V"）仍需带返回类型，那是另一回事。

    private static final String BASE_INTERFACE = "com/framework/IService";
    private static final String CHILD_INTERFACE = "com/crm/ICrmBusinessService";
    private static final String BASE_IMPLEMENTATION = "com/framework/ServiceImpl";
    private static final String IMPLEMENTATION = "com/crm/CrmBusinessServiceImpl";
    private static final String CONTROLLER = "com/crm/CrmBusinessController";

    @Test
    void invokeInterfaceLinksToInheritedBytecodeImplementationMethod() {
        byte[] baseInterface = interfaceBytes(BASE_INTERFACE, new String[0], true);
        byte[] childInterface = interfaceBytes(
                CHILD_INTERFACE, new String[] {BASE_INTERFACE}, false);
        byte[] baseImplementation = classBytes(
                BASE_IMPLEMENTATION, "java/lang/Object", new String[] {BASE_INTERFACE}, true, false);
        byte[] implementation = classBytes(
                IMPLEMENTATION, BASE_IMPLEMENTATION, new String[] {CHILD_INTERFACE}, false, false);
        byte[] controller = classBytes(
                CONTROLLER, "java/lang/Object", new String[0], false, true);

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        preScan.preScanClassDeclarations(baseInterface, BASE_INTERFACE.replace('/', '.'));
        preScan.preScanClassDeclarations(childInterface, CHILD_INTERFACE.replace('/', '.'));
        preScan.preScanClassDeclarations(baseImplementation, BASE_IMPLEMENTATION.replace('/', '.'));
        preScan.preScanClassDeclarations(implementation, IMPLEMENTATION.replace('/', '.'));
        preScan.preScanClassDeclarations(controller, CONTROLLER.replace('/', '.'));

        MethodCallGraphGenerator generator =
                new MethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> graph = generator.analyzeClass(
                controller, CONTROLLER.replace('/', '.'));
        MethodCallGraphGenerator serviceGenerator =
                new MethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> serviceGraph = serviceGenerator.analyzeClass(
                baseImplementation, BASE_IMPLEMENTATION.replace('/', '.'));

        String caller = "com.crm.CrmBusinessController.create"
                + "(Lcom/crm/ICrmBusinessService;Ljava/lang/Object;)";
        String inheritedTarget = "com.framework.ServiceImpl.save(Ljava/lang/Object;)";
        assertTrue(graph.containsKey(caller), "graph keys=" + graph.keySet());
        assertTrue(graph.get(caller).contains(
                        "com.crm.ICrmBusinessService.save(Ljava/lang/Object;)"),
                "应保留 invokeinterface 原始边: " + graph.get(caller));
        assertTrue(graph.get(caller).contains(inheritedTarget),
                "应穿过子接口和实现类找到父类字节码方法: " + graph.get(caller));
        String interfaceMethod = "com.crm.ICrmBusinessService.save(Ljava/lang/Object;)";
        assertTrue(graph.containsKey(interfaceMethod), "接口方法节点应保留: " + graph.keySet());
        assertTrue(graph.get(interfaceMethod).contains(inheritedTarget),
                "接口方法应继续连接实现方法，避免 Neo4j 图遍历在接口节点断链: "
                        + graph.get(interfaceMethod));
        assertTrue(serviceGraph.containsKey(inheritedTarget),
                "字节码补边目标必须与父类真实方法节点 ID 一致: " + serviceGraph.keySet());
    }

    @Test
    void inheritedDefaultInterfaceMethodLinksWithoutConcreteImplementation() {
        String parent = "com/defaults/ParentService";
        String child = "com/defaults/ChildService";
        String controller = "com/defaults/Controller";
        byte[] parentBytes = defaultInterfaceBytes(parent, "ping", "(Ljava/lang/String;)V");
        byte[] childBytes = interfaceBytes(child, new String[] {parent}, false);
        byte[] controllerBytes = interfaceCallerBytes(
                controller, child, "ping", "(Ljava/lang/String;)V");

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        preScan.preScanClassDeclarations(parentBytes, parent.replace('/', '.'));
        preScan.preScanClassDeclarations(childBytes, child.replace('/', '.'));
        preScan.preScanClassDeclarations(controllerBytes, controller.replace('/', '.'));

        MethodCallGraphGenerator generator =
                new MethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> graph = generator.analyzeClass(
                controllerBytes, controller.replace('/', '.'));

        String caller = "com.defaults.Controller.call"
                + "(Lcom/defaults/ChildService;Ljava/lang/String;)";
        String defaultTarget = "com.defaults.ParentService.ping(Ljava/lang/String;)";
        assertTrue(graph.containsKey(caller), "graph keys=" + graph.keySet());
        assertTrue(graph.get(caller).contains("com.defaults.ChildService.ping(Ljava/lang/String;)"),
                "应保留 invokeinterface 原始边: " + graph.get(caller));
        assertTrue(graph.get(caller).contains(defaultTarget),
                "没有具体实现类时仍应补父接口 default 方法: " + graph.get(caller));
    }

    @Test
    void bridgeMethodIsSelectedBeforeGenericImplementationBody() {
        String contract = "com/bridge/Processor";
        String implementation = "com/bridge/ProcessorImpl";
        String controller = "com/bridge/Controller";
        byte[] contractBytes = interfaceBytes(contract, new String[0], true);
        byte[] implementationBytes = bridgeImplementationBytes(implementation, contract);
        byte[] controllerBytes = interfaceCallerBytes(
                controller, contract, "save", "(Ljava/lang/Object;)V");

        MethodCallGraphGenerator preScan = new MethodCallGraphGenerator();
        preScan.preScanClassDeclarations(contractBytes, contract.replace('/', '.'));
        preScan.preScanClassDeclarations(implementationBytes, implementation.replace('/', '.'));
        preScan.preScanClassDeclarations(controllerBytes, controller.replace('/', '.'));

        MethodCallGraphGenerator controllerGenerator =
                new MethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> controllerGraph = controllerGenerator.analyzeClass(
                controllerBytes, controller.replace('/', '.'));
        MethodCallGraphGenerator implementationGenerator =
                new MethodCallGraphGenerator(preScan.getGlobalDeclarationIndex());
        Map<String, Set<String>> implementationGraph = implementationGenerator.analyzeClass(
                implementationBytes, implementation.replace('/', '.'));

        String caller = "com.bridge.Controller.call"
                + "(Lcom/bridge/Processor;Ljava/lang/Object;)";
        String bridge = "com.bridge.ProcessorImpl.save(Ljava/lang/Object;)";
        String implementationBody = "com.bridge.ProcessorImpl.save(Ljava/lang/String;)";
        assertTrue(controllerGraph.get(caller).contains(bridge),
                "invokeinterface 擦除签名应先连接 bridge 方法: " + controllerGraph.get(caller));
        assertTrue(implementationGraph.get(bridge).contains(implementationBody),
                "bridge 方法应继续连接泛型实现方法体: " + implementationGraph.get(bridge));
    }

    private static byte[] interfaceBytes(String name, String[] parents, boolean declaresSave) {
        ClassWriter writer = new ClassWriter(0);
        writer.visit(Opcodes.V1_8,
                Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT | Opcodes.ACC_INTERFACE,
                name, null, "java/lang/Object", parents);
        if (declaresSave) {
            writer.visitMethod(
                    Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT,
                    "save", "(Ljava/lang/Object;)V", null, null).visitEnd();
        }
        writer.visitEnd();
        return writer.toByteArray();
    }

    private static byte[] classBytes(String name,
                                     String superName,
                                     String[] interfaces,
                                     boolean declaresSave,
                                     boolean declaresControllerCall) {
        ClassWriter writer = new ClassWriter(0);
        writer.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, name, null, superName, interfaces);
        if (declaresSave) {
            MethodVisitor save = writer.visitMethod(
                    Opcodes.ACC_PUBLIC, "save", "(Ljava/lang/Object;)V", null, null);
            save.visitCode();
            save.visitInsn(Opcodes.RETURN);
            save.visitMaxs(0, 2);
            save.visitEnd();
        }
        if (declaresControllerCall) {
            MethodVisitor create = writer.visitMethod(
                    Opcodes.ACC_PUBLIC,
                    "create",
                    "(Lcom/crm/ICrmBusinessService;Ljava/lang/Object;)V",
                    null,
                    null);
            create.visitCode();
            create.visitVarInsn(Opcodes.ALOAD, 1);
            create.visitVarInsn(Opcodes.ALOAD, 2);
            create.visitMethodInsn(
                    Opcodes.INVOKEINTERFACE,
                    CHILD_INTERFACE,
                    "save",
                    "(Ljava/lang/Object;)V",
                    true);
            create.visitInsn(Opcodes.RETURN);
            create.visitMaxs(2, 3);
            create.visitEnd();
        }
        writer.visitEnd();
        return writer.toByteArray();
    }

    private static byte[] defaultInterfaceBytes(String name, String methodName, String descriptor) {
        ClassWriter writer = new ClassWriter(0);
        writer.visit(Opcodes.V1_8,
                Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT | Opcodes.ACC_INTERFACE,
                name, null, "java/lang/Object", null);
        MethodVisitor method = writer.visitMethod(Opcodes.ACC_PUBLIC, methodName, descriptor, null, null);
        method.visitCode();
        method.visitInsn(Opcodes.RETURN);
        method.visitMaxs(0, 2);
        method.visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }

    private static byte[] interfaceCallerBytes(String name,
                                               String interfaceName,
                                               String methodName,
                                               String descriptor) {
        ClassWriter writer = new ClassWriter(0);
        writer.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, name, null, "java/lang/Object", null);
        MethodVisitor call = writer.visitMethod(
                Opcodes.ACC_PUBLIC,
                "call",
                "(L" + interfaceName + ";" + descriptor.substring(1),
                null,
                null);
        call.visitCode();
        call.visitVarInsn(Opcodes.ALOAD, 1);
        call.visitVarInsn(Opcodes.ALOAD, 2);
        call.visitMethodInsn(Opcodes.INVOKEINTERFACE, interfaceName, methodName, descriptor, true);
        call.visitInsn(Opcodes.RETURN);
        call.visitMaxs(2, 3);
        call.visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }

    private static byte[] bridgeImplementationBytes(String name, String interfaceName) {
        ClassWriter writer = new ClassWriter(0);
        writer.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, name, null, "java/lang/Object",
                new String[] {interfaceName});
        MethodVisitor concrete = writer.visitMethod(
                Opcodes.ACC_PUBLIC, "save", "(Ljava/lang/String;)V", null, null);
        concrete.visitCode();
        concrete.visitInsn(Opcodes.RETURN);
        concrete.visitMaxs(0, 2);
        concrete.visitEnd();

        MethodVisitor bridge = writer.visitMethod(
                Opcodes.ACC_PUBLIC | Opcodes.ACC_BRIDGE | Opcodes.ACC_SYNTHETIC,
                "save", "(Ljava/lang/Object;)V", null, null);
        bridge.visitCode();
        bridge.visitVarInsn(Opcodes.ALOAD, 0);
        bridge.visitVarInsn(Opcodes.ALOAD, 1);
        bridge.visitTypeInsn(Opcodes.CHECKCAST, "java/lang/String");
        bridge.visitMethodInsn(Opcodes.INVOKEVIRTUAL, name, "save", "(Ljava/lang/String;)V", false);
        bridge.visitInsn(Opcodes.RETURN);
        bridge.visitMaxs(2, 2);
        bridge.visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }
}
