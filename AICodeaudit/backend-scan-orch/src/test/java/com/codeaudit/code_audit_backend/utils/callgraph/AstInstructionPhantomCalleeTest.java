package com.codeaudit.code_audit_backend.utils.callgraph;

import com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 幽灵重载回归（AVUL-SAST-00022003 整改）：getter 实参调用声明方法时，
 * CALLS 边必须命中真实声明节点，不得凭推断描述符创建源码中不存在的重载。
 *
 * <p>事故还原：FileController.upload 以 {@code file.getOriginalFilename()} 等外部类型
 * getter 返回值作实参调用 FileStorageService.save —— 旧逻辑把未知 getter 的返回类型
 * 回退成接收者类型 MultipartFile，callee id 变成
 * {@code save(Long;String;MultipartFile;MultipartFile;MultipartFile;)}（幽灵），
 * 真实 {@code save(Long;String;String;String;byte[])} 零入边，
 * 调用链断在 Controller 入口方向，被兜底判定 ASSUMED_SOURCE_ALL_PARAMS。</p>
 */
class AstInstructionPhantomCalleeTest {

    private static final String STORAGE_SOURCE =
            "package com.acme.mall.resource;\n"
            + "public class FileStorageService {\n"
            + "    public Object save(Long ownerUid, String scene, String fileName, String contentType, byte[] bytes) {\n"
            + "        return null;\n"
            + "    }\n"
            + "}\n";

    private static final String CONTROLLER_SOURCE =
            "package com.acme.mall.resource;\n"
            + "import org.springframework.web.multipart.MultipartFile;\n"
            + "public class FileController {\n"
            + "    private final FileStorageService fileStorageService;\n"
            + "    public FileController(FileStorageService fileStorageService) {\n"
            + "        this.fileStorageService = fileStorageService;\n"
            + "    }\n"
            + "    public Object upload(MultipartFile file, String scene) {\n"
            + "        Long uid = 1L;\n"
            + "        return fileStorageService.save(uid, scene,\n"
            + "                file.getOriginalFilename(), file.getContentType(), file.getBytes());\n"
            + "    }\n"
            + "}\n";

    private static final String EXTERNAL_ARG_SOURCE =
            "package com.acme.mall.resource;\n"
            + "import com.external.Uploader;\n"
            + "import org.springframework.web.multipart.MultipartFile;\n"
            + "public class ExternalArgController {\n"
            + "    private final Uploader uploader;\n"
            + "    public ExternalArgController(Uploader uploader) {\n"
            + "        this.uploader = uploader;\n"
            + "    }\n"
            + "    public Object upload(MultipartFile file, String scene) {\n"
            + "        return uploader.store(scene, file.getOriginalFilename());\n"
            + "    }\n"
            + "}\n";

    private static final String DECLARED_SAVE_ID =
            "com.acme.mall.resource.FileStorageService.save("
            + "Ljava/lang/Long;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;[B)";

    /**
     * 核心：getter 实参 + 声明方法 → 边命中声明 id（经索引回退 + byte[] 描述符归一），
     * 且边目标必须对应被分析文件产出的真实声明节点 key，幽灵签名不得出现。
     */
    @Test
    void getterArgumentCallBindsToDeclaredMethodNode() {
        Map<String, byte[]> files = new HashMap<String, byte[]>();
        files.put("FileStorageService.java", STORAGE_SOURCE.getBytes(StandardCharsets.UTF_8));
        files.put("FileController.java", CONTROLLER_SOURCE.getBytes(StandardCharsets.UTF_8));
        Map<String, String> sharedIndex = new MethodCallGraphService(null, null)
                .preScanAllDeclarations(files);

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(sharedIndex);
        Map<String, Set<String>> controllerGraph = generator.analyzeFile(
                CONTROLLER_SOURCE.getBytes(StandardCharsets.UTF_8), "FileController");
        Map<String, Set<String>> storageGraph = generator.analyzeFile(
                STORAGE_SOURCE.getBytes(StandardCharsets.UTF_8), "FileStorageService");

        Set<String> uploadCallees = calleesOf(controllerGraph, "FileController.upload");
        assertTrue(uploadCallees.contains(DECLARED_SAVE_ID),
                "upload→save 边应命中真实声明 id，实际 callees=" + uploadCallees);
        assertTrue(storageGraph.containsKey(DECLARED_SAVE_ID),
                "声明节点应以同一 id 入图，实际 keys=" + storageGraph.keySet());
        for (String callee : uploadCallees) {
            assertFalse(callee.contains("save(Ljava/lang/Long;Ljava/lang/String;Lorg/springframework"),
                    "不得产生 MultipartFile 幽灵重载: " + callee);
        }
    }

    /**
     * 修复①隔离验证：目标未入声明索引（外部库）时，未知 getter 实参类型
     * 回落 Object 占位，不再推断为接收者类型 MultipartFile。
     */
    @Test
    void unknownGetterArgumentFallsBackToObjectInsteadOfReceiverType() {
        Map<String, byte[]> files = new HashMap<String, byte[]>();
        files.put("ExternalArgController.java", EXTERNAL_ARG_SOURCE.getBytes(StandardCharsets.UTF_8));
        Map<String, String> sharedIndex = new MethodCallGraphService(null, null)
                .preScanAllDeclarations(files);

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(sharedIndex);
        Map<String, Set<String>> graph = generator.analyzeFile(
                EXTERNAL_ARG_SOURCE.getBytes(StandardCharsets.UTF_8), "ExternalArgController");

        Set<String> callees = calleesOf(graph, "ExternalArgController.upload");
        assertTrue(callees.contains("com.external.Uploader.store(Ljava/lang/String;Ljava/lang/Object;)"),
                "外部目标未知 getter 实参应为 Object 占位，实际 callees=" + callees);
        for (String callee : callees) {
            assertFalse(callee.contains("store(Ljava/lang/String;Lorg/springframework"),
                    "外部目标的实参类型不得推断为接收者类型 MultipartFile: " + callee);
        }
    }

    private static final String REF_STORAGE_SOURCE =
            "package com.acme.mall.resource;\n"
            + "public class RefStorage {\n"
            + "    public void store(byte[] data) {\n"
            + "    }\n"
            + "}\n";

    private static final String REF_CALLER_SOURCE =
            "package com.acme.mall.resource;\n"
            + "import java.util.List;\n"
            + "public class RefController {\n"
            + "    public void handle(List<byte[]> chunks) {\n"
            + "        chunks.forEach(RefStorage::store);\n"
            + "    }\n"
            + "}\n";

    /**
     * 举一反三①：方法引用边此前裸加声明索引 fullKey（toJvmType 空间，byte[] 记
     * {@code Lbyte[];}），与 AST 声明节点 id（{@code [B}）错位断链——同族修复回归。
     */
    @Test
    void methodReferenceTargetNormalizesByteArrayDescriptor() {
        Map<String, byte[]> files = new HashMap<String, byte[]>();
        files.put("RefStorage.java", REF_STORAGE_SOURCE.getBytes(StandardCharsets.UTF_8));
        files.put("RefController.java", REF_CALLER_SOURCE.getBytes(StandardCharsets.UTF_8));
        Map<String, String> sharedIndex = new MethodCallGraphService(null, null)
                .preScanAllDeclarations(files);

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(sharedIndex);
        Map<String, Set<String>> callerGraph = generator.analyzeFile(
                REF_CALLER_SOURCE.getBytes(StandardCharsets.UTF_8), "RefController");
        Map<String, Set<String>> storageGraph = generator.analyzeFile(
                REF_STORAGE_SOURCE.getBytes(StandardCharsets.UTF_8), "RefStorage");

        String declaredId = "com.acme.mall.resource.RefStorage.store([B)";
        Set<String> callees = calleesOf(callerGraph, "RefController.handle");
        assertTrue(callees.contains(declaredId),
                "RefStorage::store 边应命中 [B 归一后的声明 id，实际 callees=" + callees);
        assertTrue(storageGraph.containsKey(declaredId),
                "声明节点应以同一 id 入图，实际 keys=" + storageGraph.keySet());
        for (String callee : callees) {
            assertFalse(callee.contains("store(Lbyte[];"),
                    "方法引用边不得保留索引空间 byte[] 描述符: " + callee);
        }
    }

    private static final String PRIMITIVE_SERVICE_SOURCE =
            "package com.acme.mall.promo;\n"
            + "public class PointsService {\n"
            + "    public void recordFlow(Long uid, String scene, int delta, long expireAt, String note) {\n"
            + "    }\n"
            + "}\n";

    private static final String PRIMITIVE_CALLER_SOURCE =
            "package com.acme.mall.promo;\n"
            + "public class PointsController {\n"
            + "    private final PointsService pointsService;\n"
            + "    public PointsController(PointsService pointsService) {\n"
            + "        this.pointsService = pointsService;\n"
            + "    }\n"
            + "    public void pay(Long uid) {\n"
            + "        long expireAt = 3600L;\n"
            + "        pointsService.recordFlow(uid, \"PAY\", 10, expireAt, \"note\");\n"
            + "    }\n"
            + "}\n";

    private static final String ENUM_SERVICE_SOURCE =
            "package com.acme.mall.common;\n"
            + "public class BizException extends RuntimeException {\n"
            + "    public BizException(ErrorCode code, String message) {\n"
            + "        super(message);\n"
            + "    }\n"
            + "}\n";

    private static final String ENUM_CALLER_SOURCE =
            "package com.acme.mall.common;\n"
            + "public class Guard {\n"
            + "    public void check(boolean bad) {\n"
            + "        if (bad) {\n"
            + "            throw new BizException(ErrorCode.PARAM_INVALID, \"bad input\");\n"
            + "        }\n"
            + "    }\n"
            + "}\n";

    /**
     * 举一反三⑤a：原始类型局部变量作实参——此前 NameExpr 分支把声明为 long 的变量
     * 包成非法描述符 {@code Llong;}（真身为 J），同一方法裂成多个签名节点。
     */
    @Test
    void primitiveTypedArgumentUsesLegalJvmDescriptor() {
        Map<String, byte[]> files = new HashMap<String, byte[]>();
        files.put("PointsService.java", PRIMITIVE_SERVICE_SOURCE.getBytes(StandardCharsets.UTF_8));
        files.put("PointsController.java", PRIMITIVE_CALLER_SOURCE.getBytes(StandardCharsets.UTF_8));
        Map<String, String> sharedIndex = new MethodCallGraphService(null, null)
                .preScanAllDeclarations(files);

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(sharedIndex);
        Map<String, Set<String>> callerGraph = generator.analyzeFile(
                PRIMITIVE_CALLER_SOURCE.getBytes(StandardCharsets.UTF_8), "PointsController");

        Set<String> callees = calleesOf(callerGraph, "PointsController.pay");
        assertTrue(callees.contains(
                        "com.acme.mall.promo.PointsService.recordFlow(Ljava/lang/Long;Ljava/lang/String;IJLjava/lang/String;)"),
                "long 变量实参应得 J 描述符并命中声明，实际 callees=" + callees);
        for (String callee : callees) {
            assertFalse(callee.contains("Llong;"),
                    "不得产生非法原始类型包装描述符 Llong;: " + callee);
        }
    }

    /**
     * 举一反三⑤b：枚举常量作实参——此前 FieldAccessExpr 无分支一律 Object，
     * new BizException(ErrorCode.X, "msg") 的构造器边指向 (Object,String) 幽灵。
     */
    @Test
    void enumConstantArgumentUsesEnumTypeDescriptor() {
        Map<String, byte[]> files = new HashMap<String, byte[]>();
        files.put("ErrorCode.java",
                ("package com.acme.mall.common;\npublic enum ErrorCode { PARAM_INVALID }\n")
                        .getBytes(StandardCharsets.UTF_8));
        files.put("BizException.java", ENUM_SERVICE_SOURCE.getBytes(StandardCharsets.UTF_8));
        files.put("Guard.java", ENUM_CALLER_SOURCE.getBytes(StandardCharsets.UTF_8));
        Map<String, String> sharedIndex = new MethodCallGraphService(null, null)
                .preScanAllDeclarations(files);

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(sharedIndex);
        Map<String, Set<String>> graph = generator.analyzeFile(
                ENUM_CALLER_SOURCE.getBytes(StandardCharsets.UTF_8), "Guard");

        Set<String> callees = calleesOf(graph, "Guard.check");
        assertTrue(callees.contains(
                        "com.acme.mall.common.BizException.<init>(Lcom/acme/mall/common/ErrorCode;Ljava/lang/String;)"),
                "枚举常量实参应按枚举类型命中声明构造器，实际 callees=" + callees);
        for (String callee : callees) {
            assertFalse(callee.contains("BizException.<init>(Ljava/lang/Object;"),
                    "枚举常量实参不得回落 Object 幽灵: " + callee);
        }
    }

    /** 同名异包：简单名索引多候选时 resolveIndexedTypeName 放弃补全 → 裸名幽灵的触发场景。 */
    private static final String NAME_CLASH_COMMON_SOURCE =
            "package com.acme.mall.common;\n"
            + "public class Result {\n"
            + "    private final String code;\n"
            + "    public Result(String code) {\n"
            + "        this.code = code;\n"
            + "    }\n"
            + "}\n";

    private static final String NAME_CLASH_WEB_SOURCE =
            "package com.acme.mall.web;\n"
            + "public class Result {\n"
            + "}\n";

    private static final String NAME_CLASH_RENDERER_SOURCE =
            "package com.acme.mall.common;\n"
            + "public class ResultRenderer {\n"
            + "    public String render(Result result) {\n"
            + "        return \"ok\";\n"
            + "    }\n"
            + "}\n";

    /**
     * 后续改进②：同名异包类（common.Result / web.Result）使简单名索引产生多候选，
     * 此前 toJvmDesc 直接落裸名 LResult;——声明节点 id 与调用侧推断均为裸名格式，
     * 且索引 arity 回退登记的声明 key 同样是裸名，跨包调用方永远无法对齐。
     * 修复后按"同包 + 索引确认"补全 FQN。
     */
    @Test
    void samePackageCompletionResolvesSimpleNameClash() {
        Map<String, byte[]> files = new HashMap<String, byte[]>();
        files.put("common/Result.java", NAME_CLASH_COMMON_SOURCE.getBytes(StandardCharsets.UTF_8));
        files.put("web/Result.java", NAME_CLASH_WEB_SOURCE.getBytes(StandardCharsets.UTF_8));
        files.put("common/ResultRenderer.java", NAME_CLASH_RENDERER_SOURCE.getBytes(StandardCharsets.UTF_8));
        Map<String, String> sharedIndex = new MethodCallGraphService(null, null)
                .preScanAllDeclarations(files);

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(sharedIndex);
        Map<String, Set<String>> rendererGraph = generator.analyzeFile(
                NAME_CLASH_RENDERER_SOURCE.getBytes(StandardCharsets.UTF_8), "ResultRenderer");

        String declaredRender =
                "com.acme.mall.common.ResultRenderer.render(Lcom/acme/mall/common/Result;)";
        assertTrue(rendererGraph.containsKey(declaredRender),
                "同名异包下声明节点 id 应按同包索引确认补全 FQN，实际 keys=" + rendererGraph.keySet());
    }

    private static final String CHAINED_TAG_SOURCE =
            "package com.acme.mall.member;\n"
            + "public class TagMaker {\n"
            + "    public String nextTag() {\n"
            + "        return \"t\";\n"
            + "    }\n"
            + "}\n";

    private static final String CHAINED_BOX_SOURCE =
            "package com.acme.mall.member;\n"
            + "public class Box {\n"
            + "    public Box(String tag, Object value) {\n"
            + "    }\n"
            + "}\n";

    private static final String CHAINED_CALLER_SOURCE =
            "package com.acme.mall.member;\n"
            + "public class BoxFactory {\n"
            + "    private final TagMaker tagMaker;\n"
            + "    public BoxFactory(TagMaker tagMaker) {\n"
            + "        this.tagMaker = tagMaker;\n"
            + "    }\n"
            + "    public Box build(Object payload) {\n"
            + "        return new Box(tagMaker.nextTag(), payload);\n"
            + "    }\n"
            + "}\n";

    /**
     * 后续改进①：构造器进入 Phase 1 声明索引——实参类型推断必错时（链式调用返回值
     * 未知非 getter 方法，回退成接收者类型 TagMaker），按参数个数回退仍应命中声明构造器，
     * 不再悬挂在 Box.&lt;init&gt;(LTagMaker;LObject;) 幽灵上。
     */
    @Test
    void explicitConstructorCallsBindToDeclaredCtorNodes() {
        Map<String, byte[]> files = new HashMap<String, byte[]>();
        files.put("TagMaker.java", CHAINED_TAG_SOURCE.getBytes(StandardCharsets.UTF_8));
        files.put("Box.java", CHAINED_BOX_SOURCE.getBytes(StandardCharsets.UTF_8));
        files.put("BoxFactory.java", CHAINED_CALLER_SOURCE.getBytes(StandardCharsets.UTF_8));
        Map<String, String> sharedIndex = new MethodCallGraphService(null, null)
                .preScanAllDeclarations(files);

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(sharedIndex);
        Map<String, Set<String>> callerGraph = generator.analyzeFile(
                CHAINED_CALLER_SOURCE.getBytes(StandardCharsets.UTF_8), "BoxFactory");
        Map<String, Set<String>> boxGraph = generator.analyzeFile(
                CHAINED_BOX_SOURCE.getBytes(StandardCharsets.UTF_8), "Box");

        String declaredCtor = "com.acme.mall.member.Box.<init>(Ljava/lang/String;Ljava/lang/Object;)";
        Set<String> callees = calleesOf(callerGraph, "BoxFactory.build");
        assertTrue(callees.contains(declaredCtor),
                "链式返回值实参的构造器调用应按 arity 回退命中声明构造器，实际 callees=" + callees);
        assertTrue(boxGraph.containsKey(declaredCtor),
                "声明构造器节点应以同一 id 入图，实际 keys=" + boxGraph.keySet());
        for (String callee : callees) {
            assertFalse(callee.contains("Box.<init>(Lcom/acme/mall/member/TagMaker;"),
                    "不得产生链式返回值误推的构造器幽灵: " + callee);
        }
    }

    private static Set<String> calleesOf(Map<String, Set<String>> graph, String methodPrefix) {
        for (Map.Entry<String, Set<String>> entry : graph.entrySet()) {
            if (entry.getKey().contains(methodPrefix)) {
                return entry.getValue();
            }
        }
        throw new AssertionError("方法未入图: " + methodPrefix + "，实际 keys=" + graph.keySet());
    }
}
