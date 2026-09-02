package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.neo4j.service.CallGraphFilePayload;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphProjectAccumulator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.util.StringUtils;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * 流式调用图处理器（内存优化阶段 2）：边解压边解析，不累积完整 Map。
 *
 * <p>替代原有 split → preScan → parse 三阶段批量模式，改为双遍流式：
 * <ul>
 *   <li>第一遍（预扫）：仅记录路径映射和源码类名集合，content 按需暂存（仅 java 需要；class 无需暂存）
 *   <li>第二遍（解析）：逐文件调用注入的 {@link CallGraphFileParser}，payload 立即并入 accumulator
 * </ul>
 *
 * <p>注入两个 parser 而非继承解析逻辑：保持所有算法选择、配置读取在 {@code CallGraphParseService} 中，
 * 本类只负责流式控制与去重，不感知算法细节。
 */
public class StreamingCallGraphProcessor {

    private static final Logger log = LoggerFactory.getLogger(StreamingCallGraphProcessor.class);

    private final CallGraphProjectAccumulator accumulator;
    /**
     * 源码解析器（JavaParser / AST 算法），由 CallGraphParseService 注入。
     * null 表示当前制品为纯字节码模式，跳过所有 .java 处理。
     */
    private final CallGraphFileParser sourceParser;
    /**
     * 字节码解析器（ASM），由 CallGraphParseService 注入。
     * 混编模式下的 .class 也走这个解析器。
     */
    private final CallGraphFileParser bytecodeParser;

    // 第一遍预扫结果
    private final Map<String, String> normalizedToRawJavaKey = new HashMap<String, String>();
    private final Set<String> sourceClassNames = new HashSet<String>();
    // 仅 java 文件暂存内容，供第二遍解析；.class 直接流式解析，不暂存
    private final Map<String, byte[]> pendingJavaContents = new HashMap<String, byte[]>();

    private boolean preScanComplete = false;
    private boolean hasJavaFiles = false;
    private int overlappingClassFiles = 0;
    private int parsedNodes = 0;
    private int parsedEdges = 0;

    /**
     * @param accumulator    本次扫描的调用图聚合器
     * @param sourceParser   源码解析器（null = 纯字节码制品）
     * @param bytecodeParser 字节码解析器
     */
    public StreamingCallGraphProcessor(CallGraphProjectAccumulator accumulator,
                                       CallGraphFileParser sourceParser,
                                       CallGraphFileParser bytecodeParser) {
        this.accumulator = accumulator;
        this.sourceParser = sourceParser;
        this.bytecodeParser = bytecodeParser;
    }

    // ── 第一遍：预扫 ────────────────────────────────────────────

    /**
     * 第一遍回调：收集路径映射与源码类名，暂存 java 文件内容供第二遍使用。
     * 每个 entry 调用后即可释放调用方持有的 content 引用。
     */
    public void onPreScanFile(String path, byte[] content) {
        if (path.endsWith(".java") && sourceParser != null) {
            String normalizedKey = CallGraphClassNameResolver.javaMapKey(path);
            if (normalizedKey.isEmpty()) {
                return;
            }
            String previousRaw = normalizedToRawJavaKey.get(normalizedKey);
            if (previousRaw != null) {
                if (!CallGraphClassNameResolver.shouldPreferJavaEntry(previousRaw, path)) {
                    return;
                }
                log.warn("[StreamingCallGraph] normalize 路径冲突，保留优先 entry: key={} kept={} dropped={}",
                        normalizedKey, path, previousRaw);
                // 替换时须同步替换已暂存的内容
                pendingJavaContents.remove(normalizedKey);
            }
            normalizedToRawJavaKey.put(normalizedKey, path);
            String className = CallGraphClassNameResolver.entryToClassName(path);
            if (StringUtils.hasText(className)) {
                sourceClassNames.add(className);
            }
            // 暂存供第二遍使用
            pendingJavaContents.put(normalizedKey, content);
            hasJavaFiles = true;
        }
        // .class 不需要暂存：第二遍直接流式解析
    }

    /** 第一遍结束后调用，锁定预扫结果。 */
    public void onPreScanComplete() {
        preScanComplete = true;
        log.info("[StreamingCallGraph] 预扫完成：java={} class（源码类名）={}",
                normalizedToRawJavaKey.size(), sourceClassNames.size());
    }

    // ── 第二遍：解析 ────────────────────────────────────────────

    /**
     * 第二遍回调：解析调用图并立即并入 accumulator。
     * 对 .java 文件使用第一遍暂存的内容（content 参数被忽略，避免重复持有）；
     * 对 .class 文件直接使用传入的 content，处理完即可 GC。
     *
     * @throws IllegalStateException 若未先调用 {@link #onPreScanComplete()}
     */
    public void onParseFile(String path, byte[] content) {
        if (!preScanComplete) {
            throw new IllegalStateException("onPreScanComplete() must be called before onParseFile()");
        }

        if (path.endsWith(".java") && sourceParser != null) {
            String normalizedKey = CallGraphClassNameResolver.javaMapKey(path);
            if (!normalizedToRawJavaKey.containsKey(normalizedKey)) {
                return; // 被去重规则丢弃的条目
            }
            byte[] javaContent = pendingJavaContents.remove(normalizedKey); // 取出后即从暂存 Map 移除
            if (javaContent == null) {
                return;
            }
            String className = CallGraphClassNameResolver.entryToClassName(normalizedKey);
            CallGraphFilePayload payload = sourceParser.parse(normalizedKey, javaContent, className);
            if (payload != null && !payload.isEmpty()) {
                accumulator.merge(payload);
                parsedNodes += payload.getMethodNodes().size();
                parsedEdges += payload.getRelationships().size();
            }

        } else if (path.endsWith(".class")) {
            String className = CallGraphClassNameResolver.entryToClassName(path);
            if (hasJavaFiles) {
                // 混编模式：仅解析源码没有覆盖的类（有源码覆盖的类 bytecode 边由源码解析已经建立）
                if (sourceClassNames.contains(className)) {
                    overlappingClassFiles++;
                    return; // 源码已覆盖，跳过字节码
                }
                // 无源码覆盖的 .class（依赖库残留等），用字节码解析补充
            }
            if (bytecodeParser == null) {
                return;
            }
            CallGraphFilePayload payload = bytecodeParser.parse(path, content, className);
            if (payload != null && !payload.isEmpty()) {
                accumulator.merge(payload);
                parsedNodes += payload.getMethodNodes().size();
                parsedEdges += payload.getRelationships().size();
            }
        }
    }

    /** 第二遍结束后调用，释放暂存 Map 中尚未消费的引用（异常路径下的善后）。 */
    public void onParseComplete() {
        int remainingJava = pendingJavaContents.size();
        pendingJavaContents.clear();
        normalizedToRawJavaKey.clear();
        sourceClassNames.clear();
        log.info("[StreamingCallGraph] 解析完成：nodes={} edges={} overlappingClass={} unprocessedJava={}",
                parsedNodes, parsedEdges, overlappingClassFiles, remainingJava);
    }

    // ── 查询 ────────────────────────────────────────────────────

    public int getOverlappingClassFiles() {
        return overlappingClassFiles;
    }

    public CallGraphProjectAccumulator getAccumulator() {
        return accumulator;
    }
}
