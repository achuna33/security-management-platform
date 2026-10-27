package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;

import java.util.List;
import java.util.Map;

/**
 * 入口层：污点链首 Source 分类器（taxonomy 多档化，替代"Web=50 / 其他=30"两档）。
 *
 * <p>每档对应明确的识别器；基础分先按保守插值给定，后续由校准体系（标注样本回归 +
 * 评分分布监控）修正。识别依据：Web 源收集结果、形参类型、类源码文本中的框架注解。</p>
 */
public final class SourceClassifier {

    private SourceClassifier() {
    }

    /** 入口类型与可信度基础分（百分比）。 */
    public enum SourceKind {
        /** 真实 Web 入口：识别到 Web 源或 Request 类型形参。 */
        WEB_REQUEST(50d),
        /** 文件上传入口：MultipartFile / Part 形参。 */
        FILE_UPLOAD(45d),
        /** RPC 入口：Dubbo / Feign / gRPC 等注解。 */
        RPC(35d),
        /** MQ 消息体入口：Kafka / Rabbit / RocketMQ / JMS 监听注解。 */
        MQ(35d),
        /** 定时任务入口：@Scheduled / XxlJob / Quartz。 */
        SCHEDULED(35d),
        /** 反序列化入口：ObjectInputStream / XMLDecoder 等。 */
        DESERIALIZATION(35d),
        /** 内部调用全参回退（无法识别具体入口类型）。 */
        ASSUMED_ALL_PARAMS(30d),
        /** 无参方法等完全未知入口。 */
        UNKNOWN(20d);

        private final double basePercent;

        SourceKind(double basePercent) {
            this.basePercent = basePercent;
        }

        public double getBasePercent() {
            return basePercent;
        }
    }

    private static final String[] FILE_UPLOAD_TYPES = {"MultipartFile", "Part", "FileItem"};
    private static final String[] RPC_MARKERS = {"@Reference", "@DubboReference", "@DubboService",
            "@FeignClient", "@GrpcService", "Grpc"};
    private static final String[] MQ_MARKERS = {"@KafkaListener", "@RabbitListener",
            "@RocketMQMessageListener", "@JmsListener", "@StreamListener", "MessageListener"};
    private static final String[] SCHEDULED_MARKERS = {"@Scheduled", "@XxlJob", "@JobHandler",
            "QuartzJobBean", "QuartzJob"};
    private static final String[] DESERIALIZATION_MARKERS = {
            "ObjectInputStream", "XMLDecoder", "HessianInput", "readUnshared("};
    /** TODO-175/176/J04-1：Web 入口注解内置回落标记（包命中优先；仅高精度形态，避免 extends ActionListener 类误报）。 */
    private static final String[] WEB_MARKERS = {
            "@WebServlet", "@WebFilter", "@Path(", "@QueryParam", "@FormParam",
            "@PathParam", "@HeaderParam", "@CookieParam", "@BeanParam",
            "@GET", "@POST", "@PUT", "@DELETE",
            "ActionSupport", "@Action", "ServletRequestAware", "ActionContext",
            // J04-1：Netty / Vert.x / Solon / JFinal / 老 Spring XML 配置式
            "SimpleChannelInboundHandler", "ChannelInboundHandlerAdapter", "channelRead",
            "RoutingContext", "io.vertx.ext.web",
            "org.noear.solon", "@Mapping(",
            "com.jfinal.core.Controller", "getPara(",
            "handleRequestInternal", "formBackingObject"};

    /**
     * 已识别的非启发式入口：参数本身就是不可信输入，完整绑定后允许权威 PROVEN。
     * 全参回退（ASSUMED_ALL_PARAMS）和 UNKNOWN 不在此列。
     */
    public static boolean isIdentifiedUntrustedEntry(SourceKind kind) {
        return kind == SourceKind.WEB_REQUEST
                || kind == SourceKind.FILE_UPLOAD
                || kind == SourceKind.RPC
                || kind == SourceKind.MQ
                || kind == SourceKind.SCHEDULED
                || kind == SourceKind.DESERIALIZATION;
    }

    /**
     * Parameters that are themselves the untrusted object (request, principal, upload).
     * Annotation-only WEB_REQUEST (e.g. {@code @PostLoad} / {@code @AuthenticationPrincipal})
     * must not treat sibling {@code String} args as proven sources.
     */
    public static boolean isProvenSourceParameterType(String type) {
        if (isHttpRequestParameterType(type)) {
            return true;
        }
        if (type == null || type.isEmpty()) {
            return false;
        }
        String base = type.split("<")[0].trim();
        for (String candidate : FILE_UPLOAD_TYPES) {
            if (base.equals(candidate) || base.endsWith("." + candidate)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Listener-style entries (MQ/RPC/scheduled/deserialization) may taint every
     * parameter. WEB/FILE entries may only taint {@link #isProvenSourceParameterType}.
     */
    public static boolean allowsAllParameterTaint(SourceKind kind) {
        return kind == SourceKind.RPC
                || kind == SourceKind.MQ
                || kind == SourceKind.SCHEDULED
                || kind == SourceKind.DESERIALIZATION;
    }

    /**
     * 链首入口分类。
     *
     * @param webSources   Web 源收集结果（非空即有 Web 输入）
     * @param paramList    方法形参
     * @param fullCode     类源码文本（可空，用于注解启发式）
     * @param assumedSource 是否发生了全参回退
     */
    public static SourceKind classify(Map<String, String> webSources,
                                      List<CodeParser.ParameterInfo> paramList,
                                      String fullCode,
                                      boolean assumedSource) {
        return classify(webSources, paramList, fullCode, assumedSource, null);
    }

    /**
     * 链首入口分类（TODO-023 收口：优先读框架模型包 source 条目的 marker，包缺失/无命中回落内置标记）。
     *
     * <p>包是内置标记的超集：包命中与内置命中对同一份代码给出相同 SourceKind，
     * 包仅在覆盖新框架（包新增条目）时产生增量判定。</p>
     *
     * @param frameworkSourceEntries 框架模型包 source 条目（可空；空即走内置标记）
     */
    public static SourceKind classify(Map<String, String> webSources,
                                      List<CodeParser.ParameterInfo> paramList,
                                      String fullCode,
                                      boolean assumedSource,
                                      List<com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry> frameworkSourceEntries) {
        if (webSources != null && !webSources.isEmpty()) {
            return SourceKind.WEB_REQUEST;
        }
        if (paramList != null) {
            for (CodeParser.ParameterInfo param : paramList) {
                if (hasType(param, FILE_UPLOAD_TYPES)) {
                    return SourceKind.FILE_UPLOAD;
                }
            }
            for (CodeParser.ParameterInfo param : paramList) {
                if (isHttpRequestParameterType(param != null ? param.getType() : null)) {
                    return SourceKind.WEB_REQUEST;
                }
            }
        }
        if (fullCode != null && !fullCode.isEmpty()) {
            if (frameworkSourceEntries != null && !frameworkSourceEntries.isEmpty()) {
                SourceKind packKind = matchFrameworkSourceEntries(fullCode, frameworkSourceEntries);
                if (packKind != null) {
                    return packKind;
                }
            }
            if (containsAny(fullCode, MQ_MARKERS)) {
                return SourceKind.MQ;
            }
            if (containsAny(fullCode, RPC_MARKERS)) {
                return SourceKind.RPC;
            }
            if (containsAny(fullCode, SCHEDULED_MARKERS)) {
                return SourceKind.SCHEDULED;
            }
            if (containsAny(fullCode, DESERIALIZATION_MARKERS)) {
                return SourceKind.DESERIALIZATION;
            }
            if (containsAny(fullCode, WEB_MARKERS)) {
                return SourceKind.WEB_REQUEST;
            }
        }
        if (assumedSource) {
            return SourceKind.ASSUMED_ALL_PARAMS;
        }
        return paramList == null || paramList.isEmpty() ? SourceKind.UNKNOWN : SourceKind.ASSUMED_ALL_PARAMS;
    }

    /** 包条目命中优先级与内置顺序一致（MQ → RPC → SCHEDULED → DESERIALIZATION → WEB_REQUEST），保证确定性。 */
    private static SourceKind matchFrameworkSourceEntries(String fullCode,
            List<com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry> entries) {
        SourceKind[] precedence = {SourceKind.MQ, SourceKind.RPC, SourceKind.SCHEDULED,
                SourceKind.DESERIALIZATION, SourceKind.WEB_REQUEST};
        for (SourceKind kind : precedence) {
            for (com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry entry : entries) {
                if (entry == null || !kind.name().equals(entry.getSourceKind())) {
                    continue;
                }
                for (String marker : entry.getMarkers()) {
                    if (marker != null && !marker.isEmpty() && containsMarker(fullCode, marker)) {
                        return kind;
                    }
                }
            }
        }
        return null;
    }

    private static boolean hasType(CodeParser.ParameterInfo param, String[] candidates) {
        if (param == null || param.getType() == null) {
            return false;
        }
        String base = param.getType().split("<")[0].trim();
        for (String candidate : candidates) {
            if (base.equals(candidate) || base.endsWith("." + candidate)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isHttpRequestParameterType(String type) {
        if (type == null || type.isEmpty()) {
            return false;
        }
        String base = type.split("<")[0].trim();
        return base.contains("HttpServletRequest") || base.contains("ServletRequest")
                || base.contains("WebRequest")
                || base.contains("ServerWebExchange")
                || base.contains("ServerHttpRequest")
                // Vert.x（J04-1）：路由/请求上下文形参即 Web 入口载体
                || base.contains("RoutingContext")
                || base.contains("HttpServerRequest")
                || base.endsWith("Authentication")
                || base.endsWith("AuthenticationPrincipal")
                || base.contains(".Authentication")
                || base.contains("AuthenticationPrincipal");
    }

    private static boolean containsAny(String text, String[] markers) {
        for (String marker : markers) {
            if (containsMarker(text, marker)) {
                return true;
            }
        }
        return false;
    }

    /** 短名 `@KafkaListener` 与全限定 `@org.springframework.kafka.annotation.KafkaListener` 都算命中。 */
    private static boolean containsMarker(String text, String marker) {
        if (text.contains(marker)) {
            return true;
        }
        if (marker.startsWith("@") && marker.length() > 1) {
            String name = marker.substring(1);
            return text.contains("." + name + "(") || text.contains("." + name + " ")
                    || text.contains("." + name + "\n");
        }
        return false;
    }
}
