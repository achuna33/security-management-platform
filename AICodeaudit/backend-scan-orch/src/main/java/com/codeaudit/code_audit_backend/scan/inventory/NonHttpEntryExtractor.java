package com.codeaudit.code_audit_backend.scan.inventory;

import com.codeaudit.code_audit_backend.utils.JavaParsers;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import lombok.extern.slf4j.Slf4j;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * TODO-212/PR-H（TODO-220）：非 HTTP 入口提取器——MQ 监听器/定时任务/RPC/GQL。
 *
 * <p>缺口背景（方案 G6 后半）：无会话上下文的入口（MQ 消费者直接执行业务、定时任务
 * 无调用方鉴权、Dubbo/gRPC 服务端方法被网页层误信）是经典越权源，但入口清单只覆盖
 * Web 形态。本提取器把注解形态的非 HTTP 入口并轨 {@code entry_inventory}
 * （{@code noSessionContext} 画像标记 + 优先级加权），P0 限注解/AST 形态
 * （配置式如老 Dubbo XML 由 FrameworkConfigEntryRegistry 承载）。</p>
 *
 * <p>覆盖形态：{@code @RabbitListener/@KafkaListener/@JmsListener/@StreamListener}
 * 消费方法；{@code @Scheduled} 方法与 Quartz Job（implements Job/extends QuartzJobBean
 * 的公开方法）；Dubbo {@code @Service}（import 门控防 Spring @Service 撞名）与 gRPC
 * （implements BindableService）公开方法；GraphQL（implements GraphQLResolver 或
 * {@code @QueryMapping/@MutationMapping/@SchemaMapping} 方法）。</p>
 */
@Slf4j
public final class NonHttpEntryExtractor {

    private NonHttpEntryExtractor() {
    }

    private static final Set<String> MQ_LISTENER_ANNOTATIONS = new HashSet<String>();
    private static final Set<String> GRAPHQL_METHOD_ANNOTATIONS = new HashSet<String>();

    static {
        MQ_LISTENER_ANNOTATIONS.add("RabbitListener");
        MQ_LISTENER_ANNOTATIONS.add("KafkaListener");
        MQ_LISTENER_ANNOTATIONS.add("JmsListener");
        MQ_LISTENER_ANNOTATIONS.add("StreamListener");
        MQ_LISTENER_ANNOTATIONS.add("RabbitHandler");
        GRAPHQL_METHOD_ANNOTATIONS.add("QueryMapping");
        GRAPHQL_METHOD_ANNOTATIONS.add("MutationMapping");
        GRAPHQL_METHOD_ANNOTATIONS.add("SchemaMapping");
        GRAPHQL_METHOD_ANNOTATIONS.add("SubscriptionMapping");
    }

    /** Dubbo @Service 的合法 import 前缀（防 Spring @Service 撞名——J04-1 判定纪律）。 */
    private static final String DUBBO_SERVICE_IMPORT_ORG = "org.apache.dubbo.config.annotation.Service";
    private static final String DUBBO_SERVICE_IMPORT_ALIBABA = "com.alibaba.dubbo.config.annotation.Service";

    public static List<EntryRecord> extract(String source, String filePath) {
        List<EntryRecord> entries = new ArrayList<EntryRecord>();
        if (source == null || source.trim().isEmpty()) {
            return entries;
        }
        try {
            ParseResult<CompilationUnit> parsed = JavaParsers.light().parse(source);
            if (!parsed.isSuccessful() || !parsed.getResult().isPresent()) {
                return entries;
            }
            CompilationUnit cu = parsed.getResult().get();
            boolean dubboService = hasImport(cu, DUBBO_SERVICE_IMPORT_ORG)
                    || hasImport(cu, DUBBO_SERVICE_IMPORT_ALIBABA);
            for (ClassOrInterfaceDeclaration clazz : cu.findAll(ClassOrInterfaceDeclaration.class)) {
                extractClass(clazz, filePath, dubboService, entries);
            }
        } catch (Exception e) {
            // 单文件解析失败跳过（尽力而为语义，与 AnnotationRouteEntryExtractor 同纪律）
        }
        return entries;
    }

    private static void extractClass(ClassOrInterfaceDeclaration clazz, String filePath,
                                     boolean dubboService, List<EntryRecord> out) {
        String className = clazz.getNameAsString();
        boolean scheduledClass = false;
        boolean rpcService = dubboService && hasAnnotation(clazz, "Service");
        boolean grpcService = implementsInterface(clazz, "BindableService");
        boolean graphqlClass = implementsInterface(clazz, "GraphQLResolver")
                || implementsInterface(clazz, "GraphQLQueryResolver")
                || implementsInterface(clazz, "GraphQLMutationResolver");
        boolean quartzJob = implementsInterface(clazz, "Job") || extendsType(clazz, "QuartzJobBean");

        for (MethodDeclaration method : clazz.getMethods()) {
            if (!method.isPublic()) {
                continue;
            }
            EntryRecord.EntryKind kind = null;
            String framework = null;
            if (hasAnyAnnotation(method, MQ_LISTENER_ANNOTATIONS)) {
                kind = EntryRecord.EntryKind.MQ_LISTENER;
                framework = "mq-listener";
            } else if (hasAnnotation(method, "Scheduled")) {
                kind = EntryRecord.EntryKind.SCHEDULED_JOB;
                framework = "scheduled";
            } else if ((grpcService || rpcService) && !isLifecycle(method)) {
                kind = EntryRecord.EntryKind.RPC_SERVICE;
                framework = grpcService ? "grpc" : "dubbo";
            } else if (quartzJob && !isLifecycle(method)) {
                kind = EntryRecord.EntryKind.SCHEDULED_JOB;
                framework = "quartz";
                scheduledClass = true;
            } else if (graphqlClass || hasAnyAnnotation(method, GRAPHQL_METHOD_ANNOTATIONS)) {
                kind = EntryRecord.EntryKind.GRAPHQL_RESOLVER;
                framework = "graphql";
            } else if (isDataDrivenExec(method)) {
                // round2 修复（miss-analysis 杠杆 6 最小形态）：数据驱动反射执行点——
                // invokeTarget/glueSource 类"值来自持久化配置/请求、经反射执行"的消费端
                // （RuoYi JobInvokeUtil.invokeMethod 实测形态）。本提取器整体受
                // nonHttpEntriesEnabled 开关约束（默认关，清单形态零变化）；单入口审计
                // 模型对"上游写入→配置改写→二次入口"链式形态的完整覆盖由链融合（TODO-153）承载。
                kind = EntryRecord.EntryKind.DATA_DRIVEN_EXEC;
                framework = "data-driven-exec";
            }
            if (kind == null) {
                continue;
            }
            out.add(build(method, className, kind, framework, filePath));
        }
        if (scheduledClass) {
            log.debug("[NonHttpEntry] Quartz Job 类入口提取 file={} class={}", filePath, className);
        }
    }

    /** 反射执行点判据：方法体含 Method.invoke 调用（含 Method/Field 解析形态的粗近似）。 */
    private static boolean isDataDrivenExec(MethodDeclaration method) {
        if (!method.getBody().isPresent()) {
            return false;
        }
        String body = method.getBody().get().toString();
        return body.contains(".invoke(");
    }

    private static EntryRecord build(MethodDeclaration method, String className,
                                     EntryRecord.EntryKind kind, String framework, String filePath) {
        EntryRecord record = new EntryRecord();
        record.setFramework(framework);
        record.setEntryKind(kind);
        record.setHttpMethod(null);
        record.setRoute(null);
        record.setClassName(className);
        record.setMethodName(method.getNameAsString());
        int line = method.getBegin().isPresent() ? method.getBegin().get().line : 0;
        record.setLine(line);
        record.setFilePath(filePath);
        record.setLogicalId(filePath + "#" + method.getNameAsString() + "#" + line);
        EntryRecord.ParamProfile profile = new EntryRecord.ParamProfile();
        profile.setNoSessionContext(true);
        profile.setWriteOperation(isWriteName(method.getNameAsString()));
        record.setParamProfile(profile);
        // 优先级：无会话上下文 +2 ×（写面 +2 / 命令式 +1）——高于普通读入口（1）、低于 admin 面
        int score = 3 + (profile.isWriteOperation() ? 2 : 0);
        record.setPriorityScore(score);
        return record;
    }

    private static boolean isWriteName(String name) {
        if (name == null) {
            return false;
        }
        String n = name.toLowerCase();
        return n.startsWith("save") || n.startsWith("create") || n.startsWith("add")
                || n.startsWith("update") || n.startsWith("delete") || n.startsWith("remove")
                || n.startsWith("cancel") || n.startsWith("pay") || n.startsWith("refund")
                || n.startsWith("send") || n.startsWith("push") || n.startsWith("execute")
                || n.startsWith("handle") || n.startsWith("process");
    }

    private static boolean isLifecycle(MethodDeclaration method) {
        String name = method.getNameAsString();
        return "equals".equals(name) || "hashCode".equals(name) || "toString".equals(name)
                || "getServiceDescriptor".equals(name) || "bindService".equals(name);
    }

    private static boolean hasAnnotation(MethodDeclaration method, String name) {
        return method.getAnnotationByName(name).isPresent();
    }

    private static boolean hasAnyAnnotation(MethodDeclaration method, Set<String> names) {
        for (String name : names) {
            if (method.getAnnotationByName(name).isPresent()) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasAnnotation(ClassOrInterfaceDeclaration clazz, String name) {
        return clazz.getAnnotationByName(name).isPresent();
    }

    private static boolean implementsInterface(ClassOrInterfaceDeclaration clazz, String simpleName) {
        for (com.github.javaparser.ast.type.ClassOrInterfaceType type : clazz.getImplementedTypes()) {
            if (simpleName.equals(type.getNameAsString())) {
                return true;
            }
        }
        return false;
    }

    private static boolean extendsType(ClassOrInterfaceDeclaration clazz, String simpleName) {
        if (clazz.getExtendedTypes().isEmpty()) {
            return false;
        }
        return simpleName.equals(clazz.getExtendedTypes().get(0).getNameAsString());
    }

    private static boolean hasImport(CompilationUnit cu, String importName) {
        return cu.getImports().stream().anyMatch(imp -> importName.equals(imp.getNameAsString()));
    }
}
