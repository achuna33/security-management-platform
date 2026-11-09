package com.codeaudit.code_audit_backend.audit.patrol.coverage;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import lombok.extern.slf4j.Slf4j;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * TODO-212/PR-G（TODO-219）：业务流清单提取器——BUSINESS_LOGIC 的「流程」审计单元供给。
 *
 * <p>缺口背景（方案 G6 前半）：入口清单是单入口粒度，「跳步」「检查与扣减非原子」在
 * 决策树里有判定标准但没有对应审计单元与确定性信号。本提取器按资源词聚合写操作入口，
 * 对每个入口的方法体提取状态迁移信号：</p>
 * <ul>
 *   <li><b>跳步信号</b>：{@code setStatus(X)} 之前无状态读取/比对（{@code getStatus()==} /
 *       {@code status.equals}）——状态可从任意值直达 X（无前置状态校验）；</li>
 *   <li><b>非原子信号</b>：方法内有「读-判-写」状态形态，而文件内无锁原语/版本号/事务注解
 *       （@Version/synchronized/Lock/@Transactional）——check 与 update 存在竞态窗口。</li>
 * </ul>
 *
 * <p>纪律：信号只做排序与 prompt 提示（确定性候选 → LLM 论证），不直接产 finding；
 * 提取不到 setStatus 的资源不入清单（无状态语义的写面不构成流程）。</p>
 */
@Slf4j
public final class EntryFlowExtractor {

    private static final int MAX_FLOWS = 50;
    private static final int MAX_STEPS_PER_FLOW = 12;
    private static final int MAX_FILE_BYTES = 512 * 1024;
    private static final int MAX_METHOD_BODY_LINES = 120;

    private static final Pattern SET_STATUS = Pattern.compile(
            "\\.set(Status|State|Step)\\s*\\(\\s*([A-Za-z_][\\w.]*)");
    private static final Pattern STATUS_PRECHECK = Pattern.compile(
            "\\.get(Status|State|Step)\\s*\\(|\\bstatus\\s*==|\\bstate\\s*==|\\bstatus\\.equals|\\bstate\\.equals|\\bstep\\s*==");
    private static final Pattern ATOMIC_GUARD = Pattern.compile(
            "@Version\\b|synchronized\\b|java\\.util\\.concurrent\\.locks|@Transactional\\b|\\.lock\\s*\\(|forUpdate|FOR UPDATE",
            Pattern.CASE_INSENSITIVE);
    /** 写操作入口甄别（路由/方法名）。 */
    private static final Pattern WRITE_HINT = Pattern.compile(
            "^(?:save|create|add|update|delete|remove|cancel|pay|ship|confirm|submit|close|refund|audit|approve|reject)",
            Pattern.CASE_INSENSITIVE);

    /** 单步骤：入口 + 状态迁移信号。 */
    public static final class FlowStep {
        public final EntryRecord entry;
        public final String transitionExpr; // setStatus(PAID) 形态；无状态迁移为 null
        public final boolean hasPrecheck;   // 迁移前有状态读取/比对
        public final boolean nonAtomic;     // 读-判-写且文件无锁原语

        FlowStep(EntryRecord entry, String transitionExpr, boolean hasPrecheck, boolean nonAtomic) {
            this.entry = entry;
            this.transitionExpr = transitionExpr;
            this.hasPrecheck = hasPrecheck;
            this.nonAtomic = nonAtomic;
        }
    }

    /** 单业务流：同资源写操作入口组 + 聚合信号。 */
    public static final class FlowUnit {
        public final String resource;
        public final String logicalId;
        public final List<FlowStep> steps = new ArrayList<FlowStep>();

        FlowUnit(String resource) {
            this.resource = resource;
            this.logicalId = "flow:" + resource;
        }

        public boolean hasSkipStepSignal() {
            for (FlowStep step : steps) {
                if (step.transitionExpr != null && !step.hasPrecheck) {
                    return true;
                }
            }
            return false;
        }

        public boolean hasNonAtomicSignal() {
            for (FlowStep step : steps) {
                if (step.nonAtomic) {
                    return true;
                }
            }
            return false;
        }
    }

    private EntryFlowExtractor() {
    }

    /** 从制品 + 入口清单提取业务流（写入口按资源词分组；无状态迁移的资源剔除）。 */
    public static List<FlowUnit> extract(ProjectArchiveSession session, List<EntryRecord> entries) {
        List<FlowUnit> flows = new ArrayList<FlowUnit>();
        if (session == null || !session.isZipReady() || entries == null || entries.isEmpty()) {
            return flows;
        }
        Map<String, FlowUnit> byResource = new LinkedHashMap<String, FlowUnit>();
        Map<String, String> fileCache = new LinkedHashMap<String, String>();
        try {
            for (EntryRecord entry : entries) {
                if (byResource.size() >= MAX_FLOWS) {
                    break;
                }
                if (!isWriteEntry(entry)) {
                    continue;
                }
                String resource = resourceOf(entry);
                if (resource.isEmpty()) {
                    continue;
                }
                String source = readFileOnce(session, entry.getFilePath(), fileCache);
                if (source == null) {
                    continue;
                }
                String methodBody = methodBodyOf(source, entry);
                if (methodBody == null) {
                    continue;
                }
                String transition = findTransition(methodBody);
                if (transition == null) {
                    continue; // 无状态迁移的写入口不构成流程步骤
                }
                FlowUnit flow = byResource.get(resource);
                if (flow == null) {
                    flow = new FlowUnit(resource);
                    byResource.put(resource, flow);
                }
                if (flow.steps.size() >= MAX_STEPS_PER_FLOW) {
                    continue;
                }
                boolean precheck = STATUS_PRECHECK.matcher(methodBody).find();
                boolean nonAtomic = !precheck && !ATOMIC_GUARD.matcher(source).find();
                flow.steps.add(new FlowStep(entry, transition, precheck, nonAtomic));
            }
        } catch (Exception e) {
            log.warn("[EntryFlow] 业务流提取异常（返回已提取部分）: {}", e.getMessage());
        }
        flows.addAll(byResource.values());
        return flows;
    }

    private static boolean isWriteEntry(EntryRecord entry) {
        String verb = entry.getHttpMethod() != null ? entry.getHttpMethod().toUpperCase() : "";
        if ("POST".equals(verb) || "PUT".equals(verb) || "DELETE".equals(verb) || "PATCH".equals(verb)) {
            return true;
        }
        String method = entry.getMethodName() != null ? entry.getMethodName() : "";
        return WRITE_HINT.matcher(method).find();
    }

    /** 资源词：路由首段优先，回落类名去 Controller 后缀小写。 */
    static String resourceOf(EntryRecord entry) {
        String route = entry.getRoute();
        if (route != null && !route.trim().isEmpty()) {
            String r = route.trim();
            if (!r.startsWith("/")) {
                r = "/" + r;
            }
            int second = r.indexOf('/', 1);
            String seg = second > 0 ? r.substring(1, second) : r.substring(1);
            if (!seg.isEmpty() && !seg.startsWith("{")) {
                return seg.toLowerCase();
            }
        }
        String className = entry.getClassName();
        if (className != null && className.endsWith("Controller")) {
            return className.substring(0, className.length() - "Controller".length()).toLowerCase();
        }
        return className != null ? className.toLowerCase() : "";
    }

    private static String readFileOnce(ProjectArchiveSession session, String filePath,
                                       Map<String, String> cache) {
        if (filePath == null) {
            return null;
        }
        String cached = cache.get(filePath);
        if (cached != null) {
            return cached.isEmpty() ? null : cached;
        }
        String text = session.readEntryText(filePath, MAX_FILE_BYTES);
        cache.put(filePath, text != null ? text : "");
        return text;
    }

    /** 方法体提取：签名行（方法名+「(」最近 entry 行）起，括号/花括号计数到方法闭合。 */
    private static String methodBodyOf(String source, EntryRecord entry) {
        String[] lines = source.split("\n", -1);
        Pattern signature = Pattern.compile("\\b" + Pattern.quote(
                entry.getMethodName() != null ? entry.getMethodName() : "") + "\\s*\\(");
        int start = -1;
        int best = Integer.MAX_VALUE;
        for (int i = 0; i < lines.length; i++) {
            if (signature.matcher(lines[i]).find()) {
                int distance = Math.abs(i + 1 - entry.getLine());
                if (distance < best) {
                    best = distance;
                    start = i;
                }
            }
        }
        if (start < 0) {
            return null;
        }
        StringBuilder body = new StringBuilder();
        int braces = 0;
        boolean opened = false;
        for (int i = start; i < lines.length && i <= start + MAX_METHOD_BODY_LINES; i++) {
            body.append(lines[i]).append('\n');
            for (int c = 0; c < lines[i].length(); c++) {
                char ch = lines[i].charAt(c);
                if (ch == '{') {
                    braces++;
                    opened = true;
                } else if (ch == '}') {
                    braces--;
                }
            }
            if (opened && braces <= 0) {
                break;
            }
        }
        return body.toString();
    }

    private static String findTransition(String methodBody) {
        Matcher m = SET_STATUS.matcher(methodBody);
        if (!m.find()) {
            return null;
        }
        String raw = m.group(0);
        return raw.length() > 80 ? raw.substring(0, 80) : raw;
    }
}
