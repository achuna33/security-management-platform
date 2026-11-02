package com.codeaudit.code_audit_backend.audit.patrol;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;

/**
 * A5/TODO-163 方向二：SAST 只读传感器（巡检工具集新增）。
 *
 * <ul>
 *   <li>{@code run_sast_rules(scope, ruleKey?)}——查询<b>既有</b> finding 库与规则命中
 *       （S8/方案 08 G2 定义：只读、不触发全量重扫），支撑提交前去重判定
 *       「新发现 or 已知变体」与证据锚点引用（行号/规则/判定/可信度）；</li>
 *   <li>{@code get_finding(id)}——按 id 取单条 finding 详情（含链/判定摘要截断）。</li>
 * </ul>
 *
 * <p>作用域守门与 {@code UnitScopedTools} 同语义：请求范围必须落在当前巡检单元的
 * 文件域内，越界返回 {@code SCOPE_DENIED}（可观测、留痕），绝不静默放行；
 * 两工具均只读（无写盘/写库/HTTP 自调用），输出经巡检场景的字符上限统一截断。</p>
 */
final class SastSensorTools {

    /** 一次返回的 finding 上限（防大项目刷屏；超出如实标注总数）。 */
    private static final int MAX_FINDINGS = 20;

    /** 单条详情各文本字段的截断上限。 */
    private static final int MAX_FIELD_CHARS = 600;

    /** A5 成本闸：单元级传感器调用上限（评审新增——防 CPU/时长寿险；缓存命中不计次）。 */
    static final int DEFAULT_MAX_CALLS_PER_UNIT = 6;

    private SastSensorTools() {
    }

    /**
     * A5/TODO-163 方向四：单元级传感器预算——调用计数上限 + 同参结果缓存。
     * <ul>
     *   <li>上限：达到后诚实拒绝（SENSOR_BUDGET_EXHAUSTED）并指引基于既有证据作答，
     *       不静默截断不重试引导；</li>
     *   <li>缓存：同参数（scope+ruleKey / id）命中直接复用（标注 cached），命中不计次——
     *       重复问同一范围零边际成本。</li>
     * </ul>
     * 预算随巡检单元创建（每入口一个实例），工具调用产出经 AgentToolbox 字符上限二次钳制。
     */
    static final class SensorBudget {
        private final int maxCalls;
        private final Map<String, String> cache = new HashMap<String, String>();
        private int calls;

        SensorBudget(int maxCalls) {
            this.maxCalls = Math.max(1, maxCalls);
        }

        String executeCached(String key, java.util.function.Supplier<String> execution) {
            String cached = cache.get(key);
            if (cached != null) {
                return cached + "\n(cached：同参数复用，未消耗调用次数)";
            }
            if (calls >= maxCalls) {
                return "SENSOR_BUDGET_EXHAUSTED: 该单元传感器调用已达上限 " + maxCalls
                        + "（A5 成本闸）。请基于已获取的命中清单/详情与预加载源码作答，不要重试本工具。";
            }
            calls++;
            String result = execution.get();
            cache.put(key, result);
            return result;
        }

        int usedCalls() {
            return calls;
        }
    }

    /** 每巡检单元一个预算（默认上限 {@link #DEFAULT_MAX_CALLS_PER_UNIT}）。 */
    static SensorBudget newBudget() {
        return new SensorBudget(DEFAULT_MAX_CALLS_PER_UNIT);
    }

    static AgentToolbox.Tool runSastRules(VulnerabilityRepository repository,
                                          Long projectId,
                                          Set<String> allowedFiles,
                                          SensorBudget budget) {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "run_sast_rules";
            }

            @Override
            public String description() {
                return "只读查询本项目既有 SAST/引擎发现在当前巡检单元文件域内的命中记录"
                        + "（不触发重新扫描）。可选参数 scope：聚焦文件（单个或数组，须在当前入口"
                        + "单元范围内）；可选 ruleKey：按漏洞类型/规则关键字过滤（不区分大小写）。"
                        + "返回 id/文件:行/类型/严重度/判定/可信度/来源清单与总数——用于判断"
                        + "「待提交发现是新的还是已知变体」并引用 SAST 行号作证据锚点。";
            }

            @Override
            public JSONObject parametersSchema() {
                JSONObject schema = new JSONObject();
                schema.put("type", "object");
                JSONObject properties = new JSONObject();
                JSONObject scope = new JSONObject();
                scope.put("type", "array");
                scope.put("description", "聚焦文件路径列表（可省略=整个当前入口单元范围）");
                properties.put("scope", scope);
                JSONObject ruleKey = new JSONObject();
                ruleKey.put("type", "string");
                ruleKey.put("description", "漏洞类型/规则关键字（可省略=全部类型）");
                properties.put("ruleKey", ruleKey);
                schema.put("properties", properties);
                return schema;
            }

            @Override
            public String execute(Map<String, Object> args) {
                Set<String> scope = resolveScope(args.get("scope"), allowedFiles);
                if (scope == null) {
                    return denied("run_sast_rules");
                }
                String ruleKey = args.get("ruleKey") instanceof String
                        ? ((String) args.get("ruleKey")).trim() : null;
                String cacheKey = "list:" + new java.util.TreeSet<String>(scope) + "|"
                        + (ruleKey == null ? "" : ruleKey.toLowerCase());
                return budget.executeCached(cacheKey, () -> doRunSastRules(scope, ruleKey));
            }

            private String doRunSastRules(Set<String> scope, String ruleKey) {
                List<Vulnerability> all;
                try {
                    all = repository.findByProjectId(projectId);
                } catch (Exception e) {
                    return "SAST_SENSOR_ERROR: finding 库查询失败：" + e.getMessage();
                }
                StringBuilder out = new StringBuilder();
                int total = 0;
                int shown = 0;
                for (Vulnerability v : all) {
                    if (v == null || v.getFile() == null) {
                        continue;
                    }
                    if (!matchesScope(v.getFile(), scope)) {
                        continue;
                    }
                    if (ruleKey != null && !ruleKey.isEmpty()
                            && (v.getType() == null
                                    || !v.getType().toLowerCase().contains(ruleKey.toLowerCase()))) {
                        continue;
                    }
                    total++;
                    if (shown >= MAX_FINDINGS) {
                        continue;
                    }
                    shown++;
                    out.append("#").append(v.getId())
                            .append(" ").append(v.getFile()).append(":").append(v.getLine())
                            .append(" ").append(v.getType() != null ? v.getType() : "-")
                            .append(" ").append(v.getSeverity() != null ? v.getSeverity() : "-")
                            .append(" 判定=").append(v.getProofStatus() != null ? v.getProofStatus() : "-")
                            .append(" 可信度=").append(v.getConfidenceScore() != null
                                    ? v.getConfidenceScore() : "-")
                            .append(" 来源=").append(v.getDiscoverySource() != null
                                    && !v.getDiscoverySource().trim().isEmpty()
                                    ? v.getDiscoverySource() : "SAST")
                            .append("\n");
                }
                if (total == 0) {
                    return "当前范围内无既有命中记录（scope=" + scope.size() + " 个文件"
                            + (ruleKey != null && !ruleKey.isEmpty() ? "，ruleKey=" + ruleKey : "")
                            + "）。该区域 SAST 未报——提交新发现时可作为「SAST 缺席」对照引用。";
                }
                return "既有命中 total=" + total + (total > shown ? "（仅列前 " + shown + " 条）" : "")
                        + "\n" + out;
            }
        };
    }

    static AgentToolbox.Tool getFinding(VulnerabilityRepository repository,
                                        Long projectId,
                                        Set<String> allowedFiles,
                                        SensorBudget budget) {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "get_finding";
            }

            @Override
            public String description() {
                return "按 id 只读查询单条既有发现的详情（位置/类型/严重度/状态/判定/可信度/"
                        + "描述与链摘要截断）。id 须属于当前项目且该发现位于当前入口单元文件域内。";
            }

            @Override
            public JSONObject parametersSchema() {
                JSONObject schema = new JSONObject();
                schema.put("type", "object");
                JSONObject properties = new JSONObject();
                JSONObject id = new JSONObject();
                id.put("type", "number");
                id.put("description", "发现 id（来自 run_sast_rules 清单的 #id）");
                properties.put("id", id);
                schema.put("properties", properties);
                schema.put("required", new JSONArray(java.util.Collections.singletonList("id")));
                return schema;
            }

            @Override
            public String execute(Map<String, Object> args) {
                Long id = parseId(args.get("id"));
                if (id == null) {
                    return "参数错误：id 必须是数字";
                }
                return budget.executeCached("id:" + id, () -> doGetFinding(id));
            }

            private String doGetFinding(Long id) {
                Vulnerability v;
                try {
                    java.util.Optional<Vulnerability> found = repository.findById(id);
                    v = found.orElse(null);
                } catch (Exception e) {
                    return "SAST_SENSOR_ERROR: finding 查询失败：" + e.getMessage();
                }
                if (v == null || v.getProject() == null
                        || v.getProject().getId() == null
                        || !v.getProject().getId().equals(projectId)) {
                    return "未找到 id=" + id + " 的发现（项目内不存在）";
                }
                if (!matchesScope(v.getFile() != null ? v.getFile() : "", allowedFiles)) {
                    return denied("get_finding");
                }
                StringBuilder out = new StringBuilder();
                out.append("id=").append(v.getId())
                        .append(" 位置=").append(v.getFile()).append(":").append(v.getLine())
                        .append(" 方法=").append(v.getMethodName() != null ? v.getMethodName() : "-")
                        .append("\n类型=").append(v.getType() != null ? v.getType() : "-")
                        .append(" 严重度=").append(v.getSeverity() != null ? v.getSeverity() : "-")
                        .append(" 状态=").append(v.getStatus() != null ? v.getStatus() : "-")
                        .append(" 判定=").append(v.getProofStatus() != null ? v.getProofStatus() : "-")
                        .append(" 可信度=").append(v.getConfidenceScore() != null
                                ? v.getConfidenceScore() : "-")
                        .append(" 来源=").append(v.getDiscoverySource() != null
                                && !v.getDiscoverySource().trim().isEmpty()
                                ? v.getDiscoverySource() : "SAST")
                        .append("\n");
                if (v.getDescription() != null && !v.getDescription().trim().isEmpty()) {
                    out.append("描述: ").append(truncate(v.getDescription())).append("\n");
                }
                if (v.getCallGraph() != null && !v.getCallGraph().trim().isEmpty()) {
                    out.append("链摘要（截断）: ").append(truncate(v.getCallGraph())).append("\n");
                }
                return out.toString();
            }
        };
    }

    /** scope 参数解析：null/空 = 整个单元域；数组/单值须 ⊆ allowedFiles，否则返回 null（越界）。 */
    private static Set<String> resolveScope(Object raw, Set<String> allowedFiles) {
        if (raw == null) {
            return allowedFiles;
        }
        Set<String> requested = new java.util.LinkedHashSet<String>();
        if (raw instanceof List) {
            for (Object item : (List<?>) raw) {
                if (item != null) {
                    requested.add(String.valueOf(item).trim());
                }
            }
        } else if (raw instanceof String) {
            for (String part : ((String) raw).split("[,\\n]")) {
                if (!part.trim().isEmpty()) {
                    requested.add(part.trim());
                }
            }
        }
        for (String file : requested) {
            if (!matchesAnyAllowed(file, allowedFiles)) {
                return null;
            }
        }
        return requested;
    }

    private static boolean matchesScope(String findingFile, Set<String> scope) {
        return matchesAnyAllowed(findingFile, scope);
    }

    /** 路径匹配：精确相等，或互为后缀（制品相对路径 vs 简单名/带前缀形态差异）。 */
    private static boolean matchesAnyAllowed(String file, Set<String> allowed) {
        if (file == null || allowed == null || allowed.isEmpty()) {
            return false;
        }
        String normalized = file.startsWith("./") ? file.substring(2) : file;
        for (String candidate : allowed) {
            if (candidate == null || candidate.isEmpty()) {
                continue;
            }
            String normalizedCandidate = candidate.startsWith("./") ? candidate.substring(2) : candidate;
            if (normalized.equals(normalizedCandidate)
                    || normalized.endsWith("/" + normalizedCandidate)
                    || normalizedCandidate.endsWith("/" + normalized)) {
                return true;
            }
        }
        return false;
    }

    private static Long parseId(Object raw) {
        if (raw instanceof Number) {
            return Long.valueOf(((Number) raw).longValue());
        }
        if (raw instanceof String) {
            try {
                return Long.valueOf(((String) raw).trim());
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return null;
    }

    private static String truncate(String text) {
        return text.length() > MAX_FIELD_CHARS ? text.substring(0, MAX_FIELD_CHARS) + "…（截断）" : text;
    }

    private static String denied(String tool) {
        return "SCOPE_DENIED: 请求范围超出当前巡检单元文件域，已拒绝（工具 " + tool
                + "，只读传感器不得跨单元读取 finding 库）。请将 scope 限定在当前入口相关文件内。";
    }
}
