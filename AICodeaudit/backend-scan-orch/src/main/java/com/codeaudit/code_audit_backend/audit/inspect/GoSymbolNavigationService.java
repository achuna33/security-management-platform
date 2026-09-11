package com.codeaudit.code_audit_backend.audit.inspect;

import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.GoSymbolAtResponse;
import com.codeaudit.code_audit_backend.neo4j.entity.Method;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Go「跳转到定义」消歧（Inspect SPI：Server 门面聚合 Worker 语法解析 + Neo4j 图符号表）。
 *
 * <p>链路：Worker symbol-at 定位偏移处标识符（语法级）→
 * 本文件声明命中直接返回行号；否则按方法名取图内候选，依序消歧：
 * 同文件 → 同目录（Go 一目录一包）→ 限定部匹配包名 → 全局唯一；
 * 都不唯一则返回 ambiguous + 候选列表，由前端提示用户。
 * 类型/外部依赖不在 Method 图内，按 not-found 返回可读原因。
 */
@Service
@RequiredArgsConstructor
public class GoSymbolNavigationService {

    private final GoDeepWorkerClient goDeepWorkerClient;
    private final MethodRepository methodRepository;

    public Map<String, Object> resolve(Long projectId, String entryName, String sourceText, int offset) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        if (!StringUtils.hasText(entryName)) {
            return failure(body, "bad-request", "entryName 不能为空");
        }
        GoSymbolAtResponse symbol;
        try {
            symbol = goDeepWorkerClient.symbolAt(entryName, sourceText, offset);
        } catch (Exception workerFailure) {
            return failure(body, "worker-unavailable",
                    "go-analysis-worker 未启用或不可达：" + workerFailure.getMessage());
        }
        if (symbol == null || !symbol.isFound() || !StringUtils.hasText(symbol.getName())) {
            return failure(body, "symbol-not-found",
                    symbol != null && StringUtils.hasText(symbol.getMessage())
                            ? symbol.getMessage() : "偏移处未解析到标识符");
        }
        body.put("symbol", symbol.getName());
        body.put("kind", symbol.getKind());

        // 本文件声明（函数/类型）：直接跳行，无需图查询
        if (symbol.declLineOrZero() > 0) {
            body.put("found", true);
            body.put("sameFile", true);
            body.put("entryName", entryName);
            body.put("line", symbol.declLineOrZero());
            return body;
        }
        // 限定部（包别名/接收者变量）无法映射到 Method 图，给可读原因
        if ("qualifier".equals(symbol.getKind())) {
            return failure(body, "not-navigable", "限定名（包别名或接收者变量）不支持跳转，请点击方法名");
        }

        List<Method> candidates;
        try {
            candidates = methodRepository.findGoMethodCandidatesByName(projectId, symbol.getName());
        } catch (Exception graphFailure) {
            return failure(body, "graph-error", "调用图查询失败：" + graphFailure.getMessage());
        }
        if (candidates == null || candidates.isEmpty()) {
            return failure(body, "not-found",
                    "图内未找到该方法（可能来自外部依赖、类型定义或未入图文件，需先完成 GO_DEEP 扫描）");
        }

        Method target = disambiguate(candidates, entryName, symbol.getBase());
        if (target == null) {
            body.put("found", false);
            body.put("reason", "ambiguous");
            body.put("candidates", candidateSummaries(candidates));
            return body;
        }
        body.put("found", true);
        body.put("sameFile", entryName.equals(target.getFile()));
        body.put("entryName", target.getFile());
        body.put("line", target.getStartLine() != null ? target.getStartLine() : 0);
        body.put("receiverType", target.getReceiverType());
        return body;
    }

    /** 消歧优先级：同文件 → 同目录（同包近似）→ base 匹配包名 → 全局唯一。 */
    private Method disambiguate(List<Method> candidates, String entryName, String base) {
        String entryDir = directoryOf(entryName);

        Method sameFile = uniqueOrNull(filter(candidates,
                candidate -> entryName.equals(candidate.getFile())));
        if (sameFile != null) {
            return sameFile;
        }
        Method sameDir = uniqueOrNull(filter(candidates,
                candidate -> entryDir.equals(directoryOf(candidate.getFile()))
                        && !entryName.equals(candidate.getFile())));
        if (sameDir != null) {
            return sameDir;
        }
        if (StringUtils.hasText(base)) {
            String trimmed = base.trim();
            Method byPackage = uniqueOrNull(filter(candidates,
                    candidate -> matchesPackageName(candidate.getPackageName(), trimmed)));
            if (byPackage != null) {
                return byPackage;
            }
        }
        return uniqueOrNull(candidates);
    }

    private boolean matchesPackageName(String packageName, String base) {
        if (!StringUtils.hasText(packageName)) {
            return false;
        }
        return packageName.equals(base) || packageName.endsWith("/" + base);
    }

    private static List<Method> filter(List<Method> rows,
            java.util.function.Predicate<Method> predicate) {
        List<Method> matched = new ArrayList<Method>();
        for (Method row : rows) {
            if (predicate.test(row)) {
                matched.add(row);
            }
        }
        return matched;
    }

    private static Method uniqueOrNull(List<Method> rows) {
        return rows.size() == 1 ? rows.get(0) : null;
    }

    private static List<Map<String, Object>> candidateSummaries(List<Method> rows) {
        List<Map<String, Object>> summaries = new ArrayList<Map<String, Object>>();
        for (Method row : rows) {
            Map<String, Object> summary = new LinkedHashMap<String, Object>();
            summary.put("name", row.getName());
            summary.put("receiverType", row.getReceiverType());
            summary.put("file", row.getFile());
            summary.put("packageName", row.getPackageName());
            summaries.add(summary);
        }
        return summaries;
    }

    private static Map<String, Object> failure(Map<String, Object> body, String reason, String message) {
        body.put("found", false);
        body.put("reason", reason);
        body.put("message", message);
        return body;
    }

    private static String directoryOf(String path) {
        if (path == null) {
            return "";
        }
        int index = path.lastIndexOf('/');
        return index >= 0 ? path.substring(0, index) : "";
    }
}
