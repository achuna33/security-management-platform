package com.codeaudit.code_audit_backend.audit.ai.nativeagent.tools;

import com.codeaudit.code_audit_backend.audit.ai.nativeagent.AgentTool;
import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * S8/TODO-076：单元域白名单装饰器——巡检纪律（KD8 台账纪律）的工具侧落实。
 * read/grep/find 类工具的路径参数必须落在当前计划单元文件域内（+链上文件），
 * 越界 → SCOPE_DENIED（可观测、可记录），绝不静默放行。AI_MEM 场景不挂载本装饰器。
 */
public class UnitScopedTools implements AgentTool {

    public static final String DENIED_RESULT = "SCOPE_DENIED: 路径超出当前计划单元范围，"
            + "巡检范围漂移被拒绝（KD8 台账纪律）";

    /** 需要域校验的工具名（read/grep/find 家族）。 */
    private static final Set<String> SCOPED_TOOL_NAMES = Collections.unmodifiableSet(
            new HashSet<String>(Arrays.asList("read", "grep", "find", "expand_frontier_file",
                    "query_callers_file")));

    private final AgentTool delegate;
    /** 计划单元文件域 + 链上文件（仓库相对路径，前缀归一比较）。 */
    private volatile Set<String> allowedPrefixes;
    /** 越界记录（响亮失败：前端时间线标红 + 审计留痕）。 */
    private final List<String> denials = new CopyOnWriteArrayList<String>();

    public UnitScopedTools(AgentTool delegate, Set<String> allowedFiles) {
        this.delegate = delegate;
        this.allowedPrefixes = normalize(allowedFiles);
    }

    /** 切换单元域（逐单元派发时复用同一装饰器实例）。 */
    public void rebindScope(Set<String> allowedFiles) {
        this.allowedPrefixes = normalize(allowedFiles);
    }

    @Override
    public String name() {
        return delegate.name();
    }

    @Override
    public String description() {
        return delegate.description();
    }

    @Override
    public String execute(Map<String, Object> args) {
        if (SCOPED_TOOL_NAMES.contains(name()) && !inScope(pathArg(args))) {
            String denial = name() + ":" + pathArg(args);
            denials.add(denial);
            return DENIED_RESULT;
        }
        return delegate.execute(args);
    }

    public List<String> getDenials() {
        return Collections.unmodifiableList(denials);
    }

    private boolean inScope(String path) {
        if (!StringUtils.hasText(path)) {
            return true; // 无路径参数的工具调用（如全库 grep 禁止——由调用方不给空路径）
        }
        String normalized = normalizePath(path);
        for (String prefix : allowedPrefixes) {
            if (normalized.equals(prefix) || normalized.startsWith(prefix + "/")) {
                return true;
            }
        }
        return false;
    }

    private static String pathArg(Map<String, Object> args) {
        if (args == null) {
            return null;
        }
        Object path = args.get("path");
        if (path == null) {
            path = args.get("file");
        }
        return path == null ? null : String.valueOf(path);
    }

    private static Set<String> normalize(Set<String> files) {
        Set<String> normalized = new HashSet<String>();
        if (files != null) {
            for (String file : files) {
                if (StringUtils.hasText(file)) {
                    normalized.add(normalizePath(file));
                }
            }
        }
        return normalized;
    }

    private static String normalizePath(String path) {
        String normalized = path.trim().replace('\\', '/');
        while (normalized.startsWith("./")) {
            normalized = normalized.substring(2);
        }
        while (normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        return normalized;
    }
}
