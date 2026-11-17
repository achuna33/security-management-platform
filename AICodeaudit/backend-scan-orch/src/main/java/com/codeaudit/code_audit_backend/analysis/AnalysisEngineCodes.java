package com.codeaudit.code_audit_backend.analysis;

import org.springframework.util.StringUtils;

/**
 * Static analysis engine codes and compatibility aliases.
 */
public final class AnalysisEngineCodes {

    public static final String INTERNAL = "INTERNAL";
    public static final String INTERNAL_FAST = "INTERNAL_FAST";
    public static final String CODEQL = "CODEQL";
    public static final String JAVA_DEEP = "JAVA_DEEP";
    public static final String GO_DEEP = "GO_DEEP";
    public static final String PHP_SAST = "PHP_SAST";
    public static final String NODE_SAST = "NODE_SAST";
    public static final String CSHARP_SAST = "CSHARP_SAST";
    public static final String PYTHON_SAST = "PYTHON_SAST";
    public static final String CPP_SAST = "CPP_SAST";
    public static final String AI_MEM = "AI_MEM";
    /** TODO-191：入口巡检通道——Agent 自主发现缺失型控制漏洞（不注册为扫描引擎，仅作 finding 引擎标识）。 */
    public static final String AI_PATROL = "AI_PATROL";
    /** 计划层范围审计通道——非 SAST 计划单元（ENTRYPOINT/HIGH_RISK/DIFF）的开放式 Agent 审计 finding 标识。 */
    public static final String AI_SCOPE = "AI_SCOPE";
    public static final String EXTERNAL_SARIF = "EXTERNAL_SARIF";
    public static final String HYBRID = "HYBRID";
    public static final String HYBRID_CODEQL = "HYBRID_CODEQL";

    private AnalysisEngineCodes() {
    }

    public static String normalize(String engineCode) {
        if (!StringUtils.hasText(engineCode)) {
            return INTERNAL;
        }
        String code = engineCode.trim();
        if ("codeql".equalsIgnoreCase(code)) {
            return CODEQL;
        }
        if ("builtin".equalsIgnoreCase(code)
                || "internal".equalsIgnoreCase(code)
                || "内置引擎".equals(code)) {
            return INTERNAL;
        }
        if ("internal-fast".equalsIgnoreCase(code) || "internal_fast".equalsIgnoreCase(code)) {
            return INTERNAL_FAST;
        }
        if ("java-deep".equalsIgnoreCase(code)
                || "java_deep".equalsIgnoreCase(code)
                || "java高精度引擎".equalsIgnoreCase(code)
                || "java 高精度引擎".equalsIgnoreCase(code)
                || "java 深度引擎".equalsIgnoreCase(code)
                || "java深度引擎".equalsIgnoreCase(code)
                || "高精度引擎".equalsIgnoreCase(code)) {
            return JAVA_DEEP;
        }
        if ("go-deep".equalsIgnoreCase(code)
                || "go_deep".equalsIgnoreCase(code)
                || "go高精度引擎".equalsIgnoreCase(code)
                || "go 高精度引擎".equalsIgnoreCase(code)
                || "go ast 引擎".equalsIgnoreCase(code)
                || "go ast引擎".equalsIgnoreCase(code)
                || "goast引擎".equalsIgnoreCase(code)) {
            return GO_DEEP;
        }
        if ("php-sast".equalsIgnoreCase(code)
                || "php_sast".equalsIgnoreCase(code)
                || "php".equalsIgnoreCase(code)
                || "php内置引擎".equalsIgnoreCase(code)
                || "php 内置引擎".equalsIgnoreCase(code)
                || "php商业级引擎".equalsIgnoreCase(code)
                || "php 商业级引擎".equalsIgnoreCase(code)) {
            return PHP_SAST;
        }
        if ("node-sast".equalsIgnoreCase(code)
                || "node_sast".equalsIgnoreCase(code)
                || "js-sast".equalsIgnoreCase(code)
                || "js_sast".equalsIgnoreCase(code)
                || "node内置引擎".equalsIgnoreCase(code)
                || "node 内置引擎".equalsIgnoreCase(code)) {
            return NODE_SAST;
        }
        if ("csharp-sast".equalsIgnoreCase(code)
                || "csharp_sast".equalsIgnoreCase(code)
                || "C#内置引擎".equals(code)
                || "C# 内置引擎".equals(code)) {
            return CSHARP_SAST;
        }
        if ("python-sast".equalsIgnoreCase(code)
                || "python_sast".equalsIgnoreCase(code)
                || "py-sast".equalsIgnoreCase(code)
                || "py_sast".equalsIgnoreCase(code)
                || "python".equalsIgnoreCase(code)
                || "python内置引擎".equalsIgnoreCase(code)
                || "Python 内置引擎".equals(code)) {
            return PYTHON_SAST;
        }
        if ("cpp-sast".equalsIgnoreCase(code)
                || "cpp_sast".equalsIgnoreCase(code)
                || "cxx-sast".equalsIgnoreCase(code)
                || "cxx_sast".equalsIgnoreCase(code)
                || "c-sast".equalsIgnoreCase(code)
                || "c_sast".equalsIgnoreCase(code)
                || "cpp".equalsIgnoreCase(code)
                || "C/C++内置引擎".equals(code)
                || "C/C++ 内置引擎".equals(code)
                || "C++内置引擎".equals(code)
                || "C++ 内置引擎".equals(code)) {
            return CPP_SAST;
        }
        if ("ai-mem".equalsIgnoreCase(code)
                || "ai_mem".equalsIgnoreCase(code)
                || "ai-audit".equalsIgnoreCase(code)
                || "ai_audit".equalsIgnoreCase(code)
                || "ai技能引擎".equalsIgnoreCase(code)
                || "ai 技能引擎".equalsIgnoreCase(code)
                || "ai审计引擎".equalsIgnoreCase(code)
                || "ai 审计引擎".equalsIgnoreCase(code)) {
            return AI_MEM;
        }
        if ("ai-patrol".equalsIgnoreCase(code)
                || "ai_patrol".equalsIgnoreCase(code)
                || "入口巡检".equals(code)
                || "入口巡检引擎".equals(code)) {
            return AI_PATROL;
        }
        return code.toUpperCase();
    }

    public static boolean isCodeQl(String engineCode) {
        return CODEQL.equals(normalize(engineCode));
    }

    public static boolean isInternalFast(String engineCode) {
        String normalized = normalize(engineCode);
        return INTERNAL.equals(normalized) || INTERNAL_FAST.equals(normalized);
    }

    public static boolean isJavaDeep(String engineCode) {
        return JAVA_DEEP.equals(normalize(engineCode));
    }

    public static boolean isGoDeep(String engineCode) {
        return GO_DEEP.equals(normalize(engineCode));
    }

    public static boolean isPhpSast(String engineCode) {
        return PHP_SAST.equals(normalize(engineCode));
    }

    public static boolean isNodeSast(String engineCode) {
        return NODE_SAST.equals(normalize(engineCode));
    }

    public static boolean isCsharpSast(String engineCode) {
        return CSHARP_SAST.equals(normalize(engineCode));
    }

    public static boolean isPythonSast(String engineCode) {
        return PYTHON_SAST.equals(normalize(engineCode));
    }

    public static boolean isCppSast(String engineCode) {
        return CPP_SAST.equals(normalize(engineCode));
    }

    public static boolean isAiMem(String engineCode) {
        return AI_MEM.equals(normalize(engineCode));
    }

    /**
     * 白名单判定引擎产出是否属于 SAST 规则扫描：自家规则引擎 + 外部规则扫描器 SARIF。
     * 空值经 normalize 默认 INTERNAL，归 SAST（与存量"空视为 SAST"兼容）。
     * 白名单之外的引擎（AI_MEM/AI_PATROL 及未来 AI 检测通道）一律视为 AI 发现。
     */
    public static boolean isSastEngine(String engineCode) {
        String normalized = normalize(engineCode);
        return INTERNAL.equals(normalized)
                || INTERNAL_FAST.equals(normalized)
                || CODEQL.equals(normalized)
                || JAVA_DEEP.equals(normalized)
                || GO_DEEP.equals(normalized)
                || PHP_SAST.equals(normalized)
                || NODE_SAST.equals(normalized)
                || CSHARP_SAST.equals(normalized)
                || PYTHON_SAST.equals(normalized)
                || CPP_SAST.equals(normalized)
                || EXTERNAL_SARIF.equals(normalized);
    }
}
