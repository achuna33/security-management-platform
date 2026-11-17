package com.codeaudit.code_audit_backend.engine.install;

import com.codeaudit.code_audit_backend.analysis.worker.CppWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.CsharpWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.JavaDeepWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.NodeWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.PhpWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.PythonWorkerProperties;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 引擎安装元信息：每引擎默认端口、运行时预检命令、worker 鉴权 token 来源。
 * worker token 取自编排侧配置（backend 调 worker 用的同一把钥匙），安装时随
 * config 下发给新装 worker，使其可立即承接派发调用。
 */
@Component
public class EngineInstallSupport {

    /** 单引擎安装规格（静态部分）。 */
    public static final class Spec {
        final String engineCode;
        final String engineName;
        final int defaultPort;
        final String runtimeLabel;
        final String runtimeCheck;

        Spec(String engineCode, String engineName, int defaultPort,
             String runtimeLabel, String runtimeCheck) {
            this.engineCode = engineCode;
            this.engineName = engineName;
            this.defaultPort = defaultPort;
            this.runtimeLabel = runtimeLabel;
            this.runtimeCheck = runtimeCheck;
        }

        public String getEngineCode() {
            return engineCode;
        }

        public String getEngineName() {
            return engineName;
        }

        public int getDefaultPort() {
            return defaultPort;
        }

        public String getRuntimeLabel() {
            return runtimeLabel;
        }

        public String getRuntimeCheck() {
            return runtimeCheck;
        }
    }

    private static final Map<String, Spec> SPECS;

    static {
        Map<String, Spec> specs = new LinkedHashMap<String, Spec>();
        specs.put("JAVA_DEEP", new Spec("JAVA_DEEP", "Java 高精度引擎", 18083,
                "JDK 17+", "java -version"));
        specs.put("GO_DEEP", new Spec("GO_DEEP", "Go 高精度引擎", 18085,
                "无需运行时（自包含二进制）", "true"));
        specs.put("PHP_SAST", new Spec("PHP_SAST", "PHP 静态分析引擎", 18087,
                "PHP 8+ CLI", "php -v"));
        specs.put("NODE_SAST", new Spec("NODE_SAST", "Node 静态分析引擎", 18089,
                "Node 18+", "node -v"));
        specs.put("CSHARP_SAST", new Spec("CSHARP_SAST", "C# 静态分析引擎", 18088,
                ".NET 8 Runtime", "dotnet --info"));
        specs.put("PYTHON_SAST", new Spec("PYTHON_SAST", "Python 静态分析引擎", 18090,
                "Python 3.9+", "python3 --version"));
        specs.put("CPP_SAST", new Spec("CPP_SAST", "C/C++ 静态分析引擎", 18091,
                "Python 3.12+（含 tree-sitter 依赖）", "python3 --version"));
        specs.put("AI_MEM", new Spec("AI_MEM", "AI 技能引擎", 18086,
                "JDK 17+", "java -version"));
        SPECS = Collections.unmodifiableMap(specs);
    }

    private final JavaDeepWorkerProperties javaDeepProperties;
    private final GoDeepWorkerProperties goDeepProperties;
    private final PhpWorkerProperties phpProperties;
    private final NodeWorkerProperties nodeProperties;
    private final CsharpWorkerProperties csharpProperties;
    private final PythonWorkerProperties pythonProperties;
    private final CppWorkerProperties cppProperties;
    private final String aiMemToken;
    private final boolean aiMemEnabled;

    public EngineInstallSupport(JavaDeepWorkerProperties javaDeepProperties,
                                GoDeepWorkerProperties goDeepProperties,
                                PhpWorkerProperties phpProperties,
                                NodeWorkerProperties nodeProperties,
                                CsharpWorkerProperties csharpProperties,
                                PythonWorkerProperties pythonProperties,
                                CppWorkerProperties cppProperties,
                                @Value("${analysis.ai-mem.worker.token:}") String aiMemToken,
                                @Value("${analysis.ai-mem.worker.enabled:false}") boolean aiMemEnabled) {
        this.javaDeepProperties = javaDeepProperties;
        this.goDeepProperties = goDeepProperties;
        this.phpProperties = phpProperties;
        this.nodeProperties = nodeProperties;
        this.csharpProperties = csharpProperties;
        this.pythonProperties = pythonProperties;
        this.cppProperties = cppProperties;
        this.aiMemToken = aiMemToken == null ? "" : aiMemToken;
        this.aiMemEnabled = aiMemEnabled;
    }

    public static Map<String, Spec> specs() {
        return SPECS;
    }

    public static Spec spec(String engineCode) {
        return engineCode == null ? null : SPECS.get(engineCode.trim().toUpperCase());
    }

    /** 编排侧调该引擎 worker 所用的鉴权 token（空 = 未配置，安装后 worker 将拒绝派发调用）。 */
    public String workerToken(String engineCode) {
        Spec spec = spec(engineCode);
        if (spec == null) {
            return "";
        }
        switch (spec.engineCode) {
            case "JAVA_DEEP":
                return nullToEmpty(javaDeepProperties.getApiKey());
            case "GO_DEEP":
                return nullToEmpty(goDeepProperties.getApiKey());
            case "PHP_SAST":
                return nullToEmpty(phpProperties.getHttpToken());
            case "NODE_SAST":
                return nullToEmpty(nodeProperties.getHttpToken());
            case "CSHARP_SAST":
                return nullToEmpty(csharpProperties.getHttpToken());
            case "PYTHON_SAST":
                return nullToEmpty(pythonProperties.getHttpToken());
            case "CPP_SAST":
                return nullToEmpty(cppProperties.getHttpToken());
            case "AI_MEM":
                return aiMemToken;
            default:
                return "";
        }
    }

    /** 编排侧是否已启用该引擎的 HTTP worker 派发（安装后能否承接任务的提示信息）。 */
    public boolean dispatchEnabled(String engineCode) {
        Spec spec = spec(engineCode);
        if (spec == null) {
            return false;
        }
        switch (spec.engineCode) {
            case "JAVA_DEEP":
                return javaDeepProperties.isEnabled() && StringUtils.hasText(javaDeepProperties.getEndpoint());
            case "GO_DEEP":
                return goDeepProperties.isEnabled() && StringUtils.hasText(goDeepProperties.getEndpoint());
            case "PHP_SAST":
                return phpProperties.isEnabled() && phpProperties.isHttpEnabled()
                        && StringUtils.hasText(phpProperties.getHttpBaseUrl());
            case "NODE_SAST":
                return nodeProperties.isEnabled() && nodeProperties.isHttpEnabled()
                        && StringUtils.hasText(nodeProperties.getHttpBaseUrl());
            case "CSHARP_SAST":
                return csharpProperties.isEnabled() && csharpProperties.isHttpEnabled()
                        && StringUtils.hasText(csharpProperties.getHttpBaseUrl());
            case "PYTHON_SAST":
                return pythonProperties.isEnabled() && pythonProperties.isHttpEnabled()
                        && StringUtils.hasText(pythonProperties.getHttpBaseUrl());
            case "CPP_SAST":
                return cppProperties.isEnabled() && cppProperties.isHttpEnabled()
                        && StringUtils.hasText(cppProperties.getHttpBaseUrl());
            case "AI_MEM":
                return aiMemEnabled;
            default:
                return false;
        }
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }
}
