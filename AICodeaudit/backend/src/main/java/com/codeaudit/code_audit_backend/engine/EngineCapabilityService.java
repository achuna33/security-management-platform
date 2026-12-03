package com.codeaudit.code_audit_backend.engine;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineLanguageSupport;
import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.analysis.worker.CppWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.CsharpWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.NodeWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.PhpWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.PythonWorkerProperties;
import com.codeaudit.code_audit_backend.engine.install.EngineInstallSupport;
import com.codeaudit.code_audit_backend.model.EngineInstance;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 引擎能力可用性：能力展示与引擎注册对齐。
 *
 * <p>心跳注册表此前只被「扫描引擎」Tab 与可选动态路由消费，语言/引擎可选项全部来自
 * 静态映射（前端硬编码 + {@code AnalysisEngineLanguageSupport}），引擎未注册时系统
 * 仍显示其能力。本服务给出唯一判据，供项目配置、批量扫描等能力选择入口消费：
 * <ul>
 *   <li>注册表在收心跳（enabled 且 token 已配）时以注册表为准：有 ONLINE 实例 →
 *       {@code ONLINE}；有在册记录但全部离线 → {@code OFFLINE}；从未注册 →
 *       {@code UNREGISTERED}（静态 endpoint 已配亦然——配了地址不等于有引擎在跑）；</li>
 *   <li>本地 CLI 通道（worker 脚本与运行时真实存在）按需拉起子进程、无常驻实例可
 *       注册 → {@code LOCAL}，不受上一条约束；</li>
 *   <li>注册表未在收心跳（本地开发 / 关闭）时注册表不构成判据 → 退回静态派发配置：
 *       已配 {@code STATIC}，未配 {@code NOT_CONFIGURED}；</li>
 *   <li>Java 族走内置引擎（随主服务）恒可用；CodeQL / AI_MEM 不受注册表管辖，不在此列。</li>
 * </ul>
 *
 * <p>仅约束能力展示与可选项，不改扫描派发与降级链路（Worker 不可用时的降级兜底见各引擎）。
 */
@Service
public class EngineCapabilityService {

    private static final DateTimeFormatter ISO = DateTimeFormatter.ISO_OFFSET_DATE_TIME;

    public static final String STATE_ONLINE = "ONLINE";
    public static final String STATE_LOCAL = "LOCAL";
    public static final String STATE_STATIC = "STATIC";
    public static final String STATE_OFFLINE = "OFFLINE";
    public static final String STATE_UNREGISTERED = "UNREGISTERED";
    public static final String STATE_NOT_CONFIGURED = "NOT_CONFIGURED";
    public static final String STATE_BUILT_IN = "BUILT_IN";

    private static final Set<String> AVAILABLE_STATES = Collections.unmodifiableSet(new HashSet<String>(
            Arrays.asList(STATE_ONLINE, STATE_LOCAL, STATE_STATIC, STATE_BUILT_IN)));

    /** 受注册表管辖的语言引擎（顺序即展示顺序）。 */
    private static final List<String> LANGUAGE_ENGINES = Collections.unmodifiableList(Arrays.asList(
            AnalysisEngineCodes.JAVA_DEEP,
            AnalysisEngineCodes.GO_DEEP,
            AnalysisEngineCodes.PHP_SAST,
            AnalysisEngineCodes.NODE_SAST,
            AnalysisEngineCodes.CSHARP_SAST,
            AnalysisEngineCodes.PYTHON_SAST,
            AnalysisEngineCodes.CPP_SAST));

    /** 展示语言（与前端项目配置语言下拉同码）。 */
    private static final List<String> LANGUAGES = Collections.unmodifiableList(Arrays.asList(
            LanguageCodes.JAVA_SOURCE,
            LanguageCodes.JAVA_BYTECODE,
            LanguageCodes.GO,
            LanguageCodes.PHP,
            LanguageCodes.JAVASCRIPT,
            LanguageCodes.CSHARP,
            LanguageCodes.PYTHON,
            LanguageCodes.CPP));

    private final EngineInstanceStore instanceStore;
    private final EngineRegistryProperties registryProperties;
    private final EngineInstallSupport installSupport;
    private final PhpWorkerProperties phpProperties;
    private final NodeWorkerProperties nodeProperties;
    private final CsharpWorkerProperties csharpProperties;
    private final PythonWorkerProperties pythonProperties;
    private final CppWorkerProperties cppProperties;
    private final Clock clock;

    @Autowired
    public EngineCapabilityService(EngineInstanceStore instanceStore,
                                   EngineRegistryProperties registryProperties,
                                   EngineInstallSupport installSupport,
                                   PhpWorkerProperties phpProperties,
                                   NodeWorkerProperties nodeProperties,
                                   CsharpWorkerProperties csharpProperties,
                                   PythonWorkerProperties pythonProperties,
                                   CppWorkerProperties cppProperties) {
        this(instanceStore, registryProperties, installSupport, phpProperties, nodeProperties,
                csharpProperties, pythonProperties, cppProperties, Clock.systemUTC());
    }

    public EngineCapabilityService(EngineInstanceStore instanceStore,
                                   EngineRegistryProperties registryProperties,
                                   EngineInstallSupport installSupport,
                                   PhpWorkerProperties phpProperties,
                                   NodeWorkerProperties nodeProperties,
                                   CsharpWorkerProperties csharpProperties,
                                   PythonWorkerProperties pythonProperties,
                                   CppWorkerProperties cppProperties,
                                   Clock clock) {
        this.instanceStore = instanceStore;
        this.registryProperties = registryProperties;
        this.installSupport = installSupport;
        this.phpProperties = phpProperties;
        this.nodeProperties = nodeProperties;
        this.csharpProperties = csharpProperties;
        this.pythonProperties = pythonProperties;
        this.cppProperties = cppProperties;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    /** 单引擎可用性视图。 */
    public static final class EngineCapability {
        private final String engineCode;
        private final String engineName;
        private final String state;
        private final int totalInstances;
        private final int onlineInstances;

        EngineCapability(String engineCode, String engineName, String state,
                         int totalInstances, int onlineInstances) {
            this.engineCode = engineCode;
            this.engineName = engineName;
            this.state = state;
            this.totalInstances = totalInstances;
            this.onlineInstances = onlineInstances;
        }

        public String getEngineCode() {
            return engineCode;
        }

        public String getEngineName() {
            return engineName;
        }

        public String getState() {
            return state;
        }

        /** 注册表在册实例数（ONLINE + OFFLINE）。 */
        public int getTotalInstances() {
            return totalInstances;
        }

        public int getOnlineInstances() {
            return onlineInstances;
        }

        public boolean isAvailable() {
            return AVAILABLE_STATES.contains(state);
        }
    }

    /** 单语言可用性视图：语言派生引擎的可用性。 */
    public static final class LanguageCapability {
        private final String language;
        private final String engineCode;
        private final String engineName;
        private final String state;

        LanguageCapability(String language, String engineCode, String engineName, String state) {
            this.language = language;
            this.engineCode = engineCode;
            this.engineName = engineName;
            this.state = state;
        }

        public String getLanguage() {
            return language;
        }

        public String getEngineCode() {
            return engineCode;
        }

        public String getEngineName() {
            return engineName;
        }

        public String getState() {
            return state;
        }

        public boolean isAvailable() {
            return AVAILABLE_STATES.contains(state);
        }
    }

    public Map<String, Object> snapshot() {
        Instant now = clock.instant();
        boolean registryOperational = isRegistryOperational();
        Map<String, List<EngineInstance>> rowsByCode = new LinkedHashMap<String, List<EngineInstance>>();
        for (EngineInstance instance : instanceStore.findAll()) {
            if (instance == null || instance.getEngineCode() == null) {
                continue;
            }
            List<EngineInstance> rows = rowsByCode.get(instance.getEngineCode());
            if (rows == null) {
                rows = new ArrayList<EngineInstance>();
                rowsByCode.put(instance.getEngineCode(), rows);
            }
            rows.add(instance);
        }

        List<EngineCapability> engines = new ArrayList<EngineCapability>();
        Map<String, EngineCapability> byCode = new LinkedHashMap<String, EngineCapability>();
        for (String code : LANGUAGE_ENGINES) {
            EngineCapability capability = resolve(code, rowsByCode.get(code), registryOperational);
            engines.add(capability);
            byCode.put(code, capability);
        }
        List<LanguageCapability> languages = new ArrayList<LanguageCapability>();
        for (String language : LANGUAGES) {
            languages.add(resolveLanguage(language, byCode));
        }

        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("registryOperational", Boolean.valueOf(registryOperational));
        body.put("checkedAt", ISO.format(now.atOffset(ZoneOffset.UTC)));
        body.put("engines", engines);
        body.put("languages", languages);
        return body;
    }

    /** 单引擎判定，判据见类注释。 */
    private EngineCapability resolve(String code, List<EngineInstance> rows,
                                     boolean registryOperational) {
        List<EngineInstance> safe = rows == null
                ? Collections.<EngineInstance>emptyList() : rows;
        int online = 0;
        for (EngineInstance instance : safe) {
            if (EngineInstance.STATUS_ONLINE.equals(instance.getStatus())) {
                online++;
            }
        }
        String state;
        if (online > 0) {
            state = STATE_ONLINE;
        } else if (localChannelAvailable(code)) {
            state = STATE_LOCAL;
        } else if (!registryOperational) {
            state = installSupport.dispatchEnabled(code) ? STATE_STATIC : STATE_NOT_CONFIGURED;
        } else {
            state = safe.isEmpty() ? STATE_UNREGISTERED : STATE_OFFLINE;
        }
        EngineInstallSupport.Spec spec = EngineInstallSupport.spec(code);
        return new EngineCapability(code,
                spec != null ? spec.getEngineName() : code, state, safe.size(), online);
    }

    private static LanguageCapability resolveLanguage(String language,
                                                      Map<String, EngineCapability> byCode) {
        String engine = AnalysisEngineLanguageSupport.defaultEngineForLanguage(language);
        EngineCapability capability = byCode.get(engine);
        // Java 族派生引擎为内置（INTERNAL），不依赖任何可注册的 worker
        if (capability == null) {
            return new LanguageCapability(language, engine,
                    AnalysisEngineLanguageSupport.displayEngine(engine), STATE_BUILT_IN);
        }
        return new LanguageCapability(language, engine,
                capability.getEngineName(), capability.getState());
    }

    /**
     * 注册表是否在收心跳。token 为空时心跳端点一律 401（见 EngineRegistryStartupValidator），
     * 注册表不可能有新注册——此时仍以注册表为判据会把所有引擎误判为未注册。
     */
    private boolean isRegistryOperational() {
        return registryProperties.isEnabled()
                && StringUtils.hasText(registryProperties.getHeartbeatToken());
    }

    /** 本地 CLI 通道：worker 脚本与运行时可执行文件均真实存在（按需拉起子进程，无需注册）。 */
    private boolean localChannelAvailable(String code) {
        switch (code) {
            case AnalysisEngineCodes.PHP_SAST:
                return phpProperties.localAvailable() && runtimePresent(phpProperties.getCommand());
            case AnalysisEngineCodes.NODE_SAST:
                return nodeProperties.localAvailable() && runtimePresent(nodeProperties.getCommand());
            case AnalysisEngineCodes.CSHARP_SAST:
                return csharpProperties.localAvailable() && runtimePresent(csharpProperties.getCommand());
            case AnalysisEngineCodes.PYTHON_SAST:
                return pythonProperties.localAvailable() && runtimePresent(pythonProperties.getCommand());
            case AnalysisEngineCodes.CPP_SAST:
                return cppProperties.localAvailable() && runtimePresent(cppProperties.getCommand());
            default:
                return false;
        }
    }

    /** 运行时可执行文件是否真实存在：带路径分隔符直接判定，裸命令名查 PATH。 */
    static boolean runtimePresent(String command) {
        if (!StringUtils.hasText(command)) {
            return false;
        }
        String executable = command.trim();
        if (File.separatorChar == '\\') {
            // Windows 可执行性判定不可靠（PATHEXT），沿用仅校验脚本存在的既有口径
            return true;
        }
        if (executable.contains("/")) {
            return Files.isExecutable(Paths.get(executable));
        }
        String path = System.getenv("PATH");
        if (!StringUtils.hasText(path)) {
            return false;
        }
        for (String dir : path.split(File.pathSeparator)) {
            if (StringUtils.hasText(dir) && Files.isExecutable(Paths.get(dir, executable))) {
                return true;
            }
        }
        return false;
    }
}
