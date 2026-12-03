package com.codeaudit.code_audit_backend.engine;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.analysis.worker.CppWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.CsharpWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.JavaDeepWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.NodeWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.PhpWorkerProperties;
import com.codeaudit.code_audit_backend.analysis.worker.PythonWorkerProperties;
import com.codeaudit.code_audit_backend.engine.install.EngineInstallSupport;
import com.codeaudit.code_audit_backend.model.EngineInstance;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** 能力展示与引擎注册对齐：注册表在收心跳时以注册状态为准，未注册/离线引擎不得显示为可用。 */
class EngineCapabilityServiceTest {

    private InMemoryEngineInstanceStore instances;
    private EngineRegistryProperties registryProperties;
    private PhpWorkerProperties phpProperties;
    private NodeWorkerProperties nodeProperties;
    private CsharpWorkerProperties csharpProperties;
    private PythonWorkerProperties pythonProperties;
    private CppWorkerProperties cppProperties;
    private GoDeepWorkerProperties goDeepProperties;
    private JavaDeepWorkerProperties javaDeepProperties;
    private EngineCapabilityService service;

    @TempDir
    Path tmpDir;

    @BeforeEach
    void setUp() {
        instances = new InMemoryEngineInstanceStore();
        registryProperties = new EngineRegistryProperties();
        registryProperties.setEnabled(true);
        registryProperties.setHeartbeatToken("tok");
        phpProperties = new PhpWorkerProperties();
        nodeProperties = new NodeWorkerProperties();
        csharpProperties = new CsharpWorkerProperties();
        pythonProperties = new PythonWorkerProperties();
        cppProperties = new CppWorkerProperties();
        goDeepProperties = new GoDeepWorkerProperties();
        javaDeepProperties = new JavaDeepWorkerProperties();
        service = newService();
    }

    private EngineCapabilityService newService() {
        EngineInstallSupport support = new EngineInstallSupport(
                javaDeepProperties, goDeepProperties, phpProperties, nodeProperties,
                csharpProperties, pythonProperties, cppProperties, "", false);
        return new EngineCapabilityService(instances, registryProperties, support,
                phpProperties, nodeProperties, csharpProperties, pythonProperties, cppProperties,
                new MutableClock(Instant.parse("2026-11-26T01:00:00Z")));
    }

    @Test
    void registeredOnlineInstanceMakesEngineAndItsLanguageAvailable() {
        instances.save(instance("PHP_SAST", "php-analysis-worker:18087", EngineInstance.STATUS_ONLINE));

        EngineCapabilityService.EngineCapability php = engine("PHP_SAST");
        assertEquals(EngineCapabilityService.STATE_ONLINE, php.getState());
        assertTrue(php.isAvailable());
        assertEquals(1, php.getOnlineInstances());
        assertTrue(language("php").isAvailable());
    }

    /** 用户报告的缺陷形态：PHP worker 从未注册（仅配了静态 endpoint），能力展示不得显示为可用。 */
    @Test
    void unregisteredEngineIsUnavailableEvenWhenStaticEndpointConfigured() {
        phpProperties.setEnabled(true);
        phpProperties.setHttpEnabled(true);
        phpProperties.setHttpBaseUrl("http://php-analysis-worker:18087");

        EngineCapabilityService.EngineCapability php = engine("PHP_SAST");
        assertEquals(EngineCapabilityService.STATE_UNREGISTERED, php.getState());
        assertFalse(php.isAvailable());
        assertEquals(0, php.getTotalInstances());
        assertFalse(language("php").isAvailable());
    }

    @Test
    void registeredButOfflineInstanceIsUnavailable() {
        instances.save(instance("PHP_SAST", "php-analysis-worker:18087", EngineInstance.STATUS_OFFLINE));

        EngineCapabilityService.EngineCapability php = engine("PHP_SAST");
        assertEquals(EngineCapabilityService.STATE_OFFLINE, php.getState());
        assertFalse(php.isAvailable());
        assertEquals(1, php.getTotalInstances());
        assertEquals(0, php.getOnlineInstances());
    }

    @Test
    void anyOnlineInstanceWinsWhenSomeAreOffline() {
        instances.save(instance("NODE_SAST", "node-a:18089", EngineInstance.STATUS_OFFLINE));
        instances.save(instance("NODE_SAST", "node-b:18089", EngineInstance.STATUS_ONLINE));

        assertEquals(EngineCapabilityService.STATE_ONLINE, engine("NODE_SAST").getState());
        assertEquals(2, engine("NODE_SAST").getTotalInstances());
        assertEquals(1, engine("NODE_SAST").getOnlineInstances());
    }

    /** Java 族走内置引擎：不依赖任何可注册 worker，注册表为空也恒可用。 */
    @Test
    void javaLanguagesAreBuiltInRegardlessOfRegistry() {
        assertTrue(language(LanguageCodes.JAVA_SOURCE).isAvailable());
        assertTrue(language(LanguageCodes.JAVA_BYTECODE).isAvailable());
        assertEquals(EngineCapabilityService.STATE_BUILT_IN, language("java源码").getState());
        assertEquals(AnalysisEngineCodes.INTERNAL, language("java字节码").getEngineCode());
        // Java 深度引擎是独立 worker，未注册即不可选
        assertFalse(engine("JAVA_DEEP").isAvailable());
    }

    /** 本地 CLI 通道按需拉起子进程，无常驻实例可注册：脚本与运行时齐备即视为可用。 */
    @Test
    void localCliChannelNeedsNoRegistration() throws Exception {
        Path script = tmpDir.resolve("php-analyze");
        Files.write(script, new byte[]{1});
        Path runtime = tmpDir.resolve("php-runtime");
        Files.write(runtime, new byte[]{1});
        assertTrue(runtime.toFile().setExecutable(true));
        phpProperties.setEnabled(true);
        phpProperties.setCommand(runtime.toString());
        phpProperties.setScriptPath(script.toString());

        EngineCapabilityService.EngineCapability php = engine("PHP_SAST");
        assertEquals(EngineCapabilityService.STATE_LOCAL, php.getState());
        assertTrue(php.isAvailable());
    }

    /** 脚本在但运行时缺失：CLI 通道实际拉不起来，不得宣称可用。 */
    @Test
    void localCliChannelRequiresRuntime() throws Exception {
        Path script = tmpDir.resolve("php-analyze");
        Files.write(script, new byte[]{1});
        phpProperties.setEnabled(true);
        phpProperties.setCommand(tmpDir.resolve("missing-runtime").toString());
        phpProperties.setScriptPath(script.toString());

        assertEquals(EngineCapabilityService.STATE_UNREGISTERED, engine("PHP_SAST").getState());
    }

    /** 注册表未在收心跳（token 空 → 心跳 401）时不构成判据，退回静态派发配置。 */
    @Test
    void registryWithoutTokenFallsBackToStaticDispatchConfig() {
        registryProperties.setHeartbeatToken("");
        phpProperties.setEnabled(true);
        phpProperties.setHttpEnabled(true);
        phpProperties.setHttpBaseUrl("http://php-analysis-worker:18087");

        assertEquals(EngineCapabilityService.STATE_STATIC, engine("PHP_SAST").getState());
        assertTrue(language("php").isAvailable());
        assertEquals(EngineCapabilityService.STATE_NOT_CONFIGURED, engine("GO_DEEP").getState());
        assertFalse(language("go").isAvailable());
    }

    @Test
    void disabledRegistryFallsBackToStaticDispatchConfig() {
        registryProperties.setEnabled(false);
        goDeepProperties.setEnabled(true);
        goDeepProperties.setEndpoint("http://go-analysis-worker:18085");

        assertEquals(EngineCapabilityService.STATE_STATIC, engine("GO_DEEP").getState());
        assertEquals(EngineCapabilityService.STATE_NOT_CONFIGURED, engine("PHP_SAST").getState());
    }

    @Test
    void snapshotCoversAllLanguageEnginesAndLanguages() {
        Map<String, Object> body = service.snapshot();
        assertEquals(Boolean.TRUE, body.get("registryOperational"));
        assertNotNull(body.get("checkedAt"));

        @SuppressWarnings("unchecked")
        List<EngineCapabilityService.EngineCapability> engines =
                (List<EngineCapabilityService.EngineCapability>) body.get("engines");
        assertEquals(7, engines.size());
        for (EngineCapabilityService.EngineCapability capability : engines) {
            assertEquals(EngineCapabilityService.STATE_UNREGISTERED, capability.getState());
            assertNotNull(capability.getEngineName());
        }

        @SuppressWarnings("unchecked")
        List<EngineCapabilityService.LanguageCapability> languages =
                (List<EngineCapabilityService.LanguageCapability>) body.get("languages");
        assertEquals(8, languages.size());
        for (EngineCapabilityService.LanguageCapability capability : languages) {
            // 注册表在收心跳且无任何在册实例：只有内置的 Java 族可用
            assertEquals(LanguageCodes.isJavaFamily(capability.getLanguage()), capability.isAvailable(),
                    capability.getLanguage());
        }
    }

    @Test
    void runtimePresentResolvesAbsolutePathsAndPathLookup() throws Exception {
        Path executable = tmpDir.resolve("runtime");
        Files.write(executable, new byte[]{1});
        assertTrue(executable.toFile().setExecutable(true));
        assertTrue(EngineCapabilityService.runtimePresent(executable.toString()));
        assertFalse(EngineCapabilityService.runtimePresent(tmpDir.resolve("absent").toString()));
        assertFalse(EngineCapabilityService.runtimePresent("   "));
        assertFalse(EngineCapabilityService.runtimePresent(
                "__aicodeaudit_no_such_binary__"));
    }

    @Test
    void capabilitiesEndpointServesSnapshotAndRequiresAuthentication() throws Exception {
        instances.save(instance("PHP_SAST", "php-analysis-worker:18087", EngineInstance.STATUS_ONLINE));
        MockMvc mvc = MockMvcBuilders.standaloneSetup(new EngineCapabilityController(service)).build();

        MvcResult result = mvc.perform(get(EngineHeartbeatPaths.CAPABILITIES))
                .andExpect(status().isOk())
                .andReturn();
        JSONObject body = JSONObject.parseObject(result.getResponse().getContentAsString());
        assertEquals(Boolean.TRUE, body.getBoolean("registryOperational"));
        JSONObject php = findEngine(body.getJSONArray("engines"), "PHP_SAST");
        assertEquals("ONLINE", php.getString("state"));
        assertEquals(Boolean.TRUE, php.getBoolean("available"));
        assertEquals(Integer.valueOf(1), php.getInteger("onlineInstances"));

        // 与 SecurityConfig 同口径：/api/system-monitor/** 须登录（镜像过滤器编码同一规则）
        MockMvc secured = MockMvcBuilders.standaloneSetup(new EngineCapabilityController(service))
                .addFilters(new EngineMonitorQueryTest.RequireBearerFilter())
                .build();
        secured.perform(get(EngineHeartbeatPaths.CAPABILITIES))
                .andExpect(status().isUnauthorized());
        secured.perform(get(EngineHeartbeatPaths.CAPABILITIES).header("Authorization", "Bearer test-jwt"))
                .andExpect(status().isOk());
    }

    private static JSONObject findEngine(JSONArray engines, String engineCode) {
        for (int i = 0; i < engines.size(); i++) {
            JSONObject row = engines.getJSONObject(i);
            if (engineCode.equals(row.getString("engineCode"))) {
                return row;
            }
        }
        throw new AssertionError("engine not in snapshot: " + engineCode);
    }

    @SuppressWarnings("unchecked")
    private EngineCapabilityService.EngineCapability engine(String engineCode) {
        List<EngineCapabilityService.EngineCapability> engines =
                (List<EngineCapabilityService.EngineCapability>) service.snapshot().get("engines");
        for (EngineCapabilityService.EngineCapability capability : engines) {
            if (engineCode.equals(capability.getEngineCode())) {
                return capability;
            }
        }
        throw new AssertionError("engine not in snapshot: " + engineCode);
    }

    @SuppressWarnings("unchecked")
    private EngineCapabilityService.LanguageCapability language(String language) {
        List<EngineCapabilityService.LanguageCapability> languages =
                (List<EngineCapabilityService.LanguageCapability>) service.snapshot().get("languages");
        for (EngineCapabilityService.LanguageCapability capability : languages) {
            if (language.equals(capability.getLanguage())) {
                return capability;
            }
        }
        throw new AssertionError("language not in snapshot: " + language);
    }

    private static EngineInstance instance(String engineCode, String instanceKey, String status) {
        EngineInstance row = new EngineInstance();
        row.setEngineCode(engineCode);
        row.setInstanceKey(instanceKey);
        row.setBootId("boot-1");
        row.setStatus(status);
        row.setLastHeartbeatAt(Instant.parse("2026-11-26T00:59:58Z"));
        return row;
    }
}
