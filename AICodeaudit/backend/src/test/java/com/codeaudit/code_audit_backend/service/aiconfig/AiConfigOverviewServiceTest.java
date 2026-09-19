package com.codeaudit.code_audit_backend.service.aiconfig;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.codeaudit.code_audit_backend.analysis.aimem.AiMemDocumentStore;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigStore;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineConfigService;
import com.codeaudit.code_audit_backend.audit.ai.skill.AuditSkillRegistry;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillManifest;
import com.codeaudit.code_audit_backend.dto.AiConfigOverviewEntryDTO;
import com.codeaudit.code_audit_backend.dto.AiConfigOverviewResponseDTO;
import com.codeaudit.code_audit_backend.dto.AiModelSettingsDTO;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentModelConfigRepository;
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
import com.codeaudit.code_audit_backend.service.AiModelSettingsService;
import com.codeaudit.code_audit_backend.service.SystemSettingService;
import com.codeaudit.code_audit_backend.utils.MaskingUtil;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class AiConfigOverviewServiceTest {

    static final String SAVED_KEY = "sk-LEAKTEST-ABCDEF12";

    static final Set<String> ENTRY_WHITELIST = new HashSet<String>(Arrays.asList(
            "sourceKey", "module", "purpose", "provider", "endpoint", "modelName",
            "keyConfigured", "keyMasked", "configured", "lastTestResult", "lastTestAt",
            "updatedAt", "readStatus", "extra"));

    static final Set<String> ROOT_WHITELIST = new HashSet<String>(Arrays.asList("entries", "generatedAt"));

    static final List<String> SIX_SOURCE_KEYS = Arrays.asList(
            "ai-model", "security-agent-model", "audit-skills",
            "skill-engine", "ai-mem-docs", "code-store");

    @Mock
    private AiModelSettingsService aiModelSettingsService;
    @Mock
    private EnvVariableRepository envVariableRepository;
    @Mock
    private SharedModelConfigStore sharedModelConfigStore;
    @Mock
    private SecurityAgentModelConfigRepository securityAgentRepository;
    @Mock
    private SecurityAgentSecretCipher secretCipher;
    @Mock
    private AuditSkillRegistry auditSkillRegistry;
    @Mock
    private SkillEngineConfigService skillEngineConfigService;
    @Mock
    private AiMemDocumentStore aiMemDocumentStore;
    @Mock
    private SystemSettingService systemSettingService;

    private AiConfigOverviewService service;
    private ObjectMapper objectMapper;
    private ListAppender<ILoggingEvent> auditAppender;
    private Logger auditLogger;

    @BeforeEach
    void setUp() {
        objectMapper = new ObjectMapper();
        objectMapper.registerModule(new JavaTimeModule());
        objectMapper.disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);

        AiModelConfigSourceCollector aiModel = new AiModelConfigSourceCollector(
                aiModelSettingsService, envVariableRepository, sharedModelConfigStore);
        SecurityAgentModelConfigSourceCollector securityAgent = new SecurityAgentModelConfigSourceCollector(
                securityAgentRepository, secretCipher);
        AuditSkillsConfigSourceCollector auditSkills = new AuditSkillsConfigSourceCollector(auditSkillRegistry);
        SkillEngineConfigSourceCollector skillEngine = new SkillEngineConfigSourceCollector(skillEngineConfigService);
        AiMemDocsConfigSourceCollector aiMem = new AiMemDocsConfigSourceCollector(aiMemDocumentStore);
        CodeStoreConfigSourceCollector codeStore = new CodeStoreConfigSourceCollector(systemSettingService);

        service = new AiConfigOverviewService(Arrays.asList(
                aiModel, securityAgent, auditSkills, skillEngine, aiMem, codeStore));

        auditLogger = (Logger) LoggerFactory.getLogger("com.codeaudit.code_audit_backend.audit");
        auditAppender = new ListAppender<ILoggingEvent>();
        auditAppender.start();
        auditLogger.addAppender(auditAppender);
        auditLogger.setLevel(Level.INFO);

        TestingAuthenticationToken auth = new TestingAuthenticationToken("overview-admin", "n", "ROLE_ADMIN");
        auth.setAuthenticated(true);
        SecurityContextHolder.getContext().setAuthentication(auth);
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        if (auditLogger != null && auditAppender != null) {
            auditLogger.detachAppender(auditAppender);
            auditAppender.stop();
        }
    }

    @Test
    void overviewMasksSavedKeyAndOmitsPlaintextFromJson() throws Exception {
        stubHealthySources();
        injectSavedModelKey(SAVED_KEY);

        AiConfigOverviewResponseDTO response = service.getOverview("203.0.113.10");
        String json = objectMapper.writeValueAsString(response);

        assertFalse(json.contains(SAVED_KEY), "overview JSON must not contain the saved key substring");
        AiConfigOverviewEntryDTO modelEntry = findEntry(response, "ai-model");
        assertEquals(MaskingUtil.mask(SAVED_KEY), modelEntry.getKeyMasked());
        assertTrue(Boolean.TRUE.equals(modelEntry.getKeyConfigured()));
        assertEquals(AiConfigOverviewEntryDTO.READ_OK, modelEntry.getReadStatus());
    }

    @Test
    void oneSourceFailureIsIsolatedWithFixedCopy() throws Exception {
        stubHealthySources();
        injectSavedModelKey(SAVED_KEY);
        when(auditSkillRegistry.all()).thenThrow(new IllegalStateException(
                "boom at /var/secrets/key.json host=10.1.2.3"));

        AiConfigOverviewResponseDTO response = service.getOverview("203.0.113.10");
        String json = objectMapper.writeValueAsString(response);

        AiConfigOverviewEntryDTO failed = findEntry(response, "audit-skills");
        assertEquals(AiConfigOverviewEntryDTO.READ_FAILED, failed.getReadStatus());
        assertEquals(AiConfigOverviewEntryDTO.SOURCE_READ_FAILED_COPY, failed.getExtra().get("error"));
        assertTrue(json.contains("配置源读取失败"));
        assertFalse(json.contains("/var/secrets/key.json"));
        assertFalse(json.contains("10.1.2.3"));
        assertFalse(json.contains("IllegalStateException"));
        assertFalse(json.contains(SAVED_KEY));

        assertEquals(AiConfigOverviewEntryDTO.READ_OK, findEntry(response, "ai-model").getReadStatus());
        assertEquals(AiConfigOverviewEntryDTO.READ_OK, findEntry(response, "security-agent-model").getReadStatus());
        assertEquals(AiConfigOverviewEntryDTO.READ_OK, findEntry(response, "skill-engine").getReadStatus());
        assertEquals(AiConfigOverviewEntryDTO.READ_OK, findEntry(response, "ai-mem-docs").getReadStatus());
        assertEquals(AiConfigOverviewEntryDTO.READ_OK, findEntry(response, "code-store").getReadStatus());
    }

    @Test
    void overviewContainsSixSourceKeysAndOnlyWhitelistFields() throws Exception {
        stubHealthySources();
        injectSavedModelKey(SAVED_KEY);

        AiConfigOverviewResponseDTO response = service.getOverview("203.0.113.10");
        String json = objectMapper.writeValueAsString(response);
        JsonNode root = objectMapper.readTree(json);

        assertEquals(ROOT_WHITELIST, fieldNames(root));
        assertTrue(root.get("entries").isArray());
        assertEquals(6, root.get("entries").size());

        Set<String> keys = new HashSet<String>();
        for (JsonNode entry : root.get("entries")) {
            assertEquals(ENTRY_WHITELIST, fieldNames(entry));
            keys.add(entry.get("sourceKey").asText());
        }
        assertEquals(new HashSet<String>(SIX_SOURCE_KEYS), keys);
    }

    @Test
    void successfulOverviewWritesAuditWithoutKeyMaterial() {
        stubHealthySources();
        injectSavedModelKey(SAVED_KEY);

        service.getOverview("203.0.113.10");

        StringBuilder auditText = new StringBuilder();
        for (int i = 0; i < auditAppender.list.size(); i++) {
            auditText.append(auditAppender.list.get(i).getFormattedMessage()).append('\n');
        }
        String text = auditText.toString();
        assertTrue(text.contains("查看 AI 配置总览"), text);
        assertTrue(text.contains("overview-admin"), text);
        assertTrue(text.contains("203.0.113.10"), text);
        assertFalse(text.contains(SAVED_KEY), text);
        assertFalse(text.contains(MaskingUtil.mask(SAVED_KEY)), "audit must not include entry payloads");
    }

    private void stubHealthySources() {
        when(securityAgentRepository.findTopByOrderByIdAsc()).thenReturn(Optional.empty());
        when(auditSkillRegistry.all()).thenReturn(Collections.<SkillManifest>emptyList());
        SkillEngineConfig engineConfig = new SkillEngineConfig();
        when(skillEngineConfigService.get()).thenReturn(engineConfig);
        when(skillEngineConfigService.decryptApiKey(engineConfig)).thenReturn("");
        when(skillEngineConfigService.isSkillEngineReady(engineConfig)).thenReturn(false);
        when(aiMemDocumentStore.list()).thenReturn(Collections.<AiMemDocumentStore.DocumentView>emptyList());
        when(systemSettingService.getSettingByKey(anyString())).thenReturn(null);
    }

    private void injectSavedModelKey(String key) {
        AiModelSettingsDTO settings = new AiModelSettingsDTO();
        settings.setProvider("openai_api_compatible");
        settings.setModelEndpoint("https://api.example.com/v1");
        settings.setLlmModelAudit("gpt-4o-mini");
        settings.setModelApiKeyConfigured(true);
        settings.setConfigured(true);
        when(aiModelSettingsService.getSettings()).thenReturn(settings);

        EnvVariable stored = new EnvVariable();
        stored.setVarName("DIFY_MODEL_API_KEY");
        stored.setVarValue(key);
        stored.setEnabled(true);
        when(envVariableRepository.findByVarName("DIFY_MODEL_API_KEY")).thenReturn(Optional.of(stored));
    }

    private static AiConfigOverviewEntryDTO findEntry(AiConfigOverviewResponseDTO response, String sourceKey) {
        assertNotNull(response.getEntries());
        for (AiConfigOverviewEntryDTO entry : response.getEntries()) {
            if (sourceKey.equals(entry.getSourceKey())) {
                return entry;
            }
        }
        throw new AssertionError("missing sourceKey " + sourceKey);
    }

    private static Set<String> fieldNames(JsonNode node) {
        Set<String> names = new HashSet<String>();
        Iterator<String> it = node.fieldNames();
        while (it.hasNext()) {
            names.add(it.next());
        }
        return names;
    }
}
