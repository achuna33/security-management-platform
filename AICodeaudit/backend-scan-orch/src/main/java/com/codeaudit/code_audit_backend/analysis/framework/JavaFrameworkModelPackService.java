package com.codeaudit.code_audit_backend.analysis.framework;

import com.codeaudit.code_audit_backend.audit.cpg.CPGEdge;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

@Service
public class JavaFrameworkModelPackService {

    public static final String DEFAULT_CLASSPATH_RESOURCE = "framework-models/java-framework-models-v1.json";

    private final boolean enabled;
    private final String resourcePath;
    private final ObjectMapper objectMapper;
    private final FrameworkModelPack pack;
    private final FrameworkModelHealth health;

    public JavaFrameworkModelPackService() {
        this(true, DEFAULT_CLASSPATH_RESOURCE, new ObjectMapper());
    }

    public JavaFrameworkModelPackService(boolean enabled, String resourcePath, ObjectMapper objectMapper) {
        this.enabled = enabled;
        this.resourcePath = resourcePath;
        this.objectMapper = objectMapper != null ? objectMapper : new ObjectMapper();
        this.pack = enabled ? loadPack(this.resourcePath) : null;
        this.health = inspect(enabled, this.pack);
    }

    public static JavaFrameworkModelPackService disabled() {
        return new JavaFrameworkModelPackService(false, DEFAULT_CLASSPATH_RESOURCE, new ObjectMapper());
    }

    public boolean isEnabled() {
        return enabled;
    }

    public FrameworkModelPack getPack() {
        return pack;
    }

    /**
     * 带 marker 的 source 条目（SourceClassifier 入口分类用）；禁用/缺包时为空表，
     * 分类器回落内置标记（包标记是内置标记的超集，回落不改变既有判定）。
     */
    public List<FrameworkModelEntry> sourceEntriesWithMarkers() {
        if (!enabledAndHealthy() || pack == null) {
            return Collections.emptyList();
        }
        List<FrameworkModelEntry> result = new ArrayList<FrameworkModelEntry>();
        for (FrameworkModelEntry entry : pack.getEntries()) {
            if (entry != null
                    && "source".equalsIgnoreCase(entry.getKind())
                    && StringUtils.hasText(entry.getSourceKind())
                    && !entry.getMarkers().isEmpty()) {
                result.add(entry);
            }
        }
        return result;
    }

    public FrameworkModelHealth healthCheck() {
        return health;
    }

    public boolean enabledAndHealthy() {
        return health.isHealthy();
    }

    public List<CPGEdge> syntheticCalls(String callerId, String calleeSignature) {
        if (!enabledAndHealthy() || !StringUtils.hasText(calleeSignature)) {
            return Collections.emptyList();
        }
        List<CPGEdge> edges = new ArrayList<CPGEdge>();
        for (FrameworkModelEntry entry : pack.getEntries()) {
            if (entry == null || !StringUtils.hasText(entry.getSignature())) {
                continue;
            }
            if (!calleeSignature.equals(entry.getSignature())
                    && !calleeSignature.endsWith(entry.getSignature())) {
                continue;
            }
            edges.add(CPGEdge.createSyntheticCallsEdge(
                    callerId,
                    entry.getSignature(),
                    0,
                    pack.getModelId(),
                    pack.getVersion(),
                    0.7d,
                    "framework-model:" + entry.getId()));
        }
        return edges;
    }

    private FrameworkModelPack loadPack(String path) {
        if (!StringUtils.hasText(path)) {
            return null;
        }
        InputStream stream = Thread.currentThread().getContextClassLoader().getResourceAsStream(path);
        if (stream == null) {
            stream = JavaFrameworkModelPackService.class.getClassLoader().getResourceAsStream(path);
        }
        if (stream == null) {
            return null;
        }
        try {
            try {
                return objectMapper.readValue(stream, FrameworkModelPack.class);
            } finally {
                stream.close();
            }
        } catch (Exception ignored) {
            return null;
        }
    }

    static FrameworkModelHealth inspect(boolean enabled, FrameworkModelPack pack) {
        if (!enabled) {
            return new FrameworkModelHealth(false, "framework model pack disabled");
        }
        if (pack == null) {
            return new FrameworkModelHealth(false, "framework model pack missing");
        }
        if (!StringUtils.hasText(pack.getModelId()) || !StringUtils.hasText(pack.getVersion())) {
            return new FrameworkModelHealth(false, "modelId/version required");
        }
        if (!"java".equalsIgnoreCase(pack.getLanguage())) {
            return new FrameworkModelHealth(false, "language must be java");
        }
        if (!pack.hasKind("source") || !pack.hasKind("sink")
                || !pack.hasKind("propagator") || !pack.hasKind("sanitizer")) {
            return new FrameworkModelHealth(false, "pack must include source/sink/propagator/sanitizer");
        }
        return new FrameworkModelHealth(true, "ok");
    }
}
