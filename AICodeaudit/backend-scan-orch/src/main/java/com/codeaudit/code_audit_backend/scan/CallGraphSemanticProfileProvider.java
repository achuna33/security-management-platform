package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.config.CallGraphSettingsDefaults;
import com.codeaudit.code_audit_backend.config.ReflectionCallGraphProperties;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.service.ComponentIgnoreRuleService;
import com.codeaudit.code_audit_backend.service.EnvVariableService;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveBlacklistMatcher;
import com.codeaudit.code_audit_backend.utils.archive.ComponentIgnoreMatcher;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;

@Service
public class CallGraphSemanticProfileProvider {

    private final EnvVariableService envVariableService;
    private final CallGraphRuntimeConfig runtimeConfig;
    private final ReflectionCallGraphProperties reflectionProperties;

    @Value("${scan.callgraph.parser-version:default-java-parser-2}")
    private String parserVersion;

    @Value("${scan.callgraph.schema-version:method-calls-schema-2}")
    private String graphSchemaVersion;

    @Value("${scan.callgraph.reflection.model-version:reflection-model-1}")
    private String reflectionModelVersion;

    @Value("${scan.callgraph.framework-model-version:framework-model-1}")
    private String frameworkModelVersion;

    @Value("${scan.callgraph.classpath-resolver-version:classpath-resolver-1}")
    private String classpathResolverVersion;

    public CallGraphSemanticProfileProvider(EnvVariableService envVariableService,
                                            CallGraphRuntimeConfig runtimeConfig,
                                            ReflectionCallGraphProperties reflectionProperties) {
        this.envVariableService = envVariableService;
        this.runtimeConfig = runtimeConfig;
        this.reflectionProperties = reflectionProperties;
    }

    /** 组件忽略名单：目录前缀并入黑名单进语义指纹（名单变化→指纹变化→调用图重建）。 */
    @Autowired(required = false)
    private ComponentIgnoreRuleService componentIgnoreRuleService;

    public CallGraphSemanticProfile resolve(ScanOptions options, ProjectConfig config) {
        boolean includeDependencies = DependencyScanPolicy.includesDependencyCode(options, config);
        int unpackDepth = DependencyScanPolicy.effectiveArchiveDepth(
                runtimeConfig.resolvedUnpackMaxDepth(), includeDependencies);
        // 组件忽略名单前缀并入全局黑名单（进 canonical/指纹：名单变化→语义指纹变化→调用图重建）
        List<String> globalBlacklist = new ArrayList<String>(
                envVariableService.getValueAsList("Unzip_file_blackList"));
        globalBlacklist.addAll(componentIgnoreDirectoryPrefixes());
        return new CallGraphSemanticProfile(
                resolveJavaSourceAlgorithm(),
                parserVersion,
                graphSchemaVersion,
                reflectionModelVersion,
                frameworkModelVersion,
                classpathResolverVersion,
                includeDependencies,
                unpackDepth,
                reflectionProperties.isEnabled(),
                reflectionProperties.getMaxTargetsPerSite(),
                reflectionProperties.isBytecodeRequireProjectClass(),
                reflectionProperties.getBytecodeMethodNameWindow(),
                reflectionProperties.isDynamicMethodNameFallback(),
                normalize(globalBlacklist),
                normalizeConfigured(options != null && options.getUnzipFileBlacklist() != null
                        ? options.getUnzipFileBlacklist()
                        : config != null ? config.getUnzipFileBlacklist() : null));
    }

    /** 组件忽略名单目录前缀（服务缺失/加载失败降级为空）。 */
    private List<String> componentIgnoreDirectoryPrefixes() {
        if (componentIgnoreRuleService == null) {
            return java.util.Collections.emptyList();
        }
        try {
            return ComponentIgnoreMatcher
                    .fromRules(componentIgnoreRuleService.findEnabledEntries())
                    .directoryPrefixes();
        } catch (Exception ex) {
            return java.util.Collections.emptyList();
        }
    }

    private String resolveJavaSourceAlgorithm() {
        String raw = envVariableService.findByVarName("JavaSource_graph")
                .filter(EnvVariable::isEnabled)
                .map(EnvVariable::getVarValue)
                .filter(StringUtils::hasText)
                .orElse(CallGraphSettingsDefaults.DEFAULT_JAVA_SOURCE_GRAPH);
        return CallGraphSettingsDefaults.normalizeJavaSourceGraphAlgorithm(raw);
    }

    private static List<String> normalizeConfigured(String value) {
        List<String> values = new ArrayList<String>();
        if (StringUtils.hasText(value)) {
            String[] parts = value.split("[,;\\r\\n]+");
            for (String part : parts) {
                values.add(part);
            }
        }
        return normalize(values);
    }

    private static List<String> normalize(List<String> values) {
        List<String> normalized = new ArrayList<String>();
        if (values == null) {
            return normalized;
        }
        for (String value : values) {
            String item = ArchiveBlacklistMatcher.normalizePrefix(value);
            if (StringUtils.hasText(item) && !normalized.contains(item)) {
                normalized.add(item);
            }
        }
        return normalized;
    }
}
