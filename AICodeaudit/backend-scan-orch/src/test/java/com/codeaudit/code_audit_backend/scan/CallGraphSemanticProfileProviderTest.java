package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.config.ReflectionCallGraphProperties;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.service.EnvVariableService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CallGraphSemanticProfileProviderTest {

    @Mock
    private EnvVariableService envVariableService;

    private ReflectionCallGraphProperties reflectionProperties;
    private CallGraphSemanticProfileProvider provider;

    @BeforeEach
    void setUp() {
        reflectionProperties = new ReflectionCallGraphProperties();
        provider = new CallGraphSemanticProfileProvider(
                envVariableService, new CallGraphRuntimeConfig(3, "full"), reflectionProperties);
        ReflectionTestUtils.setField(provider, "parserVersion", "parser-2");
        ReflectionTestUtils.setField(provider, "graphSchemaVersion", "schema-2");
        ReflectionTestUtils.setField(provider, "reflectionModelVersion", "reflection-1");
        ReflectionTestUtils.setField(provider, "frameworkModelVersion", "framework-1");
        ReflectionTestUtils.setField(provider, "classpathResolverVersion", "classpath-1");
        when(envVariableService.getValueAsList("Unzip_file_blackList"))
                .thenReturn(Arrays.asList("global/target", "global/generated/"));
    }

    @Test
    void profileIncludesEffectiveAlgorithmDependencyDepthAndBlacklists() {
        when(envVariableService.findByVarName("JavaSource_graph"))
                .thenReturn(Optional.of(env("JavaParser")));
        ScanOptions options = options(true, "project/build");

        CallGraphSemanticProfile profile = provider.resolve(options, new ProjectConfig());

        assertEquals(3, profile.getEffectiveUnpackDepth());
        assertTrue(profile.getCanonical().contains("JavaParser"));
        assertTrue(profile.getCanonical().contains("global/target/"));
        assertTrue(profile.getCanonical().contains("project/build/"));
    }

    @Test
    void algorithmReflectionClasspathAndBlacklistChangesInvalidateProfile() {
        when(envVariableService.findByVarName("JavaSource_graph"))
                .thenReturn(Optional.of(env("AST")), Optional.of(env("JavaParser")),
                        Optional.of(env("JavaParser")), Optional.of(env("JavaParser")));
        CallGraphSemanticProfile first = provider.resolve(options(true, "project/build"), new ProjectConfig());
        CallGraphSemanticProfile algorithmChanged = provider.resolve(
                options(true, "project/build"), new ProjectConfig());
        reflectionProperties.setDynamicMethodNameFallback(true);
        CallGraphSemanticProfile reflectionChanged = provider.resolve(
                options(true, "project/build"), new ProjectConfig());
        ReflectionTestUtils.setField(provider, "classpathResolverVersion", "classpath-2");
        CallGraphSemanticProfile classpathChanged = provider.resolve(
                options(true, "project/other"), new ProjectConfig());

        assertNotEquals(first.getFingerprint(), algorithmChanged.getFingerprint());
        assertNotEquals(algorithmChanged.getFingerprint(), reflectionChanged.getFingerprint());
        assertNotEquals(reflectionChanged.getFingerprint(), classpathChanged.getFingerprint());
    }

    @Test
    void dependencyDisabledUsesProjectOnlyDepth() {
        when(envVariableService.findByVarName("JavaSource_graph"))
                .thenReturn(Optional.<EnvVariable>empty());

        CallGraphSemanticProfile profile = provider.resolve(options(false, ""), new ProjectConfig());

        assertEquals(1, profile.getEffectiveUnpackDepth());
        assertTrue(profile.getCanonical().contains("dependencyCodeAnalysis=5:false"));
    }

    private static ScanOptions options(boolean dependencies, String blacklist) {
        ScanOptions options = new ScanOptions();
        options.setScanComponentVulnerabilities(dependencies);
        options.setAnalyzeDependencyCode(dependencies);
        options.setUnzipFileBlacklist(blacklist);
        return options;
    }

    private static EnvVariable env(String value) {
        EnvVariable variable = new EnvVariable();
        variable.setEnabled(true);
        variable.setVarValue(value);
        return variable;
    }
}
