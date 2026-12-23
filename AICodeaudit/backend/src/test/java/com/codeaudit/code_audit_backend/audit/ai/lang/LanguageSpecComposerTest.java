package com.codeaudit.code_audit_backend.audit.ai.lang;

import com.codeaudit.code_audit_backend.audit.ai.skill.AuditSkillRegistry;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillManifest;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillTriggers;
import com.codeaudit.code_audit_backend.config.AuditPromptDefaults;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 语言规范组装与主模板中立化的单测
 * (docs/multi-language-dify-audit-dsl-design.md §5.2/§5.4)。
 */
class LanguageSpecComposerTest {

    private static SkillManifest langSkill(String id, int order, String promptSection, String... languages) {
        SkillTriggers triggers = SkillTriggers.empty();
        triggers.setLanguages(new java.util.ArrayList<>(Arrays.asList(languages)));
        SkillManifest manifest = new SkillManifest();
        manifest.setId(id);
        manifest.setOrder(order);
        manifest.setPromptSection(promptSection);
        manifest.setTriggers(triggers);
        return manifest;
    }

    private static LanguageSpecComposer composer(SkillManifest... manifests) {
        AuditSkillRegistry registry = mock(AuditSkillRegistry.class);
        if (manifests.length == 0) {
            when(registry.all()).thenReturn(Collections.emptyList());
        } else {
            when(registry.all()).thenReturn(Arrays.asList(manifests));
        }
        return new LanguageSpecComposer(registry);
    }

    @Test
    void javaSpecIsVerbatimMigrationBaseline() {
        // java 段 = DEFAULT_TEMPLATE 中的 JNI 规范原文逐字迁移(零回归对拍基线)
        assertTrue(AuditPromptDefaults.SIGNATURE_SPEC_JAVA
                .contains("优先调用栈「签名:」行的 JNI 全签名"));
        assertTrue(AuditPromptDefaults.SIGNATURE_SPEC_JAVA
                .contains("org.example.Foo.bar(Ljava/lang/String;)V"));
        assertTrue(AuditPromptDefaults.SIGNATURE_SPEC_JAVA
                .contains("BenchmarkTest$Test.doSomething"));
        // DEFAULT_TEMPLATE 自身仍包含 Java 特化块(Java 路径零回归)
        assertTrue(AuditPromptDefaults.DEFAULT_TEMPLATE.contains("JNI 全签名"));
    }

    @Test
    void langNeutralTemplateReplacesJavaSpecificBlocks() {
        String neutral = AuditPromptDefaults.LANG_NEUTRAL_TEMPLATE;
        // 三块 Java 特化均已替换为中立表述
        assertFalse(neutral.contains("JNI 全签名"));
        assertFalse(neutral.contains("BenchmarkTest$Test"));
        assertFalse(neutral.contains("MultipartFile.transferTo"));
        assertTrue(neutral.contains(AuditPromptDefaults.LANG_NEUTRAL_TEMPLATE_MARKER));
        assertTrue(neutral.contains("优先从调用栈「签名:」行原样复制完整签名"));
        // 其余内容与 DEFAULT_TEMPLATE 逐字一致(长度仅差三个替换块的差值)
        int lenDelta = AuditPromptDefaults.DEFAULT_TEMPLATE.length() - neutral.length();
        assertTrue(lenDelta > 0 && lenDelta < 1500, "delta=" + lenDelta);
    }

    @Test
    void composeGoIncludesSignatureSpecAndLangSkill() {
        LanguageSpecComposer composer = composer(langSkill("lang-go-rules", 100,
                "## Go 专项审计增强规则\n- Sink: os/exec", "go"));
        String spec = composer.compose("go");
        assertTrue(spec.startsWith("## 语言签名规范（go）"));
        assertTrue(spec.contains("go:github.com/org/proj/internal/service#UserService.Query"));
        assertTrue(spec.contains("## Go 专项审计增强规则"));
        assertTrue(spec.contains("- Sink: os/exec"));
        assertTrue(spec.length() <= LanguageSpecComposer.MAX_SPEC_CHARS);
    }

    @Test
    void composeJavaIncludesJniVerbatimSpec() {
        LanguageSpecComposer composer = composer(
                langSkill("lang-java-rules", 100, "## Java 专项审计增强规则\n- Sink: Statement.execute", "java"),
                langSkill("lang-go-rules", 100, "## Go 专项审计增强规则\n- Sink: os/exec", "go"));
        String spec = composer.compose("java源码");
        assertTrue(spec.startsWith("## 语言签名规范（java）"));
        assertTrue(spec.contains("JNI 全签名"));
        assertTrue(spec.contains("## Java 专项审计增强规则"));
        // go 技能不进 java 段(维度隔离)
        assertFalse(spec.contains("os/exec"));
    }

    @Test
    void composePhpIncludesSignatureSpecAndLangSkill() {
        LanguageSpecComposer composer = composer(
                langSkill("lang-php-rules", 100, "## PHP 专项审计增强规则\n- Sink: DB::select", "php"),
                langSkill("lang-go-rules", 100, "## Go 专项审计增强规则\n- Sink: os/exec", "go"));
        String spec = composer.compose("php语言");
        assertTrue(spec.startsWith("## 语言签名规范（php）"));
        // 示例与 PHP worker 的 logicalId 主产出格式一致（php:相对路径#符号名 / 文件内同名时 #类名::方法名）；
        // 不再教带行号的旧形态
        assertTrue(spec.contains("php:app/Http/Controllers/UserController.php#show`"));
        assertTrue(spec.contains("php:app/Http/Controllers/UserController.php#UserController::show"));
        assertFalse(spec.contains("#show#18"));
        assertTrue(spec.contains("php:相对路径#file-scope"));
        assertTrue(spec.contains("## PHP 专项审计增强规则"));
        assertTrue(spec.contains("- Sink: DB::select"));
        // go 技能不进 php 段(维度隔离)
        assertFalse(spec.contains("os/exec"));
        assertTrue(spec.length() <= LanguageSpecComposer.MAX_SPEC_CHARS);
    }

    @Test
    void composeJsIncludesSignatureSpecAndLangSkill() {
        LanguageSpecComposer composer = composer(
                langSkill("lang-javascript-rules", 100, "## JavaScript 专项审计增强规则\n- Sink: child_process.exec", "javascript"),
                langSkill("lang-go-rules", 100, "## Go 专项审计增强规则\n- Sink: os/exec", "go"));
        String spec = composer.compose("nodejs");
        assertTrue(spec.startsWith("## 语言签名规范（javascript）"));
        assertTrue(spec.contains("js:src/services/userService.js#queryUser#24"));
        assertTrue(spec.contains("## JavaScript 专项审计增强规则"));
        assertTrue(spec.contains("- Sink: child_process.exec"));
        // go 技能不进 js 段(维度隔离)
        assertFalse(spec.contains("os/exec"));
        assertTrue(spec.length() <= LanguageSpecComposer.MAX_SPEC_CHARS);
    }

    @Test
    void composeDefaultUsesNeutralRules() {
        LanguageSpecComposer composer = composer();
        String spec = composer.compose("");
        assertTrue(spec.startsWith("## 语言签名规范（default）"));
        assertTrue(spec.contains("优先从调用栈「签名:」行原样复制完整签名"));
        assertFalse(spec.contains("JNI"));
    }

    @Test
    void composeTruncatesOversizedSpec() {
        StringBuilder big = new StringBuilder("## 超长规则\n");
        while (big.length() < LanguageSpecComposer.MAX_SPEC_CHARS) {
            big.append("- 很长很长的规则行,用于触发截断保护机制;\n");
        }
        LanguageSpecComposer composer = composer(langSkill("lang-go-rules", 100, big.toString(), "go"));
        String spec = composer.compose("go");
        assertTrue(spec.length() <= LanguageSpecComposer.MAX_SPEC_CHARS + 60);
        assertTrue(spec.contains("〔语言规范超长已截断"));
    }

    @Test
    void wildcardAndNonLangSkillsExcluded() {
        LanguageSpecComposer composer = composer(
                langSkill("ai-mem-playbook", 10, "## 通配技能不应进入语言段", "all"),
                langSkill("sca-component-rules", 200, "## SCA 技能不应进入语言段", "go"));
        String spec = composer.compose("go");
        assertFalse(spec.contains("不应进入语言段"));
    }

    @Test
    void composeByDialectSelectsSignatureSpec() {
        LanguageSpecComposer composer = composer();
        String go = composer.compose(AuditDialectResolver.fromLanguage("go"));
        assertTrue(go.contains("go:github.com/org/proj/internal/service#UserService.Query"));
        String java = composer.compose(AuditDialectResolver.fromLanguage("java"));
        assertTrue(java.contains("JNI 全签名"));
        String def = composer.compose(AuditDialect.builder()
                .language("")
                .signatureDialect(AuditDialect.SIGNATURE_DEFAULT_V1)
                .supplementFence("text")
                .build());
        assertTrue(def.startsWith("## 语言签名规范（default）"));
        assertFalse(def.contains("JNI"));
    }

    @Test
    void goLanguageDetectionDrivesNeutralTemplate() {
        // 与 AuditLanguageResolver 的协作:go → 非 java → 中立模板条件成立
        assertEquals("go", AuditLanguageResolver.detect(
                Arrays.asList(com.codeaudit.code_audit_backend.audit.ai.CallChainFrame.builder()
                        .logicalSignature("go:pkg#A.B func()")
                        .build()), null, null));
    }

    @Test
    void phpFramePrefixDrivesPhpLanguage() {
        // php: 帧签名优先于 project.language(与 go 同优先级层)
        assertEquals("php", AuditLanguageResolver.detect(
                Arrays.asList(com.codeaudit.code_audit_backend.audit.ai.CallChainFrame.builder()
                        .logicalSignature("php:app/Foo.php#bar#1")
                        .build()), null, "java"));
        // project.language 归一同样可判 php
        assertEquals("php", AuditLanguageResolver.detect(null, null, "php语言"));
    }

    @Test
    void jsFramePrefixAndAliasesDriveJavascriptLanguage() {
        // js: 帧签名优先于 project.language
        assertEquals("javascript", AuditLanguageResolver.detect(
                Arrays.asList(com.codeaudit.code_audit_backend.audit.ai.CallChainFrame.builder()
                        .logicalSignature("js:src/Foo.js#bar#1")
                        .build()), null, "java"));
        // node/typescript/js 别名归一到 javascript
        assertEquals("javascript", AuditLanguageResolver.detect(null, null, "typescript"));
        assertEquals("javascript", AuditLanguageResolver.detect(null, null, "node.js"));
        assertEquals("javascript", AuditLanguageResolver.detect(null, null, "JS"));
    }
}
