package com.codeaudit.code_audit_backend.audit.ai.skill;

import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.stereotype.Component;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Scanner;

/**
 * 内置技能包加载器：读取 classpath:skills/*.yml 并解析为技能清单。
 * <p>
 * 启动期加载失败（清单非法）直接抛出，让配置错误尽早暴露。
 */
@Component
@Slf4j
public class BuiltinSkillLoader {

    private static final String SKILL_LOCATION = "classpath:skills/*.yml";

    private final List<SkillManifest> manifests;

    public BuiltinSkillLoader() {
        this.manifests = loadFromClasspath();
        log.info("内置审计技能加载完成 count={} ids={}",
                manifests.size(), manifests.stream().map(SkillManifest::getId).toArray());
    }

    /** 仅供测试注入固定清单。 */
    public BuiltinSkillLoader(List<SkillManifest> fixedManifests) {
        this.manifests = fixedManifests != null
                ? new ArrayList<>(fixedManifests)
                : new ArrayList<>();
    }

    public List<SkillManifest> load() {
        return new ArrayList<>(manifests);
    }

    private static List<SkillManifest> loadFromClasspath() {
        List<SkillManifest> loaded = new ArrayList<>();
        try {
            PathMatchingResourcePatternResolver resolver = new PathMatchingResourcePatternResolver();
            Resource[] resources = resolver.getResources(SKILL_LOCATION);
            for (Resource resource : resources) {
                String source = resource.getFilename();
                try (InputStream in = resource.getInputStream();
                     Scanner scanner = new Scanner(in, StandardCharsets.UTF_8.name()).useDelimiter("\\A")) {
                    String yamlText = scanner.hasNext() ? scanner.next() : "";
                    loaded.add(SkillManifestParser.parse(yamlText, source));
                }
            }
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("内置技能包目录读取失败: " + e.getMessage(), e);
        }
        loaded.sort(Comparator
                .comparingInt(SkillManifest::getOrder)
                .thenComparing(SkillManifest::getId));
        return loaded;
    }
}
