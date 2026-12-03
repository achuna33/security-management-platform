package com.codeaudit.code_audit_backend.config;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.context.annotation.ClassPathScanningCandidateComponentProvider;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.core.type.filter.AnnotationTypeFilter;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.RequestMapping;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 已下线端点锁定（TODO-234）：「代码仓库」页面依赖的两组控制器已从代码中移除，
 * {@code /api/repositories/**} 在 SecurityConfig 里的 URL 层 ADMIN 下限也随之移除。
 * 该前缀下若再出现控制器，写操作就只剩「登录即可」——所以这里锁定：不得有任何控制器映射到该前缀。
 * 如需恢复该前缀下的接口，必须同时恢复 SecurityConfig 的收口规则与 SecurityConfigHardeningTest 的路径清单。
 */
class RetiredRepositoryEndpointsTest {

    private static final String BASE_PACKAGE = "com.codeaudit.code_audit_backend";
    private static final String RETIRED_PREFIX = "/api/repositories";

    @Test
    void noControllerIsMappedUnderRetiredRepositoryPrefix() throws Exception {
        ClassPathScanningCandidateComponentProvider scanner = new ClassPathScanningCandidateComponentProvider(false);
        scanner.addIncludeFilter(new AnnotationTypeFilter(Controller.class));

        List<String> retiredMappings = new ArrayList<String>();
        for (BeanDefinition candidate : scanner.findCandidateComponents(BASE_PACKAGE)) {
            collectRetiredMappings(Class.forName(candidate.getBeanClassName()), retiredMappings);
        }

        assertTrue(retiredMappings.isEmpty(),
                "已下线的前缀 " + RETIRED_PREFIX + "/** 下不得再有控制器映射: " + retiredMappings);
    }

    private static void collectRetiredMappings(Class<?> controller, List<String> result) {
        RequestMapping classLevel = AnnotatedElementUtils.findMergedAnnotation(controller, RequestMapping.class);
        List<String> classPaths = classLevel == null
                ? Collections.<String>singletonList("")
                : Arrays.asList(pathsOf(classLevel));
        for (Method method : controller.getDeclaredMethods()) {
            RequestMapping methodLevel = AnnotatedElementUtils.findMergedAnnotation(method, RequestMapping.class);
            if (methodLevel == null) {
                continue;
            }
            String[] methodPaths = pathsOf(methodLevel);
            if (methodPaths.length == 0) {
                methodPaths = new String[]{""};
            }
            for (String classPath : classPaths) {
                for (String methodPath : methodPaths) {
                    String full = (classPath + "/" + methodPath).replaceAll("/+", "/");
                    if (full.equals(RETIRED_PREFIX) || full.startsWith(RETIRED_PREFIX + "/")) {
                        result.add(controller.getSimpleName() + "#" + method.getName() + " -> " + full);
                    }
                }
            }
        }
    }

    private static String[] pathsOf(RequestMapping mapping) {
        return mapping.path().length > 0 ? mapping.path() : mapping.value();
    }
}
