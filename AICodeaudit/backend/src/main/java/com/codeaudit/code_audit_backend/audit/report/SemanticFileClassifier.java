package com.codeaudit.code_audit_backend.audit.report;

import java.util.*;

/**
 * 将文件 snippet 按语义角色分组，供五轮知识库构建策略使用。
 * 分类依据：文件路径（优先）+ 内容关键词（次要）。
 */
public class SemanticFileClassifier {

    public enum Role {
        /** 项目身份与架构（启动类、构建文件、主配置、README） */
        IDENTITY,
        /** API 入口层（Controller、FeignClient、Endpoint） */
        API,
        /** 业务逻辑与领域（Service、Entity、BO/VO/DO） */
        BUSINESS,
        /** 安全与认证（SecurityConfig、JWT、Filter、Auth） */
        SECURITY,
        /** 数据访问与集成（Repository、Mapper、外部Client、消息队列配置） */
        DATA,
        /** 其他（测试类、构建脚本、静态资源等） */
        OTHER
    }

    public static Map<Role, List<KnowledgeBaseMdBuilder.Snippet>> classify(
            List<KnowledgeBaseMdBuilder.Snippet> snippets) {
        Map<Role, List<KnowledgeBaseMdBuilder.Snippet>> groups = new LinkedHashMap<>();
        for (Role r : Role.values()) groups.put(r, new ArrayList<>());
        if (snippets == null) return groups;
        for (KnowledgeBaseMdBuilder.Snippet s : snippets) {
            groups.get(classifyOne(s)).add(s);
        }
        return groups;
    }

    public static Role classifyOne(KnowledgeBaseMdBuilder.Snippet snippet) {
        if (snippet == null) return Role.OTHER;
        String path = snippet.getPath() == null ? "" : snippet.getPath().toLowerCase(Locale.ROOT);
        String content = snippet.getContent() == null ? "" : snippet.getContent().toLowerCase(Locale.ROOT);
        // 去掉 tag 前缀（src:/cfg:/doc:）再做路径匹配
        int colon = path.indexOf(':');
        String rawPath = colon >= 0 ? path.substring(colon + 1) : path;
        return classify(rawPath, content);
    }

    static Role classify(String rawPath, String content) {
        if (matchesIdentity(rawPath, content)) return Role.IDENTITY;
        if (matchesSecurity(rawPath, content)) return Role.SECURITY;
        if (matchesApi(rawPath, content)) return Role.API;
        if (matchesData(rawPath, content)) return Role.DATA;
        if (matchesBusiness(rawPath, content)) return Role.BUSINESS;
        return Role.OTHER;
    }

    // ── 5 个角色匹配规则 ──────────────────────────────────────────────────────

    private static boolean matchesIdentity(String path, String content) {
        return endsWith(path,
                "pom.xml", "build.gradle", "settings.gradle",
                "build.gradle.kts", "settings.gradle.kts",
                "manifest.mf", "pom.properties",
                "readme.md", "readme.txt", "readme.adoc",
                "application.yml", "application.yaml", "application.properties",
                "bootstrap.yml", "bootstrap.yaml", "bootstrap.properties",
                "application-dev.yml", "application-prod.yml",
                "dockerfile", "docker-compose.yml", "docker-compose.yaml")
                || path.endsWith("application.java")
                || (path.endsWith(".java") && containsAny(content,
                        "public static void main", "@springbootapplication", "@quarkusmain"));
    }

    private static boolean matchesSecurity(String path, String content) {
        return containsSegment(path, "security", "auth", "authentication", "authorization")
                || endsWith(path,
                        "securityconfig.java", "websecurityconfig.java",
                        "jwtfilter.java", "jwtutil.java", "jwtservice.java",
                        "tokenprovider.java", "tokenutil.java", "tokenservice.java",
                        "authfilter.java", "authservice.java", "authprovider.java",
                        "loginfilter.java", "permissionfilter.java",
                        "accessdeniedhandler.java", "corsconfig.java",
                        "oauth2config.java", "keycloakconfig.java",
                        "userdetailsserviceimpl.java", "customuserdetails.java")
                || containsAny(content,
                        "@enablewebsecurity", "securityfilterchain",
                        "websecurityconfigureradapter", "userdetailsservice",
                        "bearertokenextractor", "jwtauthentication",
                        "http.authorizerequests", "http.authorizeexchanges",
                        "onceperrequestfilter");
    }

    private static boolean matchesApi(String path, String content) {
        return containsSegment(path, "controller", "api", "endpoint", "web", "rest", "resource")
                || endsWith(path,
                        "controller.java", "api.java", "endpoint.java",
                        "resource.java", "restcontroller.java")
                || containsAny(content,
                        "@restcontroller", "@controller", "@requestmapping",
                        "@getmapping", "@postmapping", "@putmapping", "@deletemapping",
                        "@patchmapping", "@feignclient", "@webserviceendpoint");
    }

    private static boolean matchesData(String path, String content) {
        return containsSegment(path, "repository", "mapper", "dao", "infrastructure")
                || endsWith(path,
                        "repository.java", "mapper.java", "dao.java",
                        "datasourceconfig.java", "redisconfig.java",
                        "kafkaconfig.java", "rabbitconfig.java",
                        "elasticsearchconfig.java", "mongoconfig.java",
                        "client.java")
                || (path.endsWith(".xml") && (path.contains("mapper") || path.contains("mybatis")))
                || containsAny(content,
                        "@repository", "jparepository", "crudrepository",
                        "mongorepository", "reactivemongorepository",
                        "@mapper", "redistemplate", "stringredistemplate",
                        "kafkatemplate", "rabbittemplate");
    }

    private static boolean matchesBusiness(String path, String content) {
        return containsSegment(path, "service", "domain", "usecase", "application")
                || containsSegment(path, "model", "entity", "bo", "vo", "do", "dto")
                || endsWith(path,
                        "service.java", "serviceimpl.java",
                        "bo.java", "do.java", "vo.java", "dto.java",
                        "entity.java", "po.java")
                || containsAny(content,
                        "@service", "@usecase", "@entity", "@document",
                        "@table", "@embeddable");
    }

    // ── 工具方法 ──────────────────────────────────────────────────────────────

    private static boolean endsWith(String path, String... suffixes) {
        for (String s : suffixes) if (path.endsWith(s)) return true;
        return false;
    }

    private static boolean containsSegment(String path, String... segments) {
        for (String seg : segments) {
            if (path.contains("/" + seg + "/") || path.contains("/" + seg + ".")
                    || path.endsWith("/" + seg)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsAny(String text, String... keywords) {
        for (String k : keywords) if (text.contains(k)) return true;
        return false;
    }
}
