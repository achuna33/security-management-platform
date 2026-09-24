package com.codeaudit.code_audit_backend.audit.ai.engine.client;

import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;

import java.net.URI;
import java.net.URISyntaxException;

/** Shared endpoint rules for configured clients, connection tests and model discovery. */
public final class LlmEndpointResolver {
    private static final String CHAT_PATH = "/chat/completions";
    private static final String GENERATION_PATH = "/api/v1/services/aigc/text-generation/generation";

    private LlmEndpointResolver() {
    }

    public static String resolve(LlmProtocol protocol, String endpoint) {
        if (protocol == null) {
            throw new IllegalArgumentException("请选择模型协议");
        }
        URI uri = parse(endpoint);
        String path = trimPath(uri.getRawPath());
        switch (protocol) {
            case OPENAI_COMPATIBLE:
                if (path.endsWith("/responses")) {
                    throw new IllegalArgumentException("当前仅支持 Chat Completions，请使用 /v1 或 /chat/completions 地址；暂不支持 /responses");
                }
                if (!path.endsWith(CHAT_PATH)) {
                    path = (path.isEmpty() ? "/v1" : path) + CHAT_PATH;
                }
                break;
            case ANTHROPIC:
                if (!path.endsWith("/messages")) {
                    path += path.endsWith("/v1") ? "/messages" : "/v1/messages";
                }
                break;
            case DASHSCOPE:
                if (!path.endsWith(GENERATION_PATH)) {
                    path += path.endsWith("/api/v1")
                            ? "/services/aigc/text-generation/generation" : GENERATION_PATH;
                }
                break;
            default:
                throw new IllegalArgumentException("不支持的模型协议");
        }
        return withPath(uri, path);
    }

    public static String modelsUrl(String endpoint) {
        URI configured = parse(endpoint);
        String configuredPath = trimPath(configured.getRawPath());
        if (configuredPath.endsWith("/models")) {
            return withPath(configured, configuredPath);
        }
        URI uri = URI.create(resolve(LlmProtocol.OPENAI_COMPATIBLE, endpoint));
        String path = uri.getRawPath();
        return withPath(uri, path.substring(0, path.length() - CHAT_PATH.length()) + "/models");
    }

    private static URI parse(String endpoint) {
        if (endpoint == null || endpoint.trim().isEmpty()) {
            throw new IllegalArgumentException("模型接口地址不能为空");
        }
        final URI uri;
        try {
            uri = new URI(endpoint.trim());
        } catch (URISyntaxException ex) {
            // Never echo a URL that may contain provider credentials in its query.
            throw new IllegalArgumentException("模型接口地址格式不正确");
        }
        if ((!"https".equalsIgnoreCase(uri.getScheme()) && !"http".equalsIgnoreCase(uri.getScheme()))
                || uri.getHost() == null || uri.getHost().isEmpty()
                || uri.getPort() < -1 || uri.getPort() == 0 || uri.getPort() > 65535) {
            throw new IllegalArgumentException("模型接口地址必须是有效的 HTTP 或 HTTPS 地址");
        }
        if (uri.getRawUserInfo() != null || uri.getRawFragment() != null) {
            throw new IllegalArgumentException("模型接口地址不能包含用户凭据或 # 片段，请单独填写 API Key");
        }
        return uri;
    }

    private static String trimPath(String path) {
        String result = path == null ? "" : path;
        while (result.endsWith("/")) {
            result = result.substring(0, result.length() - 1);
        }
        return result;
    }

    private static String withPath(URI uri, String path) {
        return URI.create(uri.getScheme() + "://" + uri.getRawAuthority() + path
                + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery())).toASCIIString();
    }
}
