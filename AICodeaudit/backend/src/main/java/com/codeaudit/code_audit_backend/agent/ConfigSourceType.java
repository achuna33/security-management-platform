package com.codeaudit.code_audit_backend.agent;

public enum ConfigSourceType {
    PROPERTIES,
    YAML,
    JSON,
    XML,
    ENV,
    DOCKERFILE,
    INI,
    TOML,
    COMMAND_LINE,
    UNKNOWN;

    public static ConfigSourceType fromPath(String path) {
        if (path == null) {
            return UNKNOWN;
        }
        String normalized = path.trim().toLowerCase();
        String fileName = normalized.substring(normalized.lastIndexOf('/') + 1);
        if ("dockerfile".equals(fileName)) {
            return DOCKERFILE;
        }
        if (fileName.startsWith(".env")) {
            return ENV;
        }
        if (fileName.endsWith(".properties")) {
            return PROPERTIES;
        }
        if (fileName.endsWith(".yml") || fileName.endsWith(".yaml")) {
            return YAML;
        }
        if (fileName.endsWith(".json")) {
            return JSON;
        }
        if (fileName.endsWith(".xml")) {
            return XML;
        }
        if (fileName.endsWith(".ini")) {
            return INI;
        }
        if (fileName.endsWith(".toml")) {
            return TOML;
        }
        if (fileName.endsWith(".conf")) {
            return PROPERTIES;
        }
        return UNKNOWN;
    }
}
