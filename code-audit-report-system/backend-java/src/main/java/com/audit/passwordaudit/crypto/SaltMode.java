package com.audit.passwordaudit.crypto;

public enum SaltMode {
    PREPEND("prepend"),
    APPEND("append");

    private final String code;

    SaltMode(String code) {
        this.code = code;
    }

    public String getCode() {
        return code;
    }

    public static SaltMode parse(String value) {
        if (value == null || value.trim().isEmpty()) {
            return PREPEND;
        }
        String normalized = value.trim().toLowerCase();
        for (SaltMode mode : values()) {
            if (mode.code.equals(normalized)) {
                return mode;
            }
        }
        throw new IllegalArgumentException("不支持的盐拼接方式: " + value);
    }

    public byte[] prepare(String password, String salt) {
        String safePassword = password == null ? "" : password;
        String safeSalt = salt == null ? "" : salt;
        if (safeSalt.isEmpty()) {
            return safePassword.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        }
        String value = this == APPEND ? safePassword + safeSalt : safeSalt + safePassword;
        return value.getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }
}
