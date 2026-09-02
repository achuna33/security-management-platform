package com.audit.integration.sast;

public enum SastSystemPushMode {
    INCREMENTAL("incremental"),
    OVERWRITE("overwrite");

    private final String value;

    SastSystemPushMode(String value) {
        this.value = value;
    }

    public String getValue() {
        return value;
    }

    public static SastSystemPushMode from(String value) {
        if (value == null || value.trim().isEmpty()) {
            return INCREMENTAL;
        }
        String normalized = value.trim().toLowerCase();
        if ("overwrite".equals(normalized) || "cover".equals(normalized)) {
            return OVERWRITE;
        }
        if ("incremental".equals(normalized) || "create".equals(normalized)) {
            return INCREMENTAL;
        }
        throw new IllegalArgumentException("不支持的推送模式: " + value);
    }
}
