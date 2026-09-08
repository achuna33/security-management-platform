package com.codeaudit.code_audit_backend.vulnintel;

/**
 * 检测是否以独立 Worker 进程模式启动。
 */
public final class VulnIntelWorkerMode {

    public static final String RUN_ID_ARG = "--vuln-intel.worker.run-id=";

    private VulnIntelWorkerMode() {
    }

    public static boolean isWorkerLaunch(String[] args) {
        return parseRunId(args) != null;
    }

    public static Long parseRunId(String[] args) {
        if (args == null) {
            return null;
        }
        for (String arg : args) {
            if (arg != null && arg.startsWith(RUN_ID_ARG)) {
                String value = arg.substring(RUN_ID_ARG.length()).trim();
                if (!value.isEmpty()) {
                    try {
                        return Long.parseLong(value);
                    } catch (NumberFormatException ex) {
                        return null;
                    }
                }
            }
        }
        return null;
    }
}
