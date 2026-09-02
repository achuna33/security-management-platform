package com.codeaudit.code_audit_backend.agent;

import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public final class SecurityAgentModules {

    public static final String AUTHZ = "AUTHZ";
    public static final String CONFIG = "CONFIG";
    public static final String CRYPTO_PRIVACY = "CRYPTO_PRIVACY";

    public static final String DEFAULT_MODULES = CONFIG;
    public static final String DEFAULT_RUN_MODE = "STATIC_ONLY";

    private static final Set<String> SUPPORTED = Collections.unmodifiableSet(
            new LinkedHashSet<String>(Arrays.asList(AUTHZ, CONFIG, CRYPTO_PRIVACY)));

    private SecurityAgentModules() {
    }

    public static List<String> parse(String csv) {
        LinkedHashSet<String> modules = new LinkedHashSet<String>();
        if (StringUtils.hasText(csv)) {
            for (String part : csv.split(",")) {
                String normalized = normalize(part);
                if (SUPPORTED.contains(normalized)) {
                    modules.add(normalized);
                }
            }
        }
        if (modules.isEmpty()) {
            modules.add(CONFIG);
        }
        return new ArrayList<String>(modules);
    }

    public static String normalizeCsv(String csv) {
        return String.join(",", parse(csv));
    }

    public static String normalizeRunMode(String value) {
        String normalized = normalize(value);
        if ("STATIC_AI".equals(normalized) || "VERIFY".equals(normalized)) {
            return normalized;
        }
        return DEFAULT_RUN_MODE;
    }

    private static String normalize(String value) {
        return value == null ? "" : value.trim().toUpperCase(Locale.ROOT);
    }
}
