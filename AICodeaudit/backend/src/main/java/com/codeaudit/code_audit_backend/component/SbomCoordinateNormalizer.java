package com.codeaudit.code_audit_backend.component;

import org.springframework.util.StringUtils;

import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.util.Locale;

public final class SbomCoordinateNormalizer {

    private SbomCoordinateNormalizer() {
    }

    public static String normalizedName(String ecosystem, String packageName) {
        if (!StringUtils.hasText(packageName)) {
            return "";
        }
        return packageName.trim().toLowerCase(Locale.ROOT);
    }

    public static String groupName(String ecosystem, String packageName) {
        if (!StringUtils.hasText(packageName)) {
            return null;
        }
        String name = packageName.trim();
        if (EcosystemNormalizer.MAVEN.equals(ecosystem) && name.contains(":")) {
            return name.substring(0, name.lastIndexOf(':'));
        }
        if (EcosystemNormalizer.NPM.equals(ecosystem) && name.startsWith("@") && name.contains("/")) {
            return name.substring(0, name.indexOf('/'));
        }
        return null;
    }

    public static String artifactName(String ecosystem, String packageName) {
        if (!StringUtils.hasText(packageName)) {
            return null;
        }
        String name = packageName.trim();
        if (EcosystemNormalizer.MAVEN.equals(ecosystem) && name.contains(":")) {
            return name.substring(name.lastIndexOf(':') + 1);
        }
        if (EcosystemNormalizer.NPM.equals(ecosystem) && name.startsWith("@") && name.contains("/")) {
            return name.substring(name.indexOf('/') + 1);
        }
        return name;
    }

    public static String toPurl(String ecosystem, String packageName, String version) {
        if (!StringUtils.hasText(ecosystem) || !StringUtils.hasText(packageName)) {
            return null;
        }
        String normalizedEcosystem = EcosystemNormalizer.toOsv(ecosystem);
        String type = EcosystemNormalizer.purlType(normalizedEcosystem);
        String packagePath = purlPackagePath(normalizedEcosystem, packageName.trim());
        if (!StringUtils.hasText(packagePath)) {
            return null;
        }
        StringBuilder purl = new StringBuilder("pkg:")
                .append(type)
                .append("/")
                .append(packagePath);
        if (StringUtils.hasText(version)) {
            purl.append("@").append(encodeSegment(version.trim()));
        }
        return purl.toString();
    }

    private static String purlPackagePath(String ecosystem, String packageName) {
        if (EcosystemNormalizer.MAVEN.equals(ecosystem)) {
            int separator = packageName.lastIndexOf(':');
            if (separator <= 0 || separator >= packageName.length() - 1) {
                return encodePath(packageName);
            }
            return encodePath(packageName.substring(0, separator))
                    + "/"
                    + encodeSegment(packageName.substring(separator + 1));
        }
        if (EcosystemNormalizer.NPM.equals(ecosystem) && packageName.startsWith("@")) {
            int slash = packageName.indexOf('/');
            if (slash > 0 && slash < packageName.length() - 1) {
                return encodeSegment(packageName.substring(0, slash))
                        + "/"
                        + encodeSegment(packageName.substring(slash + 1));
            }
        }
        return encodePath(packageName);
    }

    private static String encodePath(String value) {
        String[] parts = value.split("/");
        StringBuilder encoded = new StringBuilder();
        for (String part : parts) {
            if (encoded.length() > 0) {
                encoded.append("/");
            }
            encoded.append(encodeSegment(part));
        }
        return encoded.toString();
    }

    private static String encodeSegment(String value) {
        try {
            return URLEncoder.encode(value, "UTF-8").replace("+", "%20");
        } catch (UnsupportedEncodingException ex) {
            return value;
        }
    }
}
