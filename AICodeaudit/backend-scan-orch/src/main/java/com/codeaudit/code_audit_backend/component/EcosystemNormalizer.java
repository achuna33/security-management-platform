package com.codeaudit.code_audit_backend.component;

import org.springframework.util.StringUtils;

import java.util.Locale;

/**
 * OSV 生态名称归一化（与 OSV.dev 官方 ecosystem 字段一致）。
 */
public final class EcosystemNormalizer {

    public static final String MAVEN = "Maven";
    public static final String NPM = "npm";
    public static final String PYPI = "PyPI";
    public static final String PACKAGIST = "Packagist";
    public static final String GO = "Go";
    public static final String CRATES_IO = "crates.io";
    public static final String RUBYGEMS = "RubyGems";
    public static final String NUGET = "NuGet";
    public static final String PUB = "Pub";
    public static final String COCOAPODS = "CocoaPods";

    private EcosystemNormalizer() {
    }

    public static String toOsv(String ecosystem) {
        if (!StringUtils.hasText(ecosystem)) {
            return MAVEN;
        }
        String value = ecosystem.trim();
        if ("all".equalsIgnoreCase(value)) {
            return "all";
        }
        if ("maven".equalsIgnoreCase(value) || "java".equalsIgnoreCase(value)) {
            return MAVEN;
        }
        if ("npm".equalsIgnoreCase(value) || "node".equalsIgnoreCase(value) || "javascript".equalsIgnoreCase(value)) {
            return NPM;
        }
        if ("pypi".equalsIgnoreCase(value) || "python".equalsIgnoreCase(value) || "pip".equalsIgnoreCase(value)) {
            return PYPI;
        }
        if ("packagist".equalsIgnoreCase(value) || "php".equalsIgnoreCase(value) || "composer".equalsIgnoreCase(value)) {
            return PACKAGIST;
        }
        if ("go".equalsIgnoreCase(value) || "golang".equalsIgnoreCase(value) || "gomod".equalsIgnoreCase(value)) {
            return GO;
        }
        if ("rust".equalsIgnoreCase(value) || "cargo".equalsIgnoreCase(value) || "crates.io".equalsIgnoreCase(value)) {
            return CRATES_IO;
        }
        if ("ruby".equalsIgnoreCase(value) || "rubygems".equalsIgnoreCase(value) || "gem".equalsIgnoreCase(value)) {
            return RUBYGEMS;
        }
        if ("nuget".equalsIgnoreCase(value) || "dotnet".equalsIgnoreCase(value) || ".net".equalsIgnoreCase(value)) {
            return NUGET;
        }
        if ("pub".equalsIgnoreCase(value) || "dart".equalsIgnoreCase(value) || "flutter".equalsIgnoreCase(value)) {
            return PUB;
        }
        if ("cocoapods".equalsIgnoreCase(value) || "ios".equalsIgnoreCase(value) || "pod".equalsIgnoreCase(value)) {
            return COCOAPODS;
        }
        if (MAVEN.equals(value) || NPM.equals(value) || PYPI.equals(value) || PACKAGIST.equals(value)
                || GO.equals(value) || CRATES_IO.equals(value) || RUBYGEMS.equals(value) || NUGET.equals(value)
                || PUB.equals(value) || COCOAPODS.equals(value)) {
            return value;
        }
        throw new IllegalArgumentException("不支持的生态: " + ecosystem
                + "（可选: all, Maven, npm, PyPI, Packagist, Go, crates.io, RubyGems, NuGet, Pub, CocoaPods）");
    }

    public static boolean isKnownOsv(String ecosystem) {
        if (!StringUtils.hasText(ecosystem)) {
            return false;
        }
        String eco = ecosystem.trim();
        return MAVEN.equals(eco) || NPM.equals(eco) || PYPI.equals(eco) || PACKAGIST.equals(eco)
                || GO.equals(eco) || CRATES_IO.equals(eco) || RUBYGEMS.equals(eco) || NUGET.equals(eco)
                || PUB.equals(eco) || COCOAPODS.equals(eco);
    }

    public static String purlType(String osvEcosystem) {
        if (PYPI.equals(osvEcosystem)) {
            return "pypi";
        }
        if (PACKAGIST.equals(osvEcosystem)) {
            return "composer";
        }
        if (GO.equals(osvEcosystem)) {
            return "golang";
        }
        if (CRATES_IO.equals(osvEcosystem)) {
            return "cargo";
        }
        if (RUBYGEMS.equals(osvEcosystem)) {
            return "gem";
        }
        if (NUGET.equals(osvEcosystem)) {
            return "nuget";
        }
        if (PUB.equals(osvEcosystem)) {
            return "pub";
        }
        if (COCOAPODS.equals(osvEcosystem)) {
            return "cocoapods";
        }
        if (NPM.equals(osvEcosystem)) {
            return "npm";
        }
        if (MAVEN.equals(osvEcosystem)) {
            return "maven";
        }
        return osvEcosystem.toLowerCase(Locale.ROOT);
    }
}
