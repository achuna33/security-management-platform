package com.codeaudit.code_audit_backend.component;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
@Slf4j
public class PnpmLockParser {

    private static final Pattern PACKAGE_PATH = Pattern.compile(
            "^\\s*/(?:@([^/]+)/)?([^/@]+)/([^/\\s]+):");
    private static final Pattern IMPORTER_VERSION = Pattern.compile(
            "^\\s+version:\\s+([^\\s#]+)");

    public List<ResolvedDependency> parse(byte[] bytes, String sourcePath) {
        List<ResolvedDependency> deps = new ArrayList<ResolvedDependency>();
        if (bytes == null || bytes.length == 0) {
            return deps;
        }
        String content = new String(bytes, StandardCharsets.UTF_8);
        Map<String, ResolvedDependency> deduped = new LinkedHashMap<String, ResolvedDependency>();
        String[] lines = content.split("\\r?\\n");
        String pendingName = null;
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            Matcher path = PACKAGE_PATH.matcher(line);
            if (path.find()) {
                String scope = path.group(1);
                String name = path.group(2);
                String version = path.group(3);
                String packageName = StringUtils.hasText(scope) ? "@" + scope + "/" + name : name;
                if (StringUtils.hasText(packageName) && StringUtils.hasText(version)) {
                    add(deduped, packageName, version, sourcePath, false);
                }
                continue;
            }
            Matcher importerVersion = IMPORTER_VERSION.matcher(line);
            if (importerVersion.matches() && i > 0) {
                String version = importerVersion.group(1);
                String name = findImporterPackageName(lines, i);
                if (StringUtils.hasText(name)) {
                    add(deduped, name, version, sourcePath, true);
                }
            }
        }
        deps.addAll(deduped.values());
        return deps;
    }

    private static String findImporterPackageName(String[] lines, int versionLineIdx) {
        for (int i = versionLineIdx - 1; i >= Math.max(0, versionLineIdx - 6); i--) {
            String line = lines[i].trim();
            if (line.endsWith(":") && !line.startsWith("specifier") && !line.startsWith("version")) {
                return line.substring(0, line.length() - 1).trim();
            }
        }
        return null;
    }

    private static void add(
            Map<String, ResolvedDependency> deduped,
            String name,
            String version,
            String sourcePath,
            boolean direct) {
        ResolvedDependency dep = DependencyBuilders.lock(
                EcosystemNormalizer.NPM, name, stripPeer(version), sourcePath, direct, "runtime");
        deduped.put(dep.dedupeKey(), dep);
    }

    static String stripPeer(String version) {
        if (!StringUtils.hasText(version)) {
            return version;
        }
        int idx = version.indexOf('(');
        return idx > 0 ? version.substring(0, idx).trim() : version.trim();
    }
}
