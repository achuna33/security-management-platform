package com.codeaudit.code_audit_backend.agent;

import com.codeaudit.code_audit_backend.utils.SafeXmlParser;
import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import org.springframework.util.StringUtils;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveZips;

final class EffectiveConfigResolver {

    static final String RESOLVER_VERSION = "2026.07.1";

    private static final long MAX_CONFIG_BYTES = 1024L * 1024L;
    private static final int MAX_ENTRIES = 5000;
    private static final Set<String> CONFIG_EXTENSIONS = new LinkedHashSet<String>(Arrays.asList(
            ".properties", ".yml", ".yaml", ".xml", ".conf", ".ini", ".env", ".json", ".toml"));

    EffectiveConfigSnapshot resolve(Path artifactPath) throws IOException {
        List<RawConfigEntry> rawEntries = readRawEntries(artifactPath);
        LinkedHashSet<String> activeProfiles = collectActiveProfiles(rawEntries);
        List<EffectiveConfigEntry> entries = mergeEntries(rawEntries, activeProfiles);
        LinkedHashSet<String> unresolved = new LinkedHashSet<String>();
        List<String> sourcePaths = new ArrayList<String>();
        for (RawConfigEntry entry : rawEntries) {
            if (StringUtils.hasText(entry.getSourcePath())) {
                sourcePaths.add(entry.getSourcePath());
            }
            if (!entry.getUnresolvedReferences().isEmpty()) {
                unresolved.addAll(entry.getUnresolvedReferences());
            }
        }
        return EffectiveConfigSnapshot.builder()
                .resolverVersion(RESOLVER_VERSION)
                .activeProfiles(new ArrayList<String>(activeProfiles))
                .sourcePaths(new ArrayList<String>(new LinkedHashSet<String>(sourcePaths)))
                .unresolvedReferences(new ArrayList<String>(unresolved))
                .limitations(buildLimitations(activeProfiles, rawEntries))
                .entries(entries)
                .build();
    }

    private List<String> buildLimitations(Set<String> activeProfiles, List<RawConfigEntry> rawEntries) {
        List<String> limitations = new ArrayList<String>();
        if (activeProfiles.isEmpty()) {
            limitations.add("未发现可验证的 Spring Profile，profile 专属配置仅按文件名推断");
        }
        boolean hasEnv = false;
        boolean hasCompose = false;
        for (RawConfigEntry entry : rawEntries) {
            if ("ENV".equals(entry.getSourceType()) || "DOCKERFILE".equals(entry.getSourceType())) {
                hasEnv = true;
            }
            if (entry.getSourcePath() != null && entry.getSourcePath().contains("docker-compose")) {
                hasCompose = true;
            }
        }
        if (!hasEnv) {
            limitations.add("未采集到独立环境变量文件，运行时注入值可能仍被外部覆盖");
        }
        if (!hasCompose) {
            limitations.add("未采集到容器编排清单，容器级覆盖链仅作文件内推断");
        }
        return limitations;
    }

    private LinkedHashSet<String> collectActiveProfiles(List<RawConfigEntry> rawEntries) {
        LinkedHashSet<String> profiles = new LinkedHashSet<String>();
        LinkedHashSet<String> defaultProfiles = new LinkedHashSet<String>();
        for (RawConfigEntry entry : rawEntries) {
            String key = normalizeKey(entry.getKeyPath());
            String value = entry.getValue();
            if (!StringUtils.hasText(value) || !isProfileActivationSource(entry)) {
                continue;
            }
            if ("springprofilesactive".equals(key) || "springprofilesinclude".equals(key)) {
                for (String profile : splitProfiles(value)) {
                    profiles.add(profile);
                }
            }
            if ("springprofilesdefault".equals(key)) {
                defaultProfiles.addAll(splitProfiles(value));
            }
            if ("springapplicationjson".equals(key)) {
                try {
                    Object parsed = JSON.parse(value);
                    collectActiveProfilesFromObject(parsed, profiles);
                } catch (Exception ignored) {
                    // ignore malformed JSON hints
                }
            }
        }
        if (profiles.isEmpty()) {
            profiles.addAll(defaultProfiles);
        }
        return profiles;
    }

    private boolean isProfileActivationSource(RawConfigEntry entry) {
        if (!StringUtils.hasText(entry.getProfileHint())) {
            return true;
        }
        String sourceType = entry.getSourceType();
        return "ENV".equals(sourceType)
                || "DOCKERFILE".equals(sourceType)
                || "COMMAND_LINE".equals(sourceType);
    }

    private void collectActiveProfilesFromObject(Object value, Set<String> profiles) {
        if (value instanceof Map) {
            Map<?, ?> map = (Map<?, ?>) value;
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                String key = entry.getKey() == null ? "" : String.valueOf(entry.getKey());
                String normalized = normalizeKey(key);
                if ("springprofilesactive".equals(normalized) || "springprofilesinclude".equals(normalized)) {
                    for (String profile : splitProfiles(String.valueOf(entry.getValue()))) {
                        profiles.add(profile);
                    }
                }
                collectActiveProfilesFromObject(entry.getValue(), profiles);
            }
        } else if (value instanceof Iterable) {
            for (Object item : (Iterable<?>) value) {
                collectActiveProfilesFromObject(item, profiles);
            }
        }
    }

    private List<EffectiveConfigEntry> mergeEntries(List<RawConfigEntry> rawEntries,
                                                    Set<String> activeProfiles) {
        Map<String, List<RawConfigEntry>> byKey = new TreeMap<String, List<RawConfigEntry>>();
        for (RawConfigEntry entry : rawEntries) {
            String key = normalizeKey(entry.getKeyPath());
            if (!StringUtils.hasText(key)) {
                continue;
            }
            List<RawConfigEntry> bucket = byKey.get(key);
            if (bucket == null) {
                bucket = new ArrayList<RawConfigEntry>();
                byKey.put(key, bucket);
            }
            bucket.add(entry);
        }

        List<EffectiveConfigEntry> entries = new ArrayList<EffectiveConfigEntry>();
        for (Map.Entry<String, List<RawConfigEntry>> bucketEntry : byKey.entrySet()) {
            List<RawConfigEntry> bucket = bucketEntry.getValue();
            if (bucket.isEmpty()) {
                continue;
            }
            Collections.sort(bucket, new Comparator<RawConfigEntry>() {
                @Override
                public int compare(RawConfigEntry left, RawConfigEntry right) {
                    int rankDiff = Integer.valueOf(sourceRank(right, activeProfiles))
                            .compareTo(sourceRank(left, activeProfiles));
                    if (rankDiff != 0) {
                        return rankDiff;
                    }
                    int pathDiff = safeString(left.getSourcePath()).compareTo(safeString(right.getSourcePath()));
                    if (pathDiff != 0) {
                        return pathDiff;
                    }
                    return Integer.valueOf(safeLine(left.getLineNumber()))
                            .compareTo(safeLine(right.getLineNumber()));
                }
            });
            RawConfigEntry winner = bucket.get(0);
            List<ConfigProvenanceStep> provenance = new ArrayList<ConfigProvenanceStep>();
            for (int i = 0; i < bucket.size(); i++) {
                RawConfigEntry candidate = bucket.get(i);
                provenance.add(ConfigProvenanceStep.builder()
                        .sourcePath(candidate.getSourcePath())
                        .sourceType(candidate.getSourceType())
                        .profile(candidate.getProfileHint())
                        .lineNumber(candidate.getLineNumber())
                        .valueDigest(candidate.getValueDigest())
                        .winning(i == 0)
                        .overridden(i > 0)
                        .build());
            }
            entries.add(EffectiveConfigEntry.builder()
                    .keyPath(winner.getKeyPath())
                    .effectiveValue(winner.getValue())
                    .effectiveValueClass(classifyValue(winner.getValue()))
                    .effectiveValueDigest(winner.getValueDigest())
                    .sourcePath(winner.getSourcePath())
                    .sourceType(winner.getSourceType())
                    .profile(winner.getProfileHint())
                    .lineNumber(winner.getLineNumber())
                    .profileMatched(!StringUtils.hasText(winner.getProfileHint())
                            || activeProfiles.contains(winner.getProfileHint()))
                    .secret(winner.isSecret())
                    .provenance(provenance)
                    .unresolvedReferences(winner.getUnresolvedReferences())
                    .build());
        }
        return entries;
    }

    private int sourceRank(RawConfigEntry entry, Set<String> activeProfiles) {
        int rank;
        ConfigSourceType type = ConfigSourceType.valueOf(entry.getSourceType());
        switch (type) {
            case COMMAND_LINE:
                rank = 500;
                break;
            case ENV:
            case DOCKERFILE:
                rank = 400;
                break;
            case JSON:
            case XML:
            case YAML:
            case PROPERTIES:
            case INI:
            case TOML:
                rank = 200;
                break;
            default:
                rank = 150;
                break;
        }
        if (StringUtils.hasText(entry.getProfileHint())) {
            if (activeProfiles.contains(entry.getProfileHint())) {
                rank += 100;
            } else {
                rank -= 50;
            }
        }
        if (entry.getSourcePath() != null && entry.getSourcePath().contains("docker-compose")) {
            rank += 20;
        }
        return rank;
    }

    private List<RawConfigEntry> readRawEntries(Path artifactPath) throws IOException {
        List<RawConfigEntry> entries = new ArrayList<RawConfigEntry>();
        if (artifactPath == null || !Files.exists(artifactPath)) {
            throw new IllegalArgumentException("Agent 扫描制品不存在");
        }
        if (Files.isDirectory(artifactPath)) {
            walkDirectory(artifactPath, artifactPath, entries, new int[]{0});
            return entries;
        }
        try (ZipFile zip = ArchiveZips.open(artifactPath.toFile())) {
            java.util.Enumeration<? extends ZipEntry> zipEntries = zip.entries();
            int count = 0;
            while (zipEntries.hasMoreElements() && count < MAX_ENTRIES) {
                ZipEntry entry = zipEntries.nextElement();
                count++;
                if (entry.isDirectory() || !isConfigFile(entry.getName()) || entry.getSize() > MAX_CONFIG_BYTES) {
                    continue;
                }
                try (InputStream input = zip.getInputStream(entry)) {
                    byte[] bytes = readLimited(input, MAX_CONFIG_BYTES);
                    entries.addAll(parseSource(SecurityAgentSourceReader.normalizePath(entry.getName()), bytes));
                }
            }
        }
        return entries;
    }

    private void walkDirectory(Path root,
                               Path directory,
                               List<RawConfigEntry> entries,
                               int[] count) throws IOException {
        if (count[0] >= MAX_ENTRIES) {
            return;
        }
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(directory)) {
            for (Path child : stream) {
                if (count[0]++ >= MAX_ENTRIES) {
                    return;
                }
                if (Files.isDirectory(child)) {
                    walkDirectory(root, child, entries, count);
                } else if (isConfigFile(child.getFileName().toString()) && Files.size(child) <= MAX_CONFIG_BYTES) {
                    entries.addAll(parseSource(SecurityAgentSourceReader.normalizePath(root.relativize(child).toString()),
                            Files.readAllBytes(child)));
                }
            }
        }
    }

    private List<RawConfigEntry> parseSource(String sourcePath, byte[] bytes) throws IOException {
        if (bytes == null || bytes.length == 0) {
            return Collections.emptyList();
        }
        String text = new String(bytes, StandardCharsets.UTF_8);
        ConfigSourceType type = ConfigSourceType.fromPath(sourcePath);
        List<RawConfigEntry> entries = new ArrayList<RawConfigEntry>();
        String profileHint = extractProfileHint(sourcePath);
        switch (type) {
            case PROPERTIES:
            case INI:
            case TOML:
                entries.addAll(parseKeyValueLines(sourcePath, type.name(), profileHint, text));
                break;
            case YAML:
                entries.addAll(parseYaml(sourcePath, profileHint, text));
                break;
            case JSON:
                entries.addAll(parseJson(sourcePath, profileHint, text));
                break;
            case XML:
                entries.addAll(parseXml(sourcePath, profileHint, bytes));
                break;
            case ENV:
                entries.addAll(parseEnv(sourcePath, profileHint, text));
                break;
            case DOCKERFILE:
                entries.addAll(parseDockerfile(sourcePath, profileHint, text));
                break;
            default:
                entries.addAll(parseKeyValueLines(sourcePath, "UNKNOWN", profileHint, text));
                break;
        }
        return entries;
    }

    private List<RawConfigEntry> parseKeyValueLines(String sourcePath,
                                                    String sourceType,
                                                    String profileHint,
                                                    String text) {
        List<RawConfigEntry> entries = new ArrayList<RawConfigEntry>();
        String[] lines = text.split("\\r?\\n");
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (!StringUtils.hasText(line)) {
                continue;
            }
            String trimmed = line.trim();
            if (trimmed.startsWith("#") || trimmed.startsWith("//") || trimmed.startsWith(";")) {
                continue;
            }
            int separator = findSeparator(trimmed);
            if (separator <= 0 || separator >= trimmed.length() - 1) {
                continue;
            }
            String key = normalizeKeyPath(stripQuotes(trimmed.substring(0, separator).trim()));
            String value = stripQuotes(trimmed.substring(separator + 1).trim());
            if (!StringUtils.hasText(key)) {
                continue;
            }
            entries.add(buildEntry(sourcePath, sourceType, profileHint, key, value, i + 1));
        }
        return entries;
    }

    private List<RawConfigEntry> parseEnv(String sourcePath, String profileHint, String text) {
        List<RawConfigEntry> entries = new ArrayList<RawConfigEntry>();
        String[] lines = text.split("\\r?\\n");
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].trim();
            if (!StringUtils.hasText(line) || line.startsWith("#")) {
                continue;
            }
            if (line.startsWith("export ")) {
                line = line.substring(7).trim();
            }
            int separator = line.indexOf('=');
            if (separator <= 0 || separator >= line.length() - 1) {
                continue;
            }
            String key = normalizeEnvironmentKey(line.substring(0, separator).trim());
            String value = stripQuotes(line.substring(separator + 1).trim());
            entries.add(buildEntry(sourcePath, "ENV", profileHint, key, value, i + 1));
        }
        return entries;
    }

    private List<RawConfigEntry> parseDockerfile(String sourcePath, String profileHint, String text) {
        List<RawConfigEntry> entries = new ArrayList<RawConfigEntry>();
        String[] lines = text.split("\\r?\\n");
        for (int i = 0; i < lines.length; i++) {
            String trimmed = lines[i].trim();
            if (!StringUtils.hasText(trimmed) || trimmed.startsWith("#")) {
                continue;
            }
            String upper = trimmed.toUpperCase(Locale.ROOT);
            if (upper.startsWith("ENV ") || upper.startsWith("ARG ")) {
                String payload = trimmed.substring(4).trim();
                if (payload.contains("=")) {
                    String[] tokens = payload.split("\\s+");
                    for (String token : tokens) {
                        int separator = token.indexOf('=');
                        if (separator > 0) {
                            String key = normalizeEnvironmentKey(token.substring(0, separator).trim());
                            String value = stripQuotes(token.substring(separator + 1).trim());
                            entries.add(buildEntry(sourcePath, "DOCKERFILE", profileHint, key, value, i + 1));
                        }
                    }
                }
            } else if (upper.startsWith("CMD ") || upper.startsWith("ENTRYPOINT ")) {
                int index = trimmed.indexOf("--");
                while (index >= 0) {
                    int end = index + 2;
                    while (end < trimmed.length() && trimmed.charAt(end) != ' ' && trimmed.charAt(end) != '"') {
                        end++;
                    }
                    String flag = trimmed.substring(index + 2, end);
                    int separator = flag.indexOf('=');
                    if (separator > 0) {
                        String key = normalizeKeyPath(flag.substring(0, separator));
                        String value = stripQuotes(flag.substring(separator + 1));
                        entries.add(buildEntry(sourcePath, "COMMAND_LINE", profileHint, key, value, i + 1));
                    }
                    index = trimmed.indexOf("--", end);
                }
            }
        }
        return entries;
    }

    private List<RawConfigEntry> parseYaml(String sourcePath, String profileHint, String text) {
        List<RawConfigEntry> entries = new ArrayList<RawConfigEntry>();
        try {
            LoaderOptions options = new LoaderOptions();
            options.setAllowDuplicateKeys(true);
            Yaml yaml = new Yaml(new SafeConstructor(options));
            Iterable<Object> docs = yaml.loadAll(text);
            int documentIndex = 0;
            for (Object doc : docs) {
                flatten(entries, sourcePath, "YAML", profileHint, doc, "", 1, documentIndex++);
            }
        } catch (Exception ex) {
            entries.addAll(parseKeyValueLines(sourcePath, "YAML", profileHint, text));
        }
        return entries;
    }

    private List<RawConfigEntry> parseJson(String sourcePath, String profileHint, String text) {
        List<RawConfigEntry> entries = new ArrayList<RawConfigEntry>();
        try {
            Object doc = JSON.parse(text);
            flatten(entries, sourcePath, "JSON", profileHint, doc, "", 1, 0);
        } catch (Exception ex) {
            entries.addAll(parseKeyValueLines(sourcePath, "JSON", profileHint, text));
        }
        return entries;
    }

    private List<RawConfigEntry> parseXml(String sourcePath, String profileHint, byte[] bytes) {
        List<RawConfigEntry> entries = new ArrayList<RawConfigEntry>();
        try {
            Document document = SafeXmlParser.parse(bytes);
            if (document.getDocumentElement() != null) {
                flattenXml(entries, sourcePath, profileHint, document.getDocumentElement(), "", 1);
            }
        } catch (Exception ex) {
            entries.addAll(parseKeyValueLines(sourcePath, "XML", profileHint,
                    new String(bytes, StandardCharsets.UTF_8)));
        }
        return entries;
    }

    private void flatten(List<RawConfigEntry> entries,
                         String sourcePath,
                         String sourceType,
                         String profileHint,
                         Object value,
                         String path,
                         int lineNumber,
                         int documentIndex) {
        if (value instanceof JSONObject) {
            JSONObject object = (JSONObject) value;
            for (Map.Entry<String, Object> entry : object.entrySet()) {
                String nextPath = appendPath(path, entry.getKey());
                flatten(entries, sourcePath, sourceType, profileHint, entry.getValue(), nextPath, lineNumber, documentIndex);
            }
            return;
        }
        if (value instanceof Map) {
            Map<?, ?> map = (Map<?, ?>) value;
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                String key = entry.getKey() == null ? "" : String.valueOf(entry.getKey());
                String nextPath = appendPath(path, key);
                flatten(entries, sourcePath, sourceType, profileHint, entry.getValue(), nextPath, lineNumber, documentIndex);
            }
            return;
        }
        if (value instanceof JSONArray) {
            JSONArray array = (JSONArray) value;
            for (int i = 0; i < array.size(); i++) {
                flatten(entries, sourcePath, sourceType, profileHint, array.get(i),
                        path + "[" + i + "]", lineNumber, documentIndex);
            }
            return;
        }
        if (value instanceof Iterable) {
            int index = 0;
            for (Object item : (Iterable<?>) value) {
                flatten(entries, sourcePath, sourceType, profileHint, item,
                        path + "[" + index + "]", lineNumber, documentIndex);
                index++;
            }
            return;
        }
        if (StringUtils.hasText(path)) {
            entries.add(buildEntry(sourcePath, sourceType, profileHint, normalizeKeyPath(path),
                    stringify(value), lineNumber));
        }
    }

    private void flattenXml(List<RawConfigEntry> entries,
                            String sourcePath,
                            String profileHint,
                            Element element,
                            String path,
                            int lineNumber) {
        String elementPath = appendPath(path, element.getNodeName());
        NamedNodeMap attributes = element.getAttributes();
        for (int i = 0; i < attributes.getLength(); i++) {
            Node attribute = attributes.item(i);
            entries.add(buildEntry(sourcePath, "XML", profileHint,
                    normalizeKeyPath(appendPath(elementPath, "@" + attribute.getNodeName())),
                    stringify(attribute.getNodeValue()), lineNumber));
        }
        NodeList children = element.getChildNodes();
        boolean hasElementChild = false;
        for (int i = 0; i < children.getLength(); i++) {
            Node child = children.item(i);
            if (child.getNodeType() == Node.ELEMENT_NODE) {
                hasElementChild = true;
                flattenXml(entries, sourcePath, profileHint, (Element) child, elementPath, lineNumber);
            }
        }
        if (!hasElementChild) {
            String text = element.getTextContent();
            if (StringUtils.hasText(text)) {
                entries.add(buildEntry(sourcePath, "XML", profileHint,
                        normalizeKeyPath(elementPath), text.trim(), lineNumber));
            }
        }
    }

    private RawConfigEntry buildEntry(String sourcePath,
                                      String sourceType,
                                      String profileHint,
                                      String key,
                                      String value,
                                      Integer lineNumber) {
        String normalizedValue = normalizeValue(value);
        List<String> unresolvedReferences = extractReferences(normalizedValue);
        boolean secret = isSecretKey(key) || containsSecretMarker(normalizedValue);
        String digest = digestFor(key, normalizedValue, secret);
        return RawConfigEntry.builder()
                .sourcePath(sourcePath)
                .sourceType(sourceType)
                .profileHint(profileHint)
                .profileMatched(!StringUtils.hasText(profileHint))
                .keyPath(key)
                .value(normalizedValue)
                .lineNumber(lineNumber)
                .secret(secret)
                .valueDigest(digest)
                .unresolvedReferences(unresolvedReferences)
                .build();
    }

    private String digestFor(String key, String value, boolean secret) {
        String basis = secret ? key + "|[REDACTED]" : String.valueOf(value);
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = digest.digest(basis.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(bytes.length * 2);
            for (byte valueByte : bytes) {
                hex.append(String.format(Locale.ROOT, "%02x", valueByte & 0xff));
            }
            return hex.toString();
        } catch (Exception ignored) {
            return Integer.toHexString(basis.hashCode());
        }
    }

    private boolean isConfigFile(String path) {
        String normalized = normalizePath(path).toLowerCase(Locale.ROOT);
        String fileName = normalized.substring(normalized.lastIndexOf('/') + 1);
        if ("dockerfile".equals(fileName) || fileName.startsWith(".env")) {
            return true;
        }
        for (String extension : CONFIG_EXTENSIONS) {
            if (fileName.endsWith(extension)) {
                return true;
            }
        }
        return false;
    }

    private String extractProfileHint(String sourcePath) {
        if (!StringUtils.hasText(sourcePath)) {
            return null;
        }
        String normalized = normalizePath(sourcePath).toLowerCase(Locale.ROOT);
        String fileName = normalized.substring(normalized.lastIndexOf('/') + 1);
        if (!fileName.startsWith("application-")) {
            return null;
        }
        int start = "application-".length();
        int end = fileName.length();
        for (String extension : CONFIG_EXTENSIONS) {
            if (fileName.endsWith(extension)) {
                end = fileName.length() - extension.length();
                break;
            }
        }
        if (end <= start) {
            return null;
        }
        return fileName.substring(start, end);
    }

    private List<String> splitProfiles(String value) {
        if (!StringUtils.hasText(value)) {
            return Collections.emptyList();
        }
        String normalized = value.replace(';', ',').replace(' ', ',');
        String[] tokens = normalized.split(",");
        List<String> profiles = new ArrayList<String>();
        for (String token : tokens) {
            String profile = normalizeProfile(token);
            if (StringUtils.hasText(profile)) {
                profiles.add(profile);
            }
        }
        return profiles;
    }

    private String normalizeProfile(String value) {
        return value == null ? null : value.trim().toLowerCase(Locale.ROOT);
    }

    private String normalizeValue(String value) {
        if (value == null) {
            return "";
        }
        String normalized = value.trim();
        if (normalized.startsWith("\"") && normalized.endsWith("\"") && normalized.length() > 1) {
            normalized = normalized.substring(1, normalized.length() - 1);
        } else if (normalized.startsWith("'") && normalized.endsWith("'") && normalized.length() > 1) {
            normalized = normalized.substring(1, normalized.length() - 1);
        }
        while (normalized.endsWith(",") || normalized.endsWith(";")) {
            normalized = normalized.substring(0, normalized.length() - 1).trim();
        }
        return normalized;
    }

    private String stripQuotes(String value) {
        if (value == null || value.length() < 2) {
            return value;
        }
        char first = value.charAt(0);
        char last = value.charAt(value.length() - 1);
        if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
            return value.substring(1, value.length() - 1).trim();
        }
        return value;
    }

    private String normalizePath(String path) {
        return path == null ? "" : path.replace('\\', '/');
    }

    private String normalizeKeyPath(String value) {
        if (!StringUtils.hasText(value)) {
            return "";
        }
        String normalized = value.trim();
        normalized = normalized.replace('\\', '.').replace('/', '.');
        normalized = normalized.replace(' ', '.');
        normalized = normalized.replace("__", ".");
        normalized = normalized.toLowerCase(Locale.ROOT);
        while (normalized.contains("..")) {
            normalized = normalized.replace("..", ".");
        }
        while (normalized.startsWith(".")) {
            normalized = normalized.substring(1);
        }
        while (normalized.endsWith(".")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        return normalized;
    }

    private String normalizeEnvironmentKey(String value) {
        if (!StringUtils.hasText(value)) {
            return "";
        }
        String trimmed = value.trim();
        if (trimmed.matches("[A-Z0-9_]+")) {
            return normalizeKeyPath(trimmed.toLowerCase(Locale.ROOT).replace('_', '.'));
        }
        return normalizeKeyPath(trimmed);
    }

    private String appendPath(String base, String child) {
        if (!StringUtils.hasText(base)) {
            return child;
        }
        if (!StringUtils.hasText(child)) {
            return base;
        }
        return base + "." + child;
    }

    private int findSeparator(String value) {
        int colon = value.indexOf(':');
        int equals = value.indexOf('=');
        if (colon < 0) {
            return equals;
        }
        if (equals < 0) {
            return colon;
        }
        return Math.min(colon, equals);
    }

    private byte[] readLimited(InputStream input, long maxBytes) throws IOException {
        java.io.ByteArrayOutputStream output = new java.io.ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        long total = 0;
        int read;
        while ((read = input.read(buffer)) != -1) {
            total += read;
            if (total > maxBytes) {
                throw new IOException("配置文件超过大小限制");
            }
            output.write(buffer, 0, read);
        }
        return output.toByteArray();
    }

    private String stringify(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    private List<String> extractReferences(String value) {
        if (!StringUtils.hasText(value) || value.indexOf("${") < 0) {
            return Collections.emptyList();
        }
        List<String> refs = new ArrayList<String>();
        int index = 0;
        while ((index = value.indexOf("${", index)) >= 0) {
            int end = value.indexOf('}', index + 2);
            if (end < 0) {
                refs.add(value.substring(index));
                break;
            }
            refs.add(value.substring(index, end + 1));
            index = end + 1;
        }
        return refs;
    }

    private boolean isSecretKey(String key) {
        String compact = normalizeKey(key);
        return compact.contains("password")
                || compact.contains("passwd")
                || compact.endsWith("pwd")
                || compact.contains("secret")
                || compact.contains("apikey")
                || compact.contains("accesskey")
                || compact.contains("privatekey")
                || compact.endsWith("token")
                || compact.contains("credential");
    }

    private boolean containsSecretMarker(String value) {
        if (!StringUtils.hasText(value)) {
            return false;
        }
        String lower = value.toLowerCase(Locale.ROOT);
        return lower.startsWith("secret:")
                || lower.startsWith("vault:")
                || lower.startsWith("env(")
                || lower.startsWith("${")
                || lower.contains("getenv(")
                || lower.contains("getenv.")
                || lower.contains("credential");
    }

    private String normalizeKey(String key) {
        if (key == null) {
            return "";
        }
        return key.trim().toLowerCase(Locale.ROOT)
                .replace("-", "")
                .replace("_", "")
                .replace(".", "")
                .replace("[", "")
                .replace("]", "")
                .replace("@", "");
    }

    private String classifyValue(String value) {
        if (value == null) {
            return "UNKNOWN";
        }
        String trimmed = value.trim();
        if ("true".equalsIgnoreCase(trimmed) || "false".equalsIgnoreCase(trimmed)) {
            return "BOOLEAN";
        }
        if (trimmed.matches("^-?\\d+$") || trimmed.matches("^-?\\d+\\.\\d+$")) {
            return "NUMBER";
        }
        if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
            return "LIST";
        }
        if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
            return "OBJECT";
        }
        if (trimmed.contains("://")) {
            return "URL";
        }
        if (trimmed.startsWith("${")) {
            return "REFERENCE";
        }
        return "STRING";
    }

    private String safeString(String value) {
        return value == null ? "" : value;
    }

    private int safeLine(Integer lineNumber) {
        return lineNumber == null ? Integer.MAX_VALUE : lineNumber.intValue();
    }

    private static final class RawConfigEntry {
        private final String sourcePath;
        private final String sourceType;
        private final String profileHint;
        private final boolean profileMatched;
        private final String keyPath;
        private final String value;
        private final Integer lineNumber;
        private final boolean secret;
        private final String valueDigest;
        private final List<String> unresolvedReferences;

        private RawConfigEntry(String sourcePath, String sourceType, String profileHint,
                               boolean profileMatched, String keyPath, String value,
                               Integer lineNumber, boolean secret, String valueDigest,
                               List<String> unresolvedReferences) {
            this.sourcePath = sourcePath;
            this.sourceType = sourceType;
            this.profileHint = profileHint;
            this.profileMatched = profileMatched;
            this.keyPath = keyPath;
            this.value = value;
            this.lineNumber = lineNumber;
            this.secret = secret;
            this.valueDigest = valueDigest;
            this.unresolvedReferences = unresolvedReferences == null
                    ? Collections.<String>emptyList()
                    : unresolvedReferences;
        }

        static RawConfigEntryBuilder builder() {
            return new RawConfigEntryBuilder();
        }

        String getSourcePath() {
            return sourcePath;
        }

        String getSourceType() {
            return sourceType;
        }

        String getProfileHint() {
            return profileHint;
        }

        boolean isProfileMatched() {
            return profileMatched;
        }

        String getKeyPath() {
            return keyPath;
        }

        String getValue() {
            return value;
        }

        Integer getLineNumber() {
            return lineNumber;
        }

        boolean isSecret() {
            return secret;
        }

        String getValueDigest() {
            return valueDigest;
        }

        List<String> getUnresolvedReferences() {
            return unresolvedReferences;
        }
    }

    private static final class RawConfigEntryBuilder {
        private String sourcePath;
        private String sourceType;
        private String profileHint;
        private boolean profileMatched;
        private String keyPath;
        private String value;
        private Integer lineNumber;
        private boolean secret;
        private String valueDigest;
        private List<String> unresolvedReferences;

        RawConfigEntryBuilder sourcePath(String sourcePath) {
            this.sourcePath = sourcePath;
            return this;
        }

        RawConfigEntryBuilder sourceType(String sourceType) {
            this.sourceType = sourceType;
            return this;
        }

        RawConfigEntryBuilder profileHint(String profileHint) {
            this.profileHint = profileHint;
            return this;
        }

        RawConfigEntryBuilder profileMatched(boolean profileMatched) {
            this.profileMatched = profileMatched;
            return this;
        }

        RawConfigEntryBuilder keyPath(String keyPath) {
            this.keyPath = keyPath;
            return this;
        }

        RawConfigEntryBuilder value(String value) {
            this.value = value;
            return this;
        }

        RawConfigEntryBuilder lineNumber(Integer lineNumber) {
            this.lineNumber = lineNumber;
            return this;
        }

        RawConfigEntryBuilder secret(boolean secret) {
            this.secret = secret;
            return this;
        }

        RawConfigEntryBuilder valueDigest(String valueDigest) {
            this.valueDigest = valueDigest;
            return this;
        }

        RawConfigEntryBuilder unresolvedReferences(List<String> unresolvedReferences) {
            this.unresolvedReferences = unresolvedReferences;
            return this;
        }

        RawConfigEntry build() {
            return new RawConfigEntry(sourcePath, sourceType, profileHint, profileMatched,
                    keyPath, value, lineNumber, secret, valueDigest, unresolvedReferences);
        }
    }
}
