package com.codeaudit.code_audit_backend.analysis.aimem;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Pi 风格只读工具：read / grep / find / submit_findings。无 bash、无写盘。
 */
final class PiAgentTools {

    static final String READ = "read";
    static final String GREP = "grep";
    static final String FIND = "find";
    static final String SUBMIT = "submit_findings";

    private static final int MAX_FIND = 80;
    private static final int MAX_GREP = 30;
    private static final int MAX_GREP_LINE = 240;

    private final Path artifactPath;
    private final PiSkillCatalog catalog;
    private final int maxFileChars;
    private final int maxFindings;
    private List<UnifiedFinding> submitted;

    PiAgentTools(Path artifactPath, PiSkillCatalog catalog, int maxFileChars, int maxFindings) {
        this.artifactPath = artifactPath;
        this.catalog = catalog;
        this.maxFileChars = maxFileChars;
        this.maxFindings = maxFindings;
    }

    static JSONArray definitions() {
        JSONArray tools = new JSONArray();
        tools.add(function(READ, "Read a skill file or a target file. Paths: /skills/... or /target/...",
                objectProps(new String[]{"path"},
                        prop("path", "string", "Virtual path starting with /skills or /target"))));
        tools.add(function(GREP, "Search file contents under /target. Regex, case-insensitive.",
                objectProps(new String[]{"pattern"},
                        prop("pattern", "string", "Regex to search"),
                        prop("path", "string", "Optional /target subpath"),
                        prop("glob", "string", "Optional filename glob such as *.java"))));
        tools.add(function(FIND, "List files under /target. Prefer this before mass-reading.",
                objectProps(new String[]{},
                        prop("path", "string", "Optional /target subpath"),
                        prop("glob", "string", "Optional glob such as **/*.jsp"))));
        tools.add(function(SUBMIT, "Finish the audit and persist findings. Call once when done.",
                objectProps(new String[]{"findings"},
                        arrayProp("findings", "Finding objects (title, type, severity, file, line, description, ruleCode, proofStatus)"))));
        return tools;
    }

    boolean submitted() {
        return submitted != null;
    }

    List<UnifiedFinding> findings() {
        return submitted;
    }

    String execute(String name, String argumentsJson) {
        JSONObject args = parseArgs(argumentsJson);
        if (READ.equals(name)) {
            return read(args.getString("path"));
        }
        if (GREP.equals(name)) {
            return grep(args.getString("pattern"), args.getString("path"), args.getString("glob"));
        }
        if (FIND.equals(name)) {
            return find(args.getString("path"), args.getString("glob"));
        }
        if (SUBMIT.equals(name)) {
            return submit(args);
        }
        return "error: unknown tool " + name;
    }

    private String read(String path) {
        if (PiSkillCatalog.isSkillPath(path)) {
            String body = catalog.readVirtual(path);
            return body == null ? "error: skill path not found: " + path : clip(body, maxFileChars);
        }
        String relative = targetRelative(path);
        if (relative == null) {
            return "error: path must start with /skills or /target";
        }
        try {
            byte[] bytes = readArtifactBytes(relative);
            if (bytes == null) {
                return "error: file not found: /target/" + relative;
            }
            String text = relative.toLowerCase(Locale.ROOT).endsWith(".class")
                    ? AiMemSourceInventory.classPreview(relative, bytes)
                    : new String(bytes, StandardCharsets.UTF_8);
            return clip(text, maxFileChars);
        } catch (IOException e) {
            return "error: " + e.getMessage();
        }
    }

    private String grep(String pattern, String path, String glob) {
        if (!StringUtils.hasText(pattern)) {
            return "error: pattern required";
        }
        java.util.regex.Pattern compiled;
        try {
            compiled = java.util.regex.Pattern.compile(pattern, java.util.regex.Pattern.CASE_INSENSITIVE);
        } catch (Exception e) {
            return "error: invalid regex: " + e.getMessage();
        }
        String prefix = optionalTargetPrefix(path);
        List<String> hits = new ArrayList<String>();
        try {
            walkArtifact(prefix, glob, new FileVisitor() {
                @Override
                public boolean visit(String relative, byte[] bytes) {
                    if (AiMemSourceInventory.isLowValue(relative)) {
                        return true;
                    }
                    String text = new String(bytes, StandardCharsets.UTF_8);
                    String[] lines = text.split("\n");
                    for (int i = 0; i < lines.length && hits.size() < MAX_GREP; i++) {
                        if (compiled.matcher(lines[i]).find()) {
                            String line = lines[i].length() > MAX_GREP_LINE
                                    ? lines[i].substring(0, MAX_GREP_LINE) + "..."
                                    : lines[i];
                            hits.add("/target/" + relative + ":" + (i + 1) + ":" + line);
                        }
                    }
                    return hits.size() < MAX_GREP;
                }
            });
        } catch (IOException e) {
            return "error: " + e.getMessage();
        }
        if (hits.isEmpty()) {
            return "(no matches)";
        }
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < hits.size(); i++) {
            out.append(hits.get(i)).append('\n');
        }
        return out.toString();
    }

    private String find(String path, String glob) {
        String prefix = optionalTargetPrefix(path);
        List<String> files = new ArrayList<String>();
        try {
            walkArtifact(prefix, glob, new FileVisitor() {
                @Override
                public boolean visit(String relative, byte[] bytes) {
                    if (AiMemSourceInventory.isLowValue(relative)) {
                        return true;
                    }
                    files.add("/target/" + relative);
                    return files.size() < MAX_FIND;
                }
            });
        } catch (IOException e) {
            return "error: " + e.getMessage();
        }
        if (files.isEmpty()) {
            return "(no files)";
        }
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < files.size(); i++) {
            out.append(files.get(i)).append('\n');
        }
        if (files.size() >= MAX_FIND) {
            out.append("/* truncated */\n");
        }
        return out.toString();
    }

    private String submit(JSONObject args) {
        JSONArray array = args.getJSONArray("findings");
        if (array == null) {
            array = new JSONArray();
        }
        submitted = AiMemFindingParser.parse("{\"findings\":" + array.toJSONString() + "}", maxFindings);
        return "accepted " + submitted.size() + " findings";
    }

    private byte[] readArtifactBytes(String relative) throws IOException {
        if (Files.isDirectory(artifactPath)) {
            Path file = artifactPath.resolve(relative).normalize();
            if (!file.startsWith(artifactPath.toAbsolutePath().normalize()) && !file.startsWith(artifactPath.normalize())) {
                return null;
            }
            if (!Files.isRegularFile(file)) {
                return null;
            }
            return Files.readAllBytes(file);
        }
        try (ZipFile zip = new ZipFile(artifactPath.toFile())) {
            ZipEntry entry = zip.getEntry(relative);
            if (entry == null || entry.isDirectory()) {
                return null;
            }
            try (InputStream in = zip.getInputStream(entry)) {
                return AiMemSourceInventory.readLimited(in, Math.max(1024, (long) maxFileChars * 4));
            }
        }
    }

    private void walkArtifact(String prefix, String glob, FileVisitor visitor) throws IOException {
        String globLower = glob == null ? null : glob.toLowerCase(Locale.ROOT);
        if (Files.isDirectory(artifactPath)) {
            walkDir(artifactPath, artifactPath, prefix, globLower, visitor, new int[]{0});
            return;
        }
        try (ZipFile zip = new ZipFile(artifactPath.toFile())) {
            java.util.Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) {
                    continue;
                }
                String name = entry.getName().replace('\\', '/');
                if (!matchPrefixGlob(name, prefix, globLower)) {
                    continue;
                }
                try (InputStream in = zip.getInputStream(entry)) {
                    byte[] bytes = AiMemSourceInventory.readLimited(in, Math.max(1024, (long) maxFileChars * 4));
                    if (!visitor.visit(name, bytes)) {
                        return;
                    }
                }
            }
        }
    }

    private void walkDir(Path root, Path directory, String prefix, String glob, FileVisitor visitor, int[] visited)
            throws IOException {
        if (visited[0] > 20000) {
            return;
        }
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(directory)) {
            for (Path child : stream) {
                visited[0]++;
                String name = child.getFileName().toString();
                if (name.startsWith(".") || "node_modules".equals(name) || "target".equals(name)
                        || "dist".equals(name) || "vendor".equals(name)) {
                    continue;
                }
                if (Files.isDirectory(child)) {
                    walkDir(root, child, prefix, glob, visitor, visited);
                    continue;
                }
                String relative = root.relativize(child).toString().replace('\\', '/');
                if (!matchPrefixGlob(relative, prefix, glob)) {
                    continue;
                }
                if (!visitor.visit(relative, Files.readAllBytes(child))) {
                    return;
                }
            }
        }
    }

    private static boolean matchPrefixGlob(String relative, String prefix, String glob) {
        if (StringUtils.hasText(prefix) && !relative.equals(prefix) && !relative.startsWith(prefix.endsWith("/") ? prefix : prefix + "/")) {
            return false;
        }
        if (!StringUtils.hasText(glob)) {
            return true;
        }
        String lower = relative.toLowerCase(Locale.ROOT);
        if (glob.startsWith("*.") ) {
            return lower.endsWith(glob.substring(1).toLowerCase(Locale.ROOT));
        }
        return lower.contains(glob.replace("*", "").toLowerCase(Locale.ROOT));
    }

    private String targetRelative(String path) {
        if (!StringUtils.hasText(path)) {
            return null;
        }
        String trimmed = path.trim().replace('\\', '/');
        if (trimmed.contains("..")) {
            return null;
        }
        if (trimmed.startsWith("/target/")) {
            return trimmed.substring("/target/".length());
        }
        if ("/target".equals(trimmed) || "target".equals(trimmed)) {
            return "";
        }
        return null;
    }

    private String optionalTargetPrefix(String path) {
        if (!StringUtils.hasText(path)) {
            return "";
        }
        String relative = targetRelative(path);
        return relative == null ? "" : relative;
    }

    private static String clip(String text, int maxChars) {
        if (text == null) {
            return "";
        }
        if (text.length() <= maxChars) {
            return text;
        }
        return text.substring(0, maxChars) + "\n/* truncated */";
    }

    private static JSONObject parseArgs(String raw) {
        if (!StringUtils.hasText(raw)) {
            return new JSONObject();
        }
        try {
            JSONObject parsed = JSON.parseObject(raw);
            return parsed == null ? new JSONObject() : parsed;
        } catch (Exception e) {
            JSONObject fallback = new JSONObject();
            fallback.put("raw", raw);
            return fallback;
        }
    }

    private static JSONObject function(String name, String description, JSONObject parameters) {
        JSONObject tool = new JSONObject();
        tool.put("type", "function");
        JSONObject function = new JSONObject();
        function.put("name", name);
        function.put("description", description);
        function.put("parameters", parameters);
        tool.put("function", function);
        return tool;
    }

    private static JSONObject objectProps(String[] required, JSONObject... properties) {
        JSONObject schema = new JSONObject();
        schema.put("type", "object");
        JSONObject props = new JSONObject();
        for (int i = 0; i < properties.length; i++) {
            JSONObject property = properties[i];
            String key = property.getString("_name");
            property.remove("_name");
            props.put(key, property);
        }
        schema.put("properties", props);
        if (required != null && required.length > 0) {
            schema.put("required", required);
        }
        return schema;
    }

    private static JSONObject prop(String name, String type, String description) {
        JSONObject property = new JSONObject();
        property.put("_name", name);
        property.put("type", type);
        property.put("description", description);
        return property;
    }

    private static JSONObject arrayProp(String name, String description) {
        JSONObject property = new JSONObject();
        property.put("_name", name);
        property.put("type", "array");
        property.put("description", description);
        JSONObject items = new JSONObject();
        items.put("type", "object");
        property.put("items", items);
        return property;
    }

    private interface FileVisitor {
        boolean visit(String relative, byte[] bytes) throws IOException;
    }
}
