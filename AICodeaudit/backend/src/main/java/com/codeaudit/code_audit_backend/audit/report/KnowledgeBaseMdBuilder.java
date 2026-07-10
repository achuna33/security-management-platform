package com.codeaudit.code_audit_backend.audit.report;

import lombok.extern.slf4j.Slf4j;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.springframework.stereotype.Component;

import java.io.InputStream;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

@Component
@Slf4j
public class KnowledgeBaseMdBuilder {

    // 每个知识库 MD 最多包含的类数（防止内容过长）
    private static final int MAX_CLASSES = 300;
    // 每个类最多列出的方法数
    private static final int MAX_METHODS_PER_CLASS = 6;
    // 代码结构章节最多展示的类数（避免冗长）
    private static final int MAX_CLASSES_IN_MD = 40;
    private static final int MAX_SNIPPETS_PER_SECTION = 15;

    public static final List<String> REQUIRED_SECTIONS = Arrays.asList(
            "系统定位与边界",
            "总体架构视图",
            "核心模块地图",
            "认证与授权模型",
            "关键业务流程",
            "接口与服务清单",
            "数据与配置语义",
            "外部依赖与集成点",
            "运行与部署要点",
            "术语与实体字典"
    );

    public static class Snippet {
        private final String path;
        private final String content;

        public Snippet(String path, String content) {
            this.path = path == null ? "" : path;
            this.content = content == null ? "" : content;
        }

        public String getPath() {
            return path;
        }

        public String getContent() {
            return content;
        }
    }

    /**
     * 从源码/文档/配置片段构建“系统整体知识库”Markdown，并写入磁盘。
     *
     * @param projectId   项目 ID
     * @param projectName 项目名称
     * @param version     版本
     * @param archivePath JAR/WAR 路径（可为 null）
     * @param sourceSnippets 源码片段
     * @param docSnippets 文档片段
     * @param configSnippets 配置片段
     * @param outputDir   知识库 MD 输出目录
     * @return 生成的 MD 文件路径；若失败返回 null
     */
    public Path build(Long projectId, String projectName, String version,
                      Path archivePath,
                      List<Snippet> sourceSnippets,
                      List<Snippet> docSnippets,
                      List<Snippet> configSnippets,
                      Path outputDir) {
        try {
            String md = buildMdContent(projectId, projectName, version, archivePath, sourceSnippets, docSnippets, configSnippets);
            outputDir.toFile().mkdirs();
            Path out = outputDir.resolve("kb-" + projectId + ".md");
            java.nio.file.Files.write(out, md.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            log.info("知识库 MD 写入: {} ({} bytes)", out, md.length());
            return out;
        } catch (Exception e) {
            log.error("构建知识库 MD 失败 projectId={}: {}", projectId, e.getMessage(), e);
            return null;
        }
    }

    public String buildMdContent(Long projectId, String projectName, String version,
                                 Path archivePath,
                                 List<Snippet> sourceSnippets,
                                 List<Snippet> docSnippets,
                                 List<Snippet> configSnippets) {
        StringBuilder sb = new StringBuilder();
        String now = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm"));

        sb.append("# 系统知识库：").append(projectName).append("\n\n");
        sb.append("**项目ID**：").append(projectId).append("  \n");
        sb.append("**版本**：").append(version != null ? version : "-").append("  \n");
        sb.append("**生成时间**：").append(now).append("\n\n");

        List<ClassInfo> classes = Collections.emptyList();
        if (archivePath != null && archivePath.toFile().exists()) {
            classes = extractClassesFromArchive(archivePath);
        }

        appendSystemBoundarySection(sb, projectName, version, sourceSnippets, docSnippets);
        appendArchitectureSection(sb, classes, sourceSnippets);
        appendModuleSection(sb, classes, sourceSnippets);
        appendAuthSection(sb, sourceSnippets, configSnippets);
        appendFlowSection(sb, sourceSnippets);
        appendApiSection(sb, sourceSnippets);
        appendDataAndConfigSection(sb, configSnippets);
        appendIntegrationSection(sb, sourceSnippets, configSnippets);
        appendDeploySection(sb, configSnippets, docSnippets);
        appendGlossarySection(sb, classes, sourceSnippets);
        appendCodeStructureSection(sb, classes);

        return sb.toString();
    }

    private void appendSystemBoundarySection(StringBuilder sb, String projectName, String version,
                                             List<Snippet> sourceSnippets, List<Snippet> docSnippets) {
        sb.append("## 系统定位与边界\n\n");
        sb.append("- 系统名称：`").append(nullSafe(projectName)).append("`\n");
        sb.append("- 版本：`").append(nullSafe(version)).append("`\n");
        sb.append("- 代码样本数：").append(sizeOf(sourceSnippets)).append("\n");
        sb.append("- 文档样本数：").append(sizeOf(docSnippets)).append("\n\n");
        appendSnippetPaths(sb, "边界相关文档", docSnippets);
    }

    private void appendArchitectureSection(StringBuilder sb, List<ClassInfo> classes, List<Snippet> sourceSnippets) {
        sb.append("## 总体架构视图\n\n");
        if (classes == null || classes.isEmpty()) {
            sb.append("_暂无可解析类结构，建议补充源码包或源码目录。_\n\n");
            return;
        }
        Map<String, Integer> capabilityCounts = inferCapabilities(classes);
        if (capabilityCounts.isEmpty()) {
            sb.append("- 当前未识别到明确分层标签，可能是轻量项目或命名不标准。\n\n");
        } else {
            sb.append("- 识别到以下能力分层：\n");
            for (Map.Entry<String, Integer> entry : capabilityCounts.entrySet()) {
                sb.append("  - ").append(entry.getKey()).append("：").append(entry.getValue()).append(" 个类\n");
            }
            sb.append("\n");
        }
        appendSnippetPaths(sb, "关键架构代码样本", sourceSnippets);
    }

    private void appendModuleSection(StringBuilder sb, List<ClassInfo> classes, List<Snippet> sourceSnippets) {
        sb.append("## 核心模块地图\n\n");
        Map<String, Integer> packageMethodCounts = new LinkedHashMap<>();
        if (classes != null) {
            for (ClassInfo ci : classes) {
                String pkg = ci.packageName.isEmpty() ? "(默认包)" : ci.packageName;
                packageMethodCounts.put(pkg, packageMethodCounts.getOrDefault(pkg, 0) + ci.methods.size());
            }
        }
        List<Map.Entry<String, Integer>> sorted = new ArrayList<>(packageMethodCounts.entrySet());
        Collections.sort(sorted, new Comparator<Map.Entry<String, Integer>>() {
            @Override
            public int compare(Map.Entry<String, Integer> o1, Map.Entry<String, Integer> o2) {
                return Integer.compare(o2.getValue(), o1.getValue());
            }
        });
        if (sorted.isEmpty()) {
            sb.append("_暂无可用模块信息。_\n\n");
            return;
        }
        int limit = Math.min(12, sorted.size());
        for (int i = 0; i < limit; i++) {
            Map.Entry<String, Integer> entry = sorted.get(i);
            sb.append("- 模块 `").append(entry.getKey()).append("`：约 ").append(entry.getValue()).append(" 个方法\n");
        }
        sb.append("\n");
        appendSnippetPaths(sb, "模块证据样本", sourceSnippets);
    }

    private void appendAuthSection(StringBuilder sb, List<Snippet> sourceSnippets, List<Snippet> configSnippets) {
        sb.append("## 认证与授权模型\n\n");
        appendKeywordSummary(sb, "认证入口与安全组件", sourceSnippets,
                new String[]{"SecurityConfig", "Auth", "JWT", "Token", "Filter", "PreAuthorize"});
        appendKeywordSummary(sb, "认证配置项", configSnippets,
                new String[]{"jwt", "token", "security", "auth", "oauth"});
    }

    private void appendFlowSection(StringBuilder sb, List<Snippet> sourceSnippets) {
        sb.append("## 关键业务流程\n\n");
        sb.append("- 建议重点关注流程：Controller -> Service -> Repository/Client。\n");
        appendKeywordSummary(sb, "流程链路证据", sourceSnippets,
                new String[]{"Controller", "Service", "Repository", "Client", "Mapper"});
    }

    private void appendApiSection(StringBuilder sb, List<Snippet> sourceSnippets) {
        sb.append("## 接口与服务清单\n\n");
        appendKeywordSummary(sb, "HTTP 接口样本", sourceSnippets,
                new String[]{"@GetMapping", "@PostMapping", "@PutMapping", "@DeleteMapping", "@RequestMapping"});
    }

    private void appendDataAndConfigSection(StringBuilder sb, List<Snippet> configSnippets) {
        sb.append("## 数据与配置语义\n\n");
        if (configSnippets == null || configSnippets.isEmpty()) {
            sb.append("_未发现配置样本。_\n\n");
            return;
        }
        int limit = Math.min(MAX_SNIPPETS_PER_SECTION, configSnippets.size());
        for (int i = 0; i < limit; i++) {
            Snippet s = configSnippets.get(i);
            sb.append("- `").append(s.getPath()).append("`\n");
        }
        sb.append("\n");
    }

    private void appendIntegrationSection(StringBuilder sb, List<Snippet> sourceSnippets, List<Snippet> configSnippets) {
        sb.append("## 外部依赖与集成点\n\n");
        appendKeywordSummary(sb, "集成代码证据", sourceSnippets,
                new String[]{"Client", "Feign", "RestTemplate", "WebClient", "Kafka", "Redis", "MQ", "Neo4j"});
        appendKeywordSummary(sb, "集成配置证据", configSnippets,
                new String[]{"redis", "kafka", "mq", "neo4j", "datasource", "url"});
    }

    private void appendDeploySection(StringBuilder sb, List<Snippet> configSnippets, List<Snippet> docSnippets) {
        sb.append("## 运行与部署要点\n\n");
        appendKeywordSummary(sb, "部署配置证据", configSnippets,
                new String[]{"server.port", "spring.profiles", "docker", "k8s", "uploadFilePath"});
        appendKeywordSummary(sb, "部署文档证据", docSnippets,
                new String[]{"deploy", "启动", "运行", "环境变量", "安装"});
    }

    private void appendGlossarySection(StringBuilder sb, List<ClassInfo> classes, List<Snippet> sourceSnippets) {
        sb.append("## 术语与实体字典\n\n");
        if (classes == null || classes.isEmpty()) {
            sb.append("_暂无可提取实体。_\n\n");
            return;
        }
        List<ClassInfo> topClasses = new ArrayList<>(classes);
        Collections.sort(topClasses, new Comparator<ClassInfo>() {
            @Override
            public int compare(ClassInfo o1, ClassInfo o2) {
                return Integer.compare(o2.methods.size(), o1.methods.size());
            }
        });
        int limit = Math.min(20, topClasses.size());
        for (int i = 0; i < limit; i++) {
            ClassInfo ci = topClasses.get(i);
            sb.append("- `").append(ci.simpleName).append("`：位于 `")
                    .append(ci.packageName).append("`，方法数 ").append(ci.methods.size()).append("\n");
        }
        sb.append("\n");
        appendSnippetPaths(sb, "实体证据样本", sourceSnippets);
    }

    private void appendKeywordSummary(StringBuilder sb, String title, List<Snippet> snippets, String[] keywords) {
        sb.append("### ").append(title).append("\n\n");
        if (snippets == null || snippets.isEmpty()) {
            sb.append("_无可用样本。_\n\n");
            return;
        }
        int count = 0;
        for (int i = 0; i < snippets.size() && count < MAX_SNIPPETS_PER_SECTION; i++) {
            Snippet s = snippets.get(i);
            String lower = (s.getPath() + "\n" + s.getContent()).toLowerCase(Locale.ROOT);
            for (int k = 0; k < keywords.length; k++) {
                if (lower.contains(keywords[k].toLowerCase(Locale.ROOT))) {
                    sb.append("- `").append(s.getPath()).append("`\n");
                    count++;
                    break;
                }
            }
        }
        if (count == 0) {
            sb.append("_未匹配到关键字证据。_\n");
        }
        sb.append("\n");
    }

    private void appendSnippetPaths(StringBuilder sb, String title, List<Snippet> snippets) {
        sb.append("### ").append(title).append("\n\n");
        if (snippets == null || snippets.isEmpty()) {
            sb.append("_无可用样本。_\n\n");
            return;
        }
        int limit = Math.min(MAX_SNIPPETS_PER_SECTION, snippets.size());
        for (int i = 0; i < limit; i++) {
            sb.append("- `").append(snippets.get(i).getPath()).append("`\n");
        }
        sb.append("\n");
    }

    private int sizeOf(List<?> list) {
        return list == null ? 0 : list.size();
    }

    // ── 代码结构章节 ──────────────────────────────────────────────────────────

    private void appendCodeStructureSection(StringBuilder sb, List<ClassInfo> classes) {
        sb.append("## 代码结构\n\n");

        if (classes == null) classes = Collections.emptyList();

        sb.append("共提取 **").append(classes.size()).append("** 个类（不含匿名/内部类）\n\n");
        sb.append("_说明：仅展示关键类与方法摘要，避免知识库过度膨胀。_\n\n");

        // 按包分组
        Map<String, List<ClassInfo>> byPackage = new LinkedHashMap<>();
        for (ClassInfo ci : classes) {
            String pkg = ci.packageName.isEmpty() ? "(默认包)" : ci.packageName;
            byPackage.computeIfAbsent(pkg, k -> new ArrayList<>()).add(ci);
        }

        int renderedClasses = 0;
        for (Map.Entry<String, List<ClassInfo>> pkgEntry : byPackage.entrySet()) {
            if (renderedClasses >= MAX_CLASSES_IN_MD) {
                break;
            }
            sb.append("### 包：`").append(pkgEntry.getKey()).append("`\n\n");
            for (ClassInfo ci : pkgEntry.getValue()) {
                if (renderedClasses >= MAX_CLASSES_IN_MD) {
                    break;
                }
                sb.append("#### `").append(ci.simpleName).append("`");
                if (ci.superName != null && !ci.superName.equals("java/lang/Object")) {
                    sb.append(" extends `").append(toSimpleName(ci.superName)).append("`");
                }
                if (!ci.interfaces.isEmpty()) {
                    sb.append(" implements ");
                    List<String> ifaces = new ArrayList<>();
                    for (String iface : ci.interfaces) ifaces.add("`" + toSimpleName(iface) + "`");
                    sb.append(String.join(", ", ifaces));
                }
                sb.append("\n\n");

                if (!ci.methods.isEmpty()) {
                    sb.append("方法：\n\n");
                    int limit = Math.min(ci.methods.size(), MAX_METHODS_PER_CLASS);
                    for (int i = 0; i < limit; i++) {
                        sb.append("- `").append(ci.methods.get(i)).append("`\n");
                    }
                    if (ci.methods.size() > MAX_METHODS_PER_CLASS) {
                        sb.append("- _...共 ").append(ci.methods.size()).append(" 个方法_\n");
                    }
                    sb.append("\n");
                }
                renderedClasses++;
            }
        }
        if (classes.size() > renderedClasses) {
            sb.append("- _其余 ").append(classes.size() - renderedClasses).append(" 个类已省略，可按需二次检索源码。_\n\n");
        }
    }

    private List<ClassInfo> extractClassesFromArchive(Path archivePath) {
        List<ClassInfo> classes = new ArrayList<>();
        try (ZipFile zipFile = new ZipFile(archivePath.toFile())) {
            Enumeration<? extends ZipEntry> entries = zipFile.entries();
            int processed = 0;
            while (entries.hasMoreElements() && processed < MAX_CLASSES) {
                ZipEntry entry = entries.nextElement();
                String entryName = entry.getName();
                if (RagArchivePathFilter.isBlacklisted(entryName)) {
                    continue;
                }
                if (!entryName.endsWith(".class") || entryName.contains("$")) {
                    continue;
                }
                try (InputStream is = zipFile.getInputStream(entry)) {
                    ClassInfo info = extractClassInfo(is);
                    if (info != null) {
                        classes.add(info);
                        processed++;
                    }
                } catch (Exception e) {
                    log.debug("解析 class 失败 {}: {}", entryName, e.getMessage());
                }
            }
        } catch (Exception e) {
            log.warn("读取归档文件失败: {}", e.getMessage());
        }
        return classes;
    }

    private Map<String, Integer> inferCapabilities(List<ClassInfo> classes) {
        Map<String, String[]> rules = new LinkedHashMap<>();
        rules.put("接口与路由能力", new String[]{"controller", "endpoint", "api", "router"});
        rules.put("认证与授权能力", new String[]{"auth", "security", "token", "jwt", "permission"});
        rules.put("数据访问能力", new String[]{"repository", "dao", "mapper", "entity"});
        rules.put("业务编排能力", new String[]{"service", "manager", "facade"});
        rules.put("任务与调度能力", new String[]{"task", "job", "schedule", "worker"});
        rules.put("审计与规则能力", new String[]{"audit", "rule", "vulnerability", "scan"});
        rules.put("配置与集成能力", new String[]{"config", "integration", "client", "adapter"});

        Map<String, Integer> counts = new LinkedHashMap<>();
        for (ClassInfo ci : classes) {
            String full = (ci.packageName + "." + ci.simpleName).toLowerCase(Locale.ROOT);
            for (Map.Entry<String, String[]> entry : rules.entrySet()) {
                String[] keywords = entry.getValue();
                for (int i = 0; i < keywords.length; i++) {
                    if (full.contains(keywords[i])) {
                        counts.put(entry.getKey(), counts.getOrDefault(entry.getKey(), 0) + 1);
                        break;
                    }
                }
            }
        }
        return counts;
    }

    private ClassInfo extractClassInfo(InputStream is) throws Exception {
        byte[] bytes = readAllBytes(is);
        ClassReader cr = new ClassReader(bytes);
        ClassInfo info = new ClassInfo();

        cr.accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public void visit(int version, int access, String name, String signature,
                              String superName, String[] interfaces) {
                String dotName = name.replace('/', '.');
                int lastDot = dotName.lastIndexOf('.');
                info.simpleName = lastDot >= 0 ? dotName.substring(lastDot + 1) : dotName;
                info.packageName = lastDot >= 0 ? dotName.substring(0, lastDot) : "";
                info.superName = superName;
                info.interfaces = interfaces != null ? Arrays.asList(interfaces) : Collections.emptyList();
            }

            @Override
            public MethodVisitor visitMethod(int access, String name, String descriptor,
                                             String signature, String[] exceptions) {
                // 跳过编译器生成的桥接/合成方法和 <clinit>
                if ((access & Opcodes.ACC_SYNTHETIC) != 0 || name.equals("<clinit>")) {
                    return null;
                }
                String readable = buildReadableMethod(name, descriptor);
                info.methods.add(readable);
                return null;
            }
        }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);

        return info.simpleName != null ? info : null;
    }

    /**
     * 将 JVM 方法描述符转换为可读签名，如 `void execute(String, int)`
     */
    private String buildReadableMethod(String name, String descriptor) {
        StringBuilder sb = new StringBuilder();
        // 解析返回类型（描述符 ) 后的部分）
        int closeIdx = descriptor.lastIndexOf(')');
        String returnDesc = closeIdx >= 0 ? descriptor.substring(closeIdx + 1) : "?";
        String paramsDesc = closeIdx >= 0 ? descriptor.substring(1, closeIdx) : "";

        sb.append(jvmTypeToReadable(returnDesc)).append(" ").append(name).append("(");
        List<String> params = parseParamTypes(paramsDesc);
        sb.append(String.join(", ", params));
        sb.append(")");
        return sb.toString();
    }

    private List<String> parseParamTypes(String desc) {
        List<String> result = new ArrayList<>();
        int i = 0;
        while (i < desc.length()) {
            int[] consumed = {0};
            String type = parseOneType(desc, i, consumed);
            result.add(type);
            i += consumed[0];
        }
        return result;
    }

    private String parseOneType(String desc, int pos, int[] consumed) {
        char c = desc.charAt(pos);
        switch (c) {
            case 'Z': consumed[0] = 1; return "boolean";
            case 'B': consumed[0] = 1; return "byte";
            case 'C': consumed[0] = 1; return "char";
            case 'S': consumed[0] = 1; return "short";
            case 'I': consumed[0] = 1; return "int";
            case 'J': consumed[0] = 1; return "long";
            case 'F': consumed[0] = 1; return "float";
            case 'D': consumed[0] = 1; return "double";
            case 'V': consumed[0] = 1; return "void";
            case '[': {
                int[] inner = {0};
                String inner2 = parseOneType(desc, pos + 1, inner);
                consumed[0] = 1 + inner[0];
                return inner2 + "[]";
            }
            case 'L': {
                int end = desc.indexOf(';', pos);
                if (end < 0) { consumed[0] = desc.length() - pos; return "Object"; }
                String fqn = desc.substring(pos + 1, end).replace('/', '.');
                consumed[0] = end - pos + 1;
                return toSimpleName(fqn);
            }
            default: consumed[0] = 1; return String.valueOf(c);
        }
    }

    private String jvmTypeToReadable(String desc) {
        if (desc == null || desc.isEmpty()) return "void";
        int[] consumed = {0};
        return parseOneType(desc, 0, consumed);
    }

    private String toSimpleName(String slashOrDotName) {
        if (slashOrDotName == null) return "";
        String dotted = slashOrDotName.replace('/', '.');
        int last = dotted.lastIndexOf('.');
        return last >= 0 ? dotted.substring(last + 1) : dotted;
    }

    private byte[] readAllBytes(InputStream is) throws Exception {
        byte[] buf = new byte[4096];
        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
        int n;
        while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    private String nullSafe(String s) { return s != null ? s : ""; }

    private String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max) + "...[截断]";
    }

    // ── 内部数据类 ────────────────────────────────────────────────────────────

    private static class ClassInfo {
        String simpleName;
        String packageName = "";
        String superName;
        List<String> interfaces = Collections.emptyList();
        List<String> methods = new ArrayList<>();
    }
}
