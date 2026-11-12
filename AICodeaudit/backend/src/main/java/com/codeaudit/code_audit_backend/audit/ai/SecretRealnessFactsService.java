package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.annotation.PreDestroy;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;

/**
 * TODO-222：秘密真实度事实的项目级供给——主轨道（命中缺陷审计）消费面，
 * 镜像 {@code AuthzCoverageFactsService} 的供给纪律。
 *
 * <p>按 (projectId, fileUuid, filePath, line) 缓存渲染结果，重扫换制品（fileUuid 变化）
 * 天然失效。开关 @Value 兜底 false（零行为漂移），application.properties 显式 true
 * 启用（与 evidence-guard 同款双保险）。</p>
 *
 * <p>失败纪律：任一环节失败（无制品/找不到条目/读行越界）返回 null 并告警——不注入事实，
 * 主轨道回落 LLM 自证（现行为）。行号缺失/不可解析时仍渲染路径级事实（值形态 UNKNOWN）。</p>
 */
@Slf4j
@Service
public class SecretRealnessFactsService {

    private static final int CACHE_MAX_ENTRIES = 64;
    /** 单文件读取上限：配置/源码单文件足够，防异常大文件拖垮审计循环。 */
    private static final long MAX_ENTRY_BYTES = 512L * 1024L;
    /** 行号字段容错提取：取首个整数序列（line 字段是 String，历史数据形态不一）。 */
    private static final Pattern LEADING_INT = Pattern.compile("\\d+");

    @Value("${ai.audit.secret-presence.facts-injection-enabled:false}")
    private boolean factsInjectionEnabled;

    @Value("${uploadFilePath:}")
    private String uploadFilePath;

    @Autowired(required = false)
    private ProjectConfigService projectConfigService;

    /** (projectId:fileUuid:file:line) → 事实段（null 值也缓存，防重复开制品）。LRU 有界。 */
    private final Map<String, String> cache =
            java.util.Collections.synchronizedMap(
                    new LinkedHashMap<String, String>(16, 0.75f, true) {
                        @Override
                        protected boolean removeEldestEntry(Map.Entry<String, String> eldest) {
                            return size() > CACHE_MAX_ENTRIES;
                        }
                    });

    /**
     * 按缺陷取秘密真实度事实段（关闭/无文件/失败 → null，调用方不注入）。
     */
    public String factsForFinding(Long projectId, VulnerabilityDTO vuln) {
        if (!factsInjectionEnabled || projectId == null || vuln == null
                || vuln.getFile() == null || vuln.getFile().trim().isEmpty()) {
            return null;
        }
        if (projectConfigService == null) {
            return null;
        }
        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
        if (config == null || config.getFileUuid() == null || config.getFileUuid().trim().isEmpty()) {
            return null;
        }
        int lineNumber = parseLineNumber(vuln.getLine());
        String cacheKey = projectId + ":" + config.getFileUuid() + ":"
                + vuln.getFile() + ":" + lineNumber;
        synchronized (cache) {
            if (cache.containsKey(cacheKey)) {
                return cache.get(cacheKey);
            }
        }
        String computed = compute(config, vuln, lineNumber);
        synchronized (cache) {
            cache.put(cacheKey, computed);
        }
        return computed;
    }

    private String compute(ProjectConfigDTO config, VulnerabilityDTO vuln, int lineNumber) {
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                uploadFilePath, config.getFileUuid(), new DefaultCodeParser())) {
            String entryName = resolveEntry(session, vuln.getFile());
            String codeLine = null;
            if (entryName != null) {
                String text = session.readEntryText(entryName, MAX_ENTRY_BYTES);
                String line = readLine(text, lineNumber);
                codeLine = line != null ? line : "";
            }
            String facts = SecretRealnessFacts.forFinding(
                    vuln.getFile(), basename(vuln.getFile()), lineNumber, codeLine);
            if (facts == null) {
                log.info("[SecretFacts] 命中行不可得或不可解析（file={} line={}，仅路径级事实或跳过）",
                        vuln.getFile(), lineNumber);
            }
            return facts;
        } catch (Exception e) {
            log.warn("[SecretFacts] 秘密真实度事实计算失败（不注入，回落 LLM 自证）file={} reason={}",
                    vuln.getFile(), e.getMessage());
            return null;
        }
    }

    /** 归档条目解析：精确路径优先，退化为规范化后缀匹配（findings 路径可能带 ./ 或前缀差异）。 */
    private static String resolveEntry(ProjectArchiveSession session, String filePath) {
        String target = normalize(filePath);
        java.util.Enumeration<? extends ZipEntry> entries = session.zipEntries();
        String suffixMatch = null;
        while (entries.hasMoreElements()) {
            ZipEntry entry = entries.nextElement();
            if (entry.isDirectory()) {
                continue;
            }
            String name = normalize(entry.getName());
            if (name.equals(target)) {
                return entry.getName();
            }
            if (suffixMatch == null && name.endsWith("/" + target)) {
                suffixMatch = entry.getName();
            }
        }
        return suffixMatch;
    }

    /** 读取 1 基行号对应行；越界/无行号返回 null。 */
    private static String readLine(String text, int lineNumber) {
        if (text == null || lineNumber < 1) {
            return null;
        }
        String[] lines = text.split("\\r\\n|\\r|\\n", -1);
        if (lineNumber > lines.length) {
            return null;
        }
        return lines[lineNumber - 1];
    }

    /** 行号容错解析：取字段内首个整数序列；不可解析返回 -1（仍渲染路径级事实）。 */
    static int parseLineNumber(String line) {
        if (line == null || line.trim().isEmpty()) {
            return -1;
        }
        Matcher m = LEADING_INT.matcher(line.trim());
        return m.find() ? Integer.parseInt(m.group()) : -1;
    }

    private static String normalize(String path) {
        String p = path.trim().replace('\\', '/');
        while (p.startsWith("./")) {
            p = p.substring(2);
        }
        return p;
    }

    private static String basename(String path) {
        if (path == null) {
            return null;
        }
        String p = path.replace('\\', '/');
        int idx = p.lastIndexOf('/');
        return idx >= 0 ? p.substring(idx + 1) : p;
    }

    @PreDestroy
    void clearCache() {
        synchronized (cache) {
            cache.clear();
        }
    }
}
