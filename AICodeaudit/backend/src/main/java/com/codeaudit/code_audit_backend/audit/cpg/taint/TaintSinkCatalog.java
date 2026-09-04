package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Sink 危险参数位目录（规则层：M1 可配置化，替代 TaintSinkSpec 的硬编码清单）。
 *
 * <p>匹配语义与历史口径一致：对"sinkId + 规则 sinkPattern"的归一化文本（小写、剥反斜杠）
 * 做包含匹配，首条命中生效；未命中任何条目时返回 {@code defaultArgs}（默认 {0} ——
 * 未知 Sink 不再因"清单外"而永远无法确认，消除结构性漏报）。</p>
 *
 * <p>内置目录：classpath:taint/sink-catalog.json；外部覆盖：系统属性
 * {@code audit.taint-tracking.sink-catalog} 或环境变量 {@code AUDIT_TAINT_SINK_CATALOG}。</p>
 */
public final class TaintSinkCatalog {

    private static final Logger log = LoggerFactory.getLogger(TaintSinkCatalog.class);

    public static final String EXTERNAL_PATH_PROPERTY = "audit.taint-tracking.sink-catalog";
    public static final String EXTERNAL_PATH_ENV = "AUDIT_TAINT_SINK_CATALOG";
    public static final String BUILTIN_RESOURCE = "taint/sink-catalog.json";

    private static volatile TaintSinkCatalog instance;

    private final List<Entry> entries;
    private final Set<Integer> defaultArgs;

    TaintSinkCatalog(List<Entry> entries, Set<Integer> defaultArgs) {
        this.entries = entries;
        this.defaultArgs = defaultArgs;
    }

    public static TaintSinkCatalog getInstance() {
        TaintSinkCatalog current = instance;
        if (current == null) {
            synchronized (TaintSinkCatalog.class) {
                current = instance;
                if (current == null) {
                    current = load();
                    instance = current;
                }
            }
        }
        return current;
    }

    /** 测试用：重置缓存实例，强制下次访问时重新加载。 */
    public static void resetForTests() {
        instance = null;
    }

    /**
     * @param normalizedText 已归一化（小写、剥反斜杠）的 "sinkId + sinkPattern" 文本
     * @return 危险参数位集合（0-based，-1=receiver）；未命中返回 defaultArgs
     */
    public Set<Integer> dangerousArgumentIndices(String normalizedText) {
        if (normalizedText != null) {
            for (Entry entry : entries) {
                if (normalizedText.contains(entry.match)) {
                    return entry.args;
                }
            }
        }
        return defaultArgs;
    }

    public List<Entry> getEntries() {
        return entries;
    }

    private static TaintSinkCatalog load() {
        String externalPath = System.getProperty(EXTERNAL_PATH_PROPERTY);
        if (externalPath == null || externalPath.trim().isEmpty()) {
            externalPath = System.getenv(EXTERNAL_PATH_ENV);
        }
        if (externalPath != null && !externalPath.trim().isEmpty()) {
            try (InputStream input = Files.newInputStream(Paths.get(externalPath.trim()))) {
                TaintSinkCatalog catalog = parse(input);
                log.info("已加载外部 Sink 目录 {}（{} 条规则）", externalPath, catalog.entries.size());
                return catalog;
            } catch (Exception loadFailure) {
                log.warn("外部 Sink 目录 {} 加载失败，回退内置目录: {}", externalPath, loadFailure.getMessage());
            }
        }
        try (InputStream input = TaintSinkCatalog.class.getClassLoader().getResourceAsStream(BUILTIN_RESOURCE)) {
            if (input != null) {
                return parse(input);
            }
            log.warn("内置 Sink 目录 {} 不存在，仅使用默认危险位 {{0}}", BUILTIN_RESOURCE);
        } catch (Exception loadFailure) {
            log.warn("内置 Sink 目录加载失败，仅使用默认危险位 {{0}}: {}", loadFailure.getMessage());
        }
        return new TaintSinkCatalog(Collections.<Entry>emptyList(),
                Collections.singleton(Integer.valueOf(0)));
    }

    static TaintSinkCatalog parse(InputStream input) throws IOException {
        JSONObject root = JSON.parseObject(input, StandardCharsets.UTF_8);
        Set<Integer> defaultArgs = readIndices(root.getJSONArray("defaultArgs"));
        if (defaultArgs.isEmpty()) {
            defaultArgs = Collections.singleton(Integer.valueOf(0));
        }
        List<Entry> entries = new ArrayList<Entry>();
        JSONArray sinks = root.getJSONArray("sinks");
        if (sinks != null) {
            for (int i = 0; i < sinks.size(); i++) {
                JSONObject sink = sinks.getJSONObject(i);
                String match = sink.getString("match");
                if (match == null || match.trim().isEmpty()) {
                    continue;
                }
                Set<Integer> args = readIndices(sink.getJSONArray("args"));
                if (args.isEmpty()) {
                    args = defaultArgs;
                }
                entries.add(new Entry(match.toLowerCase(Locale.ROOT), args));
            }
        }
        return new TaintSinkCatalog(Collections.unmodifiableList(entries),
                Collections.unmodifiableSet(defaultArgs));
    }

    private static Set<Integer> readIndices(JSONArray array) {
        Set<Integer> indices = new LinkedHashSet<Integer>();
        if (array == null) {
            return indices;
        }
        for (int i = 0; i < array.size(); i++) {
            indices.add(Integer.valueOf(array.getIntValue(i)));
        }
        return indices;
    }

    /** 目录条目：包含匹配子串 → 危险参数位。 */
    public static final class Entry {
        private final String match;
        private final Set<Integer> args;

        Entry(String match, Set<Integer> args) {
            this.match = match;
            this.args = Collections.unmodifiableSet(new LinkedHashSet<Integer>(args));
        }

        public String getMatch() {
            return match;
        }

        public Set<Integer> getArgs() {
            return args;
        }
    }
}
