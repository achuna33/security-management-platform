package com.codeaudit.code_audit_backend.analysis.benchmark;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * OWASP Benchmark 1.2 标注解析（TODO-076 基线 PR-A · 见《benchmark-precision-recall-基线实施方案.md》）。
 * 资源:classpath:benchmark/expectedresults-1.2.csv（2740 条:1415 true / 1325 false）。
 * 供 PR-B 的 Runner 做用例→期望值比对（real vulnerability + category + cwe）。
 */
public final class BenchmarkExpectedResults {

    /** 单条期望:测试名/category/是否真实漏洞/cwe。 */
    public static final class Entry {
        public final String testName;
        public final String category;
        public final boolean realVulnerability;
        public final int cwe;

        Entry(String testName, String category, boolean realVulnerability, int cwe) {
            this.testName = testName;
            this.category = category;
            this.realVulnerability = realVulnerability;
            this.cwe = cwe;
        }
    }

    private final Map<String, Entry> byTestName;

    private BenchmarkExpectedResults(Map<String, Entry> byTestName) {
        this.byTestName = byTestName;
    }

    public int size() {
        return byTestName.size();
    }

    public Entry get(String testName) {
        return byTestName.get(testName);
    }

    public List<Entry> byCategory(String category) {
        List<Entry> out = new ArrayList<Entry>();
        for (Entry e : byTestName.values()) {
            if (e.category.equals(category)) {
                out.add(e);
            }
        }
        return out;
    }

    public Map<String, Integer> categoryCounts() {
        Map<String, Integer> counts = new LinkedHashMap<String, Integer>();
        for (Entry e : byTestName.values()) {
            Integer c = counts.get(e.category);
            counts.put(e.category, c == null ? 1 : c + 1);
        }
        return counts;
    }

    /** 解析 classpath 资源;首行 # 注释头跳过;空行跳过。 */
    public static BenchmarkExpectedResults load(String classpathLocation) {
        Map<String, Entry> map = new LinkedHashMap<String, Entry>();
        InputStream in = BenchmarkExpectedResults.class
                .getClassLoader().getResourceAsStream(classpathLocation);
        if (in == null) {
            throw new IllegalStateException("标注资源缺失: " + classpathLocation);
        }
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                String[] parts = line.split(",", -1);
                if (parts.length < 4) {
                    continue;
                }
                map.put(parts[0].trim(), new Entry(parts[0].trim(), parts[1].trim(),
                        Boolean.parseBoolean(parts[2].trim()), Integer.parseInt(parts[3].trim())));
            }
        } catch (Exception e) {
            throw new IllegalStateException("标注解析失败: " + classpathLocation, e);
        }
        return new BenchmarkExpectedResults(Collections.unmodifiableMap(map));
    }
}
