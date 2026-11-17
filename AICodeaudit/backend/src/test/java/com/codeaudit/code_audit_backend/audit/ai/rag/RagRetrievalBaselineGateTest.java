package com.codeaudit.code_audit_backend.audit.ai.rag;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * 检索金标基准门（B7）：语料 + manifest + golden 三段式，仿 AuthzLogicStatBaselineGateTest。
 *
 * <p>锁的是「分词器/同义表/BM25/RRF 任何检索侧改动不得让中文查英文代码、camelCase 拆分
 * 等硬用例回退」。recall@5 口径：期望文件出现在 top5 命中即记 1。
 * 重新生成基线：{@code mvn -pl backend test -Dtest=RagRetrievalBaselineGateTest
 * -Drag.benchmark.regenerate=true}（写入 src/test/resources/rag-benchmark/baseline.json 后入库）。</p>
 */
class RagRetrievalBaselineGateTest {

    private static final String RESOURCE_DIR = "rag-benchmark";
    private static final double MAX_DROP = 0.05d;

    @TempDir
    Path tempDir;

    private static JSONObject manifest;
    private static Map<String, Object> runResult;

    @BeforeAll
    static void loadManifest() {
        manifest = readResourceJson(RESOURCE_DIR + "/manifest.json");
        assertTrue(manifest != null && manifest.containsKey("queries"), "manifest.json 必须存在");
    }

    @Test
    void corpusStructureLocked() {
        JSONArray files = manifest.getJSONArray("files");
        JSONArray queries = manifest.getJSONArray("queries");
        assertTrue(files != null && files.size() >= 8, "语料 ≥8 文件");
        assertTrue(queries != null && queries.size() >= 10, "查询 ≥10 条");
        for (int i = 0; i < files.size(); i++) {
            assertTrue(readResourceStream(RESOURCE_DIR + "/" + files.getString(i)) != null,
                    "语料文件缺失: " + files.getString(i));
        }
    }

    @Test
    void goldenBaselineMatchesCurrentRun() throws Exception {
        runResult = runBenchmark();
        double overall = ((Double) runResult.get("overall")).doubleValue();
        @SuppressWarnings("unchecked")
        Map<String, Double> perQuery = (Map<String, Double>) runResult.get("perQuery");

        if (Boolean.getBoolean("rag.benchmark.regenerate")) {
            JSONObject golden = new JSONObject(new LinkedHashMap<String, Object>());
            golden.put("overallRecall", Double.valueOf(overall));
            JSONObject per = new JSONObject(new LinkedHashMap<String, Object>());
            for (Map.Entry<String, Double> e : perQuery.entrySet()) {
                per.put(e.getKey(), e.getValue());
            }
            golden.put("perQuery", per);
            Path out = Paths.get("src", "test", "resources", RESOURCE_DIR, "baseline.json");
            Files.createDirectories(out.getParent());
            Files.write(out, golden.toJSONString().getBytes(StandardCharsets.UTF_8));
            System.out.println("[rag-benchmark] 基线已生成: " + out + " overall=" + overall);
            return;
        }

        JSONObject golden = readResourceJson(RESOURCE_DIR + "/baseline.json");
        if (golden == null) {
            fail("baseline.json 缺失：先运行 -Drag.benchmark.regenerate=true 生成并入库");
        }
        double goldenOverall = golden.getDoubleValue("overallRecall");
        assertTrue(overall >= goldenOverall - MAX_DROP,
                "整体 recall@5 回退超限: now=" + overall + " golden=" + goldenOverall);
        JSONObject goldenPerQuery = golden.getJSONObject("perQuery");
        for (Map.Entry<String, Double> e : perQuery.entrySet()) {
            Double goldenValue = goldenPerQuery != null ? goldenPerQuery.getDouble(e.getKey()) : null;
            if (goldenValue != null && goldenValue >= 1d && e.getValue() < 1d) {
                fail("硬用例回退为不命中: " + e.getKey() + "（分词/同义/融合改动引入的召回回归）");
            }
        }
    }

    /** 真跑一遍：语料 → 目录制品 → 建索引（哈希向量）→ 逐查询 recall@5。 */
    private Map<String, Object> runBenchmark() throws Exception {
        String fileUuid = "bench-artifact";
        JSONArray files = manifest.getJSONArray("files");
        for (int i = 0; i < files.size(); i++) {
            String rel = files.getString(i);
            Path target = tempDir.resolve(fileUuid).resolve(rel);
            Files.createDirectories(target.getParent());
            try (InputStream in = readResourceStream(RESOURCE_DIR + "/" + rel)) {
                Files.copy(in, target, StandardCopyOption.REPLACE_EXISTING);
            }
        }
        ProjectConfig config = new ProjectConfig();
        config.setFileUuid(fileUuid);
        ProjectConfigService configService = Mockito.mock(ProjectConfigService.class);
        Mockito.when(configService.getProjectConfigEntityByProjectId(1L)).thenReturn(config);

        LocalRagIndexStore store = new LocalRagIndexStore();
        ReflectionTestUtils.setField(store, "uploadFilePath", tempDir.toString());
        LocalRagIndexService indexService = new LocalRagIndexService(store, configService, null);
        ReflectionTestUtils.setField(indexService, "uploadFilePath", tempDir.toString());
        LocalRagIndex index = indexService.build(1L, null);
        assertTrue(index != null && index.getChunkCount() > 0, "索引构建应有产物");

        LocalKeywordRagRetriever retriever = new LocalKeywordRagRetriever(store, null);
        JSONArray queries = manifest.getJSONArray("queries");
        Map<String, Double> perQuery = new LinkedHashMap<String, Double>();
        double total = 0d;
        for (int i = 0; i < queries.size(); i++) {
            JSONObject entry = queries.getJSONObject(i);
            String query = entry.getString("q");
            JSONArray expect = entry.getJSONArray("expect");
            List<RagHit> hits = retriever.retrieve(new RagQuery(1L, query, 5, 0.01d));
            List<String> topPaths = new ArrayList<String>();
            for (RagHit hit : hits) {
                topPaths.add(hit.getPath());
            }
            boolean hit = false;
            for (int j = 0; j < expect.size() && !hit; j++) {
                hit = topPaths.contains(expect.getString(j));
            }
            perQuery.put(query, hit ? 1d : 0d);
            total += hit ? 1d : 0d;
        }
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("overall", Double.valueOf(total / queries.size()));
        result.put("perQuery", perQuery);
        return result;
    }

    private static JSONObject readResourceJson(String path) {
        InputStream in = readResourceStream(path);
        if (in == null) {
            return null;
        }
        try {
            java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
            byte[] chunk = new byte[4096];
            int n;
            while ((n = in.read(chunk)) > 0) {
                buffer.write(chunk, 0, n);
            }
            return JSON.parseObject(new String(buffer.toByteArray(), StandardCharsets.UTF_8));
        } catch (Exception e) {
            return null;
        } finally {
            try {
                in.close();
            } catch (Exception ignored) {
                // 资源流关闭失败忽略
            }
        }
    }

    private static InputStream readResourceStream(String path) {
        return RagRetrievalBaselineGateTest.class.getClassLoader()
                .getResourceAsStream(path);
    }
}
