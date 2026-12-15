package com.codeaudit.code_audit_backend.audit.knowledge;

import com.alibaba.fastjson2.JSON;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 真实数据回放的公共部分（{@code KnowledgeReal*ReplayTest} 共用）：代码包标识、JSON 行与夹具的读取。
 *
 * <p>回放一律只读，不进常规测试：库内数据经 SELECT 导出成 JSON 行，代码包取原件副本；
 * 只有在命令行指定了导出目录 / 代码包目录时对应的用例才运行，否则跳过。</p>
 *
 * <p>导出在数据库容器内完成（凭据只在该容器内使用，全部是 SELECT），客户端须带
 * {@code --default-character-set=utf8mb4 -N -B -r}，每个项目导出四个 {@code .jsonl}，
 * 每行是 {@code JSON_OBJECT(...)} 的输出、键名即实体属性名（BIT 列写成 {@code col = 1} 转成布尔）：</p>
 *
 * <pre>
 * taskId（每个项目）：SELECT id FROM audit_tasks WHERE project_id = :projectId AND status = 'success'
 *                     AND task_kind = 'SCAN' ORDER BY end_time DESC, id DESC LIMIT 1
 * defects.jsonl：     vulnerabilities WHERE audit_task_id = :taskId
 *                     AND TRIM(COALESCE(ai_audit_conclusion, '')) &lt;&gt; '' ORDER BY id
 * patrol.jsonl：      entry_patrol_results r WHERE r.project_id = :projectId
 *                     AND r.job_id = (SELECT MAX(j.id) FROM entry_patrol_jobs j
 *                                     WHERE j.project_id = r.project_id AND j.status IN ('success', 'partial'))
 *                     AND r.id = (SELECT MAX(r3.id) FROM entry_patrol_results r3
 *                                 WHERE r3.job_id = r.job_id AND r3.logical_id = r.logical_id) ORDER BY r.id
 * paths.jsonl：       vulnerability_audit_paths WHERE active = 1 AND vulnerability_id IN (defect ids)
 *                     ORDER BY vulnerability_id, path_index, id
 * representatives.jsonl： vulnerability_audit_paths WHERE id IN
 *                     (SELECT DISTINCT derived_from FROM vulnerability_audit_paths
 *                      WHERE active = 1 AND vulnerability_id IN (defect ids))
 * </pre>
 *
 * <p>另需 {@code project_knowledge} 全表（{@code knowledge.jsonl}，按 id 升序）用于存量回扫预演。</p>
 */
final class KnowledgeReplaySupport {

    /** 库中 project_configs.file_uuid（235 的不带扩展名，与线上一致）。 */
    static final Map<Long, String> FILE_UUIDS;

    /** 与现行语料规则对应的录制回答（方案 §4.3 夹具表）。 */
    static final Map<Long, String> FIXTURES;

    static {
        Map<Long, String> fileUuids = new HashMap<Long, String>();
        fileUuids.put(72L, "4b607415-70dc-434f-adc3-b88996329990.zip");
        fileUuids.put(62L, "fa102c31-dc32-4da6-a8cd-7751c9b618ab.zip");
        fileUuids.put(235L, "7bd52902-141d-4806-af32-eaaa251d1126");
        FILE_UUIDS = Collections.unmodifiableMap(fileUuids);
        Map<Long, String> fixtures = new HashMap<Long, String>();
        fixtures.put(72L, "/knowledge-distill/distill-answer-p72-two-track-revised-rules.json");
        fixtures.put(235L, "/knowledge-distill/distill-answer-p235-two-track.json");
        FIXTURES = Collections.unmodifiableMap(fixtures);
    }

    private KnowledgeReplaySupport() {
    }

    /**
     * 命令行指定的代码包目录（{@code -Dknowledge.replay.p<projectId>=<目录>}，目录下只放该项目那一个代码包原件）；
     * 没有指定时返回 null。
     */
    static String artifactDir(Long projectId) {
        String dir = System.getProperty("knowledge.replay.p" + projectId);
        return dir == null || dir.trim().isEmpty() ? null : dir.trim();
    }

    /** 命令行指定的导出目录 / 文件；没有指定时返回 null。 */
    static String pathOf(String propertyName) {
        String value = System.getProperty(propertyName);
        return value == null || value.trim().isEmpty() ? null : value.trim();
    }

    /** 读取 JSON 行文件。 */
    static <T> List<T> readJsonLines(File file, Class<T> type) throws IOException {
        assertTrue(file.isFile(), "导出文件不存在：" + file);
        List<T> rows = new ArrayList<T>();
        try (BufferedReader reader = Files.newBufferedReader(file.toPath(), StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (!line.trim().isEmpty()) {
                    rows.add(JSON.parseObject(line, type));
                }
            }
        }
        return rows;
    }

    /** 读取测试资源里的文本（夹具：包装结构，answer 为模型原始回答）。 */
    static String resource(String name) throws IOException {
        InputStream in = KnowledgeReplaySupport.class.getResourceAsStream(name);
        assertTrue(in != null, "资源不存在：" + name);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        } finally {
            in.close();
        }
    }
}
