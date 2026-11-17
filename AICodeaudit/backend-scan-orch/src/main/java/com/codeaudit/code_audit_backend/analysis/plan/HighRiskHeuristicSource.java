package com.codeaudit.code_audit_backend.analysis.plan;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.io.File;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * S6/TODO-074：HIGH_RISK_HEURISTIC 源——从文件系统扫描高风险模式构建计划单元。
 * <p>
 * 两个信号维度：
 * 1. 关键词命中：密钥/权限/支付/反序列化/命令执行等敏感词出现于源码文件；
 * 2. 文件大小/复杂度启发：超长文件（>500 行）作为候选（复杂变更热点代理）。
 * <p>
 * 注：git churn 需要 git 仓库路径，v1 以文件大小做代理（全量上传制品场景无 .git）。
 */
@Slf4j
@Service
public class HighRiskHeuristicSource {

    /** 敏感关键词（命中即建单元） */
    private static final String[] KEYWORDS = {
            "password", "secret", "apikey", "api_key", "token",
            "permission", "privilege", "admin", "sudo",
            "payment", "pay", "charge", "billing", "price",
            "deserialize", "readObject", "unmarshal", "from_json", "pickle",
            "exec", "system", "runtime", "processBuilder",
            "sql", "query", "statement", "executeUpdate",
    };

    /** 超长文件阈值（行数） */
    private static final int LARGE_FILE_LINES = 500;

    /** 关键词扫描的文件扩展名 */
    private static final String[] SCANNABLE_EXTS = {".java", ".php", ".cs", ".js", ".ts", ".go", ".py",
            ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh", ".hxx"};

    /**
     * @param projectDir 项目解压根目录（制品上传后解压路径；null 返回空）
     * @param maxUnits 护栏
     */
    public List<AuditPlanUnit> scan(String projectDir, int maxUnits) {
        List<AuditPlanUnit> units = new ArrayList<AuditPlanUnit>();
        if (projectDir == null || projectDir.trim().isEmpty()) {
            return units;
        }
        File root = new File(projectDir);
        if (!root.isDirectory()) {
            return units;
        }
        Map<String, Double> scores = new LinkedHashMap<String, Double>();
        scanDirectory(root, "", scores);
        // 按分数降序取 top N
        scores.entrySet().stream()
                .sorted((a, b) -> Double.compare(b.getValue(), a.getValue()))
                .limit(Math.max(1, maxUnits))
                .forEach(entry -> {
                    List<String> evidence = new ArrayList<String>();
                    evidence.add("heuristic:score=" + String.format("%.2f", entry.getValue()));
                    units.add(AuditPlanUnit.of(entry.getKey(),
                            AuditPlanOrigin.HIGH_RISK_HEURISTIC, entry.getValue(), evidence));
                });
        log.info("HIGH_RISK_HEURISTIC 源扫描完成 dir={} units={}", projectDir, units.size());
        return units;
    }

    private void scanDirectory(File dir, String prefix, Map<String, Double> scores) {
        File[] files = dir.listFiles();
        if (files == null) {
            return;
        }
        for (File file : files) {
            String relPath = prefix.isEmpty() ? file.getName() : prefix + "/" + file.getName();
            if (file.isDirectory()) {
                if ("node_modules".equals(file.getName()) || "target".equals(file.getName())
                        || "vendor".equals(file.getName()) || ".git".equals(file.getName())) {
                    continue;
                }
                scanDirectory(file, relPath, scores);
            } else if (isScannable(file.getName())) {
                double score = scoreFile(file);
                if (score > 0) {
                    scores.put(relPath, Double.valueOf(score));
                }
            }
        }
    }

    private static boolean isScannable(String name) {
        String lower = name.toLowerCase();
        for (String ext : SCANNABLE_EXTS) {
            if (lower.endsWith(ext)) {
                return true;
            }
        }
        return false;
    }

    /** 评分：关键词命中数 × 0.15 + 超长文件加成。 */
    private static double scoreFile(File file) {
        double score = 0;
        try {
            java.util.List<String> lines = java.nio.file.Files.readAllLines(file.toPath());
            // 关键词命中
            int keywordHits = 0;
            for (String line : lines) {
                String lower = line.toLowerCase();
                for (String kw : KEYWORDS) {
                    if (lower.contains(kw)) {
                        keywordHits++;
                        break; // 每行最多计一次
                    }
                }
            }
            score += Math.min(keywordHits * 0.15, 0.8);
            // 超长文件
            if (lines.size() > LARGE_FILE_LINES) {
                score += 0.2;
            }
            score = Math.min(score, 1.0);
        } catch (Exception e) {
            // 读不了的文件跳过
        }
        return score;
    }
}
