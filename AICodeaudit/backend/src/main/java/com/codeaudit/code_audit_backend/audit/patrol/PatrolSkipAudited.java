package com.codeaudit.code_audit_backend.audit.patrol;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;

/**
 * 巡检按入口指纹增量（TODO-229 / W5，INV-P10；开关 {@code ai.audit.entry-patrol.skip-audited-enabled}）。
 *
 * <p>入口指纹 = sha256(logicalId + 入口文件内容 + 参数画像)。再次自动巡检时，上次已终态
 * （确认 / 否决）且指纹未变的入口不重审（模型调用 0 次）；制品变更后只有入口文件未变的才跳过；
 * 复核、失败、缓审、结论不可解析的入口一律重审。指纹随作业 optionsJson 落库（{@code
 * entryFingerprints}），不需要改表；旧批次没有指纹记录时不跳过任何入口。</p>
 *
 * <p>指纹表和跳过集按键记（{@link PatrolEntryKey}：逻辑键 + 文件路径），不是只按逻辑键——PHP 的逻辑键是
 * 「短类名@方法」，不同模块里的同名入口共用一个键，只按键记会后写的顶掉先写的、跳过一个连带跳过另一个。
 * 改动前记下的指纹是按逻辑键记的，对不上新键就不会被跳过（只是不省这一次重审，不会误跳过）。</p>
 */
final class PatrolSkipAudited {

    /** 入口文件参与指纹的内容上限（与巡检读取入口源码的上限一致）。 */
    private static final long MAX_SOURCE_BYTES = 256L * 1024L;

    private PatrolSkipAudited() {
    }

    /** 入口指纹；入口源码不可读时返回 null（该入口不参与跳过）。 */
    static String fingerprint(String logicalId, String sourceText, String paramProfileJson) {
        if (sourceText == null) {
            return null;
        }
        return sha256(logicalId + "\n" + sourceText + "\n" + (paramProfileJson != null ? paramProfileJson : ""));
    }

    /** 批量计算入口指纹（{@link PatrolEntryKey 入口身份键} → 指纹）；源码不可读的入口不入表。 */
    static Map<String, String> fingerprintAll(ProjectArchiveSession session, List<EntryRecord> entries) {
        Map<String, String> out = new LinkedHashMap<String, String>();
        if (session == null || !session.isZipReady() || entries == null) {
            return out;
        }
        for (EntryRecord entry : entries) {
            if (entry == null || entry.getLogicalId() == null || entry.getFilePath() == null) {
                continue;
            }
            try {
                String source = session.readEntryText(entry.getFilePath(), MAX_SOURCE_BYTES);
                String fp = fingerprint(entry.getLogicalId(), source, profileJson(entry.getParamProfile()));
                if (fp != null) {
                    out.put(PatrolEntryKey.of(entry), fp);
                }
            } catch (Exception e) {
                // 单个入口读不了 → 不入表（不跳过，重审），不影响其余入口
            }
        }
        return out;
    }

    /**
     * 跳过决策：上次已终态（{@code terminalEntryKeys}）且指纹未变的入口。
     *
     * @param previousFingerprints 上一批次记录的入口指纹（无记录传 null——不跳过任何入口）
     * @param currentFingerprints  本批次入口指纹
     * @param terminalEntryKeys    上一批次里已有终态结论的入口身份键（{@link PatrolEntryKey}）；返回要跳过的身份键
     */
    static Set<String> decide(Map<String, String> previousFingerprints,
                              Map<String, String> currentFingerprints, Set<String> terminalEntryKeys) {
        if (previousFingerprints == null || previousFingerprints.isEmpty()
                || currentFingerprints == null || terminalEntryKeys == null) {
            return Collections.emptySet();
        }
        Set<String> skip = new HashSet<String>();
        for (String entryKey : terminalEntryKeys) {
            String before = previousFingerprints.get(entryKey);
            if (before != null && before.equals(currentFingerprints.get(entryKey))) {
                skip.add(entryKey);
            }
        }
        return skip;
    }

    /** 选项 JSON 里的指纹表形态（fastjson 反序列化得到的就是普通 Map）。 */
    static Map<String, String> toFingerprints(Object raw) {
        Map<String, String> out = new HashMap<String, String>();
        if (raw instanceof Map) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) raw).entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    out.put(String.valueOf(e.getKey()), String.valueOf(e.getValue()));
                }
            }
        }
        return out;
    }

    private static String profileJson(EntryRecord.ParamProfile profile) {
        if (profile == null) {
            return "";
        }
        return com.alibaba.fastjson2.JSON.toJSONString(profile);
    }

    private static String sha256(String text) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
