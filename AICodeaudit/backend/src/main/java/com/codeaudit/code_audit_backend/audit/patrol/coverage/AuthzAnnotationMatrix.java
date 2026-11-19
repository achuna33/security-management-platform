package com.codeaudit.code_audit_backend.audit.patrol.coverage;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import lombok.extern.slf4j.Slf4j;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * TODO-212/PR-D（TODO-216）：权限注解矩阵——跨入口鉴权标注的确定性提取与对照呈现。
 *
 * <p>行级检测器（AuthzConsistencyDetector）只看单文件；本矩阵按入口清单聚合全项目标注，
 * 产出「同控制器/同资源」对照段注入巡检 prompt（contrast_ref 结构化供给——LLM 不再自己
 * 获得可定位的声明对照，不把差异当作漏洞或政策结论）。</p>
 *
 * <p>提取面：@PreAuthorize/@Secured/@RolesAllowed/@SaCheckPermission/@SaCheckRole/
 * @RequiresPermissions（角色限定）与 @PermitAll（显式放行）；类级注解视为覆盖全类方法。
 * 保守纪律：方法定位失败/文件不可读 → 该入口标注记「未知」并从对照中剔除（不参与不一致判定）。</p>
 */
@Slf4j
public final class AuthzAnnotationMatrix {

    private static final int MAX_ENTRIES = 5000;
    private static final int FILE_CACHE_MAX = 2000;
    private static final int MAX_FILE_BYTES = 512 * 1024;
    /** 方法签名行向上回溯注解的窗口。 */
    private static final int ANNOTATION_LOOKBACK_LINES = 15;

    private static final Pattern AUTHZ_ANNOTATION = Pattern.compile(
            "@(?:PreAuthorize|Secured|RolesAllowed|SaCheckPermission|SaCheckRole|RequiresPermissions)\\b[^\\n]*");
    private static final Pattern PERMIT_ALL = Pattern.compile("@PermitAll\\b");
    private static final Pattern CLASS_DECL = Pattern.compile("(?:public\\s+)?class\\s+\\w+");

    /** 单入口标注行。 */
    public static final class EntryLabel {
        public final String entryIdentity;
        public final String sourceFile;
        public final String assemblyScope;
        public final String logicalId;
        public final String route;
        public final String httpMethod;
        public final String className;
        public final String annotationLabel; // "@PreAuthorize(...)" / "@PermitAll" / "（类级注解）" / "无"
        public final boolean annotated;
        public final boolean permitAll;
        public final boolean known;

        EntryLabel(EntryRecord entry, String logicalId, String route, String httpMethod, String className,
                   String annotationLabel, boolean annotated, boolean permitAll, boolean known) {
            this.logicalId = logicalId;
            this.entryIdentity = LegacyEntryIdentity.key(entry);
            this.sourceFile = entry.getFilePath();
            this.assemblyScope = LegacyEntryIdentity.assemblyScope(entry);
            this.route = route;
            this.httpMethod = httpMethod;
            this.className = className;
            this.annotationLabel = annotationLabel;
            this.annotated = annotated;
            this.permitAll = permitAll;
            this.known = known;
        }
    }

    private final List<EntryLabel> labels;

    private AuthzAnnotationMatrix(List<EntryLabel> labels) {
        this.labels = labels;
    }

    public List<EntryLabel> labels() {
        return labels;
    }

    /** 从制品 + 入口清单提取（每文件只读一次；失败入口记未知并剔除对照）。 */
    public static AuthzAnnotationMatrix extract(ProjectArchiveSession session, List<EntryRecord> entries) {
        List<EntryLabel> out = new ArrayList<EntryLabel>();
        if (session == null || !session.isZipReady() || entries == null || entries.isEmpty()) {
            return new AuthzAnnotationMatrix(out);
        }
        Map<String, String[]> lineCache = new LinkedHashMap<String, String[]>() {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, String[]> eldest) {
                return size() > FILE_CACHE_MAX;
            }
        };
        int count = 0;
        for (EntryRecord entry : entries) {
            if (count++ >= MAX_ENTRIES) {
                break;
            }
            out.add(labelOf(session, entry, lineCache));
        }
        return new AuthzAnnotationMatrix(out);
    }

    private static EntryLabel labelOf(ProjectArchiveSession session, EntryRecord entry,
                                      Map<String, String[]> lineCache) {
        String unknown = null;
        if (entry.getFilePath() == null || entry.getMethodName() == null) {
            unknown = "定位信息缺失";
        }
        if (unknown == null) {
            String[] lines = lineCache.get(entry.getFilePath());
            if (lines == null) {
                String text = session.readEntryText(entry.getFilePath(), MAX_FILE_BYTES);
                lines = text != null ? text.split("\n", -1) : new String[0];
                lineCache.put(entry.getFilePath(), lines);
            }
            if (lines.length == 0) {
                unknown = "文件不可读";
            } else {
                return labelFromLines(entry, lines);
            }
        }
        return new EntryLabel(entry, entry.getLogicalId(), entry.getRoute(), entry.getHttpMethod(),
                entry.getClassName(), "未知", false, false, false);
    }

    private static EntryLabel labelFromLines(EntryRecord entry, String[] lines) {
        // 方法签名行：方法名 + "(" 且离 entry.line 最近
        Pattern signature = Pattern.compile("\\b" + Pattern.quote(
                entry.getMethodName() != null ? entry.getMethodName() : "") + "\\s*\\(");
        int best = -1;
        int bestDistance = Integer.MAX_VALUE;
        int anchor = entry.getLine();
        for (int i = 0; i < lines.length; i++) {
            if (signature.matcher(lines[i]).find()) {
                int distance = Math.abs(i + 1 - anchor);
                if (distance < bestDistance) {
                    bestDistance = distance;
                    best = i;
                }
            }
        }
        if (best < 0) {
            return new EntryLabel(entry, entry.getLogicalId(), entry.getRoute(), entry.getHttpMethod(),
                    entry.getClassName(), "未知", false, false, false);
        }
        // 类级注解：类声明行之前的注解段
        boolean classLevel = false;
        for (int i = 0; i < lines.length && i < best; i++) {
            Matcher classDecl = CLASS_DECL.matcher(lines[i]);
            if (classDecl.find()) {
                String head = joinUpto(lines, i);
                classLevel = AUTHZ_ANNOTATION.matcher(head).find();
                break;
            }
        }
        // 方法注解块：签名行向上连续注解行（窗口内）
        StringBuilder block = new StringBuilder();
        for (int i = best - 1; i >= 0 && best - i <= ANNOTATION_LOOKBACK_LINES; i--) {
            String trimmed = lines[i].trim();
            if (trimmed.isEmpty()) {
                break;
            }
            if (trimmed.startsWith("@") || trimmed.contains("(") || trimmed.contains("=\"")) {
                block.insert(0, trimmed).insert(0, '\n');
            } else {
                break;
            }
        }
        String annotationBlock = block.toString();
        boolean permitAll = PERMIT_ALL.matcher(annotationBlock).find();
        Matcher authz = AUTHZ_ANNOTATION.matcher(annotationBlock);
        String label;
        boolean annotated;
        if (authz.find()) {
            String raw = authz.group(0).trim();
            label = raw.length() > 120 ? raw.substring(0, 120) + "…" : raw;
            annotated = true;
        } else if (permitAll) {
            label = "@PermitAll";
            annotated = false;
        } else if (classLevel) {
            label = "（类级注解）";
            annotated = true;
        } else {
            label = "无";
            annotated = false;
        }
        return new EntryLabel(entry, entry.getLogicalId(), entry.getRoute(), entry.getHttpMethod(),
                entry.getClassName(), label, annotated, permitAll, true);
    }

    private static String joinUpto(String[] lines, int classLine) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < classLine; i++) {
            sb.append(lines[i]).append('\n');
        }
        return sb.toString();
    }

    /**
     * 对照事实（logicalId → 对照段）：仅「同控制器内标注口径不一致」组的成员产出——
     * 全类统一（全有/全无/全类级）不产对照（无信号价值）。
     */
    public static Map<String, String> contrastFacts(AuthzAnnotationMatrix matrix) {
        return contrastFacts(matrix, false);
    }

    public static Map<String, String> variantContrastFacts(AuthzAnnotationMatrix matrix) {
        return contrastFacts(matrix, true);
    }

    private static Map<String, String> contrastFacts(AuthzAnnotationMatrix matrix, boolean variants) {
        Map<String, String> facts = new LinkedHashMap<String, String>();
        if (matrix == null) {
            return facts;
        }
        Map<String, List<EntryLabel>> byClass = new LinkedHashMap<String, List<EntryLabel>>();
        for (EntryLabel label : matrix.labels()) {
            if (!label.known) {
                continue;
            }
            String key = com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext.digest(
                    java.util.Arrays.asList(label.sourceFile, label.className, label.assemblyScope));
            List<EntryLabel> group = byClass.get(key);
            if (group == null) {
                group = new ArrayList<EntryLabel>();
                byClass.put(key, group);
            }
            group.add(label);
        }
        for (List<EntryLabel> group : byClass.values()) {
            if (group.size() < 2 || !inconsistent(group)) {
                continue;
            }
            String listing = listing(group);
            for (EntryLabel member : group) {
                String key = variants ? member.entryIdentity : member.logicalId;
                String text = "【同源标注文本对照（不证明运行时适用性或业务许可）】" + listing
                        + "\n标注差异仅为实现观察；不同入口可能有不同适用政策。请核对声明、装配、实际路径与政策后独立判断。";
                String previous = facts.get(key);
                facts.put(key, previous == null || previous.equals(text) ? text : previous + "\n" + text);
            }
        }
        return facts;
    }

    /** 不一致判定：存在「有角色限定」与「无注解/@PermitAll」并置（类级注解=全员有）。 */
    static boolean inconsistent(List<EntryLabel> group) {
        boolean hasAnnotated = false;
        boolean hasBare = false;
        boolean hasPermit = false;
        for (EntryLabel label : group) {
            if (label.permitAll) {
                hasPermit = true;
            } else if (label.annotated) {
                hasAnnotated = true;
            } else {
                hasBare = true;
            }
        }
        return (hasAnnotated && hasBare) || (hasAnnotated && hasPermit);
    }

    private static String listing(List<EntryLabel> group) {
        StringBuilder sb = new StringBuilder();
        int shown = 0;
        for (EntryLabel label : group) {
            if (sb.length() > 12000) {
                sb.append(" ｜ PRESENTATION_PARTIAL omittedEntryCount=").append(group.size() - shown);
                break;
            }
            if (sb.length() > 0) {
                sb.append(" ｜ ");
            }
            sb.append(label.httpMethod != null ? label.httpMethod : "?").append(' ')
                    .append(label.route != null ? label.route : "(无路由)").append(' ')
                    .append(label.annotationLabel);
            shown++;
        }
        return sb.toString();
    }

    /** 便捷入口：提取 + 对照一步（巡检批次级调用）。 */
    public static Map<String, String> extractContrastFacts(ProjectArchiveSession session,
                                                           List<EntryRecord> entries) {
        try {
            return contrastFacts(extract(session, entries));
        } catch (Exception e) {
            log.warn("[AuthzAnnotationMatrix] 对照事实提取失败（跳过注入）: {}", e.getMessage());
            return new LinkedHashMap<String, String>();
        }
    }
}
