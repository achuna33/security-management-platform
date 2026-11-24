package com.codeaudit.code_audit_backend.scan.inventory;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 入口打分修正口径（TODO-227 / W1，开关 {@code ai.audit.entry-patrol.scoring-v2-enabled}）。
 *
 * <p>只在 {@link AnnotationRouteEntryExtractor#extract(String, String, boolean)} 的第三参为 true
 * 时对已提取的入口记录重算画像与优先级；信号只用于巡检排序（先看哪个入口），不参与任何结论。</p>
 *
 * <p>与默认口径的差异：</p>
 * <ul>
 *   <li>外部标识：路径变量不论命名一律计入；Web 绑定形参的命名后缀由 id / uid 扩到
 *       no / code / key / token / sn / ticket，并补精确名 key、code、no、token、phone、mobile、email；</li>
 *   <li>读取类入口（GET 且方法名或路由含导出 / 下载 / 检索 / 列表 / 明细 / 追踪等语义）权重 2；</li>
 *   <li>管理面信号补运维与审核语义词（ops、inner、internal、monitor、system、moderation、approval、review），
 *       按路由段与标识符词元精确匹配，避免 shops / options 这类子串误命中。</li>
 * </ul>
 */
public final class EntryScoring {

    private static final Set<String> EXACT_EXTERNAL_ID_NAMES = new HashSet<String>(Arrays.asList(
            "key", "code", "no", "token", "phone", "mobile", "email"));

    private static final String[] EXTERNAL_ID_SUFFIXES = {"id", "uid", "no", "code", "key", "token", "sn", "ticket"};

    /** 管理面补充词（按词元精确匹配）：运维面与审核面。 */
    private static final Set<String> ADMIN_TOKENS = new HashSet<String>(Arrays.asList(
            "ops", "inner", "internal", "monitor", "system", "moderation", "approval", "review"));

    /** 读取类语义词（按路由段与方法名词元精确匹配）。 */
    private static final Set<String> DATA_SCOPE_READ_TOKENS = new HashSet<String>(Arrays.asList(
            "export", "download", "search", "list", "query", "report", "detail", "trace", "track", "find", "page"));

    private static final Set<String> READ_HTTP_METHODS = new HashSet<String>(Arrays.asList("GET"));

    private EntryScoring() {
    }

    /** 按修正口径重算单条入口记录的画像信号与优先级（原地修改）。 */
    public static void applyV2(EntryRecord record) {
        EntryRecord.ParamProfile profile = record.getParamProfile();
        if (!profile.getPathBoundParams().isEmpty() || hasExternalIdName(profile)) {
            profile.setTakesExternalId(true);
        }
        if (containsAny(tokens(record.getRoute(), record.getMethodName(), record.getClassName()), ADMIN_TOKENS)) {
            profile.setAdminFlavored(true);
        }
        if (record.getHttpMethod() != null && READ_HTTP_METHODS.contains(record.getHttpMethod())
                && containsAny(tokens(record.getRoute(), record.getMethodName()), DATA_SCOPE_READ_TOKENS)) {
            profile.setDataScopeRead(true);
        }
        record.setPriorityScore(scoreV2(profile));
    }

    private static boolean containsAny(List<String> candidates, Set<String> keywords) {
        for (String candidate : candidates) {
            if (keywords.contains(candidate)) {
                return true;
            }
        }
        return false;
    }

    static boolean isExternalIdName(String rawName) {
        if (rawName == null) {
            return false;
        }
        String name = rawName.trim().toLowerCase(Locale.ROOT);
        if (name.isEmpty()) {
            return false;
        }
        if (EXACT_EXTERNAL_ID_NAMES.contains(name)) {
            return true;
        }
        for (String suffix : EXTERNAL_ID_SUFFIXES) {
            if (name.endsWith(suffix)) {
                return true;
            }
        }
        return false;
    }

    /** 仅看 Web 绑定形参（形参名与注解别名）——无绑定注解的形参不枚举参数名。 */
    private static boolean hasExternalIdName(EntryRecord.ParamProfile profile) {
        for (String name : profile.getInjectedParams()) {
            if (isExternalIdName(name)) {
                return true;
            }
        }
        for (String alias : profile.getParamAliases()) {
            if (isExternalIdName(alias)) {
                return true;
            }
        }
        return false;
    }

    static int scoreV2(EntryRecord.ParamProfile p) {
        return 1
                + (p.isAdminFlavored() ? 4 : 0)
                + (p.isTakesExternalId() ? 3 : 0)
                + (p.isTakesRoleParam() ? 3 : 0)
                + (p.isWriteOperation() ? 2 : 0)
                + (p.isDataScopeRead() ? 2 : 0);
    }

    /** 标识符按驼峰与非字母数字边界切分并转小写（"/api/ops/cache" → api, ops, cache）。 */
    static List<String> tokens(String... parts) {
        List<String> out = new java.util.ArrayList<String>();
        for (String part : parts) {
            if (part == null) {
                continue;
            }
            for (String token : part.split("[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])")) {
                if (!token.isEmpty()) {
                    out.add(token.toLowerCase(Locale.ROOT));
                }
            }
        }
        return out;
    }
}
