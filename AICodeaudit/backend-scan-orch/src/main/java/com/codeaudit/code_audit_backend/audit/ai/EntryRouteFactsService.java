package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.ai.PocRouteConsistency.RouteFact;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 入口路由事实解析（AVUL-SAST-00022004 整改）——把入口清单冻结
 * （{@link EntryInventoryService} 写入的 {@code entry_inventory} 表）投影为
 * {@link RouteFact}，供 PoC 一致性门禁（编排层）与查询期兜底打标（详情派生）消费。
 *
 * <p>口径：</p>
 * <ul>
 *   <li>匹配键 = 归一化文件路径 + 方法名（忽略行号：finding 锚是 sink 行，
 *       入口清单 logicalId 含方法 beginLine，两者对不上是常态）；</li>
 *   <li>先按审计单元自身方法匹配，未命中再按污点源帧（调用链链首）匹配——
 *       命中在非入口方法上时，PoC 应打的入口在链首；</li>
 *   <li>route 为空的入口（Servlet 动词/非 HTTP 形态）不产出事实——无路由可比对，不裁决；</li>
 *   <li>项目级索引缓存（LRU≤4 项目 + TTL）：清单为扫描后覆盖写，短 TTL 限制重扫后的陈旧窗口；
 *       开关 {@code ai.audit.poc-route-consistency.enabled}（默认 true）关闭或任何失败 → 返回空（现行为）。</li>
 * </ul>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class EntryRouteFactsService {

    private final EntryInventoryService entryInventoryService;

    @Value("${ai.audit.poc-route-consistency.enabled:true}")
    private boolean enabled;

    /** LRU 缓存上限（项目数）。 */
    private static final int MAX_CACHED_PROJECTS = 4;
    /** 索引 TTL（毫秒）：扫描覆盖写清单后，最迟该窗口内换新。 */
    private static final long INDEX_TTL_MS = 60_000L;

    private final Map<Long, CachedIndex> indexCache =
            Collections.synchronizedMap(new LinkedHashMap<Long, CachedIndex>(16, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<Long, CachedIndex> eldest) {
                    return size() > MAX_CACHED_PROJECTS;
                }
            });

    /**
     * 解析审计单元的权威路由事实；无匹配/开关关/清单读失败返回空列表（不裁决）。
     */
    public List<RouteFact> routeFactsFor(Long projectId, String file, String methodName,
                                          String sourceFile, String sourceMethodName) {
        if (!enabled || projectId == null) {
            return Collections.emptyList();
        }
        try {
            List<RouteFact> self = lookup(projectId, file, methodName);
            if (!self.isEmpty()) {
                return self;
            }
            // 源帧（链首）与单元自身不同才二次查——命中在非入口方法上时入口在链首
            if (StringUtils.hasText(sourceFile) && StringUtils.hasText(sourceMethodName)
                    && (!sourceFile.equals(file) || !sourceMethodName.equals(methodName))) {
                return lookup(projectId, sourceFile, sourceMethodName);
            }
        } catch (Exception e) {
            log.warn("[PocRouteConsistency] 入口路由事实解析失败 projectId={} reason={}",
                    projectId, e.getMessage());
        }
        return Collections.emptyList();
    }

    /**
     * 多锚并集（一号多路径/组会话口径）：对每个 [file, methodName] 锚解析事实后取并集，
     * 任一路由命中即过——多路径多入口时单锚会张冠李戴（拿路径 A 的入口校路径 B 的 POC）。
     * 锚去重；全部无匹配/失败返回空（不裁决）。
     */
    public List<RouteFact> routeFactsForAnchors(Long projectId, List<String[]> anchors) {
        if (!enabled || projectId == null || anchors == null || anchors.isEmpty()) {
            return Collections.emptyList();
        }
        try {
            Map<String, List<RouteFact>> index = null;
            List<RouteFact> union = new ArrayList<RouteFact>();
            java.util.Set<String> seenKeys = new java.util.LinkedHashSet<String>();
            for (String[] anchor : anchors) {
                if (anchor == null || anchor.length < 2
                        || !StringUtils.hasText(anchor[0]) || !StringUtils.hasText(anchor[1])) {
                    continue;
                }
                if (!seenKeys.add(indexKey(anchor[0], anchor[1]))) {
                    continue;
                }
                if (index == null) {
                    index = indexFor(projectId); // 惰性：有合法锚才载清单
                }
                List<RouteFact> facts = index.get(indexKey(anchor[0], anchor[1]));
                if (facts != null) {
                    union.addAll(facts);
                }
            }
            return union;
        } catch (Exception e) {
            log.warn("[PocRouteConsistency] 多锚路由事实解析失败 projectId={} reason={}",
                    projectId, e.getMessage());
            return Collections.emptyList();
        }
    }

    private List<RouteFact> lookup(Long projectId, String file, String methodName) {
        if (!StringUtils.hasText(file) || !StringUtils.hasText(methodName)) {
            return Collections.emptyList();
        }
        Map<String, List<RouteFact>> index = indexFor(projectId);
        List<RouteFact> facts = index.get(indexKey(file, methodName));
        return facts != null ? facts : Collections.emptyList();
    }

    private Map<String, List<RouteFact>> indexFor(Long projectId) {
        CachedIndex cached = indexCache.get(projectId);
        long now = System.currentTimeMillis();
        if (cached != null && now - cached.builtAt < INDEX_TTL_MS) {
            return cached.index;
        }
        Map<String, List<RouteFact>> index = new LinkedHashMap<String, List<RouteFact>>();
        for (EntryRecord record : entryInventoryService.loadEntries(projectId)) {
            if (record == null || !StringUtils.hasText(record.getRoute())
                    || !StringUtils.hasText(record.getFilePath()) || !StringUtils.hasText(record.getMethodName())) {
                continue;
            }
            String key = indexKey(record.getFilePath(), record.getMethodName());
            List<RouteFact> facts = index.get(key);
            if (facts == null) {
                facts = new ArrayList<RouteFact>();
                index.put(key, facts);
            }
            facts.add(new RouteFact(record.getHttpMethod(), record.getRoute(),
                    record.getFilePath(), record.getMethodName(),
                    acceptedParamsOf(record), paramFactsComplete(record)));
        }
        indexCache.put(projectId, new CachedIndex(index, now));
        return index;
    }

    /**
     * V2 参数事实（AVUL-SAST-00022004 整改·参数级校准）：形参名 ∪ 注解别名。
     * 仅 paramFactsVersion≥2 的清单才可信（旧清单无别名，形参名≠别名时会漏真实字段名）。
     */
    private static java.util.Set<String> acceptedParamsOf(EntryRecord record) {
        EntryRecord.ParamProfile profile = record.getParamProfile();
        if (profile == null || profile.getParamFactsVersion() < 2) {
            return null;
        }
        java.util.Set<String> names = new java.util.LinkedHashSet<String>();
        if (profile.getInjectedParams() != null) {
            names.addAll(profile.getInjectedParams());
        }
        if (profile.getParamAliases() != null) {
            names.addAll(profile.getParamAliases());
        }
        return names;
    }

    /** 参数集可枚举才做参数级裁决：V2 + 无对象绑定形参 + 有非空参数集。 */
    private static boolean paramFactsComplete(EntryRecord record) {
        EntryRecord.ParamProfile profile = record.getParamProfile();
        if (profile == null || profile.getParamFactsVersion() < 2
                || profile.isObjectBoundParams()) {
            return false;
        }
        java.util.Set<String> names = acceptedParamsOf(record);
        return names != null && !names.isEmpty();
    }

    /** 归一化文件路径 + 方法名（小写方法名对齐调用图锚的常见形态）。 */
    static String indexKey(String filePath, String methodName) {
        return normalizeFilePath(filePath) + '#' + methodName.trim();
    }

    /** 反斜杠→正斜杠、去重复前导 ./ 与前导 /；不改变大小写（路径大小写敏感）。 */
    static String normalizeFilePath(String filePath) {
        String p = filePath.trim().replace('\\', '/');
        while (p.startsWith("./")) {
            p = p.substring(2);
        }
        while (p.startsWith("/")) {
            p = p.substring(1);
        }
        return p.toLowerCase(Locale.ROOT);
    }

    private static final class CachedIndex {
        final Map<String, List<RouteFact>> index;
        final long builtAt;

        CachedIndex(Map<String, List<RouteFact>> index, long builtAt) {
            this.index = index;
            this.builtAt = builtAt;
        }
    }
}
