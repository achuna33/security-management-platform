package com.codeaudit.code_audit_backend.audit.ai;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 路径语义分组器：把「漏洞行 × 路径」的审计目标按语义组折叠，同组共享一次 AI 会话。
 *
 * <p>背景（AVUL-SAST-00016678 案例）：公共 sink 反向枚举会产生同指纹的大量链路行
 * （同 sink、不同入口/中段），逐路径审计等于把 90% 相同的上下文重复发给模型 N 次。
 * 分组键 {@code sha256(projectId | findingKey | root | sink | proofStatus)} 与污点引擎
 * 自身的身份口径（TaintFindingKeys.vulnKey 取链 root 位置三元组）对齐——同组即同一个
 * 语义问题，组内选最深代表路径开一次会话，其余路径由 PathVerdictDeriver 派生回填。</p>
 *
 * <p>不参与分组（各自成组、走原有单 target 行为）：SCA 组件漏洞、无可解析节点的合成
 * 路径、路径级点名审计（pathScoped）；AVUL-SAST-00022004 复发形态整改 W1 起新增——
 * 入口事实可得（入口清单非空）但链上无任何节点命中入口清单的截断链（真实入口不可辨，
 * 同 root/sink 不再代表同入口，组化会让不同 Controller 入口共享同一 POC）。</p>
 */
@Component
@RequiredArgsConstructor
public class AuditTargetGrouper {

    private final CallChainCodeExtractor callChainCodeExtractor;

    /**
     * 入口锚解析（AVUL-SAST-00022004 复发形态整改 W1）：组键 root 槽位从「链首」锚化为
     * 「链上第一个命中入口清单的节点」。required=false——服务缺席/开关关时字段为 null，
     * {@link #rootSlotOf} 回落旧口径（链首），行为与整改前一致；非 final 以保持既有构造签名。
     */
    @Autowired(required = false)
    ChainEntryAnchorResolver entryAnchorResolver;

    /** 组内成员（漏洞行 + 其一条路径 + 该行的路径总数，用于 SSE 载荷还原）。 */
    public static final class GroupMember {
        private final VulnerabilityDTO vulnerability;
        private final VulnerabilityAuditPath path;
        private final int pathCount;

        public GroupMember(VulnerabilityDTO vulnerability, VulnerabilityAuditPath path, int pathCount) {
            this.vulnerability = vulnerability;
            this.path = path;
            this.pathCount = pathCount;
        }

        public VulnerabilityDTO getVulnerability() {
            return vulnerability;
        }

        public VulnerabilityAuditPath getPath() {
            return path;
        }

        public int getPathCount() {
            return pathCount;
        }
    }

    /** 一个语义组：代表成员 + 其余成员（不含代表）。单成员组的 members 为空。 */
    public static final class PathAuditGroup {
        private final String groupKey;
        private final GroupMember representative;
        private final List<GroupMember> members;

        PathAuditGroup(String groupKey, GroupMember representative, List<GroupMember> members) {
            this.groupKey = groupKey;
            this.representative = representative;
            this.members = members;
        }

        public String getGroupKey() {
            return groupKey;
        }

        public GroupMember getRepresentative() {
            return representative;
        }

        public List<GroupMember> getMembers() {
            return members;
        }

        public int size() {
            return 1 + members.size();
        }
    }

    /**
     * 对逐路径成员分组：按语义键聚合，桶内代表 = 跳数最深优先、同深按 pathKeyHash
     * 字典序（确定性）。不可解析的成员各自成单成员组，保持可审计性。
     */
    public List<PathAuditGroup> groupTargets(List<GroupMember> entries) {
        List<PathAuditGroup> groups = new ArrayList<PathAuditGroup>();
        if (entries == null || entries.isEmpty()) {
            return groups;
        }
        Map<String, List<GroupMember>> buckets = new LinkedHashMap<String, List<GroupMember>>();
        for (GroupMember entry : entries) {
            String key = semanticKeyOf(entry);
            String bucketKey = key != null ? key : "solo:" + soloIdentity(entry);
            List<GroupMember> bucket = buckets.get(bucketKey);
            if (bucket == null) {
                bucket = new ArrayList<GroupMember>();
                buckets.put(bucketKey, bucket);
            }
            bucket.add(entry);
        }
        for (Map.Entry<String, List<GroupMember>> bucket : buckets.entrySet()) {
            List<GroupMember> bucketMembers = new ArrayList<GroupMember>(bucket.getValue());
            bucketMembers.sort(Comparator
                    .comparingInt(AuditTargetGrouper::hopCountOf).reversed()
                    .thenComparing(m -> m.getPath() != null && m.getPath().getPathKeyHash() != null
                            ? m.getPath().getPathKeyHash() : ""));
            GroupMember representative = bucketMembers.remove(0);
            groups.add(new PathAuditGroup(bucket.getKey(), representative, bucketMembers));
        }
        return groups;
    }

    /**
     * 成员的语义组键；返回 null 时不参与合并（各自 solo）：
     * <ul>
     *   <li>路径无可解析节点（合成路径/空图）——既有口径；</li>
     *   <li>整改 W1 新增：入口事实可得（清单非空）但链上无任何节点命中入口清单——
     *       截断链（链根≠入口）真实入口不可辨，不组化，各自开会话，防止不同 Controller
     *       入口的链共享同一 POC（00022004 复发形态）。</li>
     * </ul>
     */
    public String semanticKeyOf(GroupMember entry) {
        if (entry == null || entry.getPath() == null || entry.getVulnerability() == null) {
            return null;
        }
        if (!StringUtils.hasText(entry.getPath().getCallGraphJson())) {
            return null;
        }
        List<CallChainNode> nodes = callChainCodeExtractor.parseCallChainNodes(entry.getPath().getCallGraphJson());
        if (nodes.isEmpty()) {
            return null;
        }
        VulnerabilityDTO vuln = entry.getVulnerability();
        Long projectId = vuln.getProjectId() != null ? vuln.getProjectId() : Long.valueOf(0L);
        String rootSlot = rootSlotOf(projectId, nodes);
        if (rootSlot == null) {
            return null;
        }
        return semanticGroupKey(projectId, findingKeyOf(vuln), rootSlot,
                nodes.get(nodes.size() - 1).getLogicalSignature(), vuln.getProofStatus());
    }

    /** finding 身份：findingId 优先，回退指纹（两类都缺时用文件+方法+类型，保证组内同源）。 */
    static String findingKeyOf(VulnerabilityDTO vuln) {
        if (vuln.getFindingId() != null) {
            return "fid:" + vuln.getFindingId();
        }
        if (StringUtils.hasText(vuln.getFindingFingerprint())) {
            return "fp:" + vuln.getFindingFingerprint();
        }
        if (StringUtils.hasText(vuln.getFingerprint())) {
            return "fp:" + vuln.getFingerprint();
        }
        return "loc:" + vuln.getFile() + "|" + vuln.getMethodName() + "|" + vuln.getType();
    }

    /**
     * 组键 root 槽位（整改 W1 入口锚化）：链上第一个命中入口清单的节点。
     * 事实不可得（解析器缺席/开关关/清单空）→ 回落旧口径 = 链首 logicalSignature（成本与行为不变）；
     * 事实可得但无命中（截断链）→ null（调用方不组化）。
     */
    String rootSlotOf(Long projectId, List<CallChainNode> nodes) {
        if (entryAnchorResolver == null || !entryAnchorResolver.entryFactsAvailable(projectId)) {
            return nodes.get(0).getLogicalSignature();
        }
        return entryAnchorResolver.entryAnchorOf(projectId, nodes);
    }

    static String semanticGroupKey(Long projectId, String findingKey, String root, String sink, String proofStatus) {
        String raw = projectId + "|" + (findingKey != null ? findingKey : "") + "|"
                + (root != null ? root : "") + "|" + (sink != null ? sink : "") + "|"
                + (proofStatus != null ? proofStatus : "");
        return sha256Hex(raw);
    }

    /** 不可分组成员的独立身份（防不同漏洞的合成路径误并入同一 solo 桶）。 */
    private static String soloIdentity(GroupMember entry) {
        VulnerabilityDTO vuln = entry.getVulnerability();
        VulnerabilityAuditPath path = entry.getPath();
        return (vuln.getId() != null ? vuln.getId() : "null") + ":"
                + (path != null && path.getId() != null ? path.getId() : "null");
    }

    /** 路径跳数（relationship 变量数）；缺失按 0 计。 */
    static int hopCountOf(GroupMember entry) {
        if (entry == null || entry.getPath() == null || !StringUtils.hasText(entry.getPath().getRelationship())) {
            return 0;
        }
        return entry.getPath().getRelationship().split("->").length;
    }

    /**
     * 组会话的复合 callGraph：代表路径单链图作为外层（buildContext 的主链兼容入口），
     * 组内其余链挂 mapperCallerGraph.chains——现有 parseCallGraphVariants +
     * mergeDistinctPathFrames（代码并集）+ formatPathDetails（路径骨架清单）零改动复用。
     * 超出 {@code maxPaths} 的链截断并置 truncated 标记（仅影响会话展示，派生回填不受限）。
     */
    public static String buildGroupCallGraphJson(String representativeCallGraphJson,
                                                 List<VulnerabilityAuditPath> memberPaths,
                                                 int maxPaths) {
        if (memberPaths == null || memberPaths.isEmpty()) {
            return representativeCallGraphJson;
        }
        List<String> memberJsons = new ArrayList<String>(memberPaths.size());
        for (VulnerabilityAuditPath member : memberPaths) {
            memberJsons.add(member != null ? member.getCallGraphJson() : null);
        }
        return appendChainsToCallGraphJson(representativeCallGraphJson, memberJsons, maxPaths);
    }

    /**
     * 字符串链版本：成员链直接以 callGraph JSON 参与（展示层 finding 去重后的
     * 兄弟链路聚合复用同一拼装口径）。独立命名避免与路径列表重载在 null 调用点产生疑符。
     */
    public static String appendChainsToCallGraphJson(String representativeCallGraphJson,
                                                     List<String> memberCallGraphJsons,
                                                     int maxPaths) {
        return appendChainsToCallGraphJson(representativeCallGraphJson, memberCallGraphJsons, maxPaths, -1L);
    }

    /**
     * 带兄弟链路总数的版本：成员列表在上游已按上限取过，单看列表长度永远看不出「还有更多」。
     * totalAvailable 是同 finding 兄弟链路的总数（不含代表行；未知传负数）——
     * 比实际装入的成员多时同样标注 truncated，并写入 total（含代表行的路径总数）供界面提示。
     */
    public static String appendChainsToCallGraphJson(String representativeCallGraphJson,
                                                     List<String> memberCallGraphJsons,
                                                     int maxPaths,
                                                     long totalAvailable) {
        if (!StringUtils.hasText(representativeCallGraphJson)
                || memberCallGraphJsons == null || memberCallGraphJsons.isEmpty()) {
            return representativeCallGraphJson;
        }
        Map<String, Object> root = JSON.parseObject(representativeCallGraphJson, Map.class);
        if (root == null) {
            return representativeCallGraphJson;
        }
        List<Object> chains = new ArrayList<Object>();
        int appended = 0;
        boolean truncated = false;
        for (String memberJson : memberCallGraphJsons) {
            if (!StringUtils.hasText(memberJson)) {
                continue;
            }
            if (maxPaths > 0 && chains.size() >= maxPaths) {
                truncated = true;
                break;
            }
            try {
                chains.add(JSON.parseObject(memberJson, Map.class));
                appended++;
            } catch (Exception ignore) {
                // 单成员链损坏不拖垮整组会话
            }
        }
        if (appended == 0) {
            return representativeCallGraphJson;
        }
        if (totalAvailable > appended) {
            truncated = true;
        }
        Map<String, Object> callerGraph = new LinkedHashMap<String, Object>();
        callerGraph.put("chains", chains);
        callerGraph.put("truncated", truncated);
        if (totalAvailable >= 0) {
            // 路径总数 = 代表行 1 条 + 兄弟链路
            callerGraph.put("total", totalAvailable + 1);
        }
        root.put("mapperCallerGraph", callerGraph);
        return JSON.toJSONString(root);
    }

    static String sha256Hex(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(bytes.length * 2);
            for (byte item : bytes) {
                hex.append(String.format("%02x", item & 0xff));
            }
            return hex.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
