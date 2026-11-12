package com.codeaudit.code_audit_backend.audit.ai.agentloop.tools;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import com.codeaudit.code_audit_backend.dto.ComponentRiskFindingDTO;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelQueryService;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * 本地漏洞情报查询工具（无提示独立发现的知识面补齐）——把原先 SCA 专用的
 * {@link VulnIntelQueryService}（OSV/CVE 本地库，30 万+ 条）暴露进 Agent 工具循环：
 * 巡检「已知漏洞指纹定位」pass 与 chat 对话共用。纯只读查询、无会话闭包依赖，
 * 可注册进共享工具箱（与 ArchiveSearchTools 的 per-run 闭包工具不同）。
 */
public final class VulnIntelSearchTools {

    /** 渲染上限：情报行含受影响版本区间，防单次工具输出爆上下文。 */
    private static final int MAX_RENDERED_FINDINGS = 12;

    private VulnIntelSearchTools() {
    }

    public static AgentToolbox.Tool searchVulnIntel(VulnIntelQueryService queryService) {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "search_vuln_intel";
            }

            @Override
            public String description() {
                return "查询本地漏洞情报库（OSV/CVE 同步，数十万条）。参数 keyword：产品名/包名"
                        + "（如 geoserver、org.geoserver:gs-wfs、log4j-core）或 CVE 编号"
                        + "（如 CVE-2024-36401）；可选 ecosystem：Maven/npm/PyPI/Go 等"
                        + "（缺省全生态）。返回 CVE 号/受影响版本区间/严重度/CVSS/摘要/参考链接"
                        + "——用于回答「该产品该版本存在哪些已知漏洞」。";
            }

            @Override
            public JSONObject parametersSchema() {
                JSONObject schema = new JSONObject();
                schema.put("type", "object");
                JSONObject properties = new JSONObject();
                JSONObject keyword = new JSONObject();
                keyword.put("type", "string");
                keyword.put("description", "产品名/包名/CVE 编号");
                properties.put("keyword", keyword);
                JSONObject ecosystem = new JSONObject();
                ecosystem.put("type", "string");
                ecosystem.put("description", "生态（可选：Maven/npm/PyPI/Go…，缺省全生态）");
                properties.put("ecosystem", ecosystem);
                schema.put("properties", properties);
                schema.put("required", new JSONArray(Arrays.asList("keyword")));
                return schema;
            }

            @Override
            public String execute(Map<String, Object> args) {
                Object keywordArg = args != null ? args.get("keyword") : null;
                if (keywordArg == null || String.valueOf(keywordArg).trim().isEmpty()) {
                    return "参数 keyword 必填";
                }
                String keyword = String.valueOf(keywordArg).trim();
                String ecosystem = args.get("ecosystem") != null
                        ? String.valueOf(args.get("ecosystem")).trim() : "all";
                VulnIntelQueryService.LocalSearchResult result;
                try {
                    if (VulnIntelQueryService.normalizeCveId(keyword) != null) {
                        result = queryService.searchLocalByVulnId(keyword, ecosystem);
                    } else {
                        result = queryService.searchLocal(keyword, ecosystem);
                    }
                } catch (Exception e) {
                    return "情报查询失败: " + e.getMessage();
                }
                if (result == null) {
                    result = new VulnIntelQueryService.LocalSearchResult();
                }
                List<ComponentRiskFindingDTO> findings = result.findings;
                if (findings == null || findings.isEmpty()) {
                    return queryService.hasLocalData()
                            ? "情报库未命中: " + keyword + "（可换包坐标（group:artifact）或 CVE 编号重查）"
                            : "本地情报库为空或未启用（无法做已知漏洞指纹定位——按证据不足处理）";
                }
                StringBuilder sb = new StringBuilder();
                sb.append("本地情报命中 ").append(findings.size())
                        .append(result.findingsTruncated ? "（已达查询上限，可能截断）" : "")
                        .append(" 条：\n");
                int rendered = 0;
                for (ComponentRiskFindingDTO finding : findings) {
                    if (rendered++ >= MAX_RENDERED_FINDINGS) {
                        sb.append("…（其余 ").append(findings.size() - MAX_RENDERED_FINDINGS)
                                .append(" 条省略，可用更精确 keyword 聚焦）\n");
                        break;
                    }
                    sb.append("# ").append(finding.getVulnId() != null ? finding.getVulnId() : "(无编号)")
                            .append(" | ").append(nullSafe(finding.getEcosystem()))
                            .append(": ").append(nullSafe(finding.getPackageName()))
                            .append(" | 严重度: ").append(nullSafe(finding.getSeverity()))
                            .append(finding.getCvssScore() != null ? " CVSS:" + finding.getCvssScore() : "")
                            .append('\n');
                    if (!finding.getAffectedVersions().isEmpty()) {
                        sb.append("  受影响版本: ").append(finding.getAffectedVersions()).append('\n');
                    }
                    if (finding.getSummary() != null && !finding.getSummary().trim().isEmpty()) {
                        String summary = finding.getSummary().trim();
                        sb.append("  摘要: ")
                                .append(summary.length() > 200 ? summary.substring(0, 200) + "…" : summary)
                                .append('\n');
                    }
                    if (finding.getDetailsUrl() != null && !finding.getDetailsUrl().trim().isEmpty()) {
                        sb.append("  参考: ").append(finding.getDetailsUrl().trim()).append('\n');
                    }
                }
                return sb.toString();
            }

            private String nullSafe(String value) {
                return value == null ? "-" : value;
            }
        };
    }
}
