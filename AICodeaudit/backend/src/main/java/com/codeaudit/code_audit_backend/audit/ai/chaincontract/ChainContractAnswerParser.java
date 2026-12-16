package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import org.springframework.util.StringUtils;

/**
 * S2/TODO-070：从 LLM 全文回答中宽松解析 chains[]（链级输出契约）。
 * 与 {@code AiAuditAnswerParser} 并行调用、互不侵入：本类只负责契约段，
 * 结论字段仍走原解析器。容错策略与原解析器一致——代码围栏剥离 + 首个合法 JSON 对象。
 */
public final class ChainContractAnswerParser {

    private ChainContractAnswerParser() {
    }

    public static ChainContractAnswer parse(String fullAnswer) {
        ChainContractAnswer answer = new ChainContractAnswer();
        if (!StringUtils.hasText(fullAnswer)) {
            return answer;
        }
        // repair 轮按提示词常直接输出顶层 chains 数组（[{chainId...}]），同样采信；
        // 顶层形态须先判：数组元素内的 { 会被对象提取器抢先命中
        String cleaned = fullAnswer.replace("```json", "").replace("```", "").trim();
        if (cleaned.startsWith("[")) {
            JSONArray topLevel = extractFirstJsonArray(fullAnswer);
            if (topLevel != null) {
                answer.setChainsPresent(true);
                parseDispositionsInto(topLevel, answer.getChains());
            }
            return answer;
        }
        JSONObject root = extractFirstJsonObject(fullAnswer);
        if (root == null) {
            JSONArray topLevel = extractFirstJsonArray(fullAnswer);
            if (topLevel != null) {
                answer.setChainsPresent(true);
                parseDispositionsInto(topLevel, answer.getChains());
            }
            return answer;
        }
        JSONArray chains = root.getJSONArray("chains");
        if (chains != null) {
            answer.setChainsPresent(true);
            parseDispositionsInto(chains, answer.getChains());
        }
        parseDispositionsInto(root.getJSONArray("verdicts"), answer.getVerdicts());
        parseProposedEdges(root, answer);
        parseGlobalRefutations(root, answer);
        return answer;
    }

    /** disposition 数组解析（chains 与 verdicts 共用形态）。 */
    private static void parseDispositionsInto(JSONArray array, java.util.List<ChainContractAnswer.ChainDisposition> target) {
        if (array == null) {
            return;
        }
        for (int i = 0; i < array.size(); i++) {
            JSONObject chain = array.getJSONObject(i);
            if (chain == null) {
                continue;
            }
            ChainContractAnswer.ChainDisposition disposition = new ChainContractAnswer.ChainDisposition();
            disposition.setChainId(trimToNull(chain.getString("chainId")));
            disposition.setVerdict(normalizeVerdict(chain.getString("verdict")));
            disposition.setRefuteReason(trimToNull(chain.getString("refuteReason")));
            disposition.setNote(trimToNull(chain.getString("note")));
            JSONArray evidence = chain.getJSONArray("evidenceRefs");
            if (evidence != null) {
                for (int e = 0; e < evidence.size(); e++) {
                    JSONObject ref = evidence.getJSONObject(e);
                    if (ref == null) {
                        continue;
                    }
                    ChainContractAnswer.EvidenceLine line = new ChainContractAnswer.EvidenceLine();
                    line.setFile(trimToNull(ref.getString("file")));
                    line.setLineStart(ref.getInteger("lineStart"));
                    line.setLineEnd(ref.getInteger("lineEnd"));
                    disposition.getEvidenceRefs().add(line);
                }
            }
            target.add(disposition);
        }
    }

    /** TODO-250 Tier A：globalRefutations[]（全局零命中断言；四字段齐才采信，服务端复验为准）。 */
    private static void parseGlobalRefutations(JSONObject root, ChainContractAnswer answer) {
        JSONArray claims = root.getJSONArray("globalRefutations");
        if (claims == null) {
            return;
        }
        for (int i = 0; i < claims.size(); i++) {
            JSONObject item = claims.getJSONObject(i);
            if (item == null) {
                continue;
            }
            ChainContractAnswer.GlobalRefutation claim = new ChainContractAnswer.GlobalRefutation();
            claim.setKind(trimToNull(item.getString("kind")));
            claim.setPattern(trimToNull(item.getString("pattern")));
            claim.setCorpus(trimToNull(item.getString("corpus")));
            claim.setClaim(trimToNull(item.getString("claim")));
            if (claim.getKind() != null && claim.getPattern() != null && claim.getClaim() != null) {
                answer.getGlobalRefutations().add(claim);
            }
        }
    }

    /** S4/TODO-072：proposed_edges[]（断链修边提议，带 file:line 证据）。 */
    private static void parseProposedEdges(JSONObject root, ChainContractAnswer answer) {
        JSONArray edges = root.getJSONArray("proposed_edges");
        if (edges == null) {
            return;
        }
        for (int i = 0; i < edges.size(); i++) {
            JSONObject edge = edges.getJSONObject(i);
            if (edge == null) {
                continue;
            }
            ChainContractAnswer.EdgeProposalItem item = new ChainContractAnswer.EdgeProposalItem();
            item.setFrom(trimToNull(edge.getString("from")));
            item.setTo(trimToNull(edge.getString("to")));
            item.setKind(trimToNull(edge.getString("kind")));
            item.setFile(trimToNull(edge.getString("file")));
            item.setLineStart(edge.getInteger("lineStart"));
            item.setLineEnd(edge.getInteger("lineEnd"));
            item.setSnippet(trimToNull(edge.getString("snippet")));
            if (item.getFrom() != null && item.getTo() != null) {
                answer.getProposedEdges().add(item);
            }
        }
    }

    private static String normalizeVerdict(String raw) {
        if (!StringUtils.hasText(raw)) {
            return null;
        }
        String upper = raw.trim().toUpperCase();
        if (upper.contains("CONFIRM")) {
            return "CONFIRMED";
        }
        if (upper.contains("REFUT") || upper.contains("DENY") || upper.contains("FALSE")) {
            return "REFUTED";
        }
        if (upper.contains("INCONCLUS") || upper.contains("UNKNOWN") || upper.contains("REVIEW")) {
            return "INCONCLUSIVE";
        }
        return upper;
    }

    private static String trimToNull(String value) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        return value.trim();
    }

    /** 代码围栏剥离 + 首个 `[...]` JSON 数组定位（方括号配平，元素为对象），失败返回 null。 */
    private static JSONArray extractFirstJsonArray(String text) {
        String cleaned = text.replace("```json", "").replace("```", "");
        int start = cleaned.indexOf('[');
        while (start >= 0) {
            int depth = 0;
            boolean inString = false;
            for (int i = start; i < cleaned.length(); i++) {
                char c = cleaned.charAt(i);
                if (inString) {
                    if (c == '\\') {
                        i++;
                    } else if (c == '"') {
                        inString = false;
                    }
                    continue;
                }
                if (c == '"') {
                    inString = true;
                } else if (c == '[') {
                    depth++;
                } else if (c == ']') {
                    depth--;
                    if (depth == 0) {
                        try {
                            JSONArray parsed = JSONArray.parseArray(cleaned.substring(start, i + 1));
                            return parsed != null && !parsed.isEmpty()
                                    && parsed.getJSONObject(0) != null ? parsed : null;
                        } catch (Exception ignored) {
                            break;
                        }
                    }
                }
            }
            start = cleaned.indexOf('[', start + 1);
        }
        return null;
    }

    /** 代码围栏剥离 + 首个 `{...}` JSON 对象定位（大括号配平），失败返回 null。 */
    private static JSONObject extractFirstJsonObject(String text) {
        String cleaned = text.replace("```json", "").replace("```", "");
        int start = cleaned.indexOf('{');
        while (start >= 0) {
            int depth = 0;
            boolean inString = false;
            for (int i = start; i < cleaned.length(); i++) {
                char c = cleaned.charAt(i);
                if (inString) {
                    if (c == '\\') {
                        i++;
                    } else if (c == '"') {
                        inString = false;
                    }
                    continue;
                }
                if (c == '"') {
                    inString = true;
                } else if (c == '{') {
                    depth++;
                } else if (c == '}') {
                    depth--;
                    if (depth == 0) {
                        try {
                            return JSONObject.parseObject(cleaned.substring(start, i + 1));
                        } catch (Exception ignored) {
                            break;
                        }
                    }
                }
            }
            start = cleaned.indexOf('{', start + 1);
        }
        return null;
    }
}
