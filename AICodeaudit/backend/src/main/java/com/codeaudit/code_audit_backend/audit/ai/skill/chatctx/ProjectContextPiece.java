package com.codeaudit.code_audit_backend.audit.ai.skill.chatctx;

import lombok.Builder;
import lombok.Value;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 单个数据域的构建产物：markdown（注入对话 prompt 的确定性数据段）+
 * dataMap（结构化数据，经 chat 钩子脚本 stdin 的 context 通道下放给脚本）。
 */
@Value
@Builder
public class ProjectContextPiece {

    /** 数据域 key（与 Provider.key() 一致） */
    String key;

    /** 来源标注（如 "SCA 扫描快照" / "清单文件解析"），渲染时向模型与日志交代数据出处 */
    String sourceLabel;

    /** 注入 prompt 的 markdown 段（Aggregator 负责配额截断） */
    String markdown;

    /** 下放脚本的结构化数据（键约定由各 Provider 自定义，保持可 JSON 化） */
    Map<String, Object> dataMap;

    /** 是否被 Provider 侧自行截断（Aggregator 配额截断另行标记） */
    boolean truncated;

    /** 空-piece 语义：Provider 无法产出（无数据/异常降级），聚合时跳过。 */
    public boolean isEmpty() {
        return markdown == null || markdown.trim().isEmpty();
    }

    public Map<String, Object> dataMapOrEmpty() {
        return dataMap != null ? dataMap : new LinkedHashMap<String, Object>();
    }
}
