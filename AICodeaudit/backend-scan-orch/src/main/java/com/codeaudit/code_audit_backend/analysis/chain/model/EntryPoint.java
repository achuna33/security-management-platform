package com.codeaudit.code_audit_backend.analysis.chain.model;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/** 链的入口：类型 + 引用（路由、队列名、cron 表达式等）。 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class EntryPoint {

    private EntryPointType type;

    /** 入口引用原文（如 /api/user/{id}、order-queue、0 0 * * *）。 */
    private String ref;
}
