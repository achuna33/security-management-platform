package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;

/**
 * 巡检入口在下游的身份键：逻辑键 + 文件路径（2026-12-21，工作台整改第 27 条）。
 *
 * <p>入口清单和结果行一直带着文件路径，只是按键取数时没用上。PHP 的逻辑键是「短类名@方法」——和 PHP worker 的
 * {@code handlerLogicalId} 同一形态，上游不能改——不同模块里的同名入口共用一个键（现网 3,573 组「项目 + 逻辑键」里
 * 29 组跨文件）。续跑、增量跳过、深审候选、回填、知识沉淀按键去重时会把两个入口当成一个：一个审过了另一个被跳过，
 * 或者只取得到一行。</p>
 *
 * <p>身份键只用在下游这几处按键去重 / 跳过的地方；落库的逻辑键本身不变，旧行不用迁移。
 * 文件路径为空的入口（情报 / 业务流单元；现网入口行没有这种）身份键退回逻辑键本身，行为与原来一致。</p>
 */
final class PatrolEntryKey {

    /** 分隔符：逻辑键里只有 {@code #}、{@code @}、{@code :}、{@code .}、{@code /}，不会出现竖线。 */
    static final String SEPARATOR = "|";

    private PatrolEntryKey() {
    }

    static String of(String logicalId, String filePath) {
        if (logicalId == null) {
            return null;
        }
        String file = normalize(filePath);
        return file.isEmpty() ? logicalId : logicalId + SEPARATOR + file;
    }

    static String of(EntryRecord entry) {
        return entry == null ? null : of(entry.getLogicalId(), entry.getFilePath());
    }

    static String of(EntryPatrolResult row) {
        return row == null ? null : of(row.getLogicalId(), row.getFilePath());
    }

    /** 路径两侧的空白去掉、反斜杠统一成正斜杠（清单与结果行来自同一个值，这里只是兜底）。 */
    private static String normalize(String filePath) {
        if (filePath == null) {
            return "";
        }
        return filePath.trim().replace('\\', '/');
    }
}
