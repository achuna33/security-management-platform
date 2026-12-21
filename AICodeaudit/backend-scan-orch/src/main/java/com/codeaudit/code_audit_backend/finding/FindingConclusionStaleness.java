package com.codeaudit.code_audit_backend.finding;

import java.util.Map;

/**
 * 台账 AI 结论是否「可能过期」的判定（纯计算，无 Spring 依赖）。
 *
 * <p>规则：结论所基于的任务早于该漏洞最近一次报出的任务，<b>且两个任务不是同一个代码包</b>。
 * 同一个代码包（{@code artifactSha256} 相同）说明代码没变，结论不可能过期——同一个包重扫一次、
 * 或多引擎扇出让兄弟任务拿到更大的任务号，都不该把结论标成过期去推用户重审。</p>
 *
 * <p>取不到就说取不到：任一侧任务号未知返回 null；任一侧取不到包哈希时不豁免，只按任务号判断
 * （与旧规则一致）。2026-12-21 现网数据：按任务号判有 579 条过期，其中 573 条两个任务是同一个包。</p>
 */
public final class FindingConclusionStaleness {

    private FindingConclusionStaleness() {
    }

    /**
     * @param auditedTaskId           结论所基于的扫描任务（{@link FindingAuditTaskRef#latestAuditedTaskId}）
     * @param lastSeenTaskId          该漏洞最近一次报出的扫描任务
     * @param artifactSha256ByTask    任务号 → 代码包哈希；没有该任务的条目视为取不到
     * @return 任一侧任务号未知为 null；其余为 true / false
     */
    public static Boolean evaluate(Long auditedTaskId, Long lastSeenTaskId, Map<Long, String> artifactSha256ByTask) {
        if (auditedTaskId == null || lastSeenTaskId == null) {
            return null;
        }
        // 结论基于的任务不早于最近一次报出的任务：结论至少和最新一次报出同样新，不过期
        if (auditedTaskId >= lastSeenTaskId) {
            return false;
        }
        String auditedArtifact = artifactOf(auditedTaskId, artifactSha256ByTask);
        String lastSeenArtifact = artifactOf(lastSeenTaskId, artifactSha256ByTask);
        if (auditedArtifact != null && auditedArtifact.equals(lastSeenArtifact)) {
            return false;
        }
        return true;
    }

    private static String artifactOf(Long taskId, Map<Long, String> artifactSha256ByTask) {
        if (taskId == null || artifactSha256ByTask == null) {
            return null;
        }
        String hash = artifactSha256ByTask.get(taskId);
        return hash == null || hash.trim().isEmpty() ? null : hash.trim();
    }
}
