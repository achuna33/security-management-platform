package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.ProjectFinding;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDate;
import java.util.Collection;
import java.util.List;

/**
 * 漏洞报告用的台账处置信息投影（只读）。报告只要处理状态、负责人、截止日期四列，
 * 不经 {@code ProjectFindingRepository} 取整实体——台账行的 AI 审计结果是 MEDIUMTEXT 大字段，
 * 一页 500 行整实体取回会把报告导出的内存撑大。两个查询都只取用到的列。
 */
@Repository
public interface ReportTriageViewRepository
        extends org.springframework.data.repository.Repository<ProjectFinding, Long> {

    /** 按 findingId 批量取处置信息；查不到的 id（台账行已不存在）不出现在结果里。 */
    @Query("SELECT pf.id AS findingId, pf.status AS status, pf.assigneeUserId AS assigneeUserId, "
            + "pf.dueDate AS dueDate FROM ProjectFinding pf WHERE pf.id IN :ids")
    List<TriageRow> findTriageRowsByIdIn(@Param("ids") Collection<Long> ids);

    /** 按 userId 批量取用户名，用来把负责人 ID 显示成名字；不取密码哈希等其余列。 */
    @Query("SELECT u.id AS userId, u.username AS username FROM User u WHERE u.id IN :ids")
    List<UserNameRow> findUserNamesByIdIn(@Param("ids") Collection<Long> ids);

    interface TriageRow {
        Long getFindingId();

        String getStatus();

        Long getAssigneeUserId();

        LocalDate getDueDate();
    }

    interface UserNameRow {
        Long getUserId();

        String getUsername();
    }
}
