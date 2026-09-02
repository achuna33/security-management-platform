package com.audit.repository;

import com.audit.model.Task;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface TaskRepository extends JpaRepository<Task, Long> {
    // 根据任务编码查询任务
    Task findByCode(Integer code);
}