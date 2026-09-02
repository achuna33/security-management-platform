package com.audit.repository;

import com.audit.model.CodingConfig;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface CodingConfigRepository extends JpaRepository<CodingConfig, Long> {
    // 查找最新的配置（按更新时间降序排序，取第一条）
    CodingConfig findTopByOrderByUpdatedAtDesc();
}