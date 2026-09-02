package com.audit.repository;

import com.audit.model.UserPermission;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface UserPermissionRepository extends JpaRepository<UserPermission, Long> {
    // 根据用户ID获取用户权限
    List<UserPermission> findByUserId(Long userId);
    
    // 根据用户ID删除用户权限
    @Modifying
    @Query("DELETE FROM UserPermission up WHERE up.user.id = :userId")
    void deleteByUserId(Long userId);
}
