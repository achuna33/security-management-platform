package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface UserRepository extends JpaRepository<User, Long> {
    User findByUsername(String username);
    User findByEmail(String email);
    boolean existsByUsername(String username);
    boolean existsByEmail(String email);
    long countByRoleCodeIgnoreCase(String roleCode);

    /** 指定状态的用户，按用户名排序（台账「可指派用户」端点取启用状态的用户）。 */
    java.util.List<User> findByStatusOrderByUsernameAsc(User.UserStatus status);
}
