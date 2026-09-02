package com.audit.repository;

import com.audit.model.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

@Repository
public interface UserRepository extends JpaRepository<User, Long> {
    Optional<User> findByUsername(String username);
    Optional<User> findByEmail(String email);
    Optional<User> findByEmailIgnoreCase(String email);
    Optional<User> findByEmployeeNoIgnoreCase(String employeeNo);
    Boolean existsByUsername(String username);
    Boolean existsByEmail(String email);
    Boolean existsByEmailIgnoreCase(String email);
    Boolean existsByEmployeeNoIgnoreCase(String employeeNo);
    List<User> findByRoleIn(Collection<String> roles);
    List<User> findByRoleIgnoreCase(String role);
    List<User> findByStatusOrderByUsernameAsc(User.UserStatus status);
    long countByRoleIgnoreCase(String role);
}
