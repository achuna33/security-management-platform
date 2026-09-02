package com.audit.repository;

import com.audit.model.UserBusinessLineOverride;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface UserBusinessLineOverrideRepository extends JpaRepository<UserBusinessLineOverride, Long> {
    List<UserBusinessLineOverride> findByUserId(Long userId);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("DELETE FROM UserBusinessLineOverride u WHERE u.user.id = :userId")
    void deleteByUserId(@Param("userId") Long userId);
}
