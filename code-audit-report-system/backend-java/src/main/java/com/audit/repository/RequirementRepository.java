package com.audit.repository;

import com.audit.model.Requirement;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;


@Repository
public interface RequirementRepository extends JpaRepository<Requirement, Long>, JpaSpecificationExecutor<Requirement> {
    
    /**
     * 根据业务线和系统名称模糊搜索需求
     */
    @Query("SELECT r FROM Requirement r JOIN r.system s WHERE s.businessLine LIKE %:businessLine% AND s.systemName LIKE %:systemName%")
    List<Requirement> findByBusinessLineAndSystemName(@Param("businessLine") String businessLine, @Param("systemName") String systemName);
    
    /**
     * 根据业务线模糊搜索需求
     */
    @Query("SELECT r FROM Requirement r JOIN r.system s WHERE s.businessLine LIKE %:businessLine%")
    List<Requirement> findByBusinessLine(@Param("businessLine") String businessLine);
    
    /**
     * 根据系统名称模糊搜索需求
     */
    @Query("SELECT r FROM Requirement r JOIN r.system s WHERE s.systemName LIKE %:systemName%")
    List<Requirement> findBySystemName(@Param("systemName") String systemName);
    
    /**
     * 根据业务线、系统名称和状态模糊搜索需求
     */
    @Query("SELECT r FROM Requirement r JOIN r.system s WHERE s.businessLine LIKE %:businessLine% AND s.systemName LIKE %:systemName% AND r.status LIKE %:status%")
    List<Requirement> findByBusinessLineAndSystemNameAndStatus(@Param("businessLine") String businessLine, @Param("systemName") String systemName, @Param("status") String status);
    
    /**
     * 根据业务线和状态模糊搜索需求
     */
    @Query("SELECT r FROM Requirement r JOIN r.system s WHERE s.businessLine LIKE %:businessLine% AND r.status LIKE %:status%")
    List<Requirement> findByBusinessLineAndStatus(@Param("businessLine") String businessLine, @Param("status") String status);
    
    /**
     * 根据系统名称和状态模糊搜索需求
     */
    @Query("SELECT r FROM Requirement r JOIN r.system s WHERE s.systemName LIKE %:systemName% AND r.status LIKE %:status%")
    List<Requirement> findBySystemNameAndStatus(@Param("systemName") String systemName, @Param("status") String status);
    
    /**
     * 根据状态模糊搜索需求
     */
    @Query("SELECT r FROM Requirement r WHERE r.status LIKE %:status%")
    List<Requirement> findByStatus(@Param("status") String status);

    @Query("SELECT r FROM Requirement r WHERE r.system.id = :systemId ORDER BY r.updatedAt DESC")
    List<Requirement> findBySystemId(@Param("systemId") Long systemId);

    @Query("SELECT r FROM Requirement r WHERE r.project.id = :projectId ORDER BY r.updatedAt DESC")
    List<Requirement> findByProjectId(@Param("projectId") Long projectId);

    @Query("SELECT COUNT(r) FROM Requirement r WHERE r.system.id = :systemId AND r.status = 'pending'")
    long countPendingBySystemId(@Param("systemId") Long systemId);

    @Query("SELECT r.system.id, COUNT(r) FROM Requirement r WHERE r.status = 'pending' GROUP BY r.system.id")
    List<Object[]> countPendingGroupBySystemId();
}
