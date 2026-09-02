package com.audit.repository;

import com.audit.model.File;
import com.audit.model.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import java.util.List;

@Repository
public interface FileRepository extends JpaRepository<File, Long> {
    List<File> findByUser(User user);
    List<File> findByUserId(Long userId);
    List<File> findByVulnerabilityIdOrderByCreatedAtDesc(Long vulnerabilityId);
    List<File> findByVulnerabilityIdAndCommentIdIsNullOrderByCreatedAtDesc(Long vulnerabilityId);
    List<File> findByCommentIdInOrderByCommentIdAscCreatedAtAsc(List<Long> commentIds);

    List<File> findBySystemName(String systemName);
}
