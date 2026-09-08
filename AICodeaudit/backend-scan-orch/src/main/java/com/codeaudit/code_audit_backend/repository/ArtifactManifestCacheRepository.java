package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.ArtifactManifestCache;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.Optional;

@Repository
public interface ArtifactManifestCacheRepository extends JpaRepository<ArtifactManifestCache, Long> {

    Optional<ArtifactManifestCache> findByArtifactSha256AndProfileKey(
            String artifactSha256,
            String profileKey);

    @Modifying
    @Query("delete from ArtifactManifestCache c where c.updatedAt < :cutoff")
    int deleteUpdatedBefore(@Param("cutoff") LocalDateTime cutoff);
}
