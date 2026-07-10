package com.codeaudit.code_audit_backend.citoken;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface CiTokenRepository extends JpaRepository<CiToken, Long> {

    Optional<CiToken> findByTokenHash(String tokenHash);

    List<CiToken> findByRevokedAtIsNullOrderByCreatedAtDesc();
}
