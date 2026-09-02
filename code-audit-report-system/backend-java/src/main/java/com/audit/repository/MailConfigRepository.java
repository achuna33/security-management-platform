package com.audit.repository;

import com.audit.model.MailConfig;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface MailConfigRepository extends JpaRepository<MailConfig, Long> {
    Optional<MailConfig> findTopByOrderByUpdatedAtDesc();
}
