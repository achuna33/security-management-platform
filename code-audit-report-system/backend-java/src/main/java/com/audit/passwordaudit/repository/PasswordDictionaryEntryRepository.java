package com.audit.passwordaudit.repository;

import com.audit.passwordaudit.model.PasswordDictionaryEntry;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface PasswordDictionaryEntryRepository extends JpaRepository<PasswordDictionaryEntry, Long> {
    boolean existsByPasswordValue(String passwordValue);

    List<PasswordDictionaryEntry> findAllByOrderByPasswordValueAsc();

    List<PasswordDictionaryEntry> findByPasswordValueContainingIgnoreCaseOrderByPasswordValueAsc(String keyword);
}
