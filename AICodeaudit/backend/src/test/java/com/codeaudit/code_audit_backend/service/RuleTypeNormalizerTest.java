package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.repository.VulnerabilityTypeRepository;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class RuleTypeNormalizerTest {

    @Test
    void knownAliasBecomesCanonicalCode() {
        assertEquals("COMMAND_INJECTION",
                RuleTypeNormalizer.normalizeAndValidate("command_injection", null, null));
        assertEquals("ARBITRARY_FILE_UPLOAD",
                RuleTypeNormalizer.normalizeAndValidate("FILE_UPLOAD", null, null));
    }

    @Test
    void unknownTypeRejectedWhenDictionaryNotEmpty() {
        VulnerabilityTypeRepository repo = mock(VulnerabilityTypeRepository.class);
        when(repo.count()).thenReturn(8L);
        when(repo.findByTypeNameIgnoreCase("nope")).thenReturn(null);
        assertThrows(IllegalArgumentException.class,
                () -> RuleTypeNormalizer.normalizeAndValidate("nope", null, repo));
    }
}
