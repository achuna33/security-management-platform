package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.PatternCandidateDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PatternGenerationServiceImplTest {

    private final PatternGenerationServiceImpl service = new PatternGenerationServiceImpl();

    @Test
    void runtimeCallProducesExecutableLogicalIdPatternFirst() {
        List<PatternCandidateDTO> candidates = service.generate(
                "code", "Runtime.getRuntime().exec(command)");

        assertEquals("java\\.lang\\.Runtime\\.exec.*", candidates.get(0).getPattern());
    }

    @Test
    void fullyQualifiedMethodProducesEscapedLogicalIdPattern() {
        List<PatternCandidateDTO> candidates = service.generate(
                "code", "org.springframework.web.multipart.MultipartFile.transferTo(file)");

        assertTrue(candidates.stream().anyMatch(candidate ->
                "org\\.springframework\\.web\\.multipart\\.MultipartFile\\.transferTo.*"
                        .equals(candidate.getPattern())));
    }
}
