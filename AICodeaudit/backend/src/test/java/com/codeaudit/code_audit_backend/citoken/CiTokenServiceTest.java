package com.codeaudit.code_audit_backend.citoken;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CiTokenServiceTest {

    @Mock
    private CiTokenRepository ciTokenRepository;

    private CiTokenService ciTokenService;

    @BeforeEach
    void setUp() {
        ciTokenService = new CiTokenService(ciTokenRepository, new ObjectMapper());
    }

    @Test
    void createToken_shouldReturnRawTokenOnce() {
        CiTokenCreateRequest request = new CiTokenCreateRequest();
        request.setName("github-actions");
        request.setProjectId(42L);
        request.setScopes(Arrays.asList("scan:trigger", "scan:read"));

        when(ciTokenRepository.save(any(CiToken.class))).thenAnswer(invocation -> {
            CiToken token = invocation.getArgument(0);
            token.setId(1L);
            return token;
        });

        CiTokenCreateResponse response = ciTokenService.createToken(request, 1L);
        assertNotNull(response.getToken());
        assertTrue(response.getToken().startsWith(CiTokenService.TOKEN_PREFIX));
        assertEquals(42L, response.getProjectId());
    }

    @Test
    void validateRawToken_shouldFindSavedHash() {
        ArgumentCaptor<CiToken> captor = ArgumentCaptor.forClass(CiToken.class);
        when(ciTokenRepository.save(captor.capture())).thenAnswer(invocation -> {
            CiToken token = invocation.getArgument(0);
            token.setId(2L);
            return token;
        });

        CiTokenCreateRequest request = new CiTokenCreateRequest();
        request.setName("ci");
        CiTokenCreateResponse created = ciTokenService.createToken(request, null);
        CiToken saved = captor.getValue();

        when(ciTokenRepository.findByTokenHash(saved.getTokenHash())).thenReturn(Optional.of(saved));

        Optional<CiToken> validated = ciTokenService.validateRawToken(created.getToken());
        assertTrue(validated.isPresent());
        assertEquals(2L, validated.get().getId().longValue());
    }
}
