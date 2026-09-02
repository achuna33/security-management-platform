package com.codeaudit.code_audit_backend.citoken;

import com.codeaudit.code_audit_backend.utils.FileContentHashUtil;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class CiTokenService {

    public static final String TOKEN_PREFIX = "aica_sk_";

    private static final List<String> DEFAULT_SCOPES = Arrays.asList(
            "scan:trigger", "scan:read", "gate:evaluate");

    private final CiTokenRepository ciTokenRepository;
    private final ObjectMapper objectMapper;

    @Transactional
    public CiTokenCreateResponse createToken(CiTokenCreateRequest request, Long createdBy) {
        if (request == null || !StringUtils.hasText(request.getName())) {
            throw new IllegalArgumentException("name 不能为空");
        }
        List<String> scopes = normalizeScopes(request.getScopes());
        String rawToken = TOKEN_PREFIX + UUID.randomUUID().toString().replace("-", "")
                + UUID.randomUUID().toString().replace("-", "").substring(0, 8);

        CiToken entity = new CiToken();
        entity.setName(request.getName().trim());
        entity.setTokenHash(hashToken(rawToken));
        entity.setTokenPrefix(rawToken.substring(0, Math.min(16, rawToken.length())));
        entity.setProjectId(request.getProjectId());
        entity.setScopesJson(writeScopes(scopes));
        entity.setCreatedBy(createdBy);
        entity.setExpiresAt(request.getExpiresAt());
        CiToken saved = ciTokenRepository.save(entity);

        return CiTokenCreateResponse.builder()
                .id(saved.getId())
                .name(saved.getName())
                .token(rawToken)
                .tokenPrefix(saved.getTokenPrefix())
                .projectId(saved.getProjectId())
                .scopes(scopes)
                .expiresAt(saved.getExpiresAt())
                .createdAt(saved.getCreatedAt())
                .build();
    }

    public List<CiTokenSummaryDTO> listTokens() {
        return ciTokenRepository.findByRevokedAtIsNullOrderByCreatedAtDesc().stream()
                .map(this::toSummary)
                .collect(Collectors.toList());
    }

    @Transactional
    public void revokeToken(Long id) {
        CiToken token = ciTokenRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("CI Token 不存在: " + id));
        if (token.getRevokedAt() == null) {
            token.setRevokedAt(LocalDateTime.now());
            ciTokenRepository.save(token);
        }
    }

    public Optional<CiToken> validateRawToken(String rawToken) {
        if (!StringUtils.hasText(rawToken) || !rawToken.startsWith(TOKEN_PREFIX)) {
            return Optional.empty();
        }
        Optional<CiToken> token = ciTokenRepository.findByTokenHash(hashToken(rawToken));
        if (!token.isPresent()) {
            return Optional.empty();
        }
        CiToken entity = token.get();
        if (entity.getRevokedAt() != null) {
            return Optional.empty();
        }
        if (entity.getExpiresAt() != null && entity.getExpiresAt().isBefore(LocalDateTime.now())) {
            return Optional.empty();
        }
        return Optional.of(entity);
    }

    @Transactional
    public void touchLastUsed(Long tokenId) {
        ciTokenRepository.findById(tokenId).ifPresent(token -> {
            token.setLastUsedAt(LocalDateTime.now());
            ciTokenRepository.save(token);
        });
    }

    public List<String> readScopes(CiToken token) {
        return readScopesJson(token.getScopesJson());
    }

    private CiTokenSummaryDTO toSummary(CiToken token) {
        return CiTokenSummaryDTO.builder()
                .id(token.getId())
                .name(token.getName())
                .tokenPrefix(token.getTokenPrefix())
                .projectId(token.getProjectId())
                .scopes(readScopes(token))
                .expiresAt(token.getExpiresAt())
                .lastUsedAt(token.getLastUsedAt())
                .revokedAt(token.getRevokedAt())
                .createdAt(token.getCreatedAt())
                .build();
    }

    private List<String> normalizeScopes(List<String> scopes) {
        if (scopes == null || scopes.isEmpty()) {
            return new ArrayList<String>(DEFAULT_SCOPES);
        }
        List<String> normalized = new ArrayList<String>();
        for (String scope : scopes) {
            if (StringUtils.hasText(scope)) {
                normalized.add(scope.trim());
            }
        }
        return normalized.isEmpty() ? new ArrayList<String>(DEFAULT_SCOPES) : normalized;
    }

    private String writeScopes(List<String> scopes) {
        try {
            return objectMapper.writeValueAsString(scopes);
        } catch (Exception e) {
            throw new IllegalStateException("scopes 序列化失败", e);
        }
    }

    private List<String> readScopesJson(String json) {
        try {
            return objectMapper.readValue(json, new TypeReference<List<String>>() {
            });
        } catch (Exception e) {
            return new ArrayList<String>(DEFAULT_SCOPES);
        }
    }

    private String hashToken(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return FileContentHashUtil.toHex(hashed);
        } catch (Exception e) {
            throw new IllegalStateException("Token hash 失败", e);
        }
    }
}
