package com.audit.util;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.Date;
import java.util.Optional;

/**
 * Validates JWT tokens issued by the AICodeaudit host system for SSO exchange.
 */
@Component
public class HostJwtValidator {
    private static final Logger logger = LoggerFactory.getLogger(HostJwtValidator.class);

    private static final String ISSUER = "aicodeaudit";
    private static final String ROLE_CLAIM = "role";
    private static final String TOKEN_TYPE_CLAIM = "typ";

    @Value("${sso.host-jwt-secret:}")
    private String hostJwtSecret;

    public boolean isEnabled() {
        return StringUtils.hasText(hostJwtSecret);
    }

    public Optional<HostTokenClaims> parseIfValid(String token) {
        if (!isEnabled() || !StringUtils.hasText(token)) {
            return Optional.empty();
        }
        try {
            Claims claims = Jwts.parser()
                    .setSigningKey(hostJwtSecret.trim())
                    .parseClaimsJws(token.trim())
                    .getBody();

            if (claims.getExpiration() != null && claims.getExpiration().before(new Date())) {
                logger.debug("Host JWT expired for subject {}", claims.getSubject());
                return Optional.empty();
            }

            String tokenType = claims.get(TOKEN_TYPE_CLAIM, String.class);
            if (tokenType != null && !tokenType.isEmpty()) {
                logger.debug("Host JWT rejected: refresh/service token type {}", tokenType);
                return Optional.empty();
            }

            String issuer = claims.getIssuer();
            if (StringUtils.hasText(issuer) && !ISSUER.equals(issuer)) {
                logger.debug("Host JWT rejected: unexpected issuer {}", issuer);
                return Optional.empty();
            }

            String username = claims.getSubject();
            if (!StringUtils.hasText(username)) {
                return Optional.empty();
            }

            String role = claims.get(ROLE_CLAIM, String.class);
            return Optional.of(new HostTokenClaims(username.trim(), role));
        } catch (ExpiredJwtException e) {
            logger.debug("Host JWT expired: {}", e.getMessage());
            return Optional.empty();
        } catch (SignatureException e) {
            logger.warn("Host JWT signature invalid: {}", e.getMessage());
            return Optional.empty();
        } catch (Exception e) {
            logger.debug("Host JWT parse failed: {}", e.getMessage());
            return Optional.empty();
        }
    }

    public static final class HostTokenClaims {
        private final String username;
        private final String role;

        public HostTokenClaims(String username, String role) {
            this.username = username;
            this.role = role;
        }

        public String getUsername() {
            return username;
        }

        public String getRole() {
            return role;
        }
    }
}
