package com.audit.util;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.SignatureException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

@Component
public class JwtUtil {
    private static final Logger logger = LoggerFactory.getLogger(JwtUtil.class);

    @Value("${jwt.secret}")
    private String secret;

    @Value("${jwt.expiration}")
    private Long expiration;

    @Value("${jwt.refresh-expiration:2592000000}")
    private Long refreshExpiration;

    private static final String TOKEN_TYPE_CLAIM = "typ";
    private static final String REFRESH_TOKEN_TYPE = "refresh";

    /**
     * Parse and validate token structure/expiry without hitting the database.
     */
    public Optional<String> parseUsernameIfValid(String token) {
        try {
            Claims claims = extractAllClaims(token);
            if (claims.getExpiration().before(new Date())) {
                logger.debug("JWT expired for subject {}", claims.getSubject());
                return Optional.empty();
            }
            return Optional.ofNullable(claims.getSubject());
        } catch (ExpiredJwtException e) {
            logger.debug("JWT expired: {}", e.getMessage());
            return Optional.empty();
        } catch (SignatureException e) {
            logger.warn("JWT signature invalid: {}", e.getMessage());
            return Optional.empty();
        } catch (Exception e) {
            logger.debug("JWT parse failed: {}", e.getMessage());
            return Optional.empty();
        }
    }

    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    public Long extractUserId(String token) {
        return Long.parseLong(extractClaim(token, Claims::getId));
    }

    public Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    private Claims extractAllClaims(String token) {
        return Jwts.parser()
                .setSigningKey(secret)
                .parseClaimsJws(token)
                .getBody();
    }

    public Boolean validateToken(String token, UserDetails userDetails) {
        try {
            Claims claims = extractAllClaims(token);
            String username = claims.getSubject();
            Date expiration = claims.getExpiration();
            return username.equals(userDetails.getUsername()) && !expiration.before(new Date());
        } catch (ExpiredJwtException e) {
            logger.debug("Token expired during validation: {}", e.getMessage());
            return false;
        } catch (SignatureException e) {
            logger.warn("Token signature invalid during validation: {}", e.getMessage());
            return false;
        } catch (Exception e) {
            logger.debug("Token validation failed: {}", e.getMessage());
            return false;
        }
    }

    public String generateToken(UserDetails userDetails, Long userId) {
        return generateAccessToken(userDetails, userId);
    }

    public String generateAccessToken(UserDetails userDetails, Long userId) {
        return createToken(new HashMap<>(), userDetails.getUsername(), userId.toString(), expiration);
    }

    public String generateRefreshToken(UserDetails userDetails, Long userId) {
        Map<String, Object> claims = new HashMap<>();
        claims.put(TOKEN_TYPE_CLAIM, REFRESH_TOKEN_TYPE);
        return createToken(claims, userDetails.getUsername(), userId.toString(), refreshExpiration);
    }

    public long getAccessTokenExpirationSeconds() {
        return expiration / 1000;
    }

    public Optional<String> parseRefreshUsernameIfValid(String token) {
        try {
            Claims claims = extractAllClaims(token);
            if (!REFRESH_TOKEN_TYPE.equals(claims.get(TOKEN_TYPE_CLAIM))) {
                return Optional.empty();
            }
            if (claims.getExpiration().before(new Date())) {
                return Optional.empty();
            }
            return Optional.ofNullable(claims.getSubject());
        } catch (ExpiredJwtException e) {
            logger.debug("Refresh token expired: {}", e.getMessage());
            return Optional.empty();
        } catch (Exception e) {
            logger.debug("Refresh token invalid: {}", e.getMessage());
            return Optional.empty();
        }
    }

    private String createToken(Map<String, Object> claims, String subject, String userId, long ttlMs) {
        return Jwts.builder()
                .setClaims(claims)
                .setId(userId)
                .setSubject(subject)
                .setIssuedAt(new Date(System.currentTimeMillis()))
                .setExpiration(new Date(System.currentTimeMillis() + ttlMs))
                .signWith(SignatureAlgorithm.HS256, secret)
                .compact();
    }
}
