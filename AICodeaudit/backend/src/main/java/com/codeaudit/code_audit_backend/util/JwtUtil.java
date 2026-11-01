package com.codeaudit.code_audit_backend.util;

import com.codeaudit.code_audit_backend.security.AuthPolicyRuntimeConfig;
import com.codeaudit.code_audit_backend.security.JwtProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import org.springframework.stereotype.Component;

import java.util.Date;
import java.util.HashMap;
import java.util.Map;

@Component
public class JwtUtil {

    private final JwtProperties jwtProperties;
    private final AuthPolicyRuntimeConfig authPolicyRuntimeConfig;

    public JwtUtil(JwtProperties jwtProperties, AuthPolicyRuntimeConfig authPolicyRuntimeConfig) {
        this.jwtProperties = jwtProperties;
        this.authPolicyRuntimeConfig = authPolicyRuntimeConfig;
    }

    private static final String ISSUER = "aicodeaudit";
    private static final String ROLE_CLAIM = "role";

    public String generateToken(String username) {
        return generateToken(username, null);
    }

    public String generateToken(String username, String role) {
        Map<String, Object> claims = new HashMap<String, Object>();
        if (role != null && !role.isEmpty()) {
            claims.put(ROLE_CLAIM, role);
        }
        long now = System.currentTimeMillis();
        return Jwts.builder()
                .setClaims(claims)
                .setSubject(username)
                .setIssuer(ISSUER)
                .setIssuedAt(new Date(now))
                .setExpiration(new Date(now + authPolicyRuntimeConfig.getTokenExpirationMs()))
                .signWith(SignatureAlgorithm.HS256, jwtProperties.getSecret())
                .compact();
    }

    public String extractUsername(String token) {
        return extractClaims(token).getSubject();
    }

    public boolean isTokenExpired(String token) {
        return extractClaims(token).getExpiration().before(new Date());
    }

    public boolean validateToken(String token, String username) {
        return username.equals(extractUsername(token)) && !isTokenExpired(token);
    }

    private Claims extractClaims(String token) {
        return Jwts.parser()
                .setSigningKey(jwtProperties.getSecret())
                .parseClaimsJws(token)
                .getBody();
    }
}
