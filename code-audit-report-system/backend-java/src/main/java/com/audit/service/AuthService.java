package com.audit.service;

import com.audit.dto.AuthDto;
import com.audit.dto.LoginRequestDto;
import com.audit.dto.RegisterRequestDto;
import com.audit.exception.RegistrationDisabledException;
import com.audit.model.User;
import com.audit.util.HostJwtValidator;
import com.audit.util.JwtUtil;
import com.audit.util.RoleConstants;
import com.audit.util.SsoRoleMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;

import java.util.UUID;

@Service
public class AuthService {
    private static final Logger logger = LoggerFactory.getLogger(AuthService.class);
    
    @Autowired
    private AuthenticationManager authenticationManager;
    
    @Autowired
    private UserService userService;
    
    @Autowired
    private JwtUtil jwtUtil;

    @Autowired
    private HostJwtValidator hostJwtValidator;

    @Value("${sso.auto-provision:true}")
    private boolean ssoAutoProvision;

    @Value("${auth.registration-enabled:false}")
    private boolean registrationEnabled;
    
    // Login user
    public AuthDto login(LoginRequestDto loginRequest) {
        logger.info("Login attempt for user: {}", loginRequest.getUsername());
        try {
            // Authenticate user
            Authentication authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            loginRequest.getUsername(),
                            loginRequest.getPassword()
                    )
            );
            
            SecurityContextHolder.getContext().setAuthentication(authentication);
            
            // Find user by username
            User user = userService.findByUsername(loginRequest.getUsername())
                    .orElseThrow(() -> new RuntimeException("User not found"));
            
            AuthDto authDto = buildAuthResponse(user);
            logger.info("Login successful for user: {} (ID: {})", loginRequest.getUsername(), user.getId());
            return authDto;
        } catch (Exception e) {
            logger.error("Login failed for user: {}. Error: {}", loginRequest.getUsername(), e.getMessage());
            throw e;
        }
    }
    
    // Register user
    public AuthDto register(RegisterRequestDto registerRequest) {
        if (!registrationEnabled) {
            throw new RegistrationDisabledException();
        }
        logger.info("Registration attempt for user: {} ({})", registerRequest.getUsername(), registerRequest.getEmail());
        try {
            // Check if username exists
            if (userService.existsByUsername(registerRequest.getUsername())) {
                logger.error("Registration failed: Username already taken - {}", registerRequest.getUsername());
                throw new RuntimeException("Username already taken");
            }
            
            // Check if email exists
            if (userService.existsByEmail(registerRequest.getEmail())) {
                logger.error("Registration failed: Email already exists - {}", registerRequest.getEmail());
                throw new RuntimeException("User already exists");
            }
            
            // Create new user
            User user = new User();
            user.setUsername(registerRequest.getUsername());
            user.setEmail(registerRequest.getEmail());
            user.setPassword(registerRequest.getPassword());
            user.setRole(RoleConstants.USER);
            user.setForcePasswordChange(false);
            
            // Save user
            User savedUser = userService.createManagedUser(user);
            
            AuthDto authDto = buildAuthResponse(savedUser);
            logger.info("Registration successful for user: {} (ID: {})", savedUser.getUsername(), savedUser.getId());
            return authDto;
        } catch (Exception e) {
            logger.error("Registration failed for user: {}. Error: {}", registerRequest.getUsername(), e.getMessage());
            throw e;
        }
    }
    
    public AuthDto refreshAccessToken(String refreshToken) {
        String username = jwtUtil.parseRefreshUsernameIfValid(refreshToken)
                .orElseThrow(() -> new RuntimeException("Invalid or expired refresh token"));
        User user = userService.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found"));
        userService.ensureActive(user);
        return buildAuthResponse(user);
    }

    /**
     * Exchange a valid AICodeaudit host JWT for vuln-ops access/refresh tokens.
     */
    public AuthDto exchangeHostToken(String hostToken) {
        if (!hostJwtValidator.isEnabled()) {
            throw new RuntimeException("SSO is not configured");
        }

        HostJwtValidator.HostTokenClaims claims = hostJwtValidator.parseIfValid(hostToken)
                .orElseThrow(() -> new RuntimeException("Invalid or expired host token"));

        User user = userService.findByUsername(claims.getUsername()).orElse(null);
        if (user == null) {
            if (!ssoAutoProvision) {
                throw new RuntimeException("User not found in vuln-ops system");
            }
            user = provisionUserFromHost(claims);
            logger.info("SSO auto-provisioned user: {} (role: {})", user.getUsername(), user.getRole());
        } else {
            userService.ensureActive(user);
            logger.info("SSO login for existing user: {} (ID: {})", user.getUsername(), user.getId());
        }

        return buildAuthResponse(user);
    }

    private User provisionUserFromHost(HostJwtValidator.HostTokenClaims claims) {
        User user = new User();
        user.setUsername(claims.getUsername());
        user.setEmail(claims.getUsername() + "@sso.local");
        user.setPassword(UUID.randomUUID().toString());
        user.setRole(SsoRoleMapper.mapHostRole(claims.getRole()));
        user.setForcePasswordChange(false);
        return userService.createManagedUser(user);
    }

    private AuthDto buildAuthResponse(User user) {
        String accessToken = jwtUtil.generateAccessToken(user, user.getId());
        String refreshToken = jwtUtil.generateRefreshToken(user, user.getId());
        return new AuthDto(
                accessToken,
                refreshToken,
                jwtUtil.getAccessTokenExpirationSeconds(),
                Boolean.TRUE.equals(user.getForcePasswordChange()));
    }

    // Get current user
    public User getCurrentUser() {
        logger.debug("Getting current user");
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()) {
            logger.debug("No authenticated user found");
            return null;
        }
        
        String usernameOrEmail = authentication.getName();
        return userService.findByUsernameOrEmail(usernameOrEmail)
                .orElseThrow(() -> {
                    logger.error("Current user not found: {}", usernameOrEmail);
                    return new RuntimeException("User not found");
                });
    }
}
