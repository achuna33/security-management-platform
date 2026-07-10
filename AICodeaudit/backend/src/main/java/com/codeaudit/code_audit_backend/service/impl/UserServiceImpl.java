package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.AuthenticationResult;
import com.codeaudit.code_audit_backend.dto.UpdateProfileRequestDTO;
import com.codeaudit.code_audit_backend.dto.UpdateUiSkinRequestDTO;
import com.codeaudit.code_audit_backend.dto.UserProfileDTO;
import com.codeaudit.code_audit_backend.model.LoginFailureReason;
import com.codeaudit.code_audit_backend.model.User;
import com.codeaudit.code_audit_backend.repository.UserRepository;
import com.codeaudit.code_audit_backend.security.AuthCacheInvalidator;
import com.codeaudit.code_audit_backend.service.UserService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
@RequiredArgsConstructor
public class UserServiceImpl implements UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthCacheInvalidator authCacheInvalidator;

    @Override
    public User registerUser(User user) {
        // Check if username or email already exists
        if (userRepository.findByUsername(user.getUsername()) != null) {
            throw new RuntimeException("Username already exists");
        }
        if (userRepository.findByEmail(user.getEmail()) != null) {
            throw new RuntimeException("Email already exists");
        }
        
        // Hash the password
        user.setPassword(passwordEncoder.encode(user.getPassword()));
        
        // Save the user
        User saved = userRepository.save(user);
        authCacheInvalidator.invalidateUser(saved.getUsername(), saved.getId());
        return saved;
    }

    @Override
    public AuthenticationResult authenticateUser(String username, String password) {
        User user = userRepository.findByUsername(username);
        if (user == null) {
            return AuthenticationResult.failure(LoginFailureReason.USER_NOT_FOUND);
        }
        if (!passwordEncoder.matches(password, user.getPassword())) {
            return AuthenticationResult.failure(LoginFailureReason.INVALID_PASSWORD);
        }
        if (user.getStatus() != User.UserStatus.active) {
            return AuthenticationResult.failure(LoginFailureReason.ACCOUNT_INACTIVE);
        }
        return AuthenticationResult.success(user);
    }

    @Override
    public User getUserByUsername(String username) {
        return userRepository.findByUsername(username);
    }

    @Override
    public User getUserByEmail(String email) {
        return userRepository.findByEmail(email);
    }

    @Override
    public User getUserById(Long id) {
        return userRepository.findById(id).orElse(null);
    }

    @Override
    public List<User> getAllUsers() {
        return userRepository.findAll();
    }

    @Override
    public User updateUser(Long id, User user) {
        User existingUser = userRepository.findById(id).orElse(null);
        if (existingUser == null) {
            throw new RuntimeException("User not found");
        }
        String previousUsername = existingUser.getUsername();
        
        // Check if username is taken by another user
        User userWithSameUsername = userRepository.findByUsername(user.getUsername());
        if (userWithSameUsername != null && !userWithSameUsername.getId().equals(id)) {
            throw new RuntimeException("Username already exists");
        }
        
        // Check if email is taken by another user
        User userWithSameEmail = userRepository.findByEmail(user.getEmail());
        if (userWithSameEmail != null && !userWithSameEmail.getId().equals(id)) {
            throw new RuntimeException("Email already exists");
        }
        
        // Update user fields
        existingUser.setUsername(user.getUsername());
        existingUser.setEmail(user.getEmail());
        existingUser.setRole(user.getRole());
        existingUser.setStatus(user.getStatus());
        
        // Update password if provided
        if (user.getPassword() != null && !user.getPassword().isEmpty()) {
            existingUser.setPassword(passwordEncoder.encode(user.getPassword()));
        }
        
        User saved = userRepository.save(existingUser);
        authCacheInvalidator.invalidateUser(previousUsername);
        authCacheInvalidator.invalidateUser(saved.getUsername(), saved.getId());
        return saved;
    }

    @Override
    public void deleteUser(Long id) {
        User existingUser = userRepository.findById(id).orElse(null);
        if (existingUser == null) {
            throw new RuntimeException("User not found");
        }
        userRepository.deleteById(id);
        authCacheInvalidator.invalidateUser(existingUser.getUsername(), existingUser.getId());
    }

    @Override
    public void activateUser(Long id) {
        User user = userRepository.findById(id).orElse(null);
        if (user == null) {
            throw new RuntimeException("User not found");
        }
        user.setStatus(User.UserStatus.active);
        User saved = userRepository.save(user);
        authCacheInvalidator.invalidateUser(saved.getUsername(), saved.getId());
    }

    @Override
    public void deactivateUser(Long id) {
        User user = userRepository.findById(id).orElse(null);
        if (user == null) {
            throw new RuntimeException("User not found");
        }
        user.setStatus(User.UserStatus.inactive);
        User saved = userRepository.save(user);
        authCacheInvalidator.invalidateUser(saved.getUsername(), saved.getId());
    }

    @Override
    public UserProfileDTO getMyProfile(String username) {
        User user = userRepository.findByUsername(username);
        if (user == null) {
            throw new RuntimeException("User not found");
        }
        return toUserProfileDTO(user);
    }

    @Override
    public UserProfileDTO updateMyProfile(String username, UpdateProfileRequestDTO request) {
        User user = userRepository.findByUsername(username);
        if (user == null) {
            throw new RuntimeException("User not found");
        }
        if (request == null) {
            throw new RuntimeException("Invalid request");
        }
        String newUsername = request.getUsername() != null ? request.getUsername().trim() : "";
        String newEmail = request.getEmail() != null ? request.getEmail().trim() : "";
        if (newUsername.isEmpty() || newEmail.isEmpty()) {
            throw new RuntimeException("Username and email are required");
        }

        String previousUsername = user.getUsername();
        User existingByUsername = userRepository.findByUsername(newUsername);
        if (existingByUsername != null && !existingByUsername.getId().equals(user.getId())) {
            throw new RuntimeException("Username already exists");
        }
        User existingByEmail = userRepository.findByEmail(newEmail);
        if (existingByEmail != null && !existingByEmail.getId().equals(user.getId())) {
            throw new RuntimeException("Email already exists");
        }

        user.setUsername(newUsername);
        user.setEmail(newEmail);
        User saved = userRepository.save(user);
        authCacheInvalidator.invalidateUser(previousUsername);
        authCacheInvalidator.invalidateUser(saved.getUsername(), saved.getId());
        return toUserProfileDTO(saved);
    }

    @Override
    public UserProfileDTO updateMyUiSkin(String username, UpdateUiSkinRequestDTO request) {
        User user = userRepository.findByUsername(username);
        if (user == null) {
            throw new RuntimeException("User not found");
        }
        if (request == null || request.getUiSkin() == null) {
            throw new RuntimeException("Invalid uiSkin request");
        }
        String uiSkin = request.getUiSkin().trim();
        if (!isValidUiSkin(uiSkin)) {
            throw new RuntimeException("Invalid uiSkin value");
        }
        user.setUiSkin(uiSkin);
        User saved = userRepository.save(user);
        authCacheInvalidator.invalidateUser(saved.getUsername(), saved.getId());
        return toUserProfileDTO(saved);
    }

    private boolean isValidUiSkin(String uiSkin) {
        return "default-light".equals(uiSkin)
                || "default-dark".equals(uiSkin)
                || "soft-light".equals(uiSkin);
    }

    @Override
    public void changeMyPassword(String username, String currentPassword, String newPassword) {
        User user = userRepository.findByUsername(username);
        if (user == null) {
            throw new RuntimeException("User not found");
        }
        if (currentPassword == null || currentPassword.isEmpty() || newPassword == null || newPassword.isEmpty()) {
            throw new RuntimeException("Invalid password request");
        }
        if (!passwordEncoder.matches(currentPassword, user.getPassword())) {
            throw new RuntimeException("Current password is incorrect");
        }
        if (newPassword.length() < 6) {
            throw new RuntimeException("New password must be at least 6 characters");
        }
        user.setPassword(passwordEncoder.encode(newPassword));
        User saved = userRepository.save(user);
        authCacheInvalidator.invalidateUser(saved.getUsername(), saved.getId());
    }

    @Override
    public boolean isUsernameUnique(String username) {
        return userRepository.findByUsername(username) == null;
    }

    @Override
    public boolean isEmailUnique(String email) {
        return userRepository.findByEmail(email) == null;
    }

    private UserProfileDTO toUserProfileDTO(User user) {
        UserProfileDTO dto = new UserProfileDTO();
        dto.setId(user.getId());
        dto.setUsername(user.getUsername());
        dto.setEmail(user.getEmail());
        dto.setRole(user.getRole() != null ? user.getRole().name() : null);
        dto.setStatus(user.getStatus() != null ? user.getStatus().name() : null);
        dto.setUiSkin(user.getUiSkin());
        dto.setCreateTime(user.getCreateTime());
        dto.setUpdateTime(user.getUpdateTime());
        return dto;
    }
}