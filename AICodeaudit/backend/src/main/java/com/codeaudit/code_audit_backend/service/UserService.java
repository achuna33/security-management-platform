package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.AuthenticationResult;
import com.codeaudit.code_audit_backend.dto.UpdateProfileRequestDTO;
import com.codeaudit.code_audit_backend.dto.UpdateUiSkinRequestDTO;
import com.codeaudit.code_audit_backend.dto.UserProfileDTO;
import com.codeaudit.code_audit_backend.model.User;

import java.util.List;

public interface UserService {
    User registerUser(User user);
    AuthenticationResult authenticateUser(String username, String password);
    User getUserByUsername(String username);
    User getUserByEmail(String email);
    User getUserById(Long id);
    List<User> getAllUsers();
    User updateUser(Long id, User user);
    void deleteUser(Long id);
    void activateUser(Long id);
    void deactivateUser(Long id);
    UserProfileDTO getMyProfile(String username);
    UserProfileDTO updateMyProfile(String username, UpdateProfileRequestDTO request);
    UserProfileDTO updateMyUiSkin(String username, UpdateUiSkinRequestDTO request);
    void changeMyPassword(String username, String currentPassword, String newPassword);
    boolean isUsernameUnique(String username);
    boolean isEmailUnique(String email);
}