package com.audit.controller;

import com.audit.dto.UserDto;
import com.audit.dto.UserImportResultDto;
import com.audit.model.User;
import com.audit.service.UserImportService;
import com.audit.service.UserService;
import com.audit.service.RoleService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

@RestController
@RequestMapping("/api/users")
public class UserController {
    private static final Logger logger = LoggerFactory.getLogger(UserController.class);
    
    @Autowired
    private UserService userService;

    @Autowired
    private UserImportService userImportService;

    @Autowired
    private RoleService roleService;

    @GetMapping("/import/template")
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<byte[]> downloadImportTemplate() {
        try {
            byte[] xlsx = userImportService.buildXlsxTemplate();
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.parseMediaType(
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"));
            headers.setContentDisposition(ContentDisposition.builder("attachment")
                    .filename("user_import_template.xlsx", StandardCharsets.UTF_8)
                    .build());
            return new ResponseEntity<>(xlsx, headers, HttpStatus.OK);
        } catch (IOException e) {
            logger.error("Failed to build user import template: {}", e.getMessage());
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

    @PostMapping("/import/xlsx")
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<?> importUsers(@RequestParam("file") MultipartFile file) {
        try {
            UserImportResultDto result = userImportService.importXlsx(file);
            return ResponseEntity.ok(result);
        } catch (IllegalArgumentException e) {
            return new ResponseEntity<>(e.getMessage(), HttpStatus.BAD_REQUEST);
        } catch (IOException e) {
            logger.error("User XLSX import failed: {}", e.getMessage());
            return new ResponseEntity<>("文件解析失败", HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }
    
    // 获取所有用户
    @GetMapping
    public ResponseEntity<List<UserDto>> getAllUsers() {
        logger.info("Fetching all users");
        List<User> users = userService.getAllUsers();
        List<UserDto> userDtos = new ArrayList<>();
        
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
        
        for (User user : users) {
            UserDto userDto = new UserDto();
            userDto.setId(user.getId());
            userDto.setUsername(user.getUsername());
            userDto.setEmail(user.getEmail());
            userDto.setRole(user.getRole());
            userDto.setStatus(user.getStatus() != null ? user.getStatus().name() : User.UserStatus.active.name());
            
            if (user.getCreatedAt() != null) {
                userDto.setCreatedAt(sdf.format(user.getCreatedAt()));
            }
            if (user.getUpdatedAt() != null) {
                userDto.setUpdatedAt(sdf.format(user.getUpdatedAt()));
            }
            
            userDtos.add(userDto);
        }
        
        logger.info("Fetched {} users", users.size());
        return new ResponseEntity<>(userDtos, HttpStatus.OK);
    }

    // 根据ID获取用户
    @GetMapping("/{id}")
    public ResponseEntity<UserDto> getUserById(@PathVariable Long id) {
        logger.info("Fetching user by ID: {}", id);
        Optional<User> userOptional = userService.getUserById(id);
        
        if (userOptional.isPresent()) {
            User user = userOptional.get();
            UserDto userDto = new UserDto();
            userDto.setId(user.getId());
            userDto.setUsername(user.getUsername());
            userDto.setEmail(user.getEmail());
            userDto.setRole(user.getRole());
            userDto.setStatus(user.getStatus() != null ? user.getStatus().name() : User.UserStatus.active.name());
            
            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
            if (user.getCreatedAt() != null) {
                userDto.setCreatedAt(sdf.format(user.getCreatedAt()));
            }
            if (user.getUpdatedAt() != null) {
                userDto.setUpdatedAt(sdf.format(user.getUpdatedAt()));
            }
            
            logger.info("User found: {} (ID: {})", user.getUsername(), user.getId());
            return new ResponseEntity<>(userDto, HttpStatus.OK);
        } else {
            logger.error("User not found with ID: {}", id);
            return new ResponseEntity<>(HttpStatus.NOT_FOUND);
        }
    }

    // 创建新用户
    @PostMapping
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<?> createUser(@RequestBody User user) {
        logger.info("Creating user: {}", user.getUsername());
        try {
            User savedUser = userService.save(user);
            roleService.applyRoleDefaultsToUser(savedUser);
            UserDto userDto = new UserDto();
            userDto.setId(savedUser.getId());
            userDto.setUsername(savedUser.getUsername());
            userDto.setEmail(savedUser.getEmail());
            userDto.setRole(savedUser.getRole());
            userDto.setStatus(savedUser.getStatus() != null ? savedUser.getStatus().name() : User.UserStatus.active.name());
            
            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
            if (savedUser.getCreatedAt() != null) {
                userDto.setCreatedAt(sdf.format(savedUser.getCreatedAt()));
            }
            if (savedUser.getUpdatedAt() != null) {
                userDto.setUpdatedAt(sdf.format(savedUser.getUpdatedAt()));
            }
            
            logger.info("User created successfully: {} (ID: {})", savedUser.getUsername(), savedUser.getId());
            return new ResponseEntity<>(userDto, HttpStatus.CREATED);
        } catch (RuntimeException e) {
            logger.error("Failed to create user: {}", e.getMessage());
            return new ResponseEntity<>(e.getMessage(), HttpStatus.BAD_REQUEST);
        }
    }

    // 更新用户
    @PutMapping("/{id}")
    public ResponseEntity<?> updateUser(@PathVariable Long id, @RequestBody User user) {
        logger.info("Updating user with ID: {}", id);
        try {
            User updatedUser = userService.update(id, user);
            UserDto userDto = new UserDto();
            userDto.setId(updatedUser.getId());
            userDto.setUsername(updatedUser.getUsername());
            userDto.setEmail(updatedUser.getEmail());
            userDto.setRole(updatedUser.getRole());
            userDto.setStatus(updatedUser.getStatus() != null ? updatedUser.getStatus().name() : User.UserStatus.active.name());
            
            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
            if (updatedUser.getCreatedAt() != null) {
                userDto.setCreatedAt(sdf.format(updatedUser.getCreatedAt()));
            }
            if (updatedUser.getUpdatedAt() != null) {
                userDto.setUpdatedAt(sdf.format(updatedUser.getUpdatedAt()));
            }
            
            logger.info("User updated successfully: {} (ID: {})", updatedUser.getUsername(), updatedUser.getId());
            return new ResponseEntity<>(userDto, HttpStatus.OK);
        } catch (RuntimeException e) {
            logger.error("Failed to update user: {}", e.getMessage());
            return new ResponseEntity<>(e.getMessage(), HttpStatus.BAD_REQUEST);
        }
    }

    // 删除用户
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteUser(@PathVariable Long id) {
        logger.info("Deleting user with ID: {}", id);
        try {
            userService.delete(id);
            logger.info("User deleted successfully with ID: {}", id);
            return new ResponseEntity<>(HttpStatus.NO_CONTENT);
        } catch (RuntimeException e) {
            logger.error("Failed to delete user: {}", e.getMessage());
            return new ResponseEntity<>(HttpStatus.NOT_FOUND);
        }
    }

    // 启用用户
    @PutMapping("/{id}/activate")
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<?> activateUser(@PathVariable Long id) {
        logger.info("Activating user with ID: {}", id);
        try {
            userService.activateUser(id);
            return new ResponseEntity<>(HttpStatus.NO_CONTENT);
        } catch (RuntimeException e) {
            logger.error("Failed to activate user: {}", e.getMessage());
            return new ResponseEntity<>(e.getMessage(), HttpStatus.BAD_REQUEST);
        }
    }

    // 禁用用户
    @PutMapping("/{id}/deactivate")
    @PreAuthorize("hasRole('SUPER_ADMIN')")
    public ResponseEntity<?> deactivateUser(@PathVariable Long id) {
        logger.info("Deactivating user with ID: {}", id);
        try {
            userService.deactivateUser(id);
            return new ResponseEntity<>(HttpStatus.NO_CONTENT);
        } catch (RuntimeException e) {
            logger.error("Failed to deactivate user: {}", e.getMessage());
            return new ResponseEntity<>(e.getMessage(), HttpStatus.BAD_REQUEST);
        }
    }
}