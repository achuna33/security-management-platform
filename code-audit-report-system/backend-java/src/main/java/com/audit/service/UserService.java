package com.audit.service;

import com.audit.model.User;
import com.audit.repository.UserRepository;
import com.audit.util.RoleConstants;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.List;
import java.util.Optional;

@Service
public class UserService implements UserDetailsService {
    private static final Logger logger = LoggerFactory.getLogger(UserService.class);
    
    @Autowired
    private UserRepository userRepository;
    
    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private RoleService roleService;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        logger.debug("Loading user by username: {}", username);
        return findByUsername(username)
                .orElseThrow(() -> {
                    logger.error("User not found with username: {}", username);
                    return new UsernameNotFoundException("User not found with username: " + username);
                });
    }

    // Find user by email
    public Optional<User> findByEmail(String email) {
        logger.debug("Finding user by email: {}", email);
        return userRepository.findByEmail(email);
    }

    // Find user by username
    public Optional<User> findByUsername(String username) {
        logger.debug("Finding user by username: {}", username);
        return userRepository.findByUsername(username);
    }

    // Find user by username or email
    public Optional<User> findByUsernameOrEmail(String usernameOrEmail) {
        logger.debug("Finding user by username or email: {}", usernameOrEmail);
        Optional<User> user = userRepository.findByUsername(usernameOrEmail);
        if (user.isPresent()) {
            logger.debug("User found by username: {}, user ID: {}", usernameOrEmail, user.get().getId());
            return user;
        }
        Optional<User> userByEmail = userRepository.findByEmail(usernameOrEmail);
        if (userByEmail.isPresent()) {
            logger.debug("User found by email: {}, user ID: {}", usernameOrEmail, userByEmail.get().getId());
        } else {
            logger.debug("User not found with username or email: {}", usernameOrEmail);
        }
        return userByEmail;
    }

    // Save user
    public User save(User user) {
        logger.info("Saving user: {} (ID: {})", user.getUsername(), user.getId());
        
        // Only hash password if it's not already hashed
        // Check if password starts with $2a$ (bcrypt hash prefix)
        if (user.getPassword() != null && !user.getPassword().startsWith("$2a$")) {
            user.setPassword(passwordEncoder.encode(user.getPassword()));
        }
        
        User savedUser = userRepository.save(user);
        logger.info("User saved successfully: {} (ID: {})", savedUser.getUsername(), savedUser.getId());
        return savedUser;
    }

    // Check if username exists
    public Boolean existsByUsername(String username) {
        logger.debug("Checking if username exists: {}", username);
        return userRepository.existsByUsername(username);
    }

    // Check if email exists
    public Boolean existsByEmail(String email) {
        logger.debug("Checking if email exists: {}", email);
        return StringUtils.hasText(email) && userRepository.existsByEmailIgnoreCase(email.trim());
    }

    public Boolean existsByEmployeeNo(String employeeNo) {
        logger.debug("Checking if employee no exists: {}", employeeNo);
        return StringUtils.hasText(employeeNo) && userRepository.existsByEmployeeNoIgnoreCase(employeeNo.trim());
    }
    
    // Get all users
    public List<User> getAllUsers() {
        logger.debug("Fetching all users");
        return userRepository.findAll();
    }

    public List<User> getActiveUserOptions() {
        return userRepository.findByStatusOrderByUsernameAsc(User.UserStatus.active);
    }
    
    // Get user by ID
    public Optional<User> getUserById(Long id) {
        logger.debug("Finding user by ID: {}", id);
        return userRepository.findById(id);
    }

    @Transactional
    public User createManagedUser(User user) {
        if (user == null) {
            throw new IllegalArgumentException("用户不能为空");
        }
        normalizeUserFields(user);
        if (!StringUtils.hasText(user.getUsername())) {
            throw new IllegalArgumentException("用户名不能为空");
        }
        if (Boolean.TRUE.equals(userRepository.existsByUsername(user.getUsername()))) {
            throw new IllegalArgumentException("用户名已存在");
        }
        if (StringUtils.hasText(user.getEmail())
                && Boolean.TRUE.equals(userRepository.existsByEmailIgnoreCase(user.getEmail()))) {
            throw new IllegalArgumentException("邮箱已存在");
        }
        if (StringUtils.hasText(user.getEmployeeNo())
                && Boolean.TRUE.equals(userRepository.existsByEmployeeNoIgnoreCase(user.getEmployeeNo()))) {
            throw new IllegalArgumentException("工号已存在");
        }
        String role = user.getRole() == null
                ? RoleConstants.USER
                : roleService.normalizeExistingRole(user.getRole());
        user.setRole(role);
        if (user.getForcePasswordChange() == null) {
            user.setForcePasswordChange(true);
        }
        User saved = save(user);
        roleService.applyRoleDefaultsToUser(saved);
        return saved;
    }
    
    // Update user
    @Transactional
    public User updateManagedUser(Long id, User user) {
        logger.info("Updating user with ID: {}", id);
        User existingUser = getUserById(id)
                .orElseThrow(() -> {
                    logger.error("User not found with ID: {}", id);
                    return new RuntimeException("User not found with ID: " + id);
                });

        String nextRole = user.getRole() == null
                ? existingUser.getRole()
                : roleService.normalizeExistingRole(user.getRole());
        if (RoleConstants.SUPER_ADMIN.equalsIgnoreCase(existingUser.getRole())
                && !RoleConstants.SUPER_ADMIN.equalsIgnoreCase(nextRole)
                && userRepository.countByRoleIgnoreCase(RoleConstants.SUPER_ADMIN) <= 1) {
            throw new IllegalArgumentException("系统至少需要保留一个超级管理员");
        }

        String nextEmail = normalizeOptional(user.getEmail());
        String nextEmployeeNo = normalizeOptional(user.getEmployeeNo());
        if (StringUtils.hasText(nextEmail)) {
            Optional<User> sameEmailUser = userRepository.findByEmailIgnoreCase(nextEmail);
            if (sameEmailUser.isPresent() && !sameEmailUser.get().getId().equals(id)) {
                throw new IllegalArgumentException("邮箱已存在");
            }
        }
        if (StringUtils.hasText(nextEmployeeNo)) {
            Optional<User> sameEmployeeNoUser = userRepository.findByEmployeeNoIgnoreCase(nextEmployeeNo);
            if (sameEmployeeNoUser.isPresent() && !sameEmployeeNoUser.get().getId().equals(id)) {
                throw new IllegalArgumentException("工号已存在");
            }
        }

        existingUser.setEmail(nextEmail);
        existingUser.setEmployeeNo(nextEmployeeNo);
        existingUser.setRole(nextRole);
        
        // Only update password if it's provided
        if (user.getPassword() != null && !user.getPassword().isEmpty()) {
            // Check if password is already hashed
            if (!user.getPassword().startsWith("$2a$")) {
                logger.info("Hashing new password for user ID: {}", id);
                existingUser.setPassword(passwordEncoder.encode(user.getPassword()));
            } else {
                logger.info("Password already hashed for user ID: {}", id);
                existingUser.setPassword(user.getPassword());
            }
            existingUser.setForcePasswordChange(true);
        }
        
        User saved = save(existingUser);
        roleService.applyRoleDefaultsToUser(saved);
        return saved;
    }
    
    // Delete user
    @Transactional
    public void delete(Long id) {
        logger.info("Deleting user with ID: {}", id);
        User existing = userRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("User not found with ID: " + id));
        if (RoleConstants.SUPER_ADMIN.equalsIgnoreCase(existing.getRole())
                && userRepository.countByRoleIgnoreCase(RoleConstants.SUPER_ADMIN) <= 1) {
            throw new IllegalArgumentException("系统至少需要保留一个超级管理员");
        }
        userRepository.deleteById(id);
    }

    public void activateUser(Long id) {
        User user = getUserById(id)
                .orElseThrow(() -> new RuntimeException("User not found with ID: " + id));
        user.setStatus(User.UserStatus.active);
        userRepository.save(user);
        logger.info("User activated: {} (ID: {})", user.getUsername(), id);
    }

    public void deactivateUser(Long id) {
        User user = getUserById(id)
                .orElseThrow(() -> new RuntimeException("User not found with ID: " + id));
        if ("super_admin".equalsIgnoreCase(user.getRole())) {
            throw new RuntimeException("Cannot deactivate super admin account");
        }
        user.setStatus(User.UserStatus.inactive);
        userRepository.save(user);
        logger.info("User deactivated: {} (ID: {})", user.getUsername(), id);
    }

    public void ensureActive(User user) {
        if (user == null || !user.isEnabled()) {
            throw new RuntimeException("Account is disabled");
        }
    }

    private void normalizeUserFields(User user) {
        user.setUsername(normalizeOptional(user.getUsername()));
        user.setEmail(normalizeOptional(user.getEmail()));
        user.setEmployeeNo(normalizeOptional(user.getEmployeeNo()));
    }

    private String normalizeOptional(String value) {
        return StringUtils.hasText(value) ? value.trim() : null;
    }
}
