package com.audit.service;

import com.audit.model.User;
import com.audit.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Optional;

@Service
public class UserService implements UserDetailsService {
    private static final Logger logger = LoggerFactory.getLogger(UserService.class);
    
    @Autowired
    private UserRepository userRepository;
    
    @Autowired
    private PasswordEncoder passwordEncoder;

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
        return userRepository.existsByEmail(email);
    }
    
    // Get all users
    public List<User> getAllUsers() {
        logger.debug("Fetching all users");
        return userRepository.findAll();
    }
    
    // Get user by ID
    public Optional<User> getUserById(Long id) {
        logger.debug("Finding user by ID: {}", id);
        return userRepository.findById(id);
    }
    
    // Update user
    public User update(Long id, User user) {
        logger.info("Updating user with ID: {}", id);
        // Check if user exists
        User existingUser = getUserById(id)
                .orElseThrow(() -> {
                    logger.error("User not found with ID: {}", id);
                    return new RuntimeException("User not found with ID: " + id);
                });
        
        // Update user fields - do NOT update username
        existingUser.setEmail(user.getEmail());
        existingUser.setRole(user.getRole());
        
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
        }
        
        // Save updated user
        return save(existingUser);
    }
    
    // Delete user
    public void delete(Long id) {
        logger.info("Deleting user with ID: {}", id);
        // Check if user exists
        if (!userRepository.existsById(id)) {
            logger.error("User not found with ID: {}", id);
            throw new RuntimeException("User not found with ID: " + id);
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
}