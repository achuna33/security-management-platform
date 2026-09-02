package com.audit.config;

import com.audit.model.User;
import com.audit.repository.UserRepository;
import com.audit.util.RoleConstants;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
public class AdminUserSeed implements CommandLineRunner {
    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Override
    public void run(String... args) throws Exception {
        userRepository.findByUsername("admin").ifPresent(existing -> {
            if ("admin".equalsIgnoreCase(existing.getRole())) {
                existing.setRole(RoleConstants.SUPER_ADMIN);
                if (existing.getForcePasswordChange() == null) {
                    existing.setForcePasswordChange(false);
                }
                userRepository.save(existing);
                System.out.println("Upgraded legacy admin user role to super_admin");
            }
        });

        // Check if admin user already exists
        if (!userRepository.findByUsername("admin").isPresent()) {
            // Create admin user
            User adminUser = new User();
            adminUser.setUsername("admin");
            adminUser.setEmail("admin@example.com");
            adminUser.setPassword(passwordEncoder.encode("123456"));
            adminUser.setRole(RoleConstants.SUPER_ADMIN);
            adminUser.setForcePasswordChange(true);

            // Save admin user
            userRepository.save(adminUser);
            System.out.println("Admin user created successfully");
        } else {
            System.out.println("Admin user already exists");
        }
    }
}
