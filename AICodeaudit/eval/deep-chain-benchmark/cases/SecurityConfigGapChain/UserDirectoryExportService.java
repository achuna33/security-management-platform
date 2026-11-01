package com.benchmark.securityconfig;

import org.springframework.stereotype.Service;
import java.util.ArrayList;
import java.util.List;

@Service
public class UserDirectoryExportService {

    private final UserRepository userRepository;

    public UserDirectoryExportService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    public List<String> dumpAllUsernames() {
        return userRepository.findAllUsernames();
    }
}
