package com.benchmark.securityconfig;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import java.util.List;

@RestController
public class PublicExportController {

    private final UserDirectoryExportService userDirectoryExportService;

    public PublicExportController(UserDirectoryExportService userDirectoryExportService) {
        this.userDirectoryExportService = userDirectoryExportService;
    }

    @GetMapping("/public/export/users")
    public List<String> exportUsers() {
        return userDirectoryExportService.dumpAllUsernames();
    }
}
