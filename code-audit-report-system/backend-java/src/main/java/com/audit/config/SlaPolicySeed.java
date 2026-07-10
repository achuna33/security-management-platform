package com.audit.config;

import com.audit.service.SlaPolicyService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.CommandLineRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

@Component
@Order(15)
public class SlaPolicySeed implements CommandLineRunner {

    @Autowired
    private SlaPolicyService slaPolicyService;

    @Override
    public void run(String... args) {
        slaPolicyService.seedDefaultsIfEmpty();
    }
}
