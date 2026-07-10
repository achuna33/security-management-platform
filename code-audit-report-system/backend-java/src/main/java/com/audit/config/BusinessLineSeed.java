package com.audit.config;

import com.audit.service.BusinessLineService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.CommandLineRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

@Component
@Order(20)
public class BusinessLineSeed implements CommandLineRunner {

    @Autowired
    private BusinessLineService businessLineService;

    @Override
    public void run(String... args) {
        businessLineService.seedFromSystems();
        businessLineService.linkSystemsToBusinessLines();
    }
}
