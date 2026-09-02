package com.audit.controller;

import com.audit.dto.DataClassificationKnowledgeDto;
import com.audit.service.DataClassificationKnowledgeService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.util.List;

@RestController
@RequestMapping("/api/data-classification-knowledge")
public class DataClassificationKnowledgeController {
    private static final Logger logger = LoggerFactory.getLogger(DataClassificationKnowledgeController.class);

    @Autowired
    private DataClassificationKnowledgeService dataClassificationKnowledgeService;

    @GetMapping
    public ResponseEntity<List<DataClassificationKnowledgeDto>> getEntries() {
        try {
            List<DataClassificationKnowledgeDto> entries = dataClassificationKnowledgeService.getEntries();
            logger.info("Fetched {} data classification knowledge entries", entries.size());
            return new ResponseEntity<>(entries, HttpStatus.OK);
        } catch (IOException e) {
            logger.error("Failed to load data classification knowledge entries: {}", e.getMessage(), e);
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }
}
