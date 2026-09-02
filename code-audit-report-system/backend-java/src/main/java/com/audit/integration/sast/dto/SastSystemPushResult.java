package com.audit.integration.sast.dto;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
public class SastSystemPushResult {
    private String mode;
    private int total;
    private int pushed;
    private int created;
    private int updated;
    private int skipped;
    private int failed;
    private List<String> errors = new ArrayList<>();

    public void addError(String error) {
        this.failed++;
        this.errors.add(error);
    }
}
