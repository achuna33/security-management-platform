package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
public class BatchSystemDeleteResponse {

    private int total;
    private int deleted;
    private int failed;
    private List<BatchSystemDeleteItemResult> results = new ArrayList<BatchSystemDeleteItemResult>();
}
