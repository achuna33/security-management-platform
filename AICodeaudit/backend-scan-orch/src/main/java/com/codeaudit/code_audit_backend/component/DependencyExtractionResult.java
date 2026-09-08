package com.codeaudit.code_audit_backend.component;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
public class DependencyExtractionResult {

    private List<ResolvedDependency> dependencies = new ArrayList<ResolvedDependency>();
    private List<String> warnings = new ArrayList<String>();
    private boolean truncated;
}
