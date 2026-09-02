package com.audit.dto;

import java.util.List;

public class PermissionExpansionPreviewDto {
    private List<String> requestedCodes;
    private List<String> expandedCodes;
    private List<String> autoAddedCodes;

    public List<String> getRequestedCodes() {
        return requestedCodes;
    }

    public void setRequestedCodes(List<String> requestedCodes) {
        this.requestedCodes = requestedCodes;
    }

    public List<String> getExpandedCodes() {
        return expandedCodes;
    }

    public void setExpandedCodes(List<String> expandedCodes) {
        this.expandedCodes = expandedCodes;
    }

    public List<String> getAutoAddedCodes() {
        return autoAddedCodes;
    }

    public void setAutoAddedCodes(List<String> autoAddedCodes) {
        this.autoAddedCodes = autoAddedCodes;
    }
}
