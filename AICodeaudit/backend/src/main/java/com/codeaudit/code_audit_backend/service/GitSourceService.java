package com.codeaudit.code_audit_backend.service;

import java.util.List;

public interface GitSourceService {

    /**
     * Pull source code from Git and package it into uploads directory.
     *
     * @param projectId project id
     * @param gitUrl git repository url
     * @param gitBranch target branch
     * @param credentialId credential id for private repository
     * @return generated package filename in uploads (with extension)
     */
    String fetchAndPackage(Long projectId, String gitUrl, String gitBranch, Long credentialId);

    /**
     * List branches from remote git repository.
     *
     * @param gitUrl repository url
     * @param credentialId optional credential id for private repository
     * @return branch name list
     */
    List<String> listRemoteBranches(String gitUrl, Long credentialId);
}
