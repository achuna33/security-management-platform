package com.codeaudit.code_audit_backend.component.nexus;

/**
 * Nexus 版本适配：按官方 REST 差异拉取 Maven POM。
 */
public interface NexusPomAdapter {

    /** AUTO 探测用状态检查，成功返回 true。 */
    boolean probeStatus(NexusEndpointConfig config) throws Exception;

    /** 下载指定 GAV 的 pom 字节；未找到返回 null。 */
    byte[] fetchPom(NexusEndpointConfig config, String groupId, String artifactId, String version)
            throws Exception;

    String versionLabel();
}
