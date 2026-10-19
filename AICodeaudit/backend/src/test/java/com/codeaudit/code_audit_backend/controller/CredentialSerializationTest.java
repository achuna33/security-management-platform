package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.Credential;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * 凭证脱敏门禁：password/accessKey 仅允许客户端写入，任何 HTTP 响应不得回显。
 */
class CredentialSerializationTest {

    @Test
    void secretsAreNeverSerializedInResponses() throws Exception {
        Credential credential = new Credential();
        credential.setId(1L);
        credential.setPurpose("gitlab");
        credential.setKind("PASSWORD");
        credential.setUsername("ci-bot");
        credential.setPassword("s3cret-password");
        credential.setAccessKey("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----");

        ObjectMapper mapper = new ObjectMapper().findAndRegisterModules();
        String json = mapper.writeValueAsString(credential);
        JsonNode node = mapper.readTree(json);

        assertEquals("ci-bot", node.get("username").asText());
        assertFalse(json.contains("s3cret-password"), "password 不得出现在响应序列化中");
        assertFalse(json.contains("BEGIN OPENSSH PRIVATE KEY"), "私钥不得出现在响应序列化中");
        assertFalse(node.has("password"), "password 字段不应存在");
        assertFalse(node.has("accessKey"), "accessKey 字段不应存在");
    }

    @Test
    void secretsStillBindableFromRequests() throws Exception {
        String json = "{\"purpose\":\"gitlab\",\"kind\":\"PASSWORD\",\"username\":\"ci-bot\","
                + "\"password\":\"s3cret-password\",\"accessKey\":\"key-data\"}";
        Credential credential = new ObjectMapper().readValue(json, Credential.class);

        assertEquals("s3cret-password", credential.getPassword());
        assertEquals("key-data", credential.getAccessKey());
    }
}
