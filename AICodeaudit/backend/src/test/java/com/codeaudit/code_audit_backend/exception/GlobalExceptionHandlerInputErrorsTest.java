package com.codeaudit.code_audit_backend.exception;

import com.codeaudit.common.error.ErrorCode;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Collections;
import java.util.Map;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 入参绑定类错误按客户端错误回（整改待办第 15 条 b）：2026-12-21 现网实测——路径 / 查询参数要数字、
 * 传了 UUID 或单词时，4 次探测都回了 500「服务器内部错误」，error 日志里 4 条带堆栈的
 * 「Unhandled exception」。这里用真实的参数解析走一遍（standalone MockMvc + 全局处理器）。
 */
class GlobalExceptionHandlerInputErrorsTest {

    /** 参数形态与现网被误伤的接口一致：Long 路径段、Long 查询参数、必填查询参数、JSON 请求体。 */
    @RestController
    static class ProbeController {
        @GetMapping("/projects/{projectId}/findings")
        public Map<String, Object> byPath(@PathVariable Long projectId) {
            return Collections.<String, Object>singletonMap("projectId", projectId);
        }

        @GetMapping("/defects")
        public Map<String, Object> byQuery(@RequestParam Long projectId,
                                           @RequestParam String scene) {
            Map<String, Object> out = new java.util.HashMap<String, Object>();
            out.put("projectId", projectId);
            out.put("scene", scene);
            return out;
        }

        @PostMapping(value = "/body", consumes = MediaType.APPLICATION_JSON_VALUE)
        public Map<String, Object> body(@RequestBody Map<String, Object> payload) {
            return payload;
        }
    }

    private final MockMvc mockMvc = MockMvcBuilders.standaloneSetup(new ProbeController())
            .setControllerAdvice(new GlobalExceptionHandler())
            .build();

    @Test
    void 路径参数要数字却传了UUID或单词_回400并说明哪个参数_不再是500() throws Exception {
        for (String bad : new String[] {"3f2a9c1e-1111-4222-8333-444455556666", "abc"}) {
            mockMvc.perform(get("/projects/" + bad + "/findings"))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.success").value(false))
                    .andExpect(jsonPath("$.errorCode").value(ErrorCode.BAD_REQUEST.getCode()))
                    .andExpect(jsonPath("$.message").value("参数 projectId 应为 Long"));
        }
    }

    @Test
    void 查询参数类型不匹配_回400() throws Exception {
        mockMvc.perform(get("/defects").param("projectId", "abc").param("scene", "x"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("参数 projectId 应为 Long"));
    }

    @Test
    void 缺少必填查询参数_回400并点名参数() throws Exception {
        mockMvc.perform(get("/defects").param("projectId", "64"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value(ErrorCode.BAD_REQUEST.getCode()))
                .andExpect(jsonPath("$.message").value("缺少必填参数 scene"));
    }

    @Test
    void 请求体不是JSON_仍是400的既有口径() throws Exception {
        mockMvc.perform(post("/body").contentType(MediaType.APPLICATION_JSON).content("not json"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("请求体格式错误，请提交 JSON 对象"));
    }

    @Test
    void 请求体类型接口不支持_回415而不是500() throws Exception {
        mockMvc.perform(post("/body").contentType(MediaType.TEXT_PLAIN).content("hello"))
                .andExpect(status().isUnsupportedMediaType())
                .andExpect(jsonPath("$.errorCode").value(ErrorCode.UNSUPPORTED_MEDIA_TYPE.getCode()));
    }

    @Test
    void 正常请求不受影响() throws Exception {
        mockMvc.perform(get("/projects/64/findings"))
                .andExpect(status().isOk())
                .andExpect(content().json("{\"projectId\":64}"));
        mockMvc.perform(get("/defects").param("projectId", "64").param("scene", "batch"))
                .andExpect(status().isOk())
                .andExpect(content().json("{\"projectId\":64,\"scene\":\"batch\"}"));
    }
}
