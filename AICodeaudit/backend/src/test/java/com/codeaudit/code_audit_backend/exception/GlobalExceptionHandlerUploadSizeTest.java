package com.codeaudit.code_audit_backend.exception;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.web.servlet.MultipartProperties;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.util.unit.DataSize;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MaxUploadSizeExceededException;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 上传体超过 multipart 上限按 413 / PAYLOAD_TOO_LARGE 回，不再落到兜底处理器变成 500「服务器内部错误」
 * （2026-12-22 现网：981MB 代码包对 500MB 上限，前端拿到的就是 500 通用文案）。
 */
class GlobalExceptionHandlerUploadSizeTest {

    private static final long LIMIT = 2048L * 1024 * 1024;

    @RestController
    static class UploadProbeController {

        @PostMapping("/api/upload-size-probe")
        public void upload() {
            // DispatcherServlet.checkMultipart 对 Tomcat SizeLimitExceededException 的包装形态
            throw new MaxUploadSizeExceededException(-1, new IllegalStateException(
                    "org.apache.tomcat.util.http.fileupload.impl.SizeLimitExceededException: the request was rejected"
                            + " because its size (1029143310) exceeds the configured maximum (524288000)"));
        }
    }

    private static MultipartProperties multipartLimits(long maxBytes) {
        MultipartProperties properties = new MultipartProperties();
        properties.setMaxFileSize(DataSize.ofBytes(maxBytes));
        properties.setMaxRequestSize(DataSize.ofBytes(maxBytes));
        return properties;
    }

    @Test
    void oversizedUploadReturns413WithConfiguredLimits() throws Exception {
        MockMvc mockMvc = MockMvcBuilders.standaloneSetup(new UploadProbeController())
                .setControllerAdvice(new GlobalExceptionHandler(multipartLimits(LIMIT)))
                .build();

        mockMvc.perform(post("/api/upload-size-probe").content("x"))
                .andExpect(status().isPayloadTooLarge())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.errorCode").value("PAYLOAD_TOO_LARGE"))
                .andExpect(jsonPath("$.message").value(containsString("单文件 2048.0MB")))
                .andExpect(jsonPath("$.message").value(containsString("整个请求 2048.0MB")))
                .andExpect(jsonPath("$.details.maxFileSizeBytes").value(LIMIT))
                .andExpect(jsonPath("$.details.maxRequestSizeBytes").value(LIMIT))
                .andExpect(jsonPath("$.details.requestSizeBytes").value(1));
    }

    @Test
    void withoutMultipartPropertiesStillReturns413() throws Exception {
        MockMvc mockMvc = MockMvcBuilders.standaloneSetup(new UploadProbeController())
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();

        mockMvc.perform(post("/api/upload-size-probe").content("x"))
                .andExpect(status().isPayloadTooLarge())
                .andExpect(jsonPath("$.errorCode").value("PAYLOAD_TOO_LARGE"));
    }
}
