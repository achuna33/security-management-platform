package com.audit.controller;

import com.audit.service.TestService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/test")
public class TestController {
    private static final Logger logger = LoggerFactory.getLogger(TestController.class);

    @Autowired
    private TestService testService;

    /**
     * 渲染模板示例
     * 
     * @return 渲染后的文件
     */
    @GetMapping("/render-docx")
    public ResponseEntity<byte[]> renderDocxTemplate(@RequestParam String projectName,
            @RequestParam String systemVersion) {
        try {

            Map<String, Object> data = new HashMap<>();
            data.put("projectName", "漏洞管理平台");
            data.put("systemVersion", "1.0.0");

            // 渲染模板
            testService.renderDocxTemplate(
                    "/Users/ayahaoe/Documents/trae_projects/vulnerability-management-platform/backend-java/1.docx",
                    "/Users/ayahaoe/Documents/trae_projects/vulnerability-management-platform/backend-java/2.docx",
                    data);
            ;

            // 读取渲染后的文件
            File outputFile = new File(
                    "/Users/ayahaoe/Documents/trae_projects/vulnerability-management-platform/backend-java/2.docx");
            byte[] bytes = Files.readAllBytes(outputFile.toPath());

            // 设置响应头
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_OCTET_STREAM);
            headers.setContentDispositionFormData("attachment", "rendered_report.docx");
            headers.setContentLength(bytes.length);

            return new ResponseEntity<>(bytes, headers, HttpStatus.OK);
        } catch (Exception e) {
            logger.error("渲染DOCX模板失败: {}", e.getMessage(), e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(("渲染DOCX模板失败: " + e.getMessage()).getBytes());
        }
    }
}
