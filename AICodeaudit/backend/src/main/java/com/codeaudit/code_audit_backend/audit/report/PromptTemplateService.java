package com.codeaudit.code_audit_backend.audit.report;

import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
@Slf4j
public class PromptTemplateService {

    private final ConcurrentHashMap<String, String> cache = new ConcurrentHashMap<>();

    public String render(String templatePath, Map<String, String> model) {
        String template = loadTemplate(templatePath);
        if (template == null || template.isEmpty()) return "";
        String rendered = template;
        if (model == null || model.isEmpty()) return rendered;
        for (Map.Entry<String, String> entry : model.entrySet()) {
            String key = "${" + entry.getKey() + "}";
            String value = entry.getValue() == null ? "" : entry.getValue();
            rendered = rendered.replace(key, value);
        }
        return rendered;
    }

    private String loadTemplate(String templatePath) {
        String cached = cache.get(templatePath);
        if (cached != null) return cached;
        String loaded = readTemplate(templatePath);
        cache.put(templatePath, loaded);
        return loaded;
    }

    private String readTemplate(String templatePath) {
        try {
            ClassPathResource resource = new ClassPathResource(templatePath);
            InputStream is = resource.getInputStream();
            try {
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                byte[] buffer = new byte[2048];
                int n;
                while ((n = is.read(buffer)) != -1) {
                    baos.write(buffer, 0, n);
                }
                return new String(baos.toByteArray(), StandardCharsets.UTF_8);
            } finally {
                is.close();
            }
        } catch (Exception e) {
            log.warn("读取提示词模板失败 path={}: {}", templatePath, e.getMessage());
            return "";
        }
    }
}
