package com.audit.service;

import fr.opensagres.xdocreport.core.XDocReportException;
import fr.opensagres.xdocreport.document.IXDocReport;
import fr.opensagres.xdocreport.document.registry.XDocReportRegistry;
import fr.opensagres.xdocreport.template.IContext;
import fr.opensagres.xdocreport.template.TemplateEngineKind;
import fr.opensagres.xdocreport.template.formatter.FieldsMetadata;
import org.apache.poi.xwpf.usermodel.XWPFDocument;
import org.apache.poi.xwpf.usermodel.XWPFParagraph;
import org.apache.poi.xwpf.usermodel.XWPFRun;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.io.*;
import java.util.HashMap;
import java.util.Map;

@Service
public class TestService {
    private static final Logger logger = LoggerFactory.getLogger(TestService.class);

    public static void main(String[] args) throws IOException, XDocReportException {
        Map<String, Object> data = new HashMap<>();
        data.put("projectName", "漏洞管理平台");
        data.put("systemVersion", "1.0.0");

        renderDocxTemplate(
                "/Users/ayahaoe/Documents/trae_projects/vulnerability-management-platform/backend-java/1.docx",
                "/Users/ayahaoe/Documents/trae_projects/vulnerability-management-platform/backend-java/2.docx", data);
    }

    /**
     * 渲染DOCX模板示例
     * 
     * @param templatePath 模板文件路径
     * @param outputPath   输出文件路径
     * @param data         渲染数据
     * @throws IOException         IO异常
     * @throws XDocReportException XDocReport异常
     */
    public static void renderDocxTemplate(String templatePath, String outputPath, Map<String, Object> data)
            throws IOException, XDocReportException {
        logger.info("开始渲染DOCX模板: {}", templatePath);

        // 1. 加载模板文件
        File templateFile = new File(templatePath);
        try (InputStream in = new FileInputStream(templateFile)) {
            // 2. 注册并加载模板
            IXDocReport report = XDocReportRegistry.getRegistry().loadReport(
                    in, TemplateEngineKind.Freemarker);

            // 3. 创建字段元数据（如果需要配置复杂字段类型）
            FieldsMetadata metadata = report.createFieldsMetadata();
            // 示例：注册列表字段
            // metadata.load("items", Item.class, true);

            // 4. 创建上下文并填充数据
            IContext context = report.createContext();
            data.forEach(context::put);

            // 5. 渲染并输出结果
            try (OutputStream out = new FileOutputStream(outputPath)) {
                report.process(context, out);
                logger.info("DOCX模板渲染完成，输出文件: {}", outputPath);
            }
        }
    }

    /**
     * 简单渲染示例方法
     * 
     * @param templatePath 模板文件路径
     * @param outputPath   输出文件路径
     */
    public void simpleRenderExample(String templatePath, String outputPath) {
        try {
            // 准备测试数据
            Map<String, Object> data = new HashMap<>();
            data.put("projectName", "漏洞管理平台");
            data.put("auditorName", "审计员张三");
            data.put("auditDate", "2024-01-15");
            data.put("systemVersion", "1.0.0");
            data.put("auditResult", "通过");

            // 渲染模板
            renderDocxTemplate(templatePath, outputPath, data);

            logger.info("简单渲染示例执行成功");
        } catch (Exception e) {
            logger.error("简单渲染示例执行失败: {}", e.getMessage(), e);
            throw new RuntimeException("渲染DOCX模板失败", e);
        }
    }

    /**
     * 创建简单的DOCX模板文件（用于测试）
     * 
     * @param templatePath 模板文件路径
     */
    public void createSampleTemplate(String templatePath) throws IOException {
        logger.info("创建示例DOCX模板: {}", templatePath);

        try (XWPFDocument document = new XWPFDocument();
                OutputStream out = new FileOutputStream(templatePath)) {

            // 创建标题
            XWPFParagraph title = document.createParagraph();
            XWPFRun titleRun = title.createRun();
            titleRun.setText("漏洞管理报告");
            titleRun.setBold(true);
            titleRun.setFontSize(24);

            // 创建项目信息段落
            XWPFParagraph infoPara = document.createParagraph();
            XWPFRun infoRun = infoPara.createRun();
            infoRun.setText("项目名称: ${projectName}\n");
            infoRun.setText("审计人员: ${auditorName}\n");
            infoRun.setText("审计日期: ${auditDate}\n");
            infoRun.setText("系统版本: ${systemVersion}\n");
            infoRun.setText("审计结果: ${auditResult}");
            infoRun.setFontSize(12);

            document.write(out);
            logger.info("示例DOCX模板创建完成");
        }
    }
}
