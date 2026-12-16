package com.codeaudit.code_audit_backend.audit.parser;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Zip Slip 专项污点源（finding 22816 双报整改）回归：
 * <ul>
 *   <li>接收者类型门控：只有 ZipEntry/JarEntry.getName 与 ZipInputStream/JarInputStream
 *       .getNextEntry 认定为压缩包条目读取（ZIP_ENTRY 档）——getName 是常见方法名，
 *       普通对象的 getName 不许撞车；</li>
 *   <li>污点种子覆盖 while 循环（`while ((e = zis.getNextEntry()) != null)`）与
 *       声明初始化（`String n = entry.getName()`）两类赋值目标；</li>
 *   <li>源 API 证据（collectSourceApiEvidence）：ZipEntry.getName / getNextEntry /
 *       Web 读法（getHeader / MultipartFile.getOriginalFilename）/ 绑定注解（@RequestParam）——
 *       sourceRequired 规则的落库闸门按这些串匹配 sourcePattern；</li>
 *   <li>普通文件上传链（finding 22816 的 uploadFileWithFileOutputStream 形态）不产生 zip 源。</li>
 * </ul>
 */
class WebFrameworkTaintSourceCollectorZipTest {

    private static CodeParser.MethodInfo method(String name, int paramCount) {
        CodeParser.MethodInfo method = new CodeParser.MethodInfo();
        method.setName(name);
        CodeParser.ParameterInfo[] params = new CodeParser.ParameterInfo[paramCount];
        for (int i = 0; i < paramCount; i++) {
            CodeParser.ParameterInfo p = new CodeParser.ParameterInfo();
            p.setName("p" + i);
            p.setType("String");
            params[i] = p;
        }
        method.setParameters(Arrays.asList(params));
        return method;
    }

    private static final String UNZIP_CODE = "import java.util.zip.ZipEntry;\n"
            + "import java.util.zip.ZipInputStream;\n"
            + "import java.nio.file.Files;\n"
            + "public class UnzipService {\n"
            + "  public void unzip(java.io.InputStream in, java.nio.file.Path base) throws Exception {\n"
            + "    ZipInputStream zis = new ZipInputStream(in);\n"
            + "    ZipEntry entry;\n"
            + "    while ((entry = zis.getNextEntry()) != null) {\n"
            + "      String name = entry.getName();\n"
            + "      java.nio.file.Path target = base.resolve(name);\n"
            + "      Files.copy(zis, target);\n"
            + "    }\n"
            + "  }\n"
            + "}";

    private static final String UPLOAD_CODE = // finding 22816：普通文件上传，无 zip API
            "import org.springframework.web.multipart.MultipartFile;\n"
            + "import java.nio.file.Files;\n"
            + "public class FileUploadService {\n"
            + "  public String uploadFileWithFileOutputStream(MultipartFile file) throws Exception {\n"
            + "    this.validateFile(file);\n"
            + "    String safe = this.generateSafeFileName(file);\n"
            + "    java.nio.file.Path target = java.nio.file.Paths.get(\"/uploads\", safe);\n"
            + "    Files.copy(file.getInputStream(), target);\n"
            + "    return \"ok\";\n"
            + "  }\n"
            + "}";

    @Test
    void zipEntryReadsBecomeTaintSourcesWithZipEntryCategory() {
        Map<String, String> taint = WebFrameworkTaintSourceCollector.collect(
                method("unzip", 2), UNZIP_CODE);
        // while 条件赋值目标（entry）与接收者（zis）、声明赋值目标（name）都是 zip 内容载体
        assertTrue(taint.containsKey("entry"), "getNextEntry 赋值目标应标污: " + taint);
        assertTrue(taint.containsKey("zis"), "条目流接收者应标污: " + taint);
        assertTrue(taint.containsKey("name"), "entry.getName() 赋值目标应标污: " + taint);
        // 形参本身不是 zip 源（in/base 不标——除非上游跳传入污点，那是跨跳状态的事）
        Set<String> categories = WebFrameworkTaintSourceCollector.collectCategories(
                method("unzip", 2), UNZIP_CODE);
        assertTrue(categories.contains("ZIP_ENTRY"), categories.toString());
    }

    @Test
    void receiverTypeGatingRejectsNonZipGetNameCalls() {
        String code = "import java.io.File;\n"
                + "public class Foo {\n"
                + "  public String handler(File file, java.util.List<String> list) {\n"
                + "    String a = file.getName();\n"
                + "    String b = list.get(0).toString();\n"
                + "    return a + b;\n"
                + "  }\n"
                + "}";
        Map<String, String> taint = WebFrameworkTaintSourceCollector.collect(
                method("handler", 2), code);
        assertTrue(taint.isEmpty(), "非 zip 接收者的 getName 不许撞车: " + taint);
        Set<String> categories = WebFrameworkTaintSourceCollector.collectCategories(
                method("handler", 2), code);
        assertFalse(categories.contains("ZIP_ENTRY"), categories.toString());
    }

    @Test
    void jarEntryAndJarInputStreamAreRecognized() {
        String code = "import java.util.jar.JarEntry;\n"
                + "import java.util.jar.JarInputStream;\n"
                + "public class JarService {\n"
                + "  public void scan(java.io.InputStream in) throws Exception {\n"
                + "    JarInputStream jis = new JarInputStream(in);\n"
                + "    JarEntry e = jis.getNextEntry();\n"
                + "    String n = e.getName();\n"
                + "    System.out.println(n);\n"
                + "  }\n"
                + "}";
        Set<String> evidence = WebFrameworkTaintSourceCollector.collectSourceApiEvidence(
                method("scan", 1), code);
        assertTrue(evidence.contains("JarInputStream.getNextEntry"), evidence.toString());
        assertTrue(evidence.contains("JarEntry.getName"), evidence.toString());
    }

    @Test
    void sourceApiEvidenceCoversZipWebReadsAndBindingAnnotations() {
        Set<String> unzipEvidence = WebFrameworkTaintSourceCollector.collectSourceApiEvidence(
                method("unzip", 2), UNZIP_CODE);
        assertTrue(unzipEvidence.contains("ZipInputStream.getNextEntry"), unzipEvidence.toString());
        assertTrue(unzipEvidence.contains("ZipEntry.getName"), unzipEvidence.toString());
        assertFalse(unzipEvidence.contains("getInputStream"), "Files.copy 参数里的 getInputStream 是载体读，不算独立源证据");

        String webCode = "import javax.servlet.http.HttpServletRequest;\n"
                + "public class Web {\n"
                + "  public String handler(HttpServletRequest request, org.springframework.web.multipart.MultipartFile file) {\n"
                + "    String ua = request.getHeader(\"X-A\");\n"
                + "    String fn = file.getOriginalFilename();\n"
                + "    return ua + fn;\n"
                + "  }\n"
                + "}";
        Set<String> webEvidence = WebFrameworkTaintSourceCollector.collectSourceApiEvidence(
                method("handler", 2), webCode);
        assertTrue(webEvidence.contains("getHeader"), webEvidence.toString());
        assertTrue(webEvidence.contains("HttpServletRequest.getHeader"), webEvidence.toString());
        assertTrue(webEvidence.contains("getOriginalFilename"), webEvidence.toString());
        assertTrue(webEvidence.contains("MultipartFile.getOriginalFilename"), webEvidence.toString());

        String annotated = "public class Ann {\n"
                + "  public String handler(@org.springframework.web.bind.annotation.RequestParam String q) {\n"
                + "    return q;\n"
                + "  }\n"
                + "}";
        Set<String> annEvidence = WebFrameworkTaintSourceCollector.collectSourceApiEvidence(
                method("handler", 1), annotated);
        assertTrue(annEvidence.contains("@RequestParam"), annEvidence.toString());
    }

    @Test
    void plainUploadChainProducesNoZipSource() {
        // finding 22816 形态：MultipartFile 上传链上没有任何 zip API——
        // Zip Slip 规则（sourceRequired）的源闸门据此滤除，不再与写入规则双报
        Map<String, String> taint = WebFrameworkTaintSourceCollector.collect(
                method("uploadFileWithFileOutputStream", 1), UPLOAD_CODE);
        assertFalse(taint.containsValue("java.util.zip.ZipEntry"), taint.toString());
        Set<String> categories = WebFrameworkTaintSourceCollector.collectCategories(
                method("uploadFileWithFileOutputStream", 1), UPLOAD_CODE);
        assertFalse(categories.contains("ZIP_ENTRY"), categories.toString());
        Set<String> evidence = WebFrameworkTaintSourceCollector.collectSourceApiEvidence(
                method("uploadFileWithFileOutputStream", 1), UPLOAD_CODE);
        for (String item : evidence) {
            assertFalse(item.contains("Zip") || item.contains("getNextEntry"),
                    "普通上传链不许出现 zip 源证据: " + item);
        }
    }
}
