package com.codeaudit.code_audit_backend.analysis.rule;

import com.codeaudit.code_audit_backend.entity.SastRule;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultSastRuleCatalogTest {

    @Test
    void everyPublishedRuleHasPositiveAndSanitizedNegativeFixture() {
        Map<String, Fixture> fixtures = new LinkedHashMap<String, Fixture>();
        fixtures.put("SQL注入检测", new Fixture(
                "java.sql.Statement.executeQuery(Ljava/lang/String;)Ljava/sql/ResultSet;",
                "request.getParameter(\"id\")",
                "",
                "java.sql.PreparedStatement.execute()Z",
                "request.getParameter(\"id\")",
                "statement.setString(1, input)"));
        fixtures.put("MyBatis-Plus动态SQL注入检测", new Fixture(
                "com.baomidou.mybatisplus.core.conditions.query.QueryWrapper.last(Ljava/lang/String;)Lcom/baomidou/mybatisplus/core/conditions/AbstractWrapper;",
                "request.getParameter(\"sortField\")",
                "",
                "com.baomidou.mybatisplus.core.conditions.query.QueryWrapper.orderByDesc(Ljava/lang/String;)Lcom/baomidou/mybatisplus/core/conditions/AbstractWrapper;",
                "request.getParameter(\"sortField\")",
                "checkSql(sortField)"));
        fixtures.put("XSS攻击检测", new Fixture(
                "java.io.PrintWriter.write(Ljava/lang/String;)V",
                "request.getParameter(\"name\")",
                "",
                "java.io.PrintWriter.write(Ljava/lang/String;)V",
                "request.getParameter(\"name\")",
                "HtmlUtils.htmlEscape(input)"));
        fixtures.put("命令注入检测", new Fixture(
                "java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;",
                "request.getParameter(\"command\")",
                "",
                "java.lang.ProcessBuilder.start()Ljava/lang/Process;",
                "request.getParameter(\"command\")",
                "validateCommand(input)"));
        fixtures.put("文件上传漏洞检测", new Fixture(
                "org.springframework.web.multipart.MultipartFile.transferTo(Ljava/io/File;)V",
                "file.getOriginalFilename()",
                "",
                "org.springframework.web.multipart.MultipartFile.transferTo(Ljava/nio/file/Path;)V",
                "file.getOriginalFilename()",
                "FilenameUtils.getName(input)"));
        fixtures.put("路径遍历检测", new Fixture(
                "java.nio.file.Files.readAllBytes(Ljava/nio/file/Path;)[B",
                "request.getParameter(\"file\")",
                "",
                "java.nio.file.Paths.get(Ljava/lang/String;[Ljava/lang/String;)Ljava/nio/file/Path;",
                "request.getParameter(\"file\")",
                "base.resolve(input).normalize().toRealPath()"));
        fixtures.put("任意文件写入检测", new Fixture(
                "java.nio.file.Files.write(Ljava/nio/file/Path;[B[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;",
                "file.getOriginalFilename()",
                "",
                "java.io.FileOutputStream.<init>(Ljava/lang/String;)V",
                "request.getParameter(\"name\")",
                "PathUtils.safeJoin(base, input).toRealPath()"));
        fixtures.put("不安全反序列化检测", new Fixture(
                "java.io.ObjectInputStream.readObject()Ljava/lang/Object;",
                "request.getInputStream()",
                "",
                "java.beans.XMLDecoder.readObject()Ljava/lang/Object;",
                "request.getInputStream()",
                "ObjectInputFilter.Config.setSerialFilter(filter)"));
        fixtures.put("Fastjson反序列化检测", new Fixture(
                "com.alibaba.fastjson.JSON.parseObject(Ljava/lang/String;)Lcom/alibaba/fastjson/JSONObject;",
                "request.getReader()",
                "",
                "com.alibaba.fastjson.JSON.parse(Ljava/lang/String;)Ljava/lang/Object;",
                "request.getParameter(\"json\")",
                "ParserConfig.getGlobalInstance().setAutoTypeSupport(false)"));
        fixtures.put("XStream反序列化检测", new Fixture(
                "com.thoughtworks.xstream.XStream.fromXML(Ljava/lang/String;)Ljava/lang/Object;",
                "request.getReader()",
                "",
                "com.thoughtworks.xstream.XStream.unmarshal(Lcom/thoughtworks/xstream/io/HierarchicalStreamReader;)Ljava/lang/Object;",
                "request.getInputStream()",
                "XStream.setupDefaultSecurity(xstream); xstream.allowTypes(types)"));
        fixtures.put("SSRF漏洞检测", new Fixture(
                "org.springframework.web.client.RestTemplate.getForObject(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;",
                "request.getParameter(\"url\")",
                "",
                "java.net.URL.<init>(Ljava/lang/String;)V",
                "request.getParameter(\"target\")",
                "allowlistHost(input)"));
        fixtures.put("表达式注入检测", new Fixture(
                "org.springframework.expression.ExpressionParser.parseExpression(Ljava/lang/String;)Lorg/springframework/expression/Expression;",
                "request.getParameter(\"expr\")",
                "",
                "org.mvel2.MVEL.eval(Ljava/lang/String;)Ljava/lang/Object;",
                "request.getParameter(\"expr\")",
                "SimpleEvaluationContext.forReadOnlyDataBinding()"));
        fixtures.put("LDAP注入检测", new Fixture(
                "javax.naming.directory.DirContext.search(Ljava/lang/String;Ljava/lang/String;[Ljava/lang/Object;Ljavax/naming/directory/SearchControls;)Ljavax/naming/NamingEnumeration;",
                "request.getParameter(\"uid\")",
                "",
                "org.springframework.ldap.core.LdapTemplate.search(Ljava/lang/String;Ljava/lang/String;Lorg/springframework/ldap/core/AttributesMapper;)Ljava/util/List;",
                "request.getParameter(\"uid\")",
                "LdapEncoder.filterEncode(input)"));
        fixtures.put("XPath注入检测", new Fixture(
                "javax.xml.xpath.XPath.evaluate(Ljava/lang/String;Ljava/lang/Object;)Ljava/lang/String;",
                "request.getParameter(\"path\")",
                "",
                "javax.xml.xpath.XPath.compile(Ljava/lang/String;)Ljavax/xml/xpath/XPathExpression;",
                "request.getParameter(\"path\")",
                "validateXPath(input)"));
        fixtures.put("XXE漏洞检测", new Fixture(
                "javax.xml.parsers.DocumentBuilder.parse(Ljava/io/InputStream;)Lorg/w3c/dom/Document;",
                "request.getInputStream()",
                "",
                "org.dom4j.io.SAXReader.read(Ljava/io/InputStream;)Lorg/dom4j/Document;",
                "request.getInputStream()",
                "factory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true)"));
        fixtures.put("JNDI注入检测", new Fixture(
                "javax.naming.InitialContext.lookup(Ljava/lang/String;)Ljava/lang/Object;",
                "request.getParameter(\"name\")",
                "",
                "javax.naming.Context.lookup(Ljava/lang/String;)Ljava/lang/Object;",
                "request.getHeader(\"x-jndi\")",
                "validateJndiName(input)"));
        fixtures.put("JDBC连接注入检测", new Fixture(
                "java.sql.DriverManager.getConnection(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/sql/Connection;",
                "request.getParameter(\"jdbcUrl\")",
                "",
                "com.zaxxer.hikari.HikariConfig.setJdbcUrl(Ljava/lang/String;)V",
                "request.getParameter(\"jdbcUrl\")",
                "allowlistJdbcUrl(input)"));
        fixtures.put("NoSQL注入检测", new Fixture(
                "com.mongodb.client.MongoCollection.find(Lorg/bson/conversions/Bson;)Lcom/mongodb/client/FindIterable;",
                "request.getParameter(\"q\")",
                "",
                "org.springframework.data.mongodb.core.MongoTemplate.executeCommand(Ljava/lang/String;)Lorg/bson/Document;",
                "request.getParameter(\"q\")",
                "validateMongoQuery(input)"));
        fixtures.put("模板注入检测", new Fixture(
                "freemarker.template.Template.process(Ljava/lang/Object;Ljava/io/Writer;)V",
                "request.getParameter(\"tpl\")",
                "",
                "org.thymeleaf.TemplateEngine.process(Ljava/lang/String;Lorg/thymeleaf/context/IContext;)Ljava/lang/String;",
                "request.getParameter(\"tpl\")",
                "validateTemplate(input)"));
        fixtures.put("脚本引擎注入检测", new Fixture(
                "javax.script.ScriptEngine.eval(Ljava/lang/String;)Ljava/lang/Object;",
                "request.getParameter(\"script\")",
                "",
                "groovy.lang.GroovyShell.evaluate(Ljava/lang/String;)Ljava/lang/Object;",
                "request.getParameter(\"script\")",
                "sandboxScript(input)"));
        fixtures.put("开放重定向检测", new Fixture(
                "javax.servlet.http.HttpServletResponse.sendRedirect(Ljava/lang/String;)V",
                "request.getParameter(\"next\")",
                "",
                "javax.servlet.http.HttpServletResponse.setHeader(Ljava/lang/String;Ljava/lang/String;)V",
                "request.getParameter(\"next\")",
                "validateRedirectUrl(input)"));
        fixtures.put("日志注入检测", new Fixture(
                "org.slf4j.Logger.info(Ljava/lang/String;)V",
                "request.getHeader(\"X-Trace\")",
                "",
                "java.util.logging.Logger.warning(Ljava/lang/String;)V",
                "request.getParameter(\"msg\")",
                "encodeForLog(input)"));
        fixtures.put("Zip Slip检测", new Fixture(
                "java.nio.file.Files.copy(java.io.InputStream,java.nio.file.Path)",
                "ZipEntry.getName()",
                "",
                "java.util.zip.ZipEntry.getName()Ljava/lang/String;",
                "jarEntry.getName()",
                "target.normalize().toRealPath().startsWith(base)"));
        fixtures.put("JAXB-XXE检测", new Fixture(
                "javax.xml.bind.Unmarshaller.unmarshal(Ljava/io/InputStream;)Ljava/lang/Object;",
                "request.getInputStream()",
                "",
                "javax.xml.transform.TransformerFactory.newTransformer()Ljavax/xml/transform/Transformer;",
                "request.getReader()",
                "factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)"));
        fixtures.put("不安全TLS证书校验检测", new Fixture(
                "javax.net.ssl.HttpsURLConnection.setHostnameVerifier(Ljavax/net/ssl/HostnameVerifier;)V",
                "NoopHostnameVerifier.INSTANCE",
                "",
                "javax.net.ssl.SSLContext.init([Ljavax/net/ssl/KeyManager;[Ljavax/net/ssl/TrustManager;Ljava/security/SecureRandom;)V",
                "TrustAllManager",
                "TrustManagerFactory.getDefaultAlgorithm()"));
        fixtures.put("反射调用注入检测", new Fixture(
                "java.lang.reflect.Method.invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",
                "request.getParameter(\"method\")",
                "",
                "java.lang.Class.forName(Ljava/lang/String;)Ljava/lang/Class;",
                "request.getParameter(\"class\")",
                "allowlistClass(input)"));
        fixtures.put("动态类加载检测", new Fixture(
                "java.net.URLClassLoader.<init>([Ljava/net/URL;)V",
                "request.getParameter(\"jar\")",
                "",
                "java.lang.ClassLoader.defineClass(Ljava/lang/String;[BII)Ljava/lang/Class;",
                "file.getOriginalFilename()",
                "verifySignature(pluginJar)"));
        fixtures.put("弱加密算法检测", new Fixture(
                "java.security.MessageDigest.getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;",
                "\"MD5\"",
                "",
                "javax.crypto.Cipher.getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;",
                "\"DES\"",
                "AES/GCM/NoPadding"));
        fixtures.put("弱随机数检测", new Fixture(
                "java.util.Random.nextInt()I",
                "java.util.Random.<init>",
                "",
                "java.lang.Math.random()D",
                "java.util.Random.<init>",
                "java.security.SecureRandom secureRandom = new java.security.SecureRandom()"));
        fixtures.put("CRLF注入检测", new Fixture(
                "javax.servlet.http.HttpServletResponse.setHeader(Ljava/lang/String;Ljava/lang/String;)V",
                "request.getParameter(\"value\")",
                "",
                "org.springframework.http.HttpHeaders.add(Ljava/lang/String;Ljava/lang/String;)V",
                "request.getHeader(\"value\")",
                "encodeForHTTP(input)"));
        fixtures.put("硬编码凭据检测", new Fixture(
                "javax.crypto.spec.SecretKeySpec.<init>([BLjava/lang/String;)V",
                "\"0123456789abcdef0123456789abcdef\"",
                "",
                "java.util.Properties.setProperty(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/Object;",
                "\"0123456789abcdef0123456789abcdef\"",
                "System.getenv(\"APP_SECRET\")"));

        assertEquals(DefaultSastRuleCatalog.definitions().size(), fixtures.size());
        for (DefaultSastRuleCatalog.Definition definition : DefaultSastRuleCatalog.definitions()) {
            Fixture fixture = fixtures.get(definition.getRuleName());
            assertTrue(fixture != null, "missing fixture for " + definition.getRuleName());
            assertTrue(isHighConfidence(definition, fixture.positiveSink,
                    fixture.positiveSource, fixture.positiveSanitizer), definition.getRuleName());
            assertFalse(isHighConfidence(definition, fixture.negativeSink,
                    fixture.negativeSource, fixture.negativeSanitizer), definition.getRuleName());
        }
    }

    @Test
    void sqlRuleCoversExtendedRawSqlApisAndSources() {
        DefaultSastRuleCatalog.Definition sql = null;
        for (DefaultSastRuleCatalog.Definition definition : DefaultSastRuleCatalog.definitions()) {
            if ("SQL注入检测".equals(definition.getRuleName())) {
                sql = definition;
                break;
            }
        }
        assertTrue(sql != null);

        Pattern sinks = Pattern.compile(sql.getMethodSinkPattern());
        assertTrue(sinks.matcher("java.sql.Connection.prepareCall(java.lang.String)").matches());
        assertTrue(sinks.matcher("org.springframework.jdbc.core.simple.JdbcClient.sql(java.lang.String)").matches());
        assertTrue(sinks.matcher("org.springframework.r2dbc.core.DatabaseClient.sql(java.lang.String)").matches());
        assertTrue(sinks.matcher("jakarta.persistence.EntityManager.createNativeQuery(java.lang.String)").matches());
        assertTrue(sinks.matcher("org.hibernate.Session.createSelectionQuery(java.lang.String)").matches());
        assertTrue(sinks.matcher("org.jdbi.v3.core.Handle.createUpdate(java.lang.String)").matches());
        assertTrue(sinks.matcher("org.jooq.DSLContext.fetch(java.lang.String)").matches());

        Pattern sources = Pattern.compile(sql.getSourcePattern());
        assertTrue(sources.matcher("@RequestBody SearchRequest request").find());
        assertTrue(sources.matcher("serverRequest.queryParam(\"q\")").find());
    }

    @Test
    void pathTraversalRuleOnlyMatchesActualReadSinks() {
        DefaultSastRuleCatalog.Definition pathRule = DefaultSastRuleCatalog.findByName("路径遍历检测");
        assertTrue(pathRule != null);

        Pattern sinks = Pattern.compile(pathRule.getMethodSinkPattern());
        assertTrue(sinks.matcher("java.nio.file.Files.readAllBytes(java.nio.file.Path)").matches());
        assertTrue(sinks.matcher("java.io.FileReader.<init>(java.lang.String)").matches());
        assertTrue(sinks.matcher("org.springframework.core.io.FileSystemResource.getInputStream()").matches());
        assertTrue(sinks.matcher("org.springframework.core.io.FileSystemResource.getContentAsByteArray()").matches());
        assertFalse(sinks.matcher("java.nio.file.Paths.get(java.lang.String)").matches());
        assertFalse(sinks.matcher("java.io.File.<init>(java.lang.String)").matches());
        assertFalse(sinks.matcher("org.springframework.core.io.FileSystemResource.<init>(java.lang.String)").matches());
        assertFalse(sinks.matcher("org.springframework.core.io.FileSystemResource.getFile()").matches());
        assertFalse(sinks.matcher("org.springframework.core.io.FileSystemResource.getURL()").matches());
    }

    @Test
    void pathTraversalDefaultUpgradeRecognizesPreviousBroadSink() {
        DefaultSastRuleCatalog.Definition pathRule = DefaultSastRuleCatalog.findByName("路径遍历检测");
        SastRule existing = new SastRule();
        existing.setRuleName("路径遍历检测");
        existing.setMethodSinkPattern(
                "(?:java\\.io\\.(?:File|FileInputStream|RandomAccessFile)\\.(?:<init>|open)"
                        + "|java\\.nio\\.file\\.(?:Files\\.(?:readAllBytes|readString|newInputStream|newBufferedReader)"
                        + "|Paths\\.get)|org\\.springframework\\.core\\.io\\.FileSystemResource\\.<init>).*" );

        assertTrue(DefaultSastRuleCatalog.isManagedDefault(existing, pathRule));
    }

    /**
     * finding 22816 双报整改：Zip Slip 收窄——sink 去掉源 API（ZipEntry/JarEntry.getName），
     * 源语义交 sourcePattern + sourceRequired 强制执行；旧宽 sink（源 API 混进 sink 正则）
     * 必须被识别为托管默认以便升级，普通文件上传链不再命中。
     */
    @Test
    void zipSlipRuleNarrowsSinkAndRequiresZipEntrySource() {
        DefaultSastRuleCatalog.Definition zipRule = DefaultSastRuleCatalog.findByName("Zip Slip检测");
        assertTrue(zipRule != null);
        assertTrue(zipRule.isSourceRequired());

        Pattern sinks = Pattern.compile(zipRule.getMethodSinkPattern());
        assertTrue(sinks.matcher("java.nio.file.Files.copy(java.io.InputStream,java.nio.file.Path)").matches());
        assertTrue(sinks.matcher("java.io.FileOutputStream.<init>(java.io.File)").matches());
        // 源 API 不再是 Sink：链尾恰是 getName 的链不再反向下报
        assertFalse(sinks.matcher("java.util.zip.ZipEntry.getName()Ljava/lang/String;").matches());
        assertFalse(sinks.matcher("java.util.jar.JarEntry.getName()Ljava/lang/String;").matches());

        Pattern sources = Pattern.compile(zipRule.getSourcePattern());
        assertTrue(sources.matcher("ZipEntry.getName").find());
        assertTrue(sources.matcher("zis.getNextEntry()").find());
        // 普通上传链的源形态不命中：MultipartFile 上传由「任意文件写入/文件上传」规则覆盖
        assertFalse(sources.matcher("MultipartFile.getOriginalFilename").find());
        assertFalse(sources.matcher("@RequestParam").find());

        SastRule applied = zipRule.newRule();
        assertTrue(Boolean.TRUE.equals(applied.getSourceRequired()));
    }

    @Test
    void zipSlipDefaultUpgradeRecognizesPreviousBroadSink() {
        DefaultSastRuleCatalog.Definition zipRule = DefaultSastRuleCatalog.findByName("Zip Slip检测");
        SastRule existing = new SastRule();
        existing.setRuleName("Zip Slip检测");
        // 旧宽 sink（源 API 混入，可能落在 method_sink_pattern 或 pattern 列）
        String legacySink = "(?:java\\.util\\.zip\\.ZipEntry\\.getName|java\\.util\\.jar\\.JarEntry\\.getName"
                + "|java\\.nio\\.file\\.Files\\.(?:copy|write|newOutputStream)|java\\.io\\.FileOutputStream\\.<init>).*";
        existing.setMethodSinkPattern(legacySink);
        assertTrue(DefaultSastRuleCatalog.isManagedDefault(existing, zipRule));

        SastRule patternOnlyRow = new SastRule();
        patternOnlyRow.setRuleName("Zip Slip检测");
        patternOnlyRow.setPattern(legacySink.replace("\\.", "."));
        assertTrue(DefaultSastRuleCatalog.isManagedDefault(patternOnlyRow, zipRule));

        // 运营自定义的同名规则不受静默覆盖
        SastRule custom = new SastRule();
        custom.setRuleName("Zip Slip检测");
        custom.setMethodSinkPattern("com\\.mycorp\\.SafeZip\\.extractOnly\\(.*");
        assertFalse(DefaultSastRuleCatalog.isManagedDefault(custom, zipRule));
    }

    private boolean isHighConfidence(DefaultSastRuleCatalog.Definition definition,
                                     String sink,
                                     String source,
                                     String sanitizer) {
        boolean sinkMatches = Pattern.compile(definition.getMethodSinkPattern()).matcher(sink).matches();
        boolean sourceMatches = Pattern.compile(definition.getSourcePattern()).matcher(source).find();
        boolean sanitized = Pattern.compile(definition.getSanitizerPattern()).matcher(sanitizer).find();
        return sinkMatches && sourceMatches && !sanitized;
    }

    private static final class Fixture {
        private final String positiveSink;
        private final String positiveSource;
        private final String positiveSanitizer;
        private final String negativeSink;
        private final String negativeSource;
        private final String negativeSanitizer;

        private Fixture(String positiveSink,
                        String positiveSource,
                        String positiveSanitizer,
                        String negativeSink,
                        String negativeSource,
                        String negativeSanitizer) {
            this.positiveSink = positiveSink;
            this.positiveSource = positiveSource;
            this.positiveSanitizer = positiveSanitizer;
            this.negativeSink = negativeSink;
            this.negativeSource = negativeSource;
            this.negativeSanitizer = negativeSanitizer;
        }
    }
}
