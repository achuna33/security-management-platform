package com.codeaudit.code_audit_backend.analysis.rule;

import com.codeaudit.code_audit_backend.entity.SastRule;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Versioned default rules for the INTERNAL/INTERNAL_FAST Java engine.
 */
public final class DefaultSastRuleCatalog {

    /**
     * 版本 3：新增 sourceRequired（源语义强制）——sourcePattern 从「记档」变为
     * sourceRequired 规则的落库闸门条件（Zip Slip 收窄：sink 去源 API，源必须命中压缩包条目 API）。
     */
    public static final int SCHEMA_VERSION = 3;

    /**
     * This was published by an earlier catalog revision.  It treated path
     * construction as a file-read sink and therefore needs to be recognized
     * when the operator clicks "initialize defaults" so the tightened rule is
     * applied to the managed default instead of being preserved as a custom
     * rule.
     */
    private static final String LEGACY_PATH_TRAVERSAL_SINK =
            "(?:java\\.io\\.(?:File|FileInputStream|RandomAccessFile)\\.(?:<init>|open)"
                    + "|java\\.nio\\.file\\.(?:Files\\.(?:readAllBytes|readString|newInputStream|newBufferedReader)"
                    + "|Paths\\.get)|org\\.springframework\\.core\\.io\\.FileSystemResource\\.<init>).*";

    /**
     * 另一历史变体：同上但末尾追加了 sendRedirect（开放重定向）。开放重定向已由独立的
     * 「开放重定向检测」规则覆盖，该变体同样应被升级为只读 sink 的新版路径遍历规则。
     */
    private static final String LEGACY_PATH_TRAVERSAL_SINK_WITH_REDIRECT =
            "(?:java\\.io\\.(?:File|FileInputStream|RandomAccessFile)\\.(?:<init>|open)"
                    + "|java\\.nio\\.file\\.(?:Files\\.(?:readAllBytes|readString|newInputStream|newBufferedReader)"
                    + "|Paths\\.get)|org\\.springframework\\.core\\.io\\.FileSystemResource\\.<init>"
                    + "|javax\\.servlet\\.http\\.HttpServletResponse\\.sendRedirect).*";

    /**
     * 另一历史变体：「任意文件写入检测」的宽 sink 曾包含 MultipartFile.transferTo，
     * 与「文件上传漏洞检测」在 transferTo 链上双报。该变体应被升级为收窄后的
     * 新版写入规则（transferTo 由上传规则独占）。
     */
    private static final String LEGACY_ARBITRARY_WRITE_SINK =
            "(?:java\\.io\\.(?:FileOutputStream|FileWriter|PrintWriter|RandomAccessFile)\\.<init>"
                    + "|java\\.nio\\.file\\.Files\\.(?:write|writeString|copy|move|newOutputStream|createFile|createDirectory)"
                    + "|org\\.springframework\\.web\\.multipart\\.MultipartFile\\.transferTo).*";

    /**
     * 又一历史变体（finding 22816 双报整改）：「Zip Slip 检测」的宽 sink 把源 API
     * （ZipEntry/JarEntry.getName）与通用写入 API 混进同一个正则，且 sourcePattern 从不
     * 被执行——任何写到 Files.copy/FileOutputStream 的链都命中（普通文件上传链双报），
     * 链尾恰是 getName 的链也反向下报。该变体应被升级为「收窄 sink + sourceRequired」
     * 的新版 Zip Slip 规则（源必须是压缩包条目 API）。
     */
    private static final String LEGACY_ZIP_SLIP_SINK =
            "(?:java\\.util\\.zip\\.ZipEntry\\.getName|java\\.util\\.jar\\.JarEntry\\.getName"
                    + "|java\\.nio\\.file\\.Files\\.(?:copy|write|newOutputStream)"
                    + "|java\\.io\\.FileOutputStream\\.<init>).*";

    private static final List<Definition> DEFINITIONS = Collections.unmodifiableList(Arrays.asList(
            new Definition(
                    "SQL注入检测",
                    "检测不可信输入进入 JDBC 或 Spring JDBC 执行 API 的 SQL 注入风险",
                    "SQL_INJECTION",
                    "CRITICAL",
                    "SELECT.*FROM.*WHERE.*=.*\\$",
                    "(?:java\\.sql\\.(?:Statement|PreparedStatement|CallableStatement)\\.(?:execute|executeQuery|executeUpdate|executeLargeUpdate|addBatch)"
                            + "|java\\.sql\\.Connection\\.(?:prepareStatement|prepareCall)"
                            + "|org\\.springframework\\.jdbc\\..*\\.(?:query|queryForObject|queryForList|queryForMap|update|batchUpdate|execute|sql)"
                            + "|org\\.springframework\\.r2dbc\\..*\\.(?:sql|execute)"
                            + "|(?:jakarta|javax)\\.persistence\\.EntityManager\\.(?:createQuery|createNativeQuery|createNamedQuery|createStoredProcedureQuery)"
                            + "|org\\.hibernate\\..*\\.(?:createQuery|createNativeQuery|createMutationQuery|createSelectionQuery)"
                            + "|org\\.jdbi\\..*\\.(?:createQuery|createUpdate|execute)"
                            + "|org\\.jooq\\.DSLContext\\.(?:fetch|execute|resultQuery)).*",
                    "(?:getParameter|getHeader|getCookies|getInputStream|queryParam|pathVariable"
                            + "|@RequestParam|@PathVariable|@RequestBody|@RequestHeader|@CookieValue|@QueryParam|@FormParam"
                            + "|@PathParam|@HeaderParam|@WebServlet)",
                    "(?:setString|setInt|setLong|setObject)",
                    "SELECT.*FROM.*WHERE.*=.*\\$"),
            new Definition(
                    "MyBatis-Plus动态SQL注入检测",
                    "检测 QueryWrapper/UpdateWrapper 的 last/apply/having/orderByXxx 拼接或变量直传绕过参数化的注入风险"
                            + "（原型：JeecgBoot SysAnnouncementSendController.last 拼接）",
                    "SQL_INJECTION",
                    "HIGH",
                    "\\.last\\s*\\(\\s*\"[^\"]*\"\\s*\\+",
                    "(?:com\\.baomidou\\.mybatisplus\\.core\\.conditions\\..*\\.(?:last|apply|having|orderByAsc|orderByDesc)).*",
                    "(?:getParameter|getHeader|@RequestParam|@PathVariable|@RequestBody|getString|get\\()",
                    "(?:checkSql|sqlFilter|validate\\w+|ALLOWED_\\w+)",
                    "\\.last\\s*\\(\\s*\"[^\"]*\"\\s*\\+"),
            new Definition(
                    "XSS攻击检测",
                    "检测不可信输入写入 HTTP/HTML 输出 API 的跨站脚本风险",
                    "XSS",
                    "HIGH",
                    "<script>.*<\\/script>",
                    "java\\.io\\.(?:PrintWriter|Writer)\\.(?:print|println|write|append).*",
                    "(?:getParameter|getHeader|@RequestParam|@PathVariable|@RequestBody"
                            + "|@QueryParam|@FormParam|@PathParam|@HeaderParam)",
                    "(?:escapeHtml|encodeForHTML|HtmlUtils\\.htmlEscape|StringEscapeUtils\\.escapeHtml)",
                    "<script>.*<\\/script>"),
            new Definition(
                    "命令注入检测",
                    "检测不可信输入进入 Runtime 或 ProcessBuilder 的命令注入风险",
                    "COMMAND_INJECTION",
                    "CRITICAL",
                    "Runtime\\.getRuntime\\(\\)\\.exec",
                    "(?:java\\.lang\\.Runtime\\.exec|java\\.lang\\.ProcessBuilder\\.(?:start|startPipeline)).*",
                    "(?:getParameter|getHeader|@RequestParam|@PathVariable|@RequestBody"
                            + "|@QueryParam|@FormParam|@PathParam|@HeaderParam)",
                    "(?:allowlist|whitelist|validateCommand|validateArgument)",
                    "Runtime\\.getRuntime\\(\\)\\.exec"),
            new Definition(
                    "文件上传漏洞检测",
                    "检测上传文件名或路径进入 MultipartFile.transferTo 的任意文件写入风险",
                    "ARBITRARY_FILE_UPLOAD",
                    "HIGH",
                    "MultipartFile.*transferTo",
                    "org\\.springframework\\.web\\.multipart\\.MultipartFile\\.transferTo.*",
                    "(?:getOriginalFilename|getName|@RequestParam)",
                    "(?:normalize|toRealPath|getCanonicalPath|FilenameUtils\\.getName)",
                    "MultipartFile.*transferTo"),
            new Definition(
                    "路径遍历检测",
                    "仅检测不可信路径进入实际文件读取或文件资源 API 的路径遍历风险；路径构造、存在性检查和写入由其他规则覆盖",
                    "PATH_TRAVERSAL",
                    "HIGH",
                    "(?:FileInputStream|Files\\.readAllBytes|Paths\\.get)",
                    "(?:java\\.io\\.(?:FileInputStream|FileReader|RandomAccessFile)\\.<init>"
                            + "|java\\.nio\\.file\\.Files\\.(?:readAllBytes|readAllLines|readString|newInputStream|newBufferedReader|lines)"
                            + "|org\\.springframework\\.core\\.io\\.FileSystemResource\\.(?:getInputStream|getContentAsByteArray|getContentAsString)).*",
                    "(?:getParameter|getHeader|getPathInfo|getRequestURI|@RequestParam|@PathVariable|@RequestBody"
                            + "|@QueryParam|@FormParam|@PathParam|@HeaderParam)",
                    "(?:normalize|toRealPath|getCanonicalPath|PathUtils\\.safeJoin|FilenameUtils\\.getName|startsWith)",
                    "(?:\\.\\./|\\.\\.\\\\|Files\\.readAllBytes|Paths\\.get|FileInputStream)"),
            new Definition(
                    "任意文件写入检测",
                    "检测不可信文件名或路径进入文件写入、复制、移动 API 的任意文件写入风险；MultipartFile.transferTo 上传链路由「文件上传漏洞检测」独立覆盖，本规则不再重复匹配",
                    "ARBITRARY_FILE_WRITE",
                    "HIGH",
                    "(?:FileOutputStream|FileWriter|Files\\.write)",
                    "(?:java\\.io\\.(?:FileOutputStream|FileWriter|PrintWriter|RandomAccessFile)\\.<init>|java\\.nio\\.file\\.Files\\.(?:write|writeString|copy|move|newOutputStream|createFile|createDirectory)).*",
                    "(?:getParameter|getHeader|getOriginalFilename|getName|@RequestParam|@PathVariable|@RequestBody)",
                    "(?:normalize|toRealPath|getCanonicalPath|PathUtils\\.safeJoin|FilenameUtils\\.getName|startsWith)",
                    "(?:Files\\.write|FileOutputStream|FileWriter)"),
            new Definition(
                    "不安全反序列化检测",
                    "检测不可信数据进入 JDK、XMLDecoder 或 SnakeYAML 反序列化 API 的远程代码执行风险",
                    "UNSAFE_DESERIALIZATION",
                    "CRITICAL",
                    "ObjectInputStream.*readObject",
                    "(?:java\\.io\\.ObjectInputStream\\.readObject|java\\.beans\\.XMLDecoder\\.readObject|org\\.yaml\\.snakeyaml\\.Yaml\\.(?:load|loadAs|loadAll)|com\\.esotericsoftware\\.kryo\\.Kryo\\.readClassAndObject).*",
                    "(?:getInputStream|getReader|getParameter|getHeader|@RequestBody|ServletInputStream)",
                    "(?:ObjectInputFilter|ValidatingObjectInputStream|resolveClass|allowlist|whitelist|SerialKiller)",
                    "(?:ObjectInputStream|XMLDecoder|Yaml\\.load|readObject)"),
            new Definition(
                    "Fastjson反序列化检测",
                    "检测不可信 JSON 进入 Fastjson 反序列化 API 且可能触发 autoType 的风险",
                    "UNSAFE_DESERIALIZATION",
                    "CRITICAL",
                    "JSON\\.parseObject",
                    "com\\.alibaba\\.fastjson\\.JSON\\.(?:parse|parseObject|parseArray).*",
                    "(?:getInputStream|getReader|getParameter|getHeader|@RequestBody)",
                    "(?:Feature\\.DisableSpecialKeyDetect|ParserConfig\\.getGlobalInstance\\(\\)\\.setAutoTypeSupport\\(false\\)|safeMode|allowlist)",
                    "(?:JSON\\.parse|JSON\\.parseObject|@type)"),
            new Definition(
                    "XStream反序列化检测",
                    "检测不可信 XML 进入 XStream 反序列化 API 的对象注入风险",
                    "UNSAFE_DESERIALIZATION",
                    "CRITICAL",
                    "XStream.*fromXML",
                    "com\\.thoughtworks\\.xstream\\.XStream\\.(?:fromXML|unmarshal).*",
                    "(?:getInputStream|getReader|getParameter|getHeader|@RequestBody)",
                    "(?:XStream\\.setupDefaultSecurity|allowTypes|allowTypesByWildcard|denyTypes)",
                    "(?:XStream|fromXML|unmarshal)"),
            new Definition(
                    "SSRF漏洞检测",
                    "检测不可信 URL 进入服务端出站 HTTP 请求 API 的 SSRF 风险",
                    "SSRF",
                    "HIGH",
                    "java\\.net\\.URL\\.<init>",
                    "(?:java\\.net\\.(?:URL|URI)\\.(?:<init>|create)|java\\.net\\.HttpURLConnection\\.connect|java\\.net\\.http\\.HttpClient\\.send|org\\.apache\\.http\\.client\\.HttpClient\\.execute|org\\.springframework\\.web\\.client\\.RestTemplate\\.(?:getForObject|getForEntity|postForObject|exchange)|okhttp3\\.OkHttpClient\\.newCall).*",
                    "(?:getParameter|getHeader|@RequestParam|@PathVariable|@RequestBody)",
                    "(?:allowlistHost|whitelistHost|validateUrl|validateURL|isInternalAddress|InetAddressValidator)",
                    "(?:new URL|URI\\.create|RestTemplate|HttpClient\\.execute|HttpClient\\.send)"),
            new Definition(
                    "表达式注入检测",
                    "检测不可信输入进入 SpEL、JEXL、MVEL 或 OGNL 表达式解析执行 API 的表达式注入风险",
                    "EXPRESSION_INJECTION",
                    "CRITICAL",
                    "ExpressionParser.*parseExpression",
                    "(?:org\\.springframework\\.expression\\.ExpressionParser\\.parseExpression|org\\.apache\\.commons\\.jexl3\\.JexlEngine\\.createExpression|org\\.apache\\.commons\\.jexl3\\.JexlExpression\\.evaluate|org\\.mvel2\\.MVEL\\.(?:eval|compileExpression)|ognl\\.Ognl\\.(?:parseExpression|getValue|setValue)).*",
                    "(?:getParameter|getHeader|@RequestParam|@PathVariable|@RequestBody)",
                    "(?:SimpleEvaluationContext|validateExpression|allowlistExpression|whitelistExpression|escapeExpression)",
                    "(?:parseExpression|MVEL\\.eval|Ognl\\.getValue|createExpression)"),
            new Definition(
                    "LDAP注入检测",
                    "检测不可信输入拼接进入 LDAP 查询过滤器的注入风险",
                    "LDAP_INJECTION",
                    "HIGH",
                    "DirContext\\.search",
                    "(?:javax\\.naming\\.directory\\.(?:DirContext|InitialDirContext)\\.search|org\\.springframework\\.ldap\\.core\\.LdapTemplate\\.search).*",
                    "(?:getParameter|getHeader|@RequestParam|@PathVariable|@RequestBody)",
                    "(?:filterEncode|LdapEncoder\\.filterEncode|encodeForLDAP|escapeLDAPSearchFilter)",
                    "(?:DirContext\\.search|LdapTemplate\\.search|\\(uid=\\$)"),
            new Definition(
                    "XPath注入检测",
                    "检测不可信输入进入 XPath 编译或求值 API 的 XPath 注入风险",
                    "XPATH_INJECTION",
                    "HIGH",
                    "XPath\\.evaluate",
                    "(?:javax\\.xml\\.xpath\\.XPath\\.(?:compile|evaluate)|org\\.dom4j\\.Node\\.selectNodes|org\\.jdom2\\.xpath\\.XPathExpression\\.evaluate).*",
                    "(?:getParameter|getHeader|@RequestParam|@PathVariable|@RequestBody)",
                    "(?:escapeXPath|validateXPath|allowlistXPath|whitelistXPath)",
                    "(?:XPath\\.evaluate|XPath\\.compile|selectNodes)"),
            new Definition(
                    "XXE漏洞检测",
                    "检测 XML 解析器未禁用外部实体导致的 XXE 风险",
                    "XXE",
                    "HIGH",
                    "DocumentBuilderFactory\\.newDocumentBuilder",
                    "(?:javax\\.xml\\.parsers\\.(?:DocumentBuilder|SAXParser)\\.parse|javax\\.xml\\.stream\\.XMLInputFactory\\.createXMLStreamReader|org\\.dom4j\\.io\\.SAXReader\\.read).*",
                    "(?:getInputStream|getReader|@RequestBody|ServletInputStream)",
                    "(?:disallow-doctype-decl|external-general-entities|external-parameter-entities|ACCESS_EXTERNAL_DTD|ACCESS_EXTERNAL_SCHEMA|setFeature)",
                    "(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|SAXReader)"),
            new Definition(
                    "JNDI注入检测",
                    "检测不可信 JNDI 名称进入 InitialContext.lookup 等查找 API 的远程加载风险",
                    "JNDI_INJECTION",
                    "CRITICAL",
                    "InitialContext.*lookup",
                    "(?:javax\\.naming\\.(?:Context|InitialContext|InitialDirContext)\\.lookup|javax\\.naming\\.directory\\.InitialDirContext\\.search).*",
                    "(?:getParameter|getHeader|@RequestParam|@PathVariable|@RequestBody)",
                    "(?:allowlistJndiName|whitelistJndiName|validateJndiName|rejectRemoteJndi)",
                    "(?:InitialContext|lookup\\(|ldap://|rmi://)"),
            new Definition(
                    "JDBC连接注入检测",
                    "检测不可信输入进入 DriverManager.getConnection 或数据源 setUrl/setJdbcUrl 配置 API 的"
                            + " JDBC 连接串注入风险（连接恶意数据库服务器触发 autoDeserialize 反序列化 RCE、"
                            + " allowLoadLocalInfile 任意文件读取、凭据中继）",
                    "JDBC_URL_INJECTION",
                    "CRITICAL",
                    "DriverManager.*getConnection",
                    "(?:java\\.sql\\.DriverManager\\.getConnection"
                            + "|java\\.sql\\.Driver\\.connect"
                            + "|com\\.mysql\\.cj\\.jdbc\\.(?:MysqlDataSource|MysqlConnectionPoolDataSource)\\.(?:setUrl|setURL)"
                            + "|com\\.mysql\\.jdbc\\.(?:MysqlDataSource|MysqlConnectionPoolDataSource)\\.(?:setUrl|setURL)"
                            + "|org\\.postgresql\\.ds\\.(?:PGSimpleDataSource|PGPoolingDataSource)\\.setURL"
                            + "|com\\.zaxxer\\.hikari\\.HikariConfig\\.setJdbcUrl"
                            + "|org\\.apache\\.commons\\.dbcp2\\.BasicDataSource\\.setUrl"
                            + "|com\\.alibaba\\.druid\\.pool\\.(?:DruidAbstractDataSource|DruidDataSource)\\.setUrl"
                            + "|org\\.springframework\\.boot\\.autoconfigure\\.jdbc\\.DataSourceProperties\\.setUrl).*",
                    "(?:getParameter|getHeader|getCookies|getInputStream|queryParam|pathVariable"
                            + "|@RequestParam|@PathVariable|@RequestBody|@RequestHeader|@CookieValue|@QueryParam|@FormParam"
                            + "|@PathParam|@HeaderParam|@WebServlet)",
                    "(?:allowlistJdbcUrl|whitelistJdbcUrl|validateJdbcUrl|isTrustedDatabaseHost|ALLOWED_JDBC_HOSTS)",
                    "(?:DriverManager\\.getConnection|setJdbcUrl|autoDeserialize|allowLoadLocalInfile|queryInterceptors)"),
            new Definition(
                    "NoSQL注入检测",
                    "检测不可信输入进入 MongoDB 查询、聚合或原生命令 API 的 NoSQL 注入风险",
                    "NOSQL_INJECTION",
                    "HIGH",
                    "MongoCollection.*find",
                    "(?:com\\.mongodb\\.client\\.MongoCollection\\.(?:find|aggregate|updateOne|updateMany|deleteOne|deleteMany)|org\\.springframework\\.data\\.mongodb\\.core\\.MongoTemplate\\.(?:find|findOne|aggregate|executeCommand)).*",
                    "(?:getParameter|getHeader|@RequestParam|@PathVariable|@RequestBody)",
                    "(?:validateMongoQuery|allowlistField|sanitizeMongoInput|escapeOperator)",
                    "(?:\\$where|executeCommand|MongoCollection\\.find|MongoTemplate\\.find)"),
            new Definition(
                    "模板注入检测",
                    "检测不可信模板内容进入 FreeMarker、Velocity、Thymeleaf 或 JSP EL 渲染 API 的模板注入风险",
                    "TEMPLATE_INJECTION",
                    "CRITICAL",
                    "Template.*process",
                    "(?:freemarker\\.template\\.Template\\.process|org\\.apache\\.velocity\\.app\\.Velocity\\.(?:evaluate|mergeTemplate)|org\\.thymeleaf\\.TemplateEngine\\.process|javax\\.el\\.ExpressionFactory\\.createValueExpression).*",
                    "(?:getParameter|getHeader|@RequestParam|@PathVariable|@RequestBody)",
                    "(?:validateTemplate|allowlistTemplate|whitelistTemplate|escapeHtml|SimpleEvaluationContext)",
                    "(?:TemplateEngine\\.process|Velocity\\.evaluate|createValueExpression|\\$\\{)"),
            new Definition(
                    "脚本引擎注入检测",
                    "检测不可信输入进入 Java ScriptEngine、GroovyShell 或 BeanShell 动态执行 API 的脚本注入风险",
                    "CODE_EXECUTION",
                    "CRITICAL",
                    "ScriptEngine.*eval",
                    "(?:javax\\.script\\.ScriptEngine\\.eval|groovy\\.lang\\.GroovyShell\\.(?:evaluate|parse)|bsh\\.Interpreter\\.eval).*",
                    "(?:getParameter|getHeader|@RequestParam|@PathVariable|@RequestBody)",
                    "(?:allowlistScript|whitelistScript|validateScript|sandboxScript|disableScripting)",
                    "(?:ScriptEngine\\.eval|GroovyShell\\.evaluate|Interpreter\\.eval)"),
            new Definition(
                    "开放重定向检测",
                    "检测不可信 URL 进入 sendRedirect 或 Location 响应头导致的开放重定向风险",
                    "OPEN_REDIRECT",
                    "MEDIUM",
                    "HttpServletResponse.*sendRedirect",
                    "(?:javax\\.servlet\\.http\\.HttpServletResponse\\.sendRedirect|org\\.springframework\\.web\\.servlet\\.view\\.RedirectView\\.<init>|org\\.springframework\\.web\\.servlet\\.ModelAndView\\.<init>).*",
                    "(?:getParameter|getHeader|@RequestParam|@PathVariable|@RequestBody)",
                    "(?:allowlistRedirect|whitelistRedirect|validateRedirectUrl|isLocalUrl|UriComponentsBuilder)",
                    "(?:sendRedirect|redirect:|Location)"),
            new Definition(
                    "日志注入检测",
                    "检测不可信输入作为日志格式化字符串直接传入日志 API 导致伪造日志行或污染审计记录的风险（调试日志中拼接参数值不属于此范畴）",
                    "LOG_INJECTION",
                    "LOW",
                    "Logger.*(?:info|warn|error)",
                    "(?:org\\.slf4j\\.Logger\\.(?:trace|debug|info|warn|error)|java\\.util\\.logging\\.Logger\\.(?:log|info|warning|severe)).*",
                    "(?:getParameter|getHeader|@RequestParam|@PathVariable|@RequestBody)",
                    "(?:encodeForLog|sanitizeForLog|replaceAll\\(\"(?:\\\\r|\\\\n|\\\\r\\\\n)\"|stripControlChars|replace\\(\"\\\\n\"|replace\\(\"\\\\r\")",
                    "(?:Logger\\.(?:info|warn|error|debug)|log\\()"),
            new Definition(
                    "Zip Slip检测",
                    "检测压缩包条目名称直接拼接到解压目标路径导致的目录穿越写入风险；"
                            + "源语义强制（sourceRequired）：污点必须来自压缩包条目 API，"
                            + "普通文件上传链（MultipartFile → Files.copy）不命中本规则",
                    "ARBITRARY_FILE_WRITE",
                    "HIGH",
                    "ZipEntry.*getName",
                    "(?:java\\.nio\\.file\\.Files\\.(?:copy|write|newOutputStream)|java\\.io\\.FileOutputStream\\.<init>).*",
                    "(?:ZipEntry\\.getName|JarEntry\\.getName|getNextEntry)",
                    "(?:normalize|toRealPath|getCanonicalPath|PathUtils\\.safeJoin|startsWith)",
                    "(?:ZipEntry\\.getName|JarEntry\\.getName|new File\\(.*getName\\()",
                    true),
            new Definition(
                    "JAXB-XXE检测",
                    "检测 JAXB、Transformer 或 SchemaFactory 解析不可信 XML 时未限制外部实体的 XXE 风险",
                    "XXE",
                    "HIGH",
                    "Unmarshaller.*unmarshal",
                    "(?:javax\\.xml\\.bind\\.Unmarshaller\\.unmarshal|javax\\.xml\\.transform\\.TransformerFactory\\.newTransformer|javax\\.xml\\.validation\\.SchemaFactory\\.newSchema).*",
                    "(?:getInputStream|getReader|@RequestBody|ServletInputStream)",
                    "(?:ACCESS_EXTERNAL_DTD|ACCESS_EXTERNAL_SCHEMA|FEATURE_SECURE_PROCESSING|disallow-doctype-decl|setProperty)",
                    "(?:Unmarshaller\\.unmarshal|TransformerFactory|SchemaFactory)"),
            new Definition(
                    "不安全TLS证书校验检测",
                    "检测关闭主机名校验或使用信任所有证书配置导致的中间人攻击风险",
                    "INSECURE_TLS_CONFIG",
                    "HIGH",
                    "HttpsURLConnection.*setHostnameVerifier",
                    "(?:javax\\.net\\.ssl\\.HttpsURLConnection\\.setHostnameVerifier|javax\\.net\\.ssl\\.SSLContext\\.init|org\\.apache\\.http\\.conn\\.ssl\\.NoopHostnameVerifier\\.<init>).*",
                    "(?:TrustAll|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|InsecureTrustManager|X509TrustManager)",
                    "(?:DefaultHostnameVerifier|TrustManagerFactory|getDefault|setEndpointIdentificationAlgorithm)",
                    "(?:setHostnameVerifier|NoopHostnameVerifier|checkServerTrusted|SSLContext\\.init)"),
            new Definition(
                    "反射调用注入检测",
                    "检测不可信类名、方法名进入反射调用链导致任意方法调用的风险",
                    "REFLECTION_INJECTION",
                    "MEDIUM",
                    "Method.*invoke",
                    "(?:java\\.lang\\.Class\\.(?:forName|getMethod|getDeclaredMethod)|java\\.lang\\.reflect\\.Method\\.invoke|org\\.springframework\\.util\\.ReflectionUtils\\.invokeMethod).*",
                    "(?:getParameter|getHeader|@RequestParam|@PathVariable|@RequestBody)",
                    "(?:allowlistClass|whitelistClass|allowlistMethod|whitelistMethod|validateClassName|validateMethodName)",
                    "(?:Class\\.forName|getMethod|Method\\.invoke)"),
            new Definition(
                    "动态类加载检测",
                    "检测不可信路径或 URL 进入 URLClassLoader、ClassLoader.defineClass 等动态类加载 API 的风险",
                    "DYNAMIC_CLASSLOAD",
                    "HIGH",
                    "URLClassLoader.*<init>",
                    "(?:java\\.net\\.URLClassLoader\\.<init>|java\\.lang\\.ClassLoader\\.defineClass|org\\.springframework\\.cglib\\.core\\.ReflectUtils\\.defineClass).*",
                    "(?:getParameter|getHeader|@RequestParam|@PathVariable|@RequestBody|getOriginalFilename)",
                    "(?:allowlistJar|whitelistJar|validateClassPath|verifySignature|trustedPluginDirectory)",
                    "(?:URLClassLoader|defineClass|loadClass)"),
            new Definition(
                    "弱加密算法检测",
                    "检测 MD5、SHA-1、DES、RC4 等弱哈希或弱加密算法使用",
                    "INSECURE_ENCRYPTION",
                    "MEDIUM",
                    "MessageDigest\\.getInstance",
                    "(?:java\\.security\\.MessageDigest\\.getInstance|javax\\.crypto\\.Cipher\\.getInstance|javax\\.crypto\\.Mac\\.getInstance).*",
                    "(?:\"MD5\"|\"SHA-1\"|\"SHA1\"|\"DES\"|\"RC4\"|\"ARCFOUR\"|\"DESede\"|\"Blowfish\")",
                    "(?:SHA-256|SHA-384|SHA-512|AES/GCM|HmacSHA256|HmacSHA512)",
                    "(?:MessageDigest\\.getInstance\\(\"(?:MD5|SHA-?1)\"|Cipher\\.getInstance\\(\"(?:DES|RC4|ARCFOUR))"),
            new Definition(
                    "弱随机数检测",
                    "检测 java.util.Random 或 Math.random 被用于安全敏感上下文（令牌、会话、验证码等）",
                    "WEAK_RANDOMNESS",
                    "HIGH",
                    "java\\.util\\.Random\\.(?:<init>|next.*)",
                    "(?:java\\.util\\.Random\\.(?:<init>|nextInt|nextLong|nextBytes|nextDouble)|java\\.lang\\.Math\\.random).*",
                    "(?:java\\.util\\.Random\\.<init>|java\\.lang\\.Math\\.random)",
                    "(?:java\\.security\\.SecureRandom|SecureRandom\\.getInstanceStrong)",
                    "(?:new Random|Math\\.random|nextInt|nextBytes)"),
            new Definition(
                    "CRLF注入检测",
                    "检测不可信输入未过滤换行符直接写入 HTTP 响应头导致响应拆分或日志伪造的风险",
                    "CRLF_INJECTION",
                    "HIGH",
                    "HttpServletResponse.*setHeader",
                    "(?:javax\\.servlet\\.http\\.HttpServletResponse\\.(?:setHeader|addHeader|setStatus|sendError)"
                            + "|org\\.springframework\\.http\\.HttpHeaders\\.(?:set|add)).*",
                    "(?:getParameter|getHeader|@RequestParam|@PathVariable|@RequestBody)",
                    "(?:replaceAll\\(\"(?:\\\\r|\\\\n|\\\\r\\\\n|%0[dD]|%0[aA])\"|stripControlChars|encodeForHTTP|sanitizeHeaderValue)",
                    "(?:setHeader|addHeader|\\\\r\\\\n|%0[dDaA])"),
            new Definition(
                    "硬编码凭据检测",
                    "检测密码、密钥、Token 等凭据以字符串字面量直接赋值的硬编码风险",
                    "HARDCODED_CREDENTIALS",
                    "HIGH",
                    "(?:password|secret|apiKey|token)\\s*=\\s*\"[^\"]+\"",
                    "(?:java\\.lang\\.String\\.<init>|java\\.util\\.Properties\\.setProperty"
                            + "|org\\.springframework\\.security\\..*\\.password"
                            + "|javax\\.crypto\\.spec\\.SecretKeySpec\\.<init>).*",
                    "(?:\"[A-Za-z0-9+/]{20,}={0,2}\"|\"[A-Fa-f0-9]{32,}\")",
                    "(?:System\\.getenv|System\\.getProperty|@Value|Vault|SecretsManager|KeyStore\\.getInstance)",
                    "(?:password\\s*=\\s*\"|secret\\s*=\\s*\"|apiKey\\s*=\\s*\"|token\\s*=\\s*\")")
    ));

    private DefaultSastRuleCatalog() {
    }

    public static List<Definition> definitions() {
        return DEFINITIONS;
    }

    public static Definition findKnownLegacyRule(SastRule rule) {
        if (rule == null) {
            return null;
        }
        String ruleName = trim(rule.getRuleName());
        String pattern = trim(rule.getPattern());
        for (Definition definition : DEFINITIONS) {
            if (definition.ruleName.equals(ruleName)
                    && patternEquals(definition.legacyPattern, pattern)) {
                return definition;
            }
        }
        return null;
    }

    /**
     * Returns whether an existing row is one of our managed defaults.  The
     * historical path-traversal sink is retained here solely for an explicit
     * default-catalog upgrade; arbitrary same-named custom patterns are still
     * left untouched by the service.
     */
    public static boolean isManagedDefault(SastRule rule, Definition definition) {
        if (rule == null || definition == null
                || !definition.ruleName.equals(trim(rule.getRuleName()))) {
            return false;
        }
        if (definition == findKnownLegacyRule(rule)
                || patternEquals(definition.methodSinkPattern, trim(rule.getMethodSinkPattern()))) {
            return true;
        }
        // 历史行的宽 sink 可能只落在 pattern 列（method_sink_pattern 为空），两列都要识别。
        if ("路径遍历检测".equals(definition.ruleName)
                && (isLegacyPathTraversalSink(trim(rule.getMethodSinkPattern()))
                        || isLegacyPathTraversalSink(trim(rule.getPattern())))) {
            return true;
        }
        if ("任意文件写入检测".equals(definition.ruleName)
                && (isLegacyArbitraryWriteSink(trim(rule.getMethodSinkPattern()))
                        || isLegacyArbitraryWriteSink(trim(rule.getPattern())))) {
            return true;
        }
        // finding 22816 双报整改：Zip Slip 旧宽 sink（源 API 混入 sink 正则）升级为新定义
        return "Zip Slip检测".equals(definition.ruleName)
                && (isLegacyZipSlipSink(trim(rule.getMethodSinkPattern()))
                        || isLegacyZipSlipSink(trim(rule.getPattern())));
    }

    private static boolean isLegacyPathTraversalSink(String value) {
        return value != null && (matchesLegacySink(value, LEGACY_PATH_TRAVERSAL_SINK)
                || matchesLegacySink(value, LEGACY_PATH_TRAVERSAL_SINK_WITH_REDIRECT));
    }

    private static boolean isLegacyZipSlipSink(String value) {
        return value != null && matchesLegacySink(value, LEGACY_ZIP_SLIP_SINK);
    }

    private static boolean isLegacyArbitraryWriteSink(String value) {
        return value != null && matchesLegacySink(value, LEGACY_ARBITRARY_WRITE_SINK);
    }

    /** 历史库行可能存的是未转义形态（java.io. 而非 java\\.io\\.），比较前按 `\\.`→`.` 归一化。 */
    private static boolean matchesLegacySink(String candidate, String legacy) {
        return legacy.equals(candidate) || legacy.replace("\\.", ".").equals(candidate);
    }

    /**
     * 模式串等价比较：完全相等，或归一化 `\\.`→`.` 后相等。
     * 历史库行可能存未转义形态；仍要求整体形状完全一致，不会误吞运营自定义规则。
     */
    private static boolean patternEquals(String expected, String actual) {
        if (expected == null || actual == null) {
            return false;
        }
        return expected.equals(actual) || expected.replace("\\.", ".").equals(actual);
    }

    public static Definition findByName(String ruleName) {
        String normalized = trim(ruleName);
        for (Definition definition : DEFINITIONS) {
            if (definition.ruleName.equals(normalized)) {
                return definition;
            }
        }
        return null;
    }

    private static String trim(String value) {
        return value == null ? null : value.trim();
    }

    public static final class Definition {
        private final String ruleName;
        private final String description;
        private final String ruleType;
        private final String severity;
        private final String legacyPattern;
        private final String methodSinkPattern;
        private final String sourcePattern;
        private final String sanitizerPattern;
        private final String sourceCodePattern;
        /**
         * 源语义强制（Schema v3）：true 时 sourcePattern 参与落库闸门
         * （SastRuleNeo4jEngine#sourcePatternSatisfied）。仅「特定源→特定汇」规则开启——
         * 通用规则的 sourcePattern 是典型源而非完备集合，强制会造成漏报。
         */
        private final boolean sourceRequired;

        private Definition(String ruleName,
                           String description,
                           String ruleType,
                           String severity,
                           String legacyPattern,
                           String methodSinkPattern,
                           String sourcePattern,
                           String sanitizerPattern,
                           String sourceCodePattern) {
            this(ruleName, description, ruleType, severity, legacyPattern, methodSinkPattern,
                    sourcePattern, sanitizerPattern, sourceCodePattern, false);
        }

        private Definition(String ruleName,
                           String description,
                           String ruleType,
                           String severity,
                           String legacyPattern,
                           String methodSinkPattern,
                           String sourcePattern,
                           String sanitizerPattern,
                           String sourceCodePattern,
                           boolean sourceRequired) {
            this.ruleName = ruleName;
            this.description = description;
            this.ruleType = ruleType;
            this.severity = severity;
            this.legacyPattern = legacyPattern;
            this.methodSinkPattern = methodSinkPattern;
            this.sourcePattern = sourcePattern;
            this.sanitizerPattern = sanitizerPattern;
            this.sourceCodePattern = sourceCodePattern;
            this.sourceRequired = sourceRequired;
        }

        public SastRule newRule() {
            SastRule rule = new SastRule();
            rule.setEnabled(true);
            applyTo(rule);
            return rule;
        }

        public void applyTo(SastRule rule) {
            rule.setRuleName(ruleName);
            rule.setRuleDescription(description);
            rule.setLanguage("java");
            rule.setSeverity(severity);
            rule.setRuleType(ruleType);
            rule.setPattern(methodSinkPattern);
            rule.setMethodSinkPattern(methodSinkPattern);
            rule.setSourcePattern(sourcePattern);
            rule.setSanitizerPattern(sanitizerPattern);
            rule.setSourceCodePattern(sourceCodePattern);
            rule.setSourceRequired(sourceRequired);
            rule.setRuleSchemaVersion(SCHEMA_VERSION);
        }

        public boolean isSourceRequired() {
            return sourceRequired;
        }

        public String getRuleName() {
            return ruleName;
        }

        public String getRuleType() {
            return ruleType;
        }

        public String getLegacyPattern() {
            return legacyPattern;
        }

        public String getMethodSinkPattern() {
            return methodSinkPattern;
        }

        public String getSourcePattern() {
            return sourcePattern;
        }

        public String getSanitizerPattern() {
            return sanitizerPattern;
        }

        public String getSourceCodePattern() {
            return sourceCodePattern;
        }
    }
}
