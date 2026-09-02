package com.audit.config;

import com.audit.model.OwaspTop10;
import com.audit.repository.OwaspTop10Repository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

@Component
public class OwaspTop10Seed implements CommandLineRunner {
    private static final Logger logger = LoggerFactory.getLogger(OwaspTop10Seed.class);
    
    @Autowired
    private OwaspTop10Repository owaspTop10Repository;
    
    @Override
    public void run(String... args) {
        // 检查是否已存在OWASP Top 10数据
        if (owaspTop10Repository.count() == 0) {
            logger.info("Initializing OWASP Top 10 2021 data...");
            
            // OWASP Top 10 2021数据
            List<OwaspTop10> vulnerabilities = new ArrayList<>();
            vulnerabilities.add(new OwaspTop10(null, "A1", "失效的访问控制", "访问控制强制执行不力，导致攻击者能够访问未经授权的功能或数据，例如访问其他用户的账户、查看敏感文件、修改数据、更改访问权限等。", "高", "1. 实现适当的访问控制检查，确保用户只能访问其授权的资源。\n2. 使用基于角色的访问控制(RBAC)。\n3. 对所有特权操作使用多因素认证。\n4. 确保会话管理安全，包括适当的超时和令牌轮换。\n5. 验证所有API请求的访问控制。", "攻击者可能通过修改URL参数、绕过UI限制或直接访问API端点来访问其他用户的账户。例如，如果一个应用允许用户通过访问 /user/123 来查看自己的资料，但没有验证用户是否有权访问该ID，攻击者可以尝试访问 /user/456 来查看其他用户的资料。", null, null));
            vulnerabilities.add(new OwaspTop10(null, "A2", "加密机制失效", "加密机制配置不当或实现有误，导致敏感数据泄露或被篡改。这包括使用弱加密算法、不安全的密钥管理、未加密的传输和存储等。", "高", "1. 使用强大的加密算法（如AES-256）和哈希函数（如SHA-256）。\n2. 确保安全的密钥管理，包括适当的密钥生成、存储和轮换。\n3. 对所有敏感数据在传输和存储时进行加密。\n4. 禁用不安全的加密协议和密码套件。\n5. 定期审查加密实现和配置。", "攻击者可能利用弱加密算法破解密码或敏感数据。例如，如果一个应用使用DES算法（56位密钥）加密用户密码，攻击者可以通过暴力破解获取明文密码。另一个例子是在传输敏感数据时使用未加密的HTTP协议，攻击者可以通过网络嗅探获取数据。", null, null));
            vulnerabilities.add(new OwaspTop10(null, "A3", "注入漏洞", "攻击者将恶意代码插入到应用中，当应用执行这些代码时，会导致未授权访问、数据泄露或应用崩溃。常见的注入类型包括SQL注入、NoSQL注入、OS命令注入和LDAP注入等。", "高", "1. 使用参数化查询或预处理语句防止SQL注入。\n2. 对所有用户输入进行严格验证和过滤。\n3. 实施最小权限原则，限制应用对数据库和系统资源的访问权限。\n4. 使用输入验证库和框架。\n5. 定期进行安全测试，包括静态代码分析和渗透测试。", "SQL注入示例：攻击者可能在登录表单中输入用户名 ' OR '1'='1' -- ，如果应用直接将输入拼接到SQL查询中，生成的查询将是 SELECT * FROM users WHERE username = '' OR '1'='1' --' AND password = '...' ，这将返回所有用户记录，使攻击者无需密码即可登录。", null, null));
            vulnerabilities.add(new OwaspTop10(null, "A4", "不安全的设计", "应用设计中存在安全缺陷，导致安全控制不足或缺失。这包括缺乏威胁建模、不安全的默认设置、功能设计不当等。", "中", "1. 在设计阶段进行威胁建模。\n2. 实施安全的默认配置。\n3. 遵循最小权限原则。\n4. 设计安全的API和功能。\n5. 定期审查设计和架构的安全性。", "一个常见的不安全设计示例是密码重置功能，如果应用允许通过简单的安全问题（如母亲的姓氏）重置密码，攻击者可以通过社会工程学获取这些信息并重置用户密码。另一个例子是不安全的文件上传功能，允许用户上传可执行文件。", null, null));
            vulnerabilities.add(new OwaspTop10(null, "A5", "安全配置错误", "应用或其组件的安全配置不当，包括默认配置、过度权限、未修补的漏洞、错误的安全设置等。", "高", "1. 实施安全的默认配置。\n2. 禁用不必要的功能和服务。\n3. 定期更新和修补系统和组件。\n4. 使用最小权限原则配置用户和服务。\n5. 实施严格的配置管理流程。", "一个常见的安全配置错误是数据库使用默认用户名和密码（如admin/admin），攻击者可以轻松猜测并访问数据库。另一个例子是Web服务器配置为显示详细的错误信息，泄露应用内部结构和敏感信息。", null, null));
            vulnerabilities.add(new OwaspTop10(null, "A6", "易受攻击和过时的组件", "应用使用了已知存在漏洞的组件或库，攻击者可以利用这些漏洞获取未授权访问、数据泄露或系统控制。", "高", "1. 建立组件清单并定期更新。\n2. 监控安全公告，及时更新有漏洞的组件。\n3. 移除不再使用的组件。\n4. 使用组件扫描工具检测漏洞。\n5. 实施自动化的组件更新流程。", "攻击者可能利用已知漏洞的组件获取系统访问权限。例如，如果一个应用使用了存在远程代码执行漏洞的旧版本Struts框架，攻击者可以发送特制的请求执行任意代码。", null, null));
            vulnerabilities.add(new OwaspTop10(null, "A7", "身份认证和会话管理失效", "身份认证和会话管理机制的实现存在缺陷，导致攻击者能够绕过认证、窃取会话令牌或冒充其他用户。", "高", "1. 实施强密码策略和多因素认证。\n2. 确保安全的会话管理，包括适当的会话超时、令牌生成和存储。\n3. 防止会话固定攻击。\n4. 使用安全的密码哈希算法和盐值。\n5. 定期测试身份认证和会话管理机制。", "攻击者可能通过会话固定攻击窃取用户会话。例如，攻击者可以获取一个有效但未认证的会话ID，然后诱导用户使用该ID登录，之后攻击者可以使用相同的ID访问用户账户。", null, null));
            vulnerabilities.add(new OwaspTop10(null, "A8", "软件和数据完整性失效", "应用未能验证软件或数据的完整性，导致攻击者能够篡改应用、注入恶意代码或修改数据。", "中", "1. 使用数字签名验证软件和数据的完整性。\n2. 实施安全的软件更新机制。\n3. 对所有数据变更进行审计和验证。\n4. 确保供应链安全。\n5. 定期测试完整性控制措施。", "攻击者可能通过篡改应用更新包注入恶意代码。例如，如果一个应用允许自动更新但不验证更新包的数字签名，攻击者可以拦截更新请求并提供恶意更新包，当应用安装该更新包时，攻击者可以获取系统访问权限。", null, null));
            vulnerabilities.add(new OwaspTop10(null, "A9", "安全日志和监控失效", "应用未能充分记录安全事件和监控系统活动，导致攻击者能够在不被发现的情况下进行攻击，延长攻击窗口并增加损失。", "中", "1. 实施全面的日志记录，包括安全事件、用户活动和系统操作。\n2. 确保日志的完整性和不可篡改性。\n3. 配置适当的日志级别和保留策略。\n4. 实施实时监控和告警机制。\n5. 定期审查日志和监控数据。", "攻击者可能在系统中进行长期的攻击活动而不被发现。例如，如果一个应用没有记录登录失败尝试，攻击者可以进行暴力破解攻击而不被察觉。另一个例子是没有监控敏感数据的访问，导致数据泄露很长时间后才被发现。", null, null));
            vulnerabilities.add(new OwaspTop10(null, "A10", "服务端请求伪造", "攻击者诱导应用从受信任的服务器发送恶意请求，导致服务器访问未经授权的资源或执行未授权操作。", "中", "1. 对所有外部请求的URL和参数进行严格验证和白名单过滤。\n2. 限制服务器可以访问的网络资源。\n3. 实施网络级别的访问控制。\n4. 对请求超时和大小进行限制。\n5. 定期测试应用的SSRF漏洞。", "攻击者可能通过诱导应用访问内部网络资源获取敏感信息。例如，如果一个应用允许用户提供URL并返回该URL的内容，攻击者可以提供指向内部服务器的URL（如 http://localhost/admin 或 http://192.168.1.100:8080），获取内部网络信息。", null, null));
            
            owaspTop10Repository.saveAll(vulnerabilities);
            logger.info("Successfully initialized {} OWASP Top 10 2021 vulnerabilities", vulnerabilities.size());
        } else {
            logger.info("OWASP Top 10 data already exists, skipping initialization");
        }
    }
}