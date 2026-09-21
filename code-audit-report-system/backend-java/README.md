# 漏洞管理平台 - 后端

## 项目概述
漏洞管理平台后端是一个基于Spring Boot构建的RESTful API服务，为前端应用提供完整的数据支持和业务逻辑处理。该服务负责漏洞数据管理、用户认证、权限控制、报告生成等核心功能。

## 技术栈

- **框架**：Spring Boot 2.7.x
- **语言**：Java 11+
- **持久层**：Spring Data JPA + Hibernate
- **数据库**：MySQL 8.0+
- **安全**：Spring Security + JWT
- **API文档**：SpringDoc OpenAPI
- **构建工具**：Maven 3.6.x+
- **日志**：SLF4J + Logback
- **测试**：JUnit 5 + Mockito

## 核心功能

### 1. 漏洞管理
- 漏洞CRUD操作
- 漏洞状态管理
- 漏洞搜索与筛选
- 漏洞统计分析
- 漏洞导出功能

### 2. 项目管理
- 项目信息管理
- 版本控制
- 项目与漏洞关联

### 3. 用户与权限
- 用户认证与授权
- 角色管理
- 权限控制
- 操作日志

### 4. 报告生成
- 正式 DOCX 审计报告（classpath `templates/模版.docx`）
- 漏洞台账 CSV / DOCX 导入导出
- 数据库「文本模板」仅用于平台文案，不驱动 DOCX 版式

### 5. 系统管理
- 系统参数配置
- 数据备份与恢复
- 系统监控

## 项目结构

```
backend-java/
├── src/
│   ├── main/
│   │   ├── java/com/audit/          # 源代码目录
│   │   │   ├── controller/         # REST控制器
│   │   │   ├── service/            # 业务逻辑层
│   │   │   ├── repository/         # 数据访问层
│   │   │   ├── model/              # 实体类
│   │   │   ├── dto/                # 数据传输对象
│   │   │   ├── config/             # 配置类
│   │   │   ├── security/           # 安全相关
│   │   │   ├── utils/              # 工具类
│   │   │   └── VulnerabilityManagementPlatformApplication.java  # 应用入口
│   │   └── resources/              # 资源文件
│   │       ├── application.properties  # 配置文件
│   │       ├── logback-spring.xml  # 日志配置
│   │       └── db/                 # 数据库脚本
│   └── test/                       # 测试代码
├── pom.xml                         # Maven配置
├── .gitignore                      # Git忽略文件
└── README.md                       # 本文件
```

## 快速开始

### 环境要求

- Java JDK 11 或更高版本
- MySQL 8.0 或更高版本
- Maven 3.6.x 或更高版本

### 安装与运行

#### 1. 数据库准备

```sql
CREATE DATABASE vulnerability_management_platform CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'dev_user'@'localhost' IDENTIFIED BY 'your_password';
GRANT ALL PRIVILEGES ON vulnerability_management_platform.* TO 'dev_user'@'localhost';
FLUSH PRIVILEGES;
```

#### 2. 配置文件修改

编辑 `src/main/resources/application.properties` 文件，配置数据库连接：

```properties
spring.datasource.url=jdbc:mysql://localhost:3306/vulnerability_management_platform?useSSL=false&serverTimezone=Asia/Shanghai&characterEncoding=utf-8
spring.datasource.username=dev_user
spring.datasource.password=your_password
```

#### 3. 运行应用

```bash
# 使用Maven运行
mvn spring-boot:run

# 或构建JAR包后运行
mvn clean package -DskipTests
java -jar target/vulnerability-management-platform-1.0.0.jar
```

### 访问服务

- API基础路径：http://localhost:8080/api
- Swagger文档：http://localhost:8080/swagger-ui.html
- 健康检查：http://localhost:8080/actuator/health

## API文档

系统使用SpringDoc OpenAPI自动生成API文档，启动服务后可通过以下地址访问：

- Swagger UI：http://localhost:8080/swagger-ui.html
- OpenAPI JSON：http://localhost:8080/v3/api-docs

## 开发指南

### 待办完成即更新台账（强制）

任务达到验收标准后，必须同步更新仓库根目录 `TODO.md`：改状态、写完成内容与验证结果、追加「提交记录」。只合代码不回写台账视为未完成。详见 [`CONTRIBUTING.md`](../CONTRIBUTING.md)。

### 代码规范

- 遵循Java编码规范
- 使用Lombok简化代码
- 分层架构设计
- 接口与实现分离

### 开发流程

1. **创建实体类**：在 `model` 包中创建JPA实体
2. **创建Repository**：在 `repository` 包中创建数据访问接口
3. **创建Service**：在 `service` 包中实现业务逻辑
4. **创建Controller**：在 `controller` 包中暴露REST接口
5. **添加配置**：在 `config` 包中添加必要的配置

### 示例代码

#### 实体类

```java
@Entity
@Table(name = "vulnerabilities")
@Data
@NoArgsConstructor
@AllArgsConstructor
public class Vulnerability {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    
    @Column(nullable = false)
    private String title;
    
    @Column(columnDefinition = "TEXT")
    private String description;
    
    @Enumerated(EnumType.STRING)
    private VulnerabilityStatus status;
    
    // 其他字段...
}
```

#### Repository接口

```java
@Repository
public interface VulnerabilityRepository extends JpaRepository<Vulnerability, Long> {
    List<Vulnerability> findByStatus(VulnerabilityStatus status);
    Page<Vulnerability> findByProjectId(Long projectId, Pageable pageable);
    List<Vulnerability> findByCreatedAtBetween(LocalDateTime startDate, LocalDateTime endDate);
}
```

#### Service实现

```java
@Service
@Transactional
public class VulnerabilityServiceImpl implements VulnerabilityService {
    
    @Autowired
    private VulnerabilityRepository vulnerabilityRepository;
    
    @Override
    public Vulnerability saveVulnerability(Vulnerability vulnerability) {
        return vulnerabilityRepository.save(vulnerability);
    }
    
    @Override
    public Optional<Vulnerability> getVulnerabilityById(Long id) {
        return vulnerabilityRepository.findById(id);
    }
    
    // 其他方法...
}
```

#### REST控制器

```java
@RestController
@RequestMapping("/api/vulnerabilities")
@CrossOrigin(origins = "*")
public class VulnerabilityController {
    
    @Autowired
    private VulnerabilityService vulnerabilityService;
    
    @GetMapping("/{id}")
    public ResponseEntity<Vulnerability> getVulnerability(@PathVariable Long id) {
        Optional<Vulnerability> vulnerability = vulnerabilityService.getVulnerabilityById(id);
        return vulnerability.map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.notFound().build());
    }
    
    @PostMapping
    public ResponseEntity<Vulnerability> createVulnerability(@RequestBody Vulnerability vulnerability) {
        Vulnerability savedVulnerability = vulnerabilityService.saveVulnerability(vulnerability);
        return ResponseEntity.status(HttpStatus.CREATED).body(savedVulnerability);
    }
    
    // 其他接口...
}
```

## 测试

### 单元测试

```bash
# 运行所有单元测试
mvn test

# 运行特定测试类
mvn test -Dtest=VulnerabilityServiceTest

# 运行特定测试方法
mvn test -Dtest=VulnerabilityServiceTest#testSaveVulnerability
```

### 集成测试

```bash
# 运行集成测试
mvn verify -DskipUnitTests
```

## 数据库配置

### 初始化脚本

系统启动时会自动执行数据库初始化脚本，创建必要的表结构和初始数据。

### 配置说明

主要配置项在 `application.properties` 中：

```properties
# 数据库连接
spring.datasource.url=jdbc:mysql://localhost:3306/code_audit_report_system?useSSL=false&serverTimezone=Asia/Shanghai&characterEncoding=utf-8
spring.datasource.username=audit_user
spring.datasource.password=your_password

# JPA配置
spring.jpa.hibernate.ddl-auto=update
spring.jpa.show-sql=true
spring.jpa.properties.hibernate.dialect=org.hibernate.dialect.MySQL8Dialect

# 服务器配置
server.port=8080

# JWT配置
jwt.secret=your_secret_key
jwt.expiration=86400000
```

## 生产环境部署

### 1. 使用Maven构建

```bash
mvn clean package -DskipTests
```

### 2. 运行JAR包

```bash
java -jar target/vulnerability-management-platform-1.0.0.jar
```

### 3. 使用Docker部署

创建 `Dockerfile`：

```dockerfile
FROM openjdk:11-jre-slim
WORKDIR /app
COPY target/vulnerability-management-platform-1.0.0.jar app.jar
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
```

构建并运行：

```bash
docker build -t vulnerability-management-backend .
docker run -d -p 8080:8080 --name vulnerability-management-backend vulnerability-management-backend
```

### 4. 使用Docker Compose

创建 `docker-compose.yml`：

```yaml
version: '3'

services:
  db:
    image: mysql:8.0
    environment:
      MYSQL_DATABASE: vulnerability_management_platform
      MYSQL_USER: audit_user
      MYSQL_PASSWORD: your_password
      MYSQL_ROOT_PASSWORD: root_password
    volumes:
      - mysql_data:/var/lib/mysql
    ports:
      - "3306:3306"

  backend:
    build: .
    ports:
      - "8080:8080"
    depends_on:
      - db
    environment:
      SPRING_DATASOURCE_URL: jdbc:mysql://db:3306/vulnerability_management_platform?useSSL=false&serverTimezone=Asia/Shanghai
      SPRING_DATASOURCE_USERNAME: audit_user
      SPRING_DATASOURCE_PASSWORD: your_password

volumes:
  mysql_data:
```

启动服务：

```bash
docker-compose up -d
```

## 监控与维护

### 健康检查

- 访问：http://localhost:8080/actuator/health

### 日志管理

日志文件默认存储在 `logs/` 目录下：
- `info.log`：信息日志
- `error.log`：错误日志

### 常见问题

1. **数据库连接失败**
   - 检查数据库服务是否运行
   - 检查连接配置是否正确
   - 检查数据库用户权限

2. **端口被占用**
   - 修改 `application.properties` 中的 `server.port`
   - 或停止占用该端口的进程

3. **启动失败**
   - 查看日志文件获取详细错误信息
   - 检查依赖是否正确
   - 检查配置文件

## 版本历史

- v1.0.0 (2026-01-04)：初始版本发布

## 联系方式

如有问题或建议，请联系后端开发团队：backend-dev@example.com

---

**最后更新**：2026-01-04