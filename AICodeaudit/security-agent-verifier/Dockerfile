FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /workspace
RUN mkdir -p /root/.m2 \
    && printf '%s\n' \
      '<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0">' \
      '  <mirrors>' \
      '    <mirror>' \
      '      <id>aliyunmaven</id>' \
      '      <mirrorOf>central</mirrorOf>' \
      '      <name>Aliyun Maven</name>' \
      '      <url>https://maven.aliyun.com/repository/public</url>' \
      '    </mirror>' \
      '  </mirrors>' \
      '</settings>' \
      > /root/.m2/settings.xml
COPY pom.xml .
COPY src ./src
RUN mvn -B -DskipTests package

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=build /workspace/target/security-agent-verifier-0.1.0-SNAPSHOT.jar /app/security-agent-verifier.jar
EXPOSE 18084
# JAVA_TOOL_OPTIONS 由 compose 注入，JVM 自动识别
ENTRYPOINT ["java", "-jar", "/app/security-agent-verifier.jar"]
