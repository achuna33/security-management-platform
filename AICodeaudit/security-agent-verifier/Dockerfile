FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /workspace
COPY pom.xml .
COPY src ./src
RUN mvn -B -DskipTests package

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=build /workspace/target/security-agent-verifier-0.1.0-SNAPSHOT.jar /app/security-agent-verifier.jar
EXPOSE 18084
# JAVA_TOOL_OPTIONS 由 compose 注入，JVM 自动识别
ENTRYPOINT ["java", "-jar", "/app/security-agent-verifier.jar"]
