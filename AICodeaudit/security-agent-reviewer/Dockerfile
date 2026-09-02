# syntax=docker/dockerfile:1.7

FROM maven:3.9.9-eclipse-temurin-17 AS build
WORKDIR /app
COPY .mvn/settings.xml ./.mvn/settings.xml
COPY pom.xml ./
COPY src ./src
RUN --mount=type=cache,target=/root/.m2 \
    mvn -q -s .mvn/settings.xml -DskipTests -Dmaven.wagon.http.retryHandler.count=5 package

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=build /app/target/security-agent-reviewer-0.1.0-SNAPSHOT.jar /app/app.jar
EXPOSE 18082
# JAVA_TOOL_OPTIONS 由 compose 注入，JVM 自动识别
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
