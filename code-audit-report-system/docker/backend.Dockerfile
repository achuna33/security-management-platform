FROM maven:3.9-eclipse-temurin-8 AS build
WORKDIR /build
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
COPY backend-java/pom.xml ./pom.xml
COPY backend-java/src ./src
RUN mvn -B -q package -Dmaven.test.skip=true

FROM eclipse-temurin:8-jre-jammy AS runtime
WORKDIR /app

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -u 1001 -m -s /bin/sh appuser

COPY --from=build /build/target/vulnerability-management-platform.jar /app/app.jar
RUN mkdir -p /app/uploads && chown -R appuser:appuser /app

USER appuser
ENV SPRING_PROFILES_ACTIVE=docker
EXPOSE 8881

HEALTHCHECK --interval=15s --timeout=5s --retries=20 --start-period=120s \
  CMD curl -fsS http://127.0.0.1:8881/api/auth/health >/dev/null || exit 1

ENTRYPOINT ["java", "-jar", "/app/app.jar"]
