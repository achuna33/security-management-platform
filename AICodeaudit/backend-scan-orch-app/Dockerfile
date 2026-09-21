FROM maven:3.9-eclipse-temurin-8 AS build
WORKDIR /build
COPY pom.xml .
COPY backend-common backend-common
COPY backend-scan-orch backend-scan-orch
COPY backend-scan-orch-app backend-scan-orch-app
# Maven reads every module POM before applying -pl, even for unselected modules.
COPY backend/pom.xml backend/pom.xml
RUN mvn -q -pl backend-scan-orch-app -am -DskipTests package

FROM eclipse-temurin:8-jre
WORKDIR /app
COPY --from=build /build/backend-scan-orch-app/target/*.jar app.jar
ENV JAVA_OPTS="-Xms512m -Xmx2g"
EXPOSE 8090
HEALTHCHECK --interval=15s --timeout=5s --retries=10 CMD curl -fsS http://127.0.0.1:8090/actuator/health >/dev/null || exit 1
ENTRYPOINT ["sh", "-c", "java $JAVA_OPTS -jar app.jar"]
