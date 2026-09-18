# csharp-analysis-worker — CSHARP_SAST (worker-v1)
# Cross-platform .NET 8 image: Roslyn + dnlib + ASPX/Classic ASP parsers.

FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY CsharpAnalysisWorker.csproj ./
RUN dotnet restore
COPY . ./
RUN dotnet publish -c Release -o /app/publish --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:8.0
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /app/publish ./
# Specs are copied via csproj None Update; ensure present
COPY Specs ./Specs
EXPOSE 18088
ENV ASPNETCORE_URLS=http://0.0.0.0:18088
ENV CSHARP_WORKER_URL=http://0.0.0.0:18088
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS http://127.0.0.1:18088/healthz || exit 1
ENTRYPOINT ["dotnet", "CsharpAnalysisWorker.dll"]
