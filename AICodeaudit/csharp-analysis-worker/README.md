# csharp-analysis-worker

`csharp-analysis-worker` is the multi-IR SAST worker for `CSHARP_SAST`.

It analyzes:

- `.cs` via Roslyn (L1) + worklist/IFDS-style taint (L2)
- `bin/*.dll` via dnlib (L3)
- `.aspx/.ascx/.master` markup + code-behind links (L4)
- Classic `.asp` VBScript/include graph (L5)

Output contract: `csharp-facts-v1` — see `../docs/csharp-facts-schema-v1.json`.

## Cross-platform

The worker is **.NET 8**. Same code runs on **macOS (Intel/Apple Silicon)**, **Linux**, and **Windows**. Facts paths are always POSIX (`bin/App.dll`). `bin/` is matched case-insensitively (`Bin/` on Linux). PE/DLL analysis uses dnlib (no Windows-only APIs). Docker image is multi-arch (`mcr.microsoft.com/dotnet`).

### macOS

```bash
# Apple Silicon
brew install --cask dotnet-sdk
# or the official installer: https://dot.net/download  (sets /usr/local/share/dotnet)

cd csharp-analysis-worker
dotnet run -- analyze --project tests/fixtures/m2-taint --output /tmp/csharp-facts.json
```

Orchestrator CLI looks up `dotnet` in `PATH`, `DOTNET_ROOT`, Homebrew (`/opt/homebrew/bin/dotnet`), and `/usr/local/share/dotnet/dotnet`.

### Docker (any host OS)

```bash
docker compose -f docker-compose.yml -f docker-compose.csharp-deep.yml up -d csharp-analysis-worker
```

Linux containers; Apple Silicon uses the arm64 aspnet image. Gateway read timeout must be ≥ 600s if HTTP overlay is on.

## Run (HTTP)

```bash
cd csharp-analysis-worker
dotnet run
# listens on :18088 — worker-v1 endpoints
```

## Run (CLI)

```bash
dotnet run -- analyze --project /path/to/project --output /tmp/csharp-facts.json --framework auto
```

## Contract

- `GET /worker/v1/capabilities`
- `POST /worker/v1/analysis-runs`
- `GET /worker/v1/analysis-runs/{id}`
- `GET /worker/v1/analysis-runs/{id}/result` → `{ analysisRunId, engine, state, facts }`
- `POST /worker/v1/analysis-runs/{id}/cancel`

## Engine heartbeat

Empty `ENGINE_HEARTBEAT_SERVER_URL` disables the heartbeat client (one log line). Compose points it at `http://backend:8082` by default; the token matches backend `engine.registry.heartbeat-token` (`ENGINE_HEARTBEAT_TOKEN`), engineCode is fixed `CSHARP_SAST`. An `IHostedService` posts every 15s (±20% jitter); `ApplicationStopping` sends a final heartbeat with `shuttingDown=true`. Failures back off (60s cap) and never affect scans.
