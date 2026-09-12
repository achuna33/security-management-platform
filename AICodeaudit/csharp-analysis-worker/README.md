# csharp-analysis-worker

`csharp-analysis-worker` is the multi-IR SAST worker for `CSHARP_SAST`.

It analyzes:

- `.cs` via Roslyn (L1) + worklist/IFDS-style taint (L2)
- `bin/*.dll` via dnlib (L3)
- `.aspx/.ascx/.master` markup + code-behind links (L4)
- Classic `.asp` VBScript/include graph (L5)

Output contract: `csharp-facts-v1` — see `../docs/csharp-facts-schema-v1.json`.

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

## Docker

```bash
docker compose -f docker-compose.yml -f docker-compose.csharp-deep.yml up -d csharp-analysis-worker
```

## Contract

- `GET /worker/v1/capabilities`
- `POST /worker/v1/analysis-runs`
- `GET /worker/v1/analysis-runs/{id}`
- `GET /worker/v1/analysis-runs/{id}/result` → `{ analysisRunId, engine, state, facts }`
- `POST /worker/v1/analysis-runs/{id}/cancel`
