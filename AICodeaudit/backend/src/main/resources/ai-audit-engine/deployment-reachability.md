<!-- Generated from workflow sources by scripts/sync_client_workflow.py; do not edit directly. -->

# Deployment and reachability tactics

Read this reference only when the target includes reverse proxies, deployment
manifests, containers/registries, multiple services, compiled packages, or
missing first-party source.

## Service inventory

Deployment package does not mean one application. Read compose, Kubernetes,
supervisor/systemd, proxy, launcher, and sidecar configuration to enumerate all
first-party processes and their HTTP/RPC/WS/job/MQ surfaces. Treat each service
and each independently configured auth boundary as a separate cover unit.

Prefer externally routed services, but record internal services and the exact
capability/bridge needed to reach them. A clean main service does not prove a
reporter, integration, user, management, or sidecar service is clean.

## Nginx / reverse-proxy reachability gate

When a proxy exists, evaluate it with the application before claiming an HTTP
finding externally reachable or pre-auth:

1. Follow all includes/templates and map external `listen + server_name +
   location` through rewrite/proxy rules to upstream service and port.
2. Record auth_request, allow/deny, static alias, header propagation, prefix
   removal, path normalization, and off-by-slash behavior.
3. Align the application source-to-sink path with the actual public URL and the
   representation forwarded downstream.
4. Check compose/Kubernetes `ports`, `hostPort`, Service, Ingress, and bind
   addresses for direct backend exposure that bypasses the proxy.

Only proven proxy routing or direct exposure provides `http-reach`. Otherwise
confirmed code evidence remains `exploit_status=blocked` with
`needs: [http-reach]`; do not call it currently exploitable pre-auth.

## Registry/static extraction

For images available only from a registry:

1. obtain a token with the correct repository scope;
2. request OCI/Docker manifests with the correct Accept headers;
3. resolve a manifest index to the intended OS/architecture;
4. fetch config and all layers needed for the filesystem;
5. apply layers in manifest order and honor OCI whiteouts;
6. extract first-party artifacts from the reconstructed rootfs.

Do not assume the largest blob is the whole application. Static extraction
does not require running Docker or matching the host architecture.

## Source recovery scope

Recover first-party behavior from available source, source maps, archives,
bytecode, managed assemblies, native symbols/disassembly, or targeted runtime
observation. Record reusable extraction paths in map/cover.

Do not mass-reverse third-party dependencies, vendored runtimes, standard
libraries, or generated assets. Record versions and inspect internals only
when a concrete CVE/gadget/trail crosses that boundary. Prefer targeted
decompilation or disassembly of the symbol/package hit by current evidence.
