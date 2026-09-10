#!/usr/bin/env bash
# 本地开发：启动 backend + 扫描 agent（go / java worker），并支持跟日志。
#
# 用法:
#   ./scripts/start-backend-dev.sh start              # 启动 server + go worker（默认）
#   ./scripts/start-backend-dev.sh start --with-java   # 额外启动 java-analysis-worker
#   ./scripts/start-backend-dev.sh stop
#   ./scripts/start-backend-dev.sh restart [--with-java]
#   ./scripts/start-backend-dev.sh status
#   ./scripts/start-backend-dev.sh logs                # 合并跟所有已启动服务日志
#   ./scripts/start-backend-dev.sh logs server         # 仅跟 backend
#   ./scripts/start-backend-dev.sh logs go             # 仅跟 go-analysis-worker
#   ./scripts/start-backend-dev.sh logs java           # 仅跟 java-analysis-worker
#
# 环境变量（可选）:
#   BACKEND_JAVA_HOME / JAVA_WORKER_JAVA_HOME  分别指定 JDK（server 需 8，java worker 需 17+）
#   GO_ANALYSIS_WORKER_ADDR                   默认 :18085
#   SKIP_GO_WORKER=1                          不启动 go worker
#   WITH_JAVA_WORKER=1                        等同 --with-java

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUN_DIR="${ROOT_DIR}/.dev-run"
PID_DIR="${RUN_DIR}/pids"
LOG_DIR="${RUN_DIR}/logs"

BACKEND_DIR="${ROOT_DIR}/backend"
GO_WORKER_DIR="${ROOT_DIR}/go-analysis-worker"
JAVA_WORKER_DIR="${ROOT_DIR}/java-analysis-worker"

BACKEND_PORT="${BACKEND_PORT:-8082}"
GO_WORKER_PORT="${GO_WORKER_PORT:-18085}"
JAVA_WORKER_PORT="${JAVA_WORKER_PORT:-18083}"
GO_ANALYSIS_WORKER_ADDR="${GO_ANALYSIS_WORKER_ADDR:-:${GO_WORKER_PORT}}"

info()  { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn()  { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err()   { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }
ok()    { printf '\033[1;32m[ OK ]\033[0m %s\n' "$*"; }

usage() {
  sed -n '2,18p' "$0" | sed 's/^# \?//'
}

ensure_dirs() {
  mkdir -p "$PID_DIR" "$LOG_DIR"
}

pid_file() { echo "${PID_DIR}/$1.pid"; }
log_file() { echo "${LOG_DIR}/$1.log"; }

is_running() {
  local name="$1"
  local pf
  pf="$(pid_file "$name")"
  if [[ ! -f "$pf" ]]; then
    return 1
  fi
  local pid
  pid="$(cat "$pf" 2>/dev/null || true)"
  if [[ -z "$pid" ]] || ! kill -0 "$pid" 2>/dev/null; then
    rm -f "$pf"
    return 1
  fi
  return 0
}

port_listening() {
  local port="$1"
  if command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1
    return $?
  fi
  if command -v nc >/dev/null 2>&1; then
    nc -z 127.0.0.1 "$port" >/dev/null 2>&1
    return $?
  fi
  return 1
}

wait_port() {
  local port="$1"
  local label="$2"
  local timeout="${3:-90}"
  local i=0
  while (( i < timeout )); do
    if port_listening "$port"; then
      ok "$label 已监听 :$port"
      return 0
    fi
    sleep 1
    ((i++)) || true
  done
  err "$label 在 ${timeout}s 内未监听 :$port（见 $(log_file "$label")）"
  return 1
}

resolve_java_home() {
  # resolve_java_home <min_major> [preferred_env_value]
  local min_major="$1"
  local preferred="${2:-}"
  if [[ -n "$preferred" && -x "${preferred}/bin/java" ]]; then
    echo "$preferred"
    return 0
  fi
  if command -v /usr/libexec/java_home >/dev/null 2>&1; then
    local home
    if home="$(/usr/libexec/java_home -v "${min_major}" 2>/dev/null)"; then
      echo "$home"
      return 0
    fi
    # 允许更高大版本（例如要 17 时用 21）
    if home="$(/usr/libexec/java_home -v "${min_major}+" 2>/dev/null)"; then
      echo "$home"
      return 0
    fi
  fi
  if command -v jenv >/dev/null 2>&1; then
    local candidates=()
    if (( min_major <= 8 )); then
      candidates+=(1.8 8)
    fi
    candidates+=("${min_major}" 21 17 11)
    local ver home major
    for ver in "${candidates[@]}"; do
      home="$(jenv prefix "$ver" 2>/dev/null || true)"
      if [[ -n "$home" && -x "${home}/bin/java" ]]; then
        major="$("$home/bin/java" -version 2>&1 | awk -F '"' '/version/ {print $2}' | awk -F. '{if ($1==1) print $2; else print $1}')"
        if [[ -n "$major" ]] && (( major >= min_major )); then
          # backend 优先选恰好满足的最低大版本（8），避免误用 21 跑 Spring Boot 2.7
          if (( min_major <= 8 )) && (( major == 8 )); then
            echo "$home"
            return 0
          fi
          if (( min_major > 8 )); then
            echo "$home"
            return 0
          fi
        fi
      fi
    done
    # JDK8 未命中时再放宽：仍要求 major>=min
    for ver in "${candidates[@]}"; do
      home="$(jenv prefix "$ver" 2>/dev/null || true)"
      if [[ -n "$home" && -x "${home}/bin/java" ]]; then
        major="$("$home/bin/java" -version 2>&1 | awk -F '"' '/version/ {print $2}' | awk -F. '{if ($1==1) print $2; else print $1}')"
        if [[ -n "$major" ]] && (( major >= min_major )); then
          echo "$home"
          return 0
        fi
      fi
    done
  fi
  if [[ -n "${JAVA_HOME:-}" && -x "${JAVA_HOME}/bin/java" ]]; then
    echo "$JAVA_HOME"
    return 0
  fi
  return 1
}

kill_tree() {
  local sig="$1"
  local pid="$2"
  local child
  # 先杀子进程，再杀自身（mvn spring-boot:run / go run 都会拉起子进程）
  while read -r child; do
    [[ -n "$child" ]] || continue
    kill_tree "$sig" "$child"
  done < <(pgrep -P "$pid" 2>/dev/null || true)
  kill "-$sig" "$pid" 2>/dev/null || true
}

free_port() {
  local port="$1"
  command -v lsof >/dev/null 2>&1 || return 0
  local pids
  pids="$(lsof -nP -t -iTCP:"$port" -sTCP:LISTEN 2>/dev/null || true)"
  [[ -z "$pids" ]] && return 0
  warn "释放仍占用 :$port 的进程: $pids"
  # shellcheck disable=SC2086
  kill -TERM $pids 2>/dev/null || true
  sleep 1
  pids="$(lsof -nP -t -iTCP:"$port" -sTCP:LISTEN 2>/dev/null || true)"
  [[ -z "$pids" ]] && return 0
  # shellcheck disable=SC2086
  kill -KILL $pids 2>/dev/null || true
}

stop_one() {
  local name="$1"
  local port="${2:-}"
  local pf
  pf="$(pid_file "$name")"
  if ! is_running "$name"; then
    warn "$name 未在运行"
    rm -f "$pf"
    [[ -n "$port" ]] && free_port "$port"
    return 0
  fi
  local pid
  pid="$(cat "$pf")"
  info "停止 $name (pid=$pid) ..."
  kill_tree TERM "$pid"
  local i=0
  while (( i < 20 )) && kill -0 "$pid" 2>/dev/null; do
    sleep 0.5
    ((i++)) || true
  done
  if kill -0 "$pid" 2>/dev/null; then
    warn "$name 未退出，强制 kill"
    kill_tree KILL "$pid"
  fi
  rm -f "$pf"
  [[ -n "$port" ]] && free_port "$port"
  ok "$name 已停止"
}

start_go_worker() {
  if is_running go; then
    warn "go-analysis-worker 已在运行 (pid=$(cat "$(pid_file go)"))"
    return 0
  fi
  if port_listening "$GO_WORKER_PORT"; then
    warn "端口 :$GO_WORKER_PORT 已被占用，跳过启动 go-analysis-worker"
    return 0
  fi
  command -v go >/dev/null 2>&1 || { err "未找到 go，请先安装 Go 1.22+"; return 1; }
  [[ -d "$GO_WORKER_DIR" ]] || { err "目录不存在: $GO_WORKER_DIR"; return 1; }

  local lf
  lf="$(log_file go)"
  info "启动 go-analysis-worker → $GO_ANALYSIS_WORKER_ADDR （日志: $lf）"
  (
    cd "$GO_WORKER_DIR"
    export GO_ANALYSIS_WORKER_ADDR
    # setsid/新进程组，便于 stop 时整组杀掉
    if command -v setsid >/dev/null 2>&1; then
      setsid go run ./cmd/worker >>"$lf" 2>&1 &
    else
      go run ./cmd/worker >>"$lf" 2>&1 &
    fi
    echo $! >"$(pid_file go)"
  )
  wait_port "$GO_WORKER_PORT" go 60
}

start_java_worker() {
  if is_running java; then
    warn "java-analysis-worker 已在运行 (pid=$(cat "$(pid_file java)"))"
    return 0
  fi
  if port_listening "$JAVA_WORKER_PORT"; then
    warn "端口 :$JAVA_WORKER_PORT 已被占用，跳过启动 java-analysis-worker"
    return 0
  fi
  command -v mvn >/dev/null 2>&1 || { err "未找到 mvn"; return 1; }
  [[ -d "$JAVA_WORKER_DIR" ]] || { err "目录不存在: $JAVA_WORKER_DIR"; return 1; }

  local java_home
  if ! java_home="$(resolve_java_home 17 "${JAVA_WORKER_JAVA_HOME:-}")"; then
    err "java-analysis-worker 需要 JDK 17+，请设置 JAVA_WORKER_JAVA_HOME"
    return 1
  fi

  local lf
  lf="$(log_file java)"
  info "启动 java-analysis-worker → :$JAVA_WORKER_PORT （JAVA_HOME=$java_home，日志: $lf）"
  (
    cd "$JAVA_WORKER_DIR"
    export JAVA_HOME="$java_home"
    export PATH="$JAVA_HOME/bin:$PATH"
    if command -v setsid >/dev/null 2>&1; then
      setsid mvn -q spring-boot:run >>"$lf" 2>&1 &
    else
      mvn -q spring-boot:run >>"$lf" 2>&1 &
    fi
    echo $! >"$(pid_file java)"
  )
  wait_port "$JAVA_WORKER_PORT" java 120
}

start_server() {
  if is_running server; then
    warn "backend 已在运行 (pid=$(cat "$(pid_file server)"))"
    return 0
  fi
  if port_listening "$BACKEND_PORT"; then
    err "端口 :$BACKEND_PORT 已被占用，无法启动 backend"
    return 1
  fi
  command -v mvn >/dev/null 2>&1 || { err "未找到 mvn"; return 1; }
  [[ -d "$BACKEND_DIR" ]] || { err "目录不存在: $BACKEND_DIR"; return 1; }

  local java_home major
  if ! java_home="$(resolve_java_home 8 "${BACKEND_JAVA_HOME:-}")"; then
    err "backend 需要 JDK 8，请设置 BACKEND_JAVA_HOME（例: export BACKEND_JAVA_HOME=\$(jenv prefix 1.8)）"
    return 1
  fi
  major="$("$java_home/bin/java" -version 2>&1 | awk -F '"' '/version/ {print $2}' | awk -F. '{if ($1==1) print $2; else print $1}')"
  if [[ "$major" != "8" ]]; then
    err "backend 解析到的 JDK 大版本是 $major（$java_home），需要 JDK 8。请显式设置 BACKEND_JAVA_HOME"
    return 1
  fi

  local lf
  lf="$(log_file server)"
  info "启动 backend → :$BACKEND_PORT （JAVA_HOME=$java_home，日志: $lf）"
  (
    cd "$BACKEND_DIR"
    export JAVA_HOME="$java_home"
    export PATH="$JAVA_HOME/bin:$PATH"
    # 本机默认连本地 go worker；java worker 仍由 application.properties 控制
    if command -v setsid >/dev/null 2>&1; then
      setsid mvn -q spring-boot:run >>"$lf" 2>&1 &
    else
      mvn -q spring-boot:run >>"$lf" 2>&1 &
    fi
    echo $! >"$(pid_file server)"
  )
  wait_port "$BACKEND_PORT" server 180
}

cmd_start() {
  local with_java="${WITH_JAVA_WORKER:-0}"
  local skip_go="${SKIP_GO_WORKER:-0}"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --with-java) with_java=1 ;;
      --skip-go) skip_go=1 ;;
      -h|--help) usage; return 0 ;;
      *) err "未知参数: $1"; usage; return 1 ;;
    esac
    shift
  done

  ensure_dirs
  info "运行目录: $RUN_DIR"

  if [[ "$skip_go" != "1" ]]; then
    start_go_worker
  else
    warn "已跳过 go-analysis-worker"
  fi

  if [[ "$with_java" == "1" ]]; then
    start_java_worker
  fi

  start_server

  echo
  cmd_status
  echo
  info "跟日志: $0 logs"
  info "停止:   $0 stop"
}

cmd_stop() {
  ensure_dirs
  # 先停 server，再停 agent，避免扫描半截
  stop_one server "$BACKEND_PORT"
  stop_one java "$JAVA_WORKER_PORT"
  stop_one go "$GO_WORKER_PORT"
}

cmd_restart() {
  cmd_stop
  cmd_start "$@"
}

print_svc() {
  local name="$1"
  local port="$2"
  local label="$3"
  if is_running "$name"; then
    local pid
    pid="$(cat "$(pid_file "$name")")"
    local listen="未监听"
    port_listening "$port" && listen="监听中"
    ok "$label  running  pid=$pid  :$port ($listen)  log=$(log_file "$name")"
  else
    warn "$label  stopped  :$port  log=$(log_file "$name")"
  fi
}

cmd_status() {
  ensure_dirs
  print_svc server "$BACKEND_PORT" "server (backend)        "
  print_svc go     "$GO_WORKER_PORT" "go-analysis-worker     "
  print_svc java   "$JAVA_WORKER_PORT" "java-analysis-worker   "
}

cmd_logs() {
  ensure_dirs
  local target="${1:-all}"
  local files=()
  case "$target" in
    all|"")
      for n in server go java; do
        [[ -f "$(log_file "$n")" ]] && files+=("$(log_file "$n")")
      done
      ;;
    server|backend) files+=("$(log_file server)") ;;
    go|go-worker|go-analysis-worker) files+=("$(log_file go)") ;;
    java|java-worker|java-analysis-worker) files+=("$(log_file java)") ;;
    *)
      err "未知日志目标: $target（可用: all|server|go|java）"
      return 1
      ;;
  esac

  if [[ ${#files[@]} -eq 0 ]]; then
    err "没有可跟的日志文件，请先 start"
    return 1
  fi

  # 确保文件存在，便于 tail -F 等待新建
  for f in "${files[@]}"; do
    [[ -f "$f" ]] || : >"$f"
  done

  info "正在跟日志（Ctrl+C 退出，不会停止服务）: ${files[*]}"
  if [[ ${#files[@]} -eq 1 ]]; then
    exec tail -n 100 -F "${files[0]}"
  fi
  exec tail -n 80 -F "${files[@]}"
}

main() {
  local cmd="${1:-}"
  if [[ -z "$cmd" ]]; then
    usage
    exit 1
  fi
  shift || true
  case "$cmd" in
    start)   cmd_start "$@" ;;
    stop)    cmd_stop ;;
    restart) cmd_restart "$@" ;;
    status)  cmd_status ;;
    logs|log|tail) cmd_logs "$@" ;;
    -h|--help|help) usage ;;
    *)
      err "未知命令: $cmd"
      usage
      exit 1
      ;;
  esac
}

main "$@"
