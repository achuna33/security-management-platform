#!/usr/bin/env bash
# 本地开发：打包 M0 聚合模块后，启动 backend + 多语言扫描 Agent，并支持跟日志。
#
# 用法:
#   ./scripts/start-scan-stack.sh                        # 一键：打包 + 启 backend + scan-orch + go/java + 准备 php
#   ./scripts/start-backend-dev.sh start --all            # 同上（本脚本入口）
#   ./scripts/start-backend-dev.sh start                 # 先 mvn install 聚合根，再启 server + go worker
#   ./scripts/start-backend-dev.sh start --with-java      # 额外启动 java-analysis-worker，并打开后端开关
#   ./scripts/start-backend-dev.sh start --with-php       # composer install PHP worker，并打开后端开关
#   ./scripts/start-backend-dev.sh start --with-scan-orch # 额外启动 backend-scan-orch-app(:8090)
#   ./scripts/start-backend-dev.sh start --skip-package   # 跳过打包（模块已装过本地仓库时）
#   ./scripts/start-backend-dev.sh package [--all]        # 仅打包，不启动
#   ./scripts/start-backend-dev.sh stop
#   ./scripts/start-backend-dev.sh restart [--all|...]
#   ./scripts/start-backend-dev.sh status
#   ./scripts/start-backend-dev.sh logs                   # 合并跟所有已启动服务日志
#   ./scripts/start-backend-dev.sh logs server|go|java|scan-orch|package
#
# 环境变量（可选）:
#   BACKEND_JAVA_HOME / JAVA_WORKER_JAVA_HOME  分别指定 JDK（server/scan-orch 需 8，java worker 需 17+）
#   GO_ANALYSIS_WORKER_ADDR                   默认 :18085
#   SKIP_GO_WORKER=1                          不启动 go worker
#   WITH_JAVA_WORKER=1 / WITH_PHP_WORKER=1    等同 --with-java / --with-php
#   WITH_SCAN_ORCH=1 / WITH_ALL_WORKERS=1     等同 --with-scan-orch / --all
#   SKIP_PACKAGE=1                            等同 --skip-package

set -euo pipefail

# Maven/Spring Boot 会 fork JVM；固定 UTF-8，避免中文工程路径被编码成
# "????" 后导致 fork 出来的 Java 进程找不到工作目录。
export LANG=C.UTF-8
export LC_ALL=C.UTF-8

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUN_DIR="${ROOT_DIR}/.dev-run"
PID_DIR="${RUN_DIR}/pids"
LOG_DIR="${RUN_DIR}/logs"
STATE_DIR="${RUN_DIR}/state"

BACKEND_DIR="${ROOT_DIR}/backend"
SCAN_ORCH_APP_DIR="${ROOT_DIR}/backend-scan-orch-app"
GO_WORKER_DIR="${ROOT_DIR}/go-analysis-worker"
JAVA_WORKER_DIR="${ROOT_DIR}/java-analysis-worker"
PHP_WORKER_DIR="${ROOT_DIR}/php-analysis-worker"
GO_WORKER_BIN="${GO_WORKER_DIR}/bin/go-analysis-worker"

BACKEND_PORT="${BACKEND_PORT:-8082}"
SCAN_ORCH_PORT="${SCAN_ORCH_PORT:-8090}"
GO_WORKER_PORT="${GO_WORKER_PORT:-18085}"
JAVA_WORKER_PORT="${JAVA_WORKER_PORT:-18083}"
PHP_WORKER_PORT="${PHP_WORKER_PORT:-18087}"
NEO4J_BOLT_PORT="${NEO4J_BOLT_PORT:-7687}"
GO_ANALYSIS_WORKER_ADDR="${GO_ANALYSIS_WORKER_ADDR:-:${GO_WORKER_PORT}}"

# 本次 start 会话开关（由 cmd_start 写入）
ENABLE_JAVA_WORKER_PROP=0
ENABLE_PHP_WORKER_PROP=0

info()  { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn()  { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
err()   { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }
ok()    { printf '\033[1;32m[ OK ]\033[0m %s\n' "$*"; }

usage() {
  sed -n '2,28p' "$0" | sed 's/^# \?//'
}

ensure_dirs() {
  mkdir -p "$PID_DIR" "$LOG_DIR" "$STATE_DIR"
}

save_flag() {
  ensure_dirs
  echo "$2" >"${STATE_DIR}/$1"
}
load_flag() {
  local f="${STATE_DIR}/$1"
  if [[ -f "$f" ]]; then
    cat "$f"
  else
    echo "0"
  fi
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
  local pf pid
  while (( i < timeout )); do
    if port_listening "$port"; then
      ok "$label 已监听 :$port"
      return 0
    fi
    pf="$(pid_file "$label")"
    if [[ -f "$pf" ]]; then
      pid="$(cat "$pf" 2>/dev/null || true)"
      if [[ -z "$pid" ]] || ! kill -0 "$pid" 2>/dev/null; then
        rm -f "$pf"
        err "$label 启动进程已退出（见 $(log_file "$label")）"
        return 1
      fi
    fi
    sleep 1
    ((i++)) || true
  done
  err "$label 在 ${timeout}s 内未监听 :${port}（见 $(log_file "$label")）"
  return 1
}

java_major_of() {
  # java_major_of <JAVA_HOME> → 打印大版本号（8/11/17/21…），失败打空串
  local home="$1"
  if [[ -z "$home" || ! -x "${home}/bin/java" ]]; then
    echo ""
    return 0
  fi
  "$home/bin/java" -version 2>&1 \
    | awk -F '"' '/version/ {print $2; exit}' \
    | awk -F. '{ if ($1 == "1") print $2; else print $1 }'
}

# macOS Apple Silicon 上，Intel JDK 可以执行 java -version，但 Spring Boot
# fork JVM 可能无法通过 exec 启动；只接受与当前 shell 架构匹配的 JVM。
java_arch_compatible() {
  local home="$1"
  local host_arch=""
  local binary_info=""
  [[ -x "${home}/bin/java" ]] || return 1
  command -v file >/dev/null 2>&1 || return 0
  host_arch="$(uname -m)"
  binary_info="$(file -b "${home}/bin/java" 2>/dev/null || true)"
  case "$host_arch" in
    arm64|aarch64)
      [[ "$binary_info" == *arm64* || "$binary_info" == *universal* ]]
      ;;
    x86_64|amd64)
      [[ "$binary_info" == *x86_64* || "$binary_info" == *universal* ]]
      ;;
    *)
      return 0
      ;;
  esac
}

# 若 candidate 满足 min_major 要求则 echo 其路径并返回 0。
# min_major<=8：必须恰好 major==8；否则 major>=min_major。
accept_java_home() {
  local candidate="$1"
  local min_major="$2"
  local major=""
  [[ -n "$candidate" && -x "${candidate}/bin/java" ]] || return 1
  java_arch_compatible "$candidate" || return 1
  major="$(java_major_of "$candidate")"
  [[ -n "$major" ]] || return 1
  if (( min_major <= 8 )); then
    (( major == 8 )) || return 1
  else
    (( major >= min_major )) || return 1
  fi
  echo "$candidate"
  return 0
}

resolve_java_home() {
  # resolve_java_home <min_major> [preferred_env_value]
  # 注意：macOS 上 `/usr/libexec/java_home -v 8` 可能误返回 21，必须核验真实版本。
  local min_major="$1"
  local preferred="${2:-}"
  local home="" ver=""

  # 1) 显式指定
  if home="$(accept_java_home "$preferred" "$min_major")"; then
    echo "$home"
    return 0
  fi

  # 2) jenv（本机开发最可靠）
  if command -v jenv >/dev/null 2>&1; then
    local candidates=()
    if (( min_major <= 8 )); then
      candidates+=(1.8 8 1.8.0.461 1.8.0.181)
    else
      candidates+=("${min_major}" 21 17 11)
    fi
    for ver in "${candidates[@]}"; do
      home="$(jenv prefix "$ver" 2>/dev/null || true)"
      if home="$(accept_java_home "$home" "$min_major")"; then
        echo "$home"
        return 0
      fi
    done
  fi

  # 3) /usr/libexec/java_home（盲信会踩坑，接受前核验）
  if command -v /usr/libexec/java_home >/dev/null 2>&1; then
    local selectors=()
    if (( min_major <= 8 )); then
      selectors+=("1.8" "1.8.0" "8")
    else
      selectors+=("${min_major}" "${min_major}+" "21" "17")
    fi
    for ver in "${selectors[@]}"; do
      home="$(/usr/libexec/java_home -v "$ver" 2>/dev/null || true)"
      if home="$(accept_java_home "$home" "$min_major")"; then
        echo "$home"
        return 0
      fi
    done
  fi

  # 4) 常见安装路径
  local d
  for d in \
    /Library/Java/JavaVirtualMachines/jdk-1.8.jdk/Contents/Home \
    /Library/Java/JavaVirtualMachines/jdk1.8.0_*/Contents/Home \
    /Library/Java/JavaVirtualMachines/temurin-8.jdk/Contents/Home \
    /Library/Java/JavaVirtualMachines/microsoft-11.jdk/Contents/Home \
    /Library/Java/JavaVirtualMachines/ms-*/Contents/Home \
    /opt/homebrew/opt/openjdk@8/libexec/openjdk.jdk/Contents/Home \
    /opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home \
    /opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home \
    /opt/homebrew/Cellar/openjdk@11/*/libexec/openjdk.jdk/Contents/Home
  do
    [[ -d "$d" ]] || continue
    if home="$(accept_java_home "$d" "$min_major")"; then
      echo "$home"
      return 0
    fi
  done

  # 5) 环境 JAVA_HOME 兜底
  if home="$(accept_java_home "${JAVA_HOME:-}" "$min_major")"; then
    echo "$home"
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

# 双 fork 脱离当前进程组，避免脚本退出 / Cursor shell 回收时把 Agent 一并杀掉。
# macOS 无 setsid；python3 的 os.setsid() 是跨平台等价实现。
spawn_detached() {
  local pidf="$1"
  local lf="$2"
  shift 2
  if [[ "${1:-}" == "--" ]]; then
    shift
  fi
  if [[ $# -lt 1 ]]; then
    err "spawn_detached: 缺少命令"
    return 1
  fi
  mkdir -p "$(dirname "$pidf")" "$(dirname "$lf")"
  : >>"$lf"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import os, sys
pidf, lf = sys.argv[1], sys.argv[2]
cmd = sys.argv[3:]
pid = os.fork()
if pid > 0:
    os.waitpid(pid, 0)
    raise SystemExit(0)
os.setsid()
pid2 = os.fork()
if pid2 > 0:
    open(pidf, "w").write("%d\n" % pid2)
    os._exit(0)
si = os.open(os.devnull, os.O_RDONLY)
so = os.open(lf, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
os.dup2(si, 0)
os.dup2(so, 1)
os.dup2(so, 2)
if si > 2:
    os.close(si)
if so > 2:
    os.close(so)
os.execvp(cmd[0], cmd)
' "$pidf" "$lf" "$@"
    return $?
  fi
  if command -v setsid >/dev/null 2>&1; then
    setsid "$@" >>"$lf" 2>&1 &
    echo $! >"$pidf"
    return 0
  fi
  nohup "$@" >>"$lf" 2>&1 &
  echo $! >"$pidf"
  disown "$!" 2>/dev/null || true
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

# 打包失败时输出 WARN（含日志路径与末尾摘要），供 package_* 复用。
warn_package_failure() {
  local label="$1"
  local lf="$2"
  local hint="${3:-}"
  warn "${label}失败，详见: ${lf}"
  if [[ -n "$hint" ]]; then
    warn "$hint"
  fi
  if [[ -f "$lf" ]]; then
    local snippet
    snippet="$(
      { grep -E '\[ERROR\]|error:|Error:|FAILED|BUILD FAILURE' "$lf" || true; } | tail -8
    )"
    if [[ -z "$snippet" ]]; then
      snippet="$(tail -12 "$lf" 2>/dev/null || true)"
    fi
    if [[ -n "$snippet" ]]; then
      printf '\033[1;33m[WARN]\033[0m 错误摘要:\n%s\n' "$snippet"
    fi
  fi
}

package_aggregator() {
  # M0 聚合根：backend-common / backend-scan-orch / backend-scan-orch-app / backend
  # 必须先 install 到本地仓库，否则 backend / scan-orch-app 的 spring-boot:run 会缺依赖。
  command -v mvn >/dev/null 2>&1 || { warn "未找到 mvn，跳过聚合根打包"; return 1; }
  [[ -f "${ROOT_DIR}/pom.xml" ]] || { warn "聚合根不存在: ${ROOT_DIR}/pom.xml，跳过打包"; return 1; }

  local java_home major=""
  if ! java_home="$(resolve_java_home 8 "${BACKEND_JAVA_HOME:-}")"; then
    warn "打包聚合根需要 JDK 8，请设置 BACKEND_JAVA_HOME（例: export BACKEND_JAVA_HOME=\$(jenv prefix 1.8)）"
    return 1
  fi
  major="$(java_major_of "$java_home")"
  if [[ "${major:-}" != "8" ]]; then
    warn "聚合根打包解析到的 JDK 是 ${major:-unknown}（${java_home}），需要 JDK 8，跳过打包"
    return 1
  fi

  local lf="${LOG_DIR}/package.log"
  ensure_dirs
  info "打包 M0 聚合根（mvn -DskipTests install）→ JAVA_HOME=$java_home"
  info "打包日志: $lf"
  if ! (
    cd "$ROOT_DIR"
    export JAVA_HOME="$java_home"
    export PATH="$JAVA_HOME/bin:$PATH"
    mvn -DskipTests install
  ) >"$lf" 2>&1; then
    warn_package_failure "聚合根打包" "$lf" "将尝试使用已有本地制品继续后续步骤"
    return 1
  fi
  ok "聚合根打包完成（backend-common / backend-scan-orch / backend-scan-orch-app / backend）"
}

package_java_worker() {
  command -v mvn >/dev/null 2>&1 || { warn "未找到 mvn，跳过 java-analysis-worker 打包"; return 1; }
  [[ -d "$JAVA_WORKER_DIR" ]] || { warn "目录不存在: $JAVA_WORKER_DIR，跳过 java-analysis-worker 打包"; return 1; }

  local java_home
  if ! java_home="$(resolve_java_home 17 "${JAVA_WORKER_JAVA_HOME:-}")"; then
    warn "打包 java-analysis-worker 需要 JDK 17+，请设置 JAVA_WORKER_JAVA_HOME，跳过打包"
    return 1
  fi

  local lf="${LOG_DIR}/package-java-worker.log"
  ensure_dirs
  info "打包 java-analysis-worker（mvn -DskipTests package）→ JAVA_HOME=$java_home"
  if ! (
    cd "$JAVA_WORKER_DIR"
    export JAVA_HOME="$java_home"
    export PATH="$JAVA_HOME/bin:$PATH"
    mvn -q -DskipTests package
  ) >"$lf" 2>&1; then
    warn_package_failure "java-analysis-worker 打包" "$lf" "启动时将尝试 spring-boot:run 现编"
    return 1
  fi
  ok "java-analysis-worker 打包完成"
}

package_go_worker() {
  command -v go >/dev/null 2>&1 || { warn "未找到 go，跳过 go-analysis-worker 预编译（start 时可回退 go run）"; return 1; }
  [[ -d "$GO_WORKER_DIR" ]] || { warn "目录不存在: $GO_WORKER_DIR，跳过 go-analysis-worker 打包"; return 1; }

  local lf="${LOG_DIR}/package-go-worker.log"
  ensure_dirs
  mkdir -p "$(dirname "$GO_WORKER_BIN")"
  info "打包 go-analysis-worker（go build）→ $GO_WORKER_BIN"
  if ! (
    cd "$GO_WORKER_DIR"
    go build -o "$GO_WORKER_BIN" ./cmd/worker
  ) >"$lf" 2>&1; then
    warn_package_failure "go-analysis-worker 打包" "$lf" "start 时将回退 go run"
    return 1
  fi
  ok "go-analysis-worker 打包完成"
}

package_php_worker() {
  [[ -d "$PHP_WORKER_DIR" ]] || { warn "目录不存在: $PHP_WORKER_DIR，跳过 php-analysis-worker 准备"; return 1; }
  if ! command -v php >/dev/null 2>&1; then
    warn "未找到 php，跳过 php-analysis-worker 依赖安装（后端 PHP 扫描需本机 PHP）"
    return 1
  fi
  if ! command -v composer >/dev/null 2>&1; then
    warn "未找到 composer，跳过 php-analysis-worker 依赖安装"
    return 1
  fi

  local lf="${LOG_DIR}/package-php-worker.log"
  ensure_dirs
  info "准备 php-analysis-worker（composer install）"
  if ! (
    cd "$PHP_WORKER_DIR"
    composer install --no-interaction --prefer-dist
  ) >"$lf" 2>&1; then
    warn_package_failure "php-analysis-worker 依赖安装" "$lf" "后端 PHP 扫描开关可能无法启用"
    return 1
  fi
  ok "php-analysis-worker 依赖已就绪"
  save_flag php_prepared 1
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
  if [[ ! -x "$GO_WORKER_BIN" ]] && ! command -v go >/dev/null 2>&1; then
    err "未找到 go，且无预编译二进制 $GO_WORKER_BIN"
    return 1
  fi
  [[ -d "$GO_WORKER_DIR" ]] || { err "目录不存在: $GO_WORKER_DIR"; return 1; }

  local lf
  lf="$(log_file go)"
  (
    cd "$GO_WORKER_DIR"
    export GO_ANALYSIS_WORKER_ADDR
    if [[ -x "$GO_WORKER_BIN" ]]; then
      info "启动 go-analysis-worker（预编译）→ $GO_ANALYSIS_WORKER_ADDR （日志: ${lf}）"
      spawn_detached "$(pid_file go)" "$lf" -- "$GO_WORKER_BIN"
    else
      info "启动 go-analysis-worker（go run）→ $GO_ANALYSIS_WORKER_ADDR （日志: ${lf}）"
      spawn_detached "$(pid_file go)" "$lf" -- go run ./cmd/worker
    fi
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
  info "启动 java-analysis-worker → :$JAVA_WORKER_PORT （JAVA_HOME=${java_home}，日志: ${lf}）"
  (
    cd "$JAVA_WORKER_DIR"
    export JAVA_HOME="$java_home"
    export PATH="$JAVA_HOME/bin:$PATH"
    spawn_detached "$(pid_file java)" "$lf" -- mvn -q -Dmaven.test.skip=true spring-boot:run
  )
  wait_port "$JAVA_WORKER_PORT" java 120
}

start_scan_orch() {
  if is_running scan-orch; then
    warn "backend-scan-orch-app 已在运行 (pid=$(cat "$(pid_file scan-orch)"))"
    return 0
  fi
  if port_listening "$SCAN_ORCH_PORT"; then
    warn "端口 :$SCAN_ORCH_PORT 已被占用，跳过启动 backend-scan-orch-app"
    return 0
  fi
  command -v mvn >/dev/null 2>&1 || { err "未找到 mvn"; return 1; }
  [[ -d "$SCAN_ORCH_APP_DIR" ]] || { err "目录不存在: $SCAN_ORCH_APP_DIR"; return 1; }

  local java_home major=""
  if ! java_home="$(resolve_java_home 8 "${BACKEND_JAVA_HOME:-}")"; then
    err "backend-scan-orch-app 需要 JDK 8，请设置 BACKEND_JAVA_HOME"
    return 1
  fi
  major="$(java_major_of "$java_home")"
  if [[ "${major:-}" != "8" ]]; then
    err "scan-orch 解析到的 JDK 大版本是 ${major:-unknown}（${java_home}），需要 JDK 8"
    return 1
  fi

  local lf
  lf="$(log_file scan-orch)"
  info "启动 backend-scan-orch-app → :$SCAN_ORCH_PORT （JAVA_HOME=${java_home}，日志: ${lf}）"
  (
    cd "$SCAN_ORCH_APP_DIR"
    export JAVA_HOME="$java_home"
    export PATH="$JAVA_HOME/bin:$PATH"
    spawn_detached "$(pid_file scan-orch)" "$lf" -- mvn -q -Dmaven.test.skip=true spring-boot:run
  )
  wait_port "$SCAN_ORCH_PORT" scan-orch 180
}

start_server() {
  if is_running server; then
    warn "backend 已在运行 (pid=$(cat "$(pid_file server)"))"
    return 0
  fi
  if port_listening "$BACKEND_PORT"; then
    warn "端口 :$BACKEND_PORT 已在监听（可能是 IntelliJ），跳过脚本启动 backend"
    return 0
  fi
  command -v mvn >/dev/null 2>&1 || { err "未找到 mvn"; return 1; }
  [[ -d "$BACKEND_DIR" ]] || { err "目录不存在: $BACKEND_DIR"; return 1; }

  local java_home major=""
  if ! java_home="$(resolve_java_home 8 "${BACKEND_JAVA_HOME:-}")"; then
    err "backend 需要 JDK 8，请设置 BACKEND_JAVA_HOME（例: export BACKEND_JAVA_HOME=\$(jenv prefix 1.8)）"
    return 1
  fi
  major="$(java_major_of "$java_home")"
  if [[ "${major:-}" != "8" ]]; then
    err "backend 解析到的 JDK 大版本是 ${major:-unknown}（${java_home}），需要 JDK 8。请显式设置 BACKEND_JAVA_HOME"
    return 1
  fi

  if [[ -z "${SPRING_DATASOURCE_PASSWORD:-}" \
      && ! -s "${ROOT_DIR}/config/application-local.properties" ]]; then
    warn "未检测到本机数据库覆盖配置；请在 config/application-local.properties 设置 spring.datasource.password，或导出 SPRING_DATASOURCE_PASSWORD"
  fi

  local jvm_args=()
  # 本机默认连本地 go worker
  jvm_args+=("-Danalysis.go-deep.worker.enabled=true")
  jvm_args+=("-Danalysis.go-deep.worker.endpoint=http://127.0.0.1:${GO_WORKER_PORT}")
  if [[ "$ENABLE_JAVA_WORKER_PROP" == "1" ]]; then
    jvm_args+=("-Danalysis.java-deep.worker.enabled=true")
    jvm_args+=("-Danalysis.java-deep.worker.endpoint=http://127.0.0.1:${JAVA_WORKER_PORT}")
    info "backend 将启用 java-deep worker → :$JAVA_WORKER_PORT"
  fi
  if [[ "$ENABLE_PHP_WORKER_PROP" == "1" ]]; then
    local php_script="${PHP_WORKER_DIR}/bin/php-analyze"
    jvm_args+=("-Danalysis.php.worker.enabled=true")
    jvm_args+=("-Danalysis.php.worker.script-path=${php_script}")
    jvm_args+=("-Danalysis.php.worker.http-enabled=true")
    jvm_args+=("-Danalysis.php.worker.http-base-url=http://127.0.0.1:${PHP_WORKER_PORT}")
    info "backend 将启用 php worker → :$PHP_WORKER_PORT / $php_script"
  fi

  local lf jvm_joined
  lf="$(log_file server)"
  jvm_joined="${jvm_args[*]}"
  info "启动 backend → :$BACKEND_PORT （JAVA_HOME=${java_home}，日志: ${lf}）"
  (
    cd "$BACKEND_DIR"
    export JAVA_HOME="$java_home"
    export PATH="$JAVA_HOME/bin:$PATH"
    spawn_detached "$(pid_file server)" "$lf" -- mvn -q -Dmaven.test.skip=true spring-boot:run "-Dspring-boot.run.jvmArguments=$jvm_joined"
  )
  wait_port "$BACKEND_PORT" server 180
}

cmd_package() {
  local with_java="${WITH_JAVA_WORKER:-0}"
  local with_php="${WITH_PHP_WORKER:-0}"
  local with_all="${WITH_ALL_WORKERS:-0}"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --all) with_all=1 ;;
      --with-java) with_java=1 ;;
      --with-php) with_php=1 ;;
      -h|--help) usage; return 0 ;;
      *) err "未知参数: $1"; usage; return 1 ;;
    esac
    shift
  done
  if [[ "$with_all" == "1" ]]; then
    with_java=1
    with_php=1
  fi
  ensure_dirs
  local pkg_failed=0
  package_aggregator || pkg_failed=1
  package_go_worker || pkg_failed=1
  if [[ "$with_java" == "1" ]]; then
    package_java_worker || pkg_failed=1
  fi
  if [[ "$with_php" == "1" ]]; then
    package_php_worker || pkg_failed=1
  fi
  if [[ "$pkg_failed" -ne 0 ]]; then
    warn "部分打包步骤失败（已用 WARN 提示），请检查 .dev-run/logs/package*.log"
    return 1
  fi
}

cmd_start() {
  local with_java="${WITH_JAVA_WORKER:-0}"
  local with_php="${WITH_PHP_WORKER:-0}"
  local with_scan_orch="${WITH_SCAN_ORCH:-0}"
  local with_all="${WITH_ALL_WORKERS:-0}"
  local skip_go="${SKIP_GO_WORKER:-0}"
  local skip_package="${SKIP_PACKAGE:-0}"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --all) with_all=1 ;;
      --with-java) with_java=1 ;;
      --with-php) with_php=1 ;;
      --with-scan-orch) with_scan_orch=1 ;;
      --skip-go) skip_go=1 ;;
      --skip-package) skip_package=1 ;;
      -h|--help) usage; return 0 ;;
      *) err "未知参数: $1"; usage; return 1 ;;
    esac
    shift
  done

  if [[ "$with_all" == "1" ]]; then
    with_java=1
    with_php=1
    with_scan_orch=1
    info "一键全栈模式：backend + scan-orch + go/java agent + php worker 准备"
  fi

  ENABLE_JAVA_WORKER_PROP="$with_java"
  ENABLE_PHP_WORKER_PROP="$with_php"

  ensure_dirs
  save_flag enable_java "$with_java"
  save_flag enable_php "$with_php"
  info "运行目录: $RUN_DIR"
  ensure_graph_db || warn "图数据库未就绪，Java 调用图扫描将失败"

  if [[ "$skip_package" == "1" ]]; then
    warn "已跳过打包（--skip-package）"
  else
    # 打包失败只 WARN，不中断启动（尽量用已有制品 / 回退路径继续）
    package_aggregator || true
    package_go_worker || true
    if [[ "$with_java" == "1" ]]; then
      package_java_worker || true
    fi
    if [[ "$with_php" == "1" ]]; then
      package_php_worker || true
    fi
  fi

  # --skip-package 时仍尽量保证 php vendor 可用
  if [[ "$with_php" == "1" && "$skip_package" == "1" ]]; then
    if [[ ! -f "${PHP_WORKER_DIR}/vendor/autoload.php" ]]; then
      package_php_worker || true
    else
      save_flag php_prepared 1
    fi
  fi
  if [[ "$with_php" == "1" ]]; then
    if [[ ! -f "${PHP_WORKER_DIR}/vendor/autoload.php" ]]; then
      warn "php-analysis-worker 依赖未就绪，后端 PHP 开关将关闭"
      ENABLE_PHP_WORKER_PROP=0
      save_flag enable_php 0
    elif ! command -v php >/dev/null 2>&1; then
      warn "未找到 php 可执行文件，后端 PHP 开关将关闭"
      ENABLE_PHP_WORKER_PROP=0
      save_flag enable_php 0
    fi
  fi

  if [[ "$skip_go" != "1" ]]; then
    start_go_worker
  else
    warn "已跳过 go-analysis-worker"
  fi

  if [[ "$with_java" == "1" ]]; then
    start_java_worker
  fi

  if [[ "$with_scan_orch" == "1" ]]; then
    start_scan_orch
  fi

  if [[ "$ENABLE_PHP_WORKER_PROP" == "1" ]]; then
    start_php_worker || true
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
  stop_one scan-orch "$SCAN_ORCH_PORT"
  stop_one java "$JAVA_WORKER_PORT"
  stop_one go "$GO_WORKER_PORT"
  stop_one php "$PHP_WORKER_PORT"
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
  elif port_listening "$port"; then
    warn "$label  :$port 监听中（非本脚本进程，可能是 IntelliJ）"
  else
    warn "$label  stopped  :$port  log=$(log_file "$name")"
  fi
}

print_dep() {
  local port="$1"
  local label="$2"
  if port_listening "$port"; then
    ok "$label  :$port 监听中"
  else
    warn "$label  :$port 未监听"
  fi
}

ensure_graph_db() {
  if port_listening "$NEO4J_BOLT_PORT"; then
    ok "Neo4j 已监听 :$NEO4J_BOLT_PORT"
    return 0
  fi
  if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    err "Neo4j :$NEO4J_BOLT_PORT 未监听，且 Docker 未运行。请打开 Docker Desktop 后执行: docker compose up -d neo4j"
    return 2
  fi
  info "启动 Neo4j（docker compose up -d neo4j）..."
  (cd "$ROOT_DIR" && docker compose up -d neo4j)
  wait_port "$NEO4J_BOLT_PORT" neo4j 90
}

start_php_worker() {
  if is_running php; then
    warn "php-analysis-worker 已在运行 (pid=$(cat "$(pid_file php)"))"
    return 0
  fi
  if port_listening "$PHP_WORKER_PORT"; then
    warn "端口 :$PHP_WORKER_PORT 已被占用，跳过 php-analysis-worker"
    return 0
  fi
  command -v php >/dev/null 2>&1 || { warn "未找到 php，跳过 php-analysis-worker"; return 1; }
  local server="${PHP_WORKER_DIR}/bin/php-server"
  [[ -f "$server" ]] || { warn "不存在 $server，跳过 php-analysis-worker"; return 1; }
  [[ -f "${PHP_WORKER_DIR}/vendor/autoload.php" ]] || { warn "php vendor 未安装，跳过 php-analysis-worker"; return 1; }
  local lf
  lf="$(log_file php)"
  info "启动 php-analysis-worker → :$PHP_WORKER_PORT"
  (
    cd "$PHP_WORKER_DIR"
    spawn_detached "$(pid_file php)" "$lf" -- php -S "127.0.0.1:${PHP_WORKER_PORT}" bin/php-server
  )
  wait_port "$PHP_WORKER_PORT" php 30
}

cmd_status() {
  ensure_dirs
  print_dep "$NEO4J_BOLT_PORT" "neo4j bolt                 "
  print_svc server    "$BACKEND_PORT"     "server (backend)          "
  print_svc scan-orch "$SCAN_ORCH_PORT"   "scan-orch-app             "
  print_svc go        "$GO_WORKER_PORT"   "go-analysis-worker        "
  print_svc java      "$JAVA_WORKER_PORT" "java-analysis-worker      "
  print_svc php       "$PHP_WORKER_PORT"  "php-analysis-worker       "
}

cmd_logs() {
  ensure_dirs
  local target="${1:-all}"
  local files=()
  case "$target" in
    all|"")
      for n in server scan-orch go java; do
        [[ -f "$(log_file "$n")" ]] && files+=("$(log_file "$n")")
      done
      ;;
    server|backend) files+=("$(log_file server)") ;;
    scan-orch|scan|orch|scan-orch-app) files+=("$(log_file scan-orch)") ;;
    go|go-worker|go-analysis-worker) files+=("$(log_file go)") ;;
    java|java-worker|java-analysis-worker) files+=("$(log_file java)") ;;
    package) files+=("${LOG_DIR}/package.log") ;;
    *)
      err "未知日志目标: ${target}（可用: all|server|scan-orch|go|java|package）"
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
    package|pack|build) cmd_package "$@" ;;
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
