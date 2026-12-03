# install / start / stop / status 共享的 Docker Compose 辅助函数
# 使用前需设置 ROOT_DIR（自 2026-09 起自包含，不再依赖外部 AI 应用栈脚本）

info()  { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn()  { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
error() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

COMPOSE=""
COMPOSE_EXTRA_FILES=""
COMPOSE_MODE="full"

# ── Release 模式（镜像版发布包）────────────────────────────────
# 镜像版发布包含 docker-compose.release.yml：全部服务使用预构建镜像（随
# aicodeaudit-*-images-*.tar.gz 经 docker load 导入），不再从源码构建。
# 源码仓库没有该文件，开发流程行为不变。
is_release_layout() {
  [ -f "${ROOT_DIR}/docker-compose.release.yml" ]
}

release_manifest_value() {
  key="$1"
  grep -E "^${key}=" "${ROOT_DIR}/MANIFEST.txt" 2>/dev/null | tail -n1 | sed "s/^${key}=//" | tr -d '\r'
}

# compose 命名卷是否已存在；存在则输出卷名（按名称片段匹配，任何项目的同名卷都会命中）
docker_named_volume_exists() {
  docker volume ls --quiet --filter "name=$1" 2>/dev/null | head -n1
}

# 镜像版的 compose 项目名：固定写在发布包的 .env.example（COMPOSE_PROJECT_NAME）。
# 发布包目录名带版本号，若用 compose 默认的目录名作项目名，每个版本都会得到一套全新的数据卷，
# 升级后等同于空库；固定项目名后跨版本升级沿用同一套数据卷。取不到时输出空。
release_project_name() {
  name="$(read_env_var COMPOSE_PROJECT_NAME || true)"
  if [ -z "$name" ] && [ -f "${ROOT_DIR}/.env.example" ]; then
    name="$(grep -E '^[[:space:]]*COMPOSE_PROJECT_NAME=' "${ROOT_DIR}/.env.example" 2>/dev/null | tail -n1 \
      | sed -E 's/^[[:space:]]*COMPOSE_PROJECT_NAME=//' | tr -d '\r' | sed -E 's/^["'\'']|["'\'']$//g')"
  fi
  printf '%s\n' "$name"
}

# 本项目下的指定数据卷是否已存在（项目名已知时精确匹配，否则按名称片段匹配）
release_volume_exists() {
  project="$(release_project_name)"
  if [ -n "$project" ]; then
    docker volume inspect "${project}_$1" >/dev/null 2>&1
  else
    [ -n "$(docker_named_volume_exists "$1")" ]
  fi
}

compose_cmd() {
  if docker compose version >/dev/null 2>&1; then
    echo "docker compose"
  elif command -v docker-compose >/dev/null 2>&1; then
    echo "docker-compose"
  else
    error "需要 Docker Compose v2（docker compose）"
    exit 1
  fi
}

trim_spaces() {
  printf '%s' "$1" | tr -d ' \t\r\n'
}

read_env_var() {
  key="$1"
  file="${ROOT_DIR}/.env"
  if [ ! -f "$file" ]; then
    return 1
  fi
  grep -E "^[[:space:]]*${key}=" "$file" 2>/dev/null | tail -n1 \
    | sed -E "s/^[[:space:]]*${key}=//" | tr -d '\r' \
    | sed -E 's/[[:space:]]+#.*$//' \
    | sed -E 's/^["'\'']|["'\'']$//g'
}

set_env_var() {
  key="$1"
  value="$2"
  file="${ROOT_DIR}/.env"
  tmp="$(mktemp)"
  if [ -f "$file" ]; then
    grep -vE "^[[:space:]]*${key}=" "$file" >"$tmp" || true
  fi
  printf '%s=%s\n' "$key" "$value" >>"$tmp"
  mv "$tmp" "$file"
}

normalize_fs_path() {
  p="$1"
  case "$p" in
    /*) ;;
    *) p="${ROOT_DIR}/${p}" ;;
  esac
  dir="$(cd "$(dirname "$p")" 2>/dev/null && pwd)" || dir="$(dirname "$p")"
  base="$(basename "$p")"
  echo "${dir}/${base}"
}

jwt_random_secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 48 | tr -d '\n/'
  elif command -v sha256sum >/dev/null 2>&1; then
    date +%s | sha256sum | awk '{print $1}'
  else
    date +%s | shasum -a 256 2>/dev/null | awk '{print $1}'
  fi
}

is_placeholder_jwt_secret() {
  v="$(trim_spaces "${1:-}")"
  if [ -z "$v" ]; then
    return 0
  fi
  case "$v" in
    your-secret-key|changeme|change_this|change_this_password|change_this_jwt|test|secret)
      return 0
      ;;
  esac
  return 1
}

ensure_jwt_secret() {
  jwt_secret="$(read_env_var JWT_SECRET || true)"
  if is_placeholder_jwt_secret "$jwt_secret"; then
    set_env_var JWT_SECRET "$(jwt_random_secret)"
    info "已生成随机 JWT_SECRET（写入 .env，重启 backend 后旧 JWT 将失效）"
  fi
}

admin_password_random() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 24 | tr -d '\n=+/' | head -c 20
  elif command -v sha256sum >/dev/null 2>&1; then
    date +%s | sha256sum | awk '{print substr($1,1,20)}'
  else
    date +%s | shasum -a 256 2>/dev/null | awk '{print substr($1,1,20)}'
  fi
}

is_placeholder_admin_password() {
  v="$(trim_spaces "${1:-}")"
  if [ -z "$v" ]; then
    return 0
  fi
  case "$v" in
    123456|changeme|change_this|change_this_password|admin|password|test)
      return 0
      ;;
  esac
  return 1
}

ensure_admin_initial_password() {
  admin_pw="$(read_env_var ADMIN_INITIAL_PASSWORD || true)"
  if is_placeholder_admin_password "$admin_pw"; then
    set_env_var ADMIN_INITIAL_PASSWORD "$(admin_password_random)"
    info "已生成 ADMIN_INITIAL_PASSWORD（写入 .env；仅对首次创建的 admin 用户生效）"
  fi
}

is_placeholder_bootstrap_secret() {
  v="$(trim_spaces "${1:-}")"
  if [ -z "$v" ]; then
    return 0
  fi
  case "$v" in
    changeme|change_this|test|secret|password|123456)
      return 0
      ;;
  esac
  if [ "${#v}" -lt 16 ]; then
    return 0
  fi
  return 1
}

ensure_license_bootstrap_secret() {
  bootstrap_secret="$(read_env_var LICENSE_BOOTSTRAP_SECRET || true)"
  if is_placeholder_bootstrap_secret "$bootstrap_secret"; then
    set_env_var LICENSE_BOOTSTRAP_SECRET "$(jwt_random_secret)"
    info "已生成 LICENSE_BOOTSTRAP_SECRET（写入 .env，首次上传 .lic 时需在页面填写该密钥）"
  fi
}

is_placeholder_integration_token() {
  v="$(trim_spaces "${1:-}")"
  if [ -z "$v" ]; then
    return 0
  fi
  case "$v" in
    changeme|change_me*|change_this*|test|secret|password|123456)
      return 0
      ;;
  esac
  return 1
}

ensure_integration_sync_token() {
  token="$(read_env_var INTEGRATION_SYNC_TOKEN || true)"
  if is_placeholder_integration_token "$token"; then
    set_env_var INTEGRATION_SYNC_TOKEN "$(jwt_random_secret)"
    info "已生成 INTEGRATION_SYNC_TOKEN（AICodeaudit ↔ 漏洞运营系统档案同步密钥）"
  fi
}

vuln_ops_dir() {
  printf '%s' "${ROOT_DIR}/../code-audit-report-system"
}

upsert_vuln_ops_env_var() {
  key="$1"
  value="$2"
  env_file="$(vuln_ops_dir)/.env"
  if [ ! -f "$env_file" ]; then
    if [ -f "$(vuln_ops_dir)/.env.example" ]; then
      cp "$(vuln_ops_dir)/.env.example" "$env_file"
      info "已从 .env.example 创建漏洞运营 .env"
    else
      touch "$env_file"
    fi
  fi
  if grep -q "^${key}=" "$env_file" 2>/dev/null; then
    sed -i.bak "s|^${key}=.*|${key}=${value}|" "$env_file" && rm -f "${env_file}.bak"
  else
    printf '%s=%s\n' "$key" "$value" >> "$env_file"
  fi
}

sync_vuln_ops_env_from_aicodeaudit() {
  vo_dir="$(vuln_ops_dir)"
  if [ ! -d "$vo_dir" ]; then
    warn "未找到漏洞运营目录: ${vo_dir}，跳过 .env 同步"
    return 0
  fi

  jwt_secret="$(read_env_var JWT_SECRET || true)"
  integration_token="$(read_env_var INTEGRATION_SYNC_TOKEN || true)"
  mysql_pw="$(read_env_var MYSQL_ROOT_PASSWORD || true)"
  app_port="$(read_env_var APP_PORT || echo 8081)"

  if [ -n "$jwt_secret" ]; then
    upsert_vuln_ops_env_var JWT_SECRET "$jwt_secret"
  fi
  if [ -n "$integration_token" ]; then
    upsert_vuln_ops_env_var INTEGRATION_SYNC_TOKEN "$integration_token"
  fi
  if [ -n "$mysql_pw" ]; then
    upsert_vuln_ops_env_var DB_PASSWORD "$mysql_pw"
    upsert_vuln_ops_env_var DB_URL "jdbc:mysql://localhost:3306/audit-report-system?useSSL=false&serverTimezone=UTC&allowPublicKeyRetrieval=true"
    upsert_vuln_ops_env_var DB_USERNAME root
  fi
  upsert_vuln_ops_env_var CORS_ALLOWED_ORIGINS "http://localhost:${app_port},http://127.0.0.1:${app_port},http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000,http://127.0.0.1:3000"
  upsert_vuln_ops_env_var SPRING_PROFILES_ACTIVE dev
  info "已同步漏洞运营 .env（JWT_SECRET / INTEGRATION_SYNC_TOKEN / 数据库 / CORS）"
}

ensure_vuln_ops_mysql_database() {
  if ! compose_service_running mysql 2>/dev/null; then
    return 0
  fi
  mysql_pw="$(read_env_var MYSQL_ROOT_PASSWORD || true)"
  if [ -z "$mysql_pw" ]; then
    return 0
  fi
  compose exec -T mysql mysql -uroot -p"$mysql_pw" -e \
    "CREATE DATABASE IF NOT EXISTS \`audit-report-system\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;" \
    >/dev/null 2>&1 || true
}

# COMPOSE_MODE 剖面（不含外部 AI 应用栈）：
#   core         docker-compose.yml（仅代码审计）
#   full | ai    同 core（兼容旧剖面名）
#   standalone | platform  docker-compose.standalone.yml（代码审计 + 漏洞运营）
#   full-stack   core + docker-compose.vuln-ops.yml
normalize_compose_mode() {
  m="$(trim_spaces "${1:-}")"
  case "$m" in
    ""|full|ai) printf '%s' "full" ;;
    core) printf '%s' "core" ;;
    standalone|platform) printf '%s' "standalone" ;;
    full-stack|full_stack|fullstack) printf '%s' "full-stack" ;;
    *) printf '%s' "$m" ;;
  esac
}

is_standalone_mode() {
  [ "${COMPOSE_MODE:-full}" = "standalone" ]
}

has_vuln_ops() {
  case "${COMPOSE_MODE:-full}" in
    standalone|full-stack) return 0 ;;
    *) return 1 ;;
  esac
}

overlay_compose_file() {
  name="$1"
  case "$name" in
    redis) printf '%s' "docker-compose.redis.yml" ;;
    php-deep|php) printf '%s' "docker-compose.php-deep.yml" ;;
    node-deep|node) printf '%s' "docker-compose.node-deep.yml" ;;
    csharp-deep|csharp) printf '%s' "docker-compose.csharp-deep.yml" ;;
    python-deep|python) printf '%s' "docker-compose.python-deep.yml" ;;
    cpp-deep|cpp) printf '%s' "docker-compose.cpp-deep.yml" ;;
    java-deep|java) printf '%s' "docker-compose.java-deep.yml" ;;
    codeql|codeql-isolated) printf '%s' "docker-compose.codeql.yml" ;;
    *) return 1 ;;
  esac
}

append_compose_overlays() {
  overlays="$(read_env_var COMPOSE_OVERLAYS || true)"
  if [ -z "$overlays" ]; then
    return 0
  fi
  overlays="$(printf '%s' "$overlays" | tr ',;' '  ')"
  for item in $overlays; do
    [ -z "$item" ] && continue
    file="$(overlay_compose_file "$item" || true)"
    if [ -z "$file" ]; then
      error "未知 COMPOSE_OVERLAYS 项: ${item}（允许 redis,php-deep,node-deep,csharp-deep,python-deep,cpp-deep,java-deep,codeql）"
      exit 1
    fi
    if [ ! -f "${ROOT_DIR}/${file}" ]; then
      error "overlay 文件不存在: ${file}"
      exit 1
    fi
    COMPOSE_EXTRA_FILES="${COMPOSE_EXTRA_FILES} -f ${file}"
    # 镜像版：带 build: 的 overlay 紧跟其 release 片段（docker-compose.release.<x>-deep.yml），
    # 把该 overlay 的 build: 换成预构建镜像
    release_frag="$(printf '%s' "$file" | sed 's/^docker-compose\./docker-compose.release./')"
    if is_release_layout && [ -f "${ROOT_DIR}/${release_frag}" ]; then
      COMPOSE_EXTRA_FILES="${COMPOSE_EXTRA_FILES} -f ${release_frag}"
    fi
  done
}

detect_compose_mode() {
  mode="$(read_env_var COMPOSE_MODE || echo full)"
  if [ -n "${INSTALL_PROFILE:-}" ]; then
    mode="$INSTALL_PROFILE"
  elif [ "${STANDALONE:-0}" -eq 1 ]; then
    mode=standalone
  fi
  COMPOSE_MODE="$(normalize_compose_mode "$mode")"
  case "$COMPOSE_MODE" in
    core|full|standalone|full-stack) ;;
    *)
      error "未知 COMPOSE_MODE=${COMPOSE_MODE}（允许 core, standalone, full-stack）"
      exit 1
      ;;
  esac
  case "$COMPOSE_MODE" in
    core) COMPOSE_EXTRA_FILES="-f docker-compose.yml" ;;
    full) COMPOSE_EXTRA_FILES="-f docker-compose.yml" ;;
    standalone) COMPOSE_EXTRA_FILES="-f docker-compose.standalone.yml" ;;
    full-stack) COMPOSE_EXTRA_FILES="-f docker-compose.yml -f docker-compose.vuln-ops.yml" ;;
  esac
  if is_release_layout; then
    # 镜像版：base 之后追加 release 叠加层（build: → 预构建镜像），再接各 overlay。
    # 文件顺序：base → [vuln-ops] → release → [release.vuln-ops] → overlays(+release 片段)
    COMPOSE_EXTRA_FILES="${COMPOSE_EXTRA_FILES} -f docker-compose.release.yml"
    if has_vuln_ops; then
      COMPOSE_EXTRA_FILES="${COMPOSE_EXTRA_FILES} -f docker-compose.release.vuln-ops.yml"
    fi
    AICODEAUDIT_VERSION="$(release_manifest_value version)"
    if [ -z "$AICODEAUDIT_VERSION" ]; then
      error "镜像版发布包的 MANIFEST.txt 缺少 version 字段，无法确定镜像 tag"
      exit 1
    fi
    export AICODEAUDIT_VERSION
    # minio 在源码 compose 中跟随 latest；镜像版用打包时解析并写入 MANIFEST 的固定版本
    minio_image="$(release_manifest_value minio_image)"
    if [ -n "$minio_image" ]; then
      MINIO_IMAGE="$minio_image"
      export MINIO_IMAGE
    fi
  fi
  append_compose_overlays
}

compose() {
  # shellcheck disable=SC2086
  $COMPOSE $COMPOSE_EXTRA_FILES "$@"
}

# 按安装形态启动：源码仓库 up -d（install 可另加 --build）；镜像版固定 --no-build --pull never，
# 镜像只能来自 docker load 导入的发布包，绝不触发构建或拉取。
compose_up() {
  if is_release_layout; then
    # shellcheck disable=SC2086
    $COMPOSE $COMPOSE_EXTRA_FILES up -d --no-build --pull never "$@"
  else
    compose up -d "$@"
  fi
}

# 镜像版前置校验：必须是 docker compose v2 插件且 >= 2.24.0（release 叠加层使用 !reset / !override）
check_compose_for_release() {
  is_release_layout || return 0
  if [ "$COMPOSE" != "docker compose" ]; then
    error "镜像版发布包需要 Docker Compose v2 插件（docker compose），当前为: ${COMPOSE}"
    exit 1
  fi
  ver="$($COMPOSE version --short 2>/dev/null | sed -E 's/^v//' | cut -d. -f1,2)"
  case "$ver" in
    [0-9]*.[0-9]*) ;;
    *) error "无法识别 Docker Compose 版本: ${ver:-未知}"; exit 1 ;;
  esac
  major="${ver%%.*}"
  minor="${ver#*.}"
  if [ "$major" -lt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -lt 24 ]; }; then
    error "镜像版发布包需要 Docker Compose >= 2.24.0（release 叠加层使用 !reset / !override），当前: ${ver}"
    exit 1
  fi
}

# 导入镜像包（docker save 产出的 tar / tar.gz；docker load 自动识别压缩）
load_images_tarball() {
  file="$1"
  if [ ! -f "$file" ]; then
    error "镜像包不存在: ${file}"
    exit 1
  fi
  info "导入镜像包: ${file}（$(du -h "$file" | awk '{print $1}')，首次需要数分钟）..."
  docker load -i "$file"
}


init_compose() {
  check_docker
  COMPOSE="$(compose_cmd)"
  cd "$ROOT_DIR"
  detect_compose_mode
}

ensure_compose_mode_env() {
  if [ -n "${INSTALL_PROFILE:-}" ]; then
    set_env_var COMPOSE_MODE "$(normalize_compose_mode "$INSTALL_PROFILE")"
  elif [ "${STANDALONE:-0}" -eq 1 ]; then
    set_env_var COMPOSE_MODE standalone
  fi
  detect_compose_mode
}

is_placeholder_worker_token() {
  v="$(trim_spaces "${1:-}")"
  if [ -z "$v" ]; then
    return 0
  fi
  case "$v" in
    changeme|change_me*|change-me*|change_this*|test|secret|password|123456)
      return 0
      ;;
  esac
  return 1
}

ensure_named_secret() {
  key="$1"
  label="$2"
  cur="$(read_env_var "$key" || true)"
  if is_placeholder_worker_token "$cur"; then
    set_env_var "$key" "$(jwt_random_secret)"
    info "已生成 ${key}（${label}）"
  fi
}

ensure_worker_tokens() {
  ensure_named_secret JAVA_DEEP_WORKER_TOKEN "JAVA_DEEP worker 与 backend 共用"
  ensure_named_secret GO_DEEP_WORKER_TOKEN "GO_DEEP worker 与 backend 共用"
  ensure_named_secret PHP_ANALYSIS_WORKER_TOKEN "PHP worker HTTP"
  ensure_named_secret NODE_ANALYSIS_WORKER_TOKEN "Node worker HTTP"
  ensure_named_secret PYTHON_ANALYSIS_WORKER_TOKEN "Python worker HTTP"
  ensure_named_secret CPP_ANALYSIS_WORKER_TOKEN "C/C++ worker HTTP"
  ensure_named_secret CSHARP_WORKER_TOKEN "C# worker HTTP（csharp-deep overlay 读取的键名）"
  ensure_named_secret AI_MEM_WORKER_TOKEN "ai-audit-worker"
  ensure_named_secret SECURITY_AGENT_VERIFIER_TOKEN "security-agent-verifier"
}

check_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    error "未找到 docker"
    exit 1
  fi
  if ! docker info >/dev/null 2>&1; then
    error "请先启动 Docker"
    exit 1
  fi
}

check_curl() {
  if ! command -v curl >/dev/null 2>&1; then
    error "需要 curl 以检测服务就绪"
    exit 1
  fi
}

port_in_use() {
  port="$1"
  if command -v lsof >/dev/null 2>&1; then
    if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
      return 0
    fi
  fi
  if command -v ss >/dev/null 2>&1; then
    if ss -tlnH "sport = :$port" 2>/dev/null | grep -q .; then
      return 0
    fi
  fi
  if command -v netstat >/dev/null 2>&1; then
    if netstat -tln 2>/dev/null | grep -q ":${port} "; then
      return 0
    fi
  fi
  return 1
}

check_port_available() {
  port="$1"
  name="$2"
  if port_in_use "$port"; then
    warn "端口 ${port}（${name}）已被占用，启动可能失败"
  fi
}

validate_compose_env() {
  if [ ! -f "${ROOT_DIR}/.env" ]; then
    error "未找到 .env，请先执行 ./install.sh"
    exit 1
  fi
  detect_compose_mode
}

service_image_built() {
  svc="$1"
  ids="$(compose images -q "$svc" 2>/dev/null | head -n1 || true)"
  if [ -n "$ids" ]; then
    return 0
  fi
  img_name="$(compose config --images 2>/dev/null | awk -v s="$svc" '$1 == s { print $2; exit }')"
  if [ -n "$img_name" ] && docker image inspect "$img_name" >/dev/null 2>&1; then
    return 0
  fi
  return 1
}

# 镜像版：启动前校验当前剖面的全部镜像已导入本机。缺失即明确报错——镜像版不会从源码构建，
# 也不会去仓库拉取（compose_up 固定 --no-build --pull never）。
ensure_release_images_loaded() {
  is_release_layout || return 0
  if ! imgs="$(compose config --images 2>/dev/null)"; then
    error "docker compose config 失败，无法确定所需镜像："
    compose config --images 2>&1 >/dev/null | tail -n 5 >&2 || true
    exit 1
  fi
  missing=""
  for img in $imgs; do
    [ -n "$img" ] || continue
    docker image inspect "$img" >/dev/null 2>&1 || missing="${missing}${missing:+ }${img}"
  done
  if [ -n "$missing" ]; then
    error "以下镜像尚未导入本机："
    for img in $missing; do printf '          - %s\n' "$img" >&2; done
    error "后端镜像：./install.sh --images <aicodeaudit-backend-images-*.tar.gz>"
    error "引擎镜像：./install-engines.sh --images <aicodeaudit-engines-images-*.tar.gz>"
    exit 1
  fi
}

ensure_images_when_no_build() {
  if is_release_layout; then
    ensure_release_images_loaded
    return 0
  fi
  if [ "${DO_BUILD:-0}" -eq 1 ]; then
    return 0
  fi
  missing=""
  for svc in backend frontend; do
    if ! service_image_built "$svc"; then
      missing="${missing}${missing:+ }${svc}"
    fi
  done
  if has_vuln_ops; then
    for svc in vuln-ops-backend vuln-ops-frontend; do
      if ! service_image_built "$svc"; then
        missing="${missing}${missing:+ }${svc}"
      fi
    done
  fi
  if [ -n "$missing" ]; then
    error "未发现 ${missing} 镜像，请先 ./install.sh 或 ./start.sh --build"
    exit 1
  fi
}

curl_http_ok() {
  url="$1"
  code="$(curl -fsS -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 10 "$url" 2>/dev/null || echo "000")"
  case "$code" in
    2*|3*) return 0 ;;
    *) return 1 ;;
  esac
}

wait_for_services() {
  app_port="${1:-8081}"
  app_ok=0

  i=1
  while [ "$i" -le 60 ]; do
    if [ "$app_ok" -eq 0 ] && curl_http_ok "http://127.0.0.1:${app_port}/api/license/status"; then
      app_ok=1
      info "AICodeaudit 已就绪"
      check_worker_containers
      return 0
    fi
    sleep 5
    i=$((i + 1))
  done

  if [ "$app_ok" -eq 0 ]; then
    error "AICodeaudit 在 300s 内未就绪，请检查: docker compose logs backend"
    compose ps
    exit 1
  fi
}

json_escape_value() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

# 引擎/验证 worker 容器状态检查（方案 S3/S4-4a：worker 已收敛为仅 compose 内网暴露，
# 宿主机无法 HTTP 探活，改为检查容器运行/健康状态；仅告警不阻断——引擎侧有降级链兜底）
check_worker_containers() {
  workers="security-agent-verifier ai-audit-worker go-analysis-worker java-analysis-worker php-analysis-worker node-analysis-worker csharp-analysis-worker python-analysis-worker cpp-analysis-worker"
  problems=""
  for svc in $workers; do
    cid="$(compose ps -q "$svc" 2>/dev/null || true)"
    # 当前 compose 模式不含该服务（standalone/完整版差异）时跳过
    [ -z "$cid" ] && continue
    status="$(docker inspect -f '{{.State.Status}}' "$cid" 2>/dev/null || echo "unknown")"
    health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$cid" 2>/dev/null || true)"
    if [ "$status" != "running" ]; then
      problems="${problems}${problems:+ }${svc}(${status})"
    elif [ -n "$health" ] && [ "$health" != "healthy" ]; then
      problems="${problems}${problems:+ }${svc}(health=${health})"
    fi
  done
  if [ -n "$problems" ]; then
    warn "以下 worker 容器未就绪: ${problems}"
    warn "对应引擎将自动走降级链；排查: docker compose logs <service>"
  fi
}


# 兼容旧调用
wait_for_app() {
  wait_for_services "$1"
}

compose_service_running() {
  svc="$1"
  compose ps "$svc" 2>/dev/null | tail -n +2 | grep -qE 'running|Up'
}

print_service_status() {
  app_port="$(read_env_var APP_PORT || echo 8081)"
  app_ok=0

  echo ""
  info "========== 服务状态 =========="

  if compose_service_running backend; then
    printf '  backend     : 运行中'
    if command -v curl >/dev/null 2>&1 && curl_http_ok "http://127.0.0.1:${app_port}/api/license/status"; then
      echo " (API 正常)"
      app_ok=1
    else
      echo " (API 未响应)"
    fi
  else
    echo "  backend     : 未运行"
  fi

  if compose_service_running frontend; then
    echo "  frontend    : 运行中 (http://localhost:${app_port})"
  else
    echo "  frontend    : 未运行"
  fi

  if compose_service_running mysql; then
    echo "  mysql       : 运行中"
  else
    echo "  mysql       : 未运行"
  fi

  if compose_service_running neo4j; then
    echo "  neo4j       : 运行中"
  else
    echo "  neo4j       : 未运行"
  fi

  if compose_service_running vuln-ops-backend 2>/dev/null; then
    printf '  vuln-ops-be : 运行中'
    if command -v curl >/dev/null 2>&1; then
      code="$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 3 http://127.0.0.1:${app_port}/vuln-ops-api/auth/login 2>/dev/null || echo 000)"
      if [ "$code" != "000" ]; then
        echo " (API 可达)"
      else
        echo " (API 未响应，检查 nginx / vuln-ops-backend)"
      fi
    else
      echo ""
    fi
  elif has_vuln_ops; then
    echo "  vuln-ops-be : 未运行"
  fi

  if compose_service_running vuln-ops-frontend 2>/dev/null; then
    echo "  vuln-ops-fe : 运行中"
  elif has_vuln_ops; then
    echo "  vuln-ops-fe : 未运行"
  fi

  echo "  剖面        : ${COMPOSE_MODE}"
  if is_release_layout; then
    echo "  形态        : 镜像版（预构建镜像，不从源码构建）"
  fi
  echo "  自建 Agent  : 设置 → AI 模型配置（直连上游，不部署外部 AI 应用栈）"

  echo ""
  if [ "${app_ok:-0}" -eq 1 ]; then
    info "整体状态: 正常"
  else
    warn "整体状态: 异常或未启动（可执行 ./start.sh）"
  fi
  echo ""
}

print_access_summary() {
  title="${1:-完成}"
  app_port="$(read_env_var APP_PORT || echo 8081)"
  detect_compose_mode
  echo ""
  info "========== ${title} =========="
  echo "  剖面        : ${COMPOSE_MODE}"
  echo "  AICodeaudit : http://localhost:${app_port}"
  if has_vuln_ops; then
    echo "  漏洞运营    : http://localhost:${app_port}/vuln-ops/dashboard （嵌入模式，SSO）"
  fi
  echo "  License     : http://localhost:${app_port}/license  （首次须上传 .lic）"
  echo "  自建 Agent  : 设置 → AI 模型配置（直连上游，不部署外部 AI 应用栈）"
  admin_pw="$(read_env_var ADMIN_INITIAL_PASSWORD || true)"
  if [ -n "$admin_pw" ] && ! is_placeholder_admin_password "$admin_pw"; then
    echo "  管理员账号  : admin / ${admin_pw}  （请登录后立即修改密码）"
  else
    echo "  管理员账号  : admin  （初始密码见 backend 启动日志或 .env ADMIN_INITIAL_PASSWORD）"
  fi
  echo ""
  echo "  常用: ./status.sh | ./stop.sh | docker compose logs -f backend"
  if is_release_layout; then
    echo ""
    echo "  扫描引擎    : 属于「引擎程序」，需另行下载并执行"
    echo "                ./install-engines.sh --images <aicodeaudit-engines-images-*.tar.gz>"
  fi
}
