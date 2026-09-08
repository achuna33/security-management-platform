# install / start / stop / status 共享的 Docker Compose 辅助函数
# 使用前需设置 ROOT_DIR，并 . dify-official.sh

info()  { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn()  { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
error() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

COMPOSE=""
COMPOSE_EXTRA_FILES=""
COMPOSE_MODE="full"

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

read_env_var() { dify_read_env "$1"; }
set_env_var() { dify_set_env "$1" "$2"; }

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
  v="$(dify_trim_spaces "${1:-}")"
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
  v="$(dify_trim_spaces "${1:-}")"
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

ensure_dify_console_credentials() {
  if is_standalone_mode; then
    return 0
  fi
  dify_email="$(read_env_var DIFY_EMAIL || true)"
  dify_pw="$(read_env_var DIFY_PASSWORD || true)"
  dify_name="$(read_env_var DIFY_CONSOLE_NAME || true)"
  if [ -z "$dify_email" ]; then
    set_env_var DIFY_EMAIL "admin@aicodeaudit.local"
    info "已生成 DIFY_EMAIL（Dify Console 首次初始化账号）"
  fi
  if is_placeholder_admin_password "$dify_pw"; then
    set_env_var DIFY_PASSWORD "$(admin_password_random)"
    info "已生成 DIFY_PASSWORD（Dify Console 首次初始化密码）"
  fi
  if [ -z "$dify_name" ]; then
    set_env_var DIFY_CONSOLE_NAME "AICodeauditAdmin"
  fi
}

is_placeholder_bootstrap_secret() {
  v="$(dify_trim_spaces "${1:-}")"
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
  v="$(dify_trim_spaces "${1:-}")"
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

is_standalone_mode() {
  [ "${COMPOSE_MODE:-full}" = "standalone" ]
}

detect_compose_mode() {
  mode="$(read_env_var COMPOSE_MODE || echo full)"
  if [ "${STANDALONE:-0}" -eq 1 ]; then
    mode=standalone
  fi
  COMPOSE_MODE="$mode"
  if is_standalone_mode; then
    COMPOSE_EXTRA_FILES="-f docker-compose.standalone.yml"
  else
    COMPOSE_EXTRA_FILES=""
  fi
}

compose() {
  if [ -n "$COMPOSE_EXTRA_FILES" ]; then
    # shellcheck disable=SC2086
    $COMPOSE $COMPOSE_EXTRA_FILES "$@"
  else
    $COMPOSE "$@"
  fi
}

init_compose() {
  check_docker
  COMPOSE="$(compose_cmd)"
  cd "$ROOT_DIR"
  detect_compose_mode
}

ensure_compose_mode_env() {
  if [ "${STANDALONE:-0}" -eq 1 ]; then
    set_env_var COMPOSE_MODE standalone
    if [ -z "$(read_env_var DIFY_API_URL || true)" ]; then
      set_env_var DIFY_API_URL "http://host.docker.internal:5001/v1/chat-messages"
    fi
    detect_compose_mode
  fi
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

resolve_dify_dir_display() {
  dir_rel="$1"
  if [ -z "$dir_rel" ]; then
    return 0
  fi
  dify_normalize_path "$dir_rel"
}

validate_compose_env() {
  if [ ! -f "${ROOT_DIR}/.env" ]; then
    error "未找到 .env，请先执行 ./install.sh"
    exit 1
  fi
  detect_compose_mode
  if is_standalone_mode; then
    return 0
  fi
  dify_dir="$(read_env_var DIFY_DOCKER_DIR || true)"
  if [ -z "$dify_dir" ]; then
    error ".env 未配置 DIFY_DOCKER_DIR，请先执行 ./install.sh"
    exit 1
  fi
  validate_dify_docker_dir "$dify_dir" || exit 1
  dify_abs="$(dify_normalize_path "$dify_dir")"
  if [ ! -f "${dify_abs}/.env" ]; then
    error "Dify .env 不存在: ${dify_abs}/.env，请先执行 ./install.sh"
    exit 1
  fi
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

ensure_images_when_no_build() {
  if [ "${DO_BUILD:-0}" -eq 1 ]; then
    return 0
  fi
  missing=""
  for svc in backend frontend; do
    if ! service_image_built "$svc"; then
      missing="${missing}${missing:+ }${svc}"
    fi
  done
  if is_standalone_mode; then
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
  check_dify="${2:-1}"
  app_ok=0
  dify_ok=0

  i=1
  while [ "$i" -le 60 ]; do
    if [ "$app_ok" -eq 0 ] && curl_http_ok "http://127.0.0.1:${app_port}/api/license/status"; then
      app_ok=1
      info "AICodeaudit 已就绪"
    fi
    if [ "$check_dify" -eq 1 ] && [ "$dify_ok" -eq 0 ] && curl_http_ok "http://127.0.0.1:80/"; then
      dify_ok=1
      info "Dify 已就绪"
    fi
    if [ "$app_ok" -eq 1 ]; then
      if [ "$check_dify" -eq 0 ] || [ "$dify_ok" -eq 1 ]; then
        check_worker_containers
        return 0
      fi
    fi
    sleep 5
    i=$((i + 1))
  done

  if [ "$app_ok" -eq 0 ]; then
    error "AICodeaudit 在 300s 内未就绪，请检查: docker compose logs backend"
    compose ps
    exit 1
  fi
  if [ "$check_dify" -eq 1 ] && [ "$dify_ok" -eq 0 ]; then
    warn "Dify 在 300s 内未响应（http://localhost:80），AI 审计功能可能不可用"
    warn "请检查: docker compose logs（Dify 相关服务）"
  fi
}

json_escape_value() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

# 引擎/验证 worker 容器状态检查（方案 S3/S4-4a：worker 已收敛为仅 compose 内网暴露，
# 宿主机无法 HTTP 探活，改为检查容器运行/健康状态；仅告警不阻断——引擎侧有降级链兜底）
check_worker_containers() {
  workers="security-agent-verifier ai-audit-worker go-analysis-worker java-analysis-worker security-agent-reviewer"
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

initialize_dify_console_account() {
  if is_standalone_mode; then
    return 0
  fi
  if ! command -v curl >/dev/null 2>&1; then
    warn "缺少 curl，跳过 Dify Console 首次账号初始化"
    return 0
  fi

  dify_email="$(read_env_var DIFY_EMAIL || true)"
  dify_pw="$(read_env_var DIFY_PASSWORD || true)"
  dify_name="$(read_env_var DIFY_CONSOLE_NAME || echo 'AICodeauditAdmin')"
  if [ -z "$dify_email" ] || [ -z "$dify_pw" ]; then
    warn ".env 未配置 DIFY_EMAIL / DIFY_PASSWORD，跳过 Dify Console 首次账号初始化"
    return 0
  fi

  cookie="${ROOT_DIR}/.dify-setup.cookies"
  status="$(curl -fsS -b "$cookie" -c "$cookie" --connect-timeout 5 --max-time 10 \
    "http://127.0.0.1:80/console/api/setup" 2>/dev/null || true)"
  if printf '%s' "$status" | grep -q '"finished"'; then
    info "Dify Console 已初始化，跳过账号 setup"
    return 0
  fi
  if ! printf '%s' "$status" | grep -q '"not_started"'; then
    warn "无法确认 Dify setup 状态，跳过自动初始化"
    return 0
  fi

  init_password="$(read_env_var DIFY_INIT_PASSWORD || true)"
  if [ -z "$init_password" ]; then
    dify_dir="$(read_env_var DIFY_DOCKER_DIR || true)"
    if [ -n "$dify_dir" ]; then
      dify_abs="$(dify_normalize_path "$dify_dir")"
      if [ -f "${dify_abs}/.env" ]; then
        init_password="$(grep -E '^[[:space:]]*INIT_PASSWORD=' "${dify_abs}/.env" 2>/dev/null | tail -n1 \
          | sed -E 's/^[[:space:]]*INIT_PASSWORD=//' | tr -d '\r' \
          | sed -E 's/[[:space:]]+#.*$//' | sed -E 's/^["'\'']|["'\'']$//g')"
      fi
    fi
  fi
  if [ -n "$init_password" ]; then
    init_payload="{\"password\":\"$(json_escape_value "$init_password")\"}"
    if ! curl -fsS -b "$cookie" -c "$cookie" --connect-timeout 5 --max-time 10 \
      -H 'Content-Type: application/json' \
      -d "$init_payload" "http://127.0.0.1:80/console/api/init" >/dev/null 2>&1; then
      warn "Dify INIT_PASSWORD 校验失败，跳过 Console 自动初始化"
      return 0
    fi
  fi

  payload="{\"email\":\"$(json_escape_value "$dify_email")\",\"name\":\"$(json_escape_value "$dify_name")\",\"password\":\"$(json_escape_value "$dify_pw")\",\"language\":\"zh-Hans\"}"
  code="$(curl -sS -o "${ROOT_DIR}/.dify-setup.response" -w '%{http_code}' \
    -b "$cookie" -c "$cookie" --connect-timeout 5 --max-time 20 \
    -H 'Content-Type: application/json' \
    -d "$payload" "http://127.0.0.1:80/console/api/setup" 2>/dev/null || echo 000)"
  case "$code" in
    200|201) info "Dify Console 首次账号已初始化: $dify_email" ;;
    400|409) warn "Dify Console 可能已初始化，跳过 setup（HTTP $code）" ;;
    *) warn "Dify Console 自动初始化失败（HTTP $code），请查看 ${ROOT_DIR}/.dify-setup.response" ;;
  esac
}

# 兼容旧调用
wait_for_app() {
  wait_for_services "$1" 1
}

compose_service_running() {
  svc="$1"
  compose ps "$svc" 2>/dev/null | tail -n +2 | grep -qE 'running|Up'
}

print_service_status() {
  app_port="$(read_env_var APP_PORT || echo 8081)"
  app_ok=0
  dify_ok=0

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
  elif is_standalone_mode; then
    echo "  vuln-ops-be : 未运行"
  fi

  if compose_service_running vuln-ops-frontend 2>/dev/null; then
    echo "  vuln-ops-fe : 运行中"
  elif is_standalone_mode; then
    echo "  vuln-ops-fe : 未运行"
  fi

  if is_standalone_mode; then
    echo "  Dify        : 未部署（Standalone 模式）"
  elif command -v curl >/dev/null 2>&1 && curl_http_ok "http://127.0.0.1:80/"; then
    echo "  Dify        : 可访问 (http://localhost:80)"
    dify_ok=1
  else
    echo "  Dify        : 不可访问 (http://localhost:80)"
  fi

  echo ""
  if [ "${app_ok:-0}" -eq 1 ]; then
    if is_standalone_mode || [ "${dify_ok:-0}" -eq 1 ]; then
      info "整体状态: 正常"
    else
      warn "整体状态: AICodeaudit 可用，Dify 异常"
    fi
  else
    warn "整体状态: 异常或未启动（可执行 ./start.sh）"
  fi
  echo ""
}

print_access_summary() {
  title="${1:-完成}"
  app_port="$(read_env_var APP_PORT || echo 8081)"
  dify_ver="$(read_env_var DIFY_VERSION || echo 1.11.4)"
  dify_dir="$(read_env_var DIFY_DOCKER_DIR || echo "")"
  dify_display="$(resolve_dify_dir_display "$dify_dir")"
  detect_compose_mode
  echo ""
  info "========== ${title} =========="
  echo "  AICodeaudit : http://localhost:${app_port}"
  echo "  漏洞运营    : http://localhost:${app_port}/vuln-ops/dashboard （嵌入模式，SSO）"
  echo "  License     : http://localhost:${app_port}/license  （首次须上传 .lic）"
  if is_standalone_mode; then
    echo "  Dify        : 未部署（Standalone；可在 .env 配置外部 DIFY_API_URL）"
  else
    echo "  Dify        : http://localhost:80  (官方版本 ${dify_ver})"
    dify_email="$(read_env_var DIFY_EMAIL || true)"
    dify_pw="$(read_env_var DIFY_PASSWORD || true)"
    if [ -n "$dify_email" ] && [ -n "$dify_pw" ]; then
      echo "  Dify 账号   : ${dify_email} / ${dify_pw}"
    fi
  fi
  admin_pw="$(read_env_var ADMIN_INITIAL_PASSWORD || true)"
  if [ -n "$admin_pw" ] && ! is_placeholder_admin_password "$admin_pw"; then
    echo "  管理员账号  : admin / ${admin_pw}  （请登录后立即修改密码）"
  else
    echo "  管理员账号  : admin  （初始密码见 backend 启动日志或 .env ADMIN_INITIAL_PASSWORD）"
  fi
  if ! is_standalone_mode && [ -n "$dify_display" ]; then
    echo "  Dify 目录   : ${dify_display}"
  fi
  echo ""
  echo "  常用: ./status.sh | ./stop.sh | docker compose logs -f backend"
}
