#!/usr/bin/env sh
# 集成联调测试：验证漏洞运营 ↔ AICodeaudit 密钥、API、系统同步、SSO 代理
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AI_DIR="${ROOT}/AICodeaudit"
VO_DIR="${ROOT}/code-audit-report-system"
AI_ENV="${AI_DIR}/.env"
VO_ENV="${VO_DIR}/.env"
LOG_DIR="${ROOT}/.integrated-dev/logs"
mkdir -p "$LOG_DIR"

pass() { printf '\033[1;32m[PASS]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[FAIL]\033[0m %s\n' "$*"; FAILED=1; }
info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }

FAILED=0

read_env() {
  file="$1"
  key="$2"
  grep "^${key}=" "$file" 2>/dev/null | head -n1 | cut -d= -f2- || true
}

load_env_file() {
  file="$1"
  if [ ! -f "$file" ]; then
    fail "缺少 ${file}"
    return 1
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      ''|\#*) continue ;;
      *=*)
        key="${line%%=*}"
        val="${line#*=}"
        export "$key=$val"
        ;;
    esac
  done < "$file"
}

wait_port() {
  port="$1"
  name="$2"
  i=1
  while [ "$i" -le 120 ]; do
    if curl -s --connect-timeout 2 "http://127.0.0.1:${port}/" >/dev/null 2>&1 \
      || curl -s --connect-timeout 2 "http://127.0.0.1:${port}/api/license/status" >/dev/null 2>&1; then
      return 0
    fi
    sleep 3
    i=$((i + 1))
  done
  fail "${name} 在 360s 内未就绪 (port ${port})"
  return 1
}

kill_port() {
  port="$1"
  pids="$(lsof -tiTCP:${port} -sTCP:LISTEN 2>/dev/null || true)"
  if [ -n "$pids" ]; then
    info "停止占用 :${port} 的进程 ..."
    kill $pids 2>/dev/null || true
    sleep 2
  fi
}

start_backend() {
  name="$1"
  workdir="$2"
  port="$3"
  env_file="$4"
  logfile="${LOG_DIR}/${name}.log"

  kill_port "$port"
  info "启动 ${name} (port ${port}) ..."
  (
    cd "$workdir"
    load_env_file "$env_file"
    if [ "$name" = "aicodeaudit-backend" ]; then
      if [ -d "/Library/Java/JavaVirtualMachines/jdk1.8.0_181.jdk/Contents/Home" ]; then
        export JAVA_HOME="/Library/Java/JavaVirtualMachines/jdk1.8.0_181.jdk/Contents/Home"
      elif [ -d "/Library/Java/JavaVirtualMachines/jdk-1.8.jdk/Contents/Home" ]; then
        export JAVA_HOME="/Library/Java/JavaVirtualMachines/jdk-1.8.jdk/Contents/Home"
      fi
      export PATH="${JAVA_HOME}/bin:${PATH}"
    fi
    export JWT_SECRET INTEGRATION_SYNC_TOKEN DB_URL DB_USERNAME DB_PASSWORD SPRING_PROFILES_ACTIVE
    nohup mvn -q spring-boot:run > "$logfile" 2>&1 &
    echo $! > "${LOG_DIR}/${name}.pid"
  )
  wait_port "$port" "$name"
}

main() {
  info "========== 集成联调测试 =========="

  if [ ! -f "$AI_ENV" ] || [ ! -f "$VO_ENV" ]; then
    fail "请先执行 ./scripts/sync-integration-env.sh"
    exit 1
  fi

  INTEGRATION_SYNC_TOKEN="$(read_env "$AI_ENV" INTEGRATION_SYNC_TOKEN)"
  JWT_SECRET="$(read_env "$AI_ENV" JWT_SECRET)"

  if [ -z "$INTEGRATION_SYNC_TOKEN" ]; then
    fail "AICodeaudit .env 缺少 INTEGRATION_SYNC_TOKEN"
    exit 1
  fi

  start_backend vulnops-backend "${VO_DIR}/backend-java" 8881 "$VO_ENV"
  if ! lsof -nP -iTCP:8082 -sTCP:LISTEN >/dev/null 2>&1; then
    start_backend aicodeaudit-backend "${AI_DIR}/backend" 8082 "$AI_ENV"
  else
    info "AICodeaudit 后端已在 :8082 运行，跳过重启"
  fi

  # 1. 漏洞运营 SAST 集成 API
  code="$(curl -s -o /tmp/vo-systems.json -w '%{http_code}' \
    -H "X-Integration-Token: ${INTEGRATION_SYNC_TOKEN}" \
    http://127.0.0.1:8881/api/integrations/sast/systems)"
  if [ "$code" = "200" ]; then
    pass "漏洞运营 SAST 集成 API (token 校验通过)"
  else
    fail "漏洞运营 SAST 集成 API 返回 ${code}: $(head -c 200 /tmp/vo-systems.json)"
  fi

  # 2. AICodeaudit 集成状态（需登录）
  login_resp="$(curl -s -X POST http://127.0.0.1:8082/api/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"123456"}')"
  ai_token="$(printf '%s' "$login_resp" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('token',''))" 2>/dev/null || true)"
  if [ -z "$ai_token" ]; then
    fail "AICodeaudit 登录失败: $(printf '%s' "$login_resp" | head -c 200)"
  else
    pass "AICodeaudit 登录成功"
  fi

  status_resp="$(curl -s http://127.0.0.1:8082/api/integrations/vuln-ops/system-mappings/status \
    -H "Authorization: Bearer ${ai_token}")"
  configured="$(printf '%s' "$status_resp" | python3 -c "import sys,json; print(json.load(sys.stdin).get('configured',''))" 2>/dev/null || true)"
  if [ "$configured" = "True" ] || [ "$configured" = "true" ]; then
    pass "AICodeaudit 集成状态 configured=true"
  else
    fail "AICodeaudit 集成未配置: ${status_resp}"
  fi

  # 3. 系统 upsert 同步
  upsert_resp="$(curl -s -w '\n%{http_code}' -X POST http://127.0.0.1:8881/api/integrations/sast/systems/upsert \
    -H "Content-Type: application/json" \
    -H "X-Integration-Token: ${INTEGRATION_SYNC_TOKEN}" \
    -d '{"sastSystemId":99901,"systemName":"集成测试系统","systemAbbreviation":"集成测试","businessLineName":"测试业务线","systemOwner":"测试员","versions":["1.0.0"]}')"
  upsert_code="$(printf '%s' "$upsert_resp" | tail -n1)"
  upsert_body="$(printf '%s' "$upsert_resp" | sed '$d')"
  if [ "$upsert_code" = "200" ] || [ "$upsert_code" = "201" ]; then
    pass "漏洞运营系统 upsert 成功 (HTTP ${upsert_code})"
  else
    fail "系统 upsert 失败 (${upsert_code}): $(printf '%s' "$upsert_body" | head -c 300)"
  fi

  # 3b. SCA 漏洞 batch upsert
  sca_resp="$(curl -s -w '\n%{http_code}' -X POST http://127.0.0.1:8881/api/integrations/sast/vulnerabilities/upsert-batch \
    -H "Content-Type: application/json" \
    -H "X-Integration-Token: ${INTEGRATION_SYNC_TOKEN}" \
    -d '{"sastSystemId":99901,"sastProjectId":99902,"systemName":"集成测试系统","systemVersion":"1.0.0","systemOwner":"测试员","findings":[{"sastFingerprint":"sca|99902|100|log4j-core|CVE-2021-44228","sastFindingId":99917,"sastProjectId":99902,"name":"log4j-core · CVE-2021-44228","type":"SCA组件漏洞","severity":"严重","sastStatus":"confirmed","discoveryType":"代码审计","discoveryDate":"2026年07月08日","description":"Apache Log4j2 JNDI 注入漏洞","fixSuggestion":"请升级组件至不受影响版本","sourceScanner":"AICodeaudit-SCA","vulnNo":"AVUL-SCA-00099917","cveId":"CVE-2021-44228","cvssScore":10.0}]}')"
  sca_code="$(printf '%s' "$sca_resp" | tail -n1)"
  sca_body="$(printf '%s' "$sca_resp" | sed '$d')"
  if [ "$sca_code" = "200" ] || [ "$sca_code" = "201" ]; then
    pass "SCA 漏洞 batch upsert 成功 (HTTP ${sca_code})"
  else
    fail "SCA 漏洞 batch upsert 失败 (${sca_code}): $(printf '%s' "$sca_body" | head -c 300)"
  fi

  # 4. Vite 代理
  proxy_code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:5173/vuln-ops-api/auth/login -X POST -H 'Content-Type: application/json' -d '{}')"
  if [ "$proxy_code" != "000" ]; then
    pass "AICodeaudit Vite /vuln-ops-api 代理可达 (HTTP ${proxy_code})"
  else
    fail "Vite /vuln-ops-api 代理不可达（请确认 frontend :5173 已启动）"
  fi

  app_code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:5173/vuln-ops-app/)"
  if [ "$app_code" = "200" ]; then
    pass "AICodeaudit Vite /vuln-ops-app 代理可达"
  else
    fail "Vite /vuln-ops-app 代理返回 ${app_code}"
  fi

  # 5. SSO 端点
  sso_code="$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8881/api/auth/sso \
    -H 'Content-Type: application/json' \
    -d '{"hostToken":"invalid"}')"
  if [ "$sso_code" = "401" ] || [ "$sso_code" = "400" ] || [ "$sso_code" = "500" ]; then
    pass "SSO 端点存在 (invalid token → HTTP ${sso_code})"
  else
    fail "SSO 端点异常 HTTP ${sso_code}"
  fi

  if [ -n "$ai_token" ] && [ -n "$JWT_SECRET" ]; then
    sso_valid_code="$(curl -s -o /tmp/sso.json -w '%{http_code}' -X POST http://127.0.0.1:8881/api/auth/sso \
      -H 'Content-Type: application/json' \
      -d "{\"hostToken\":\"${ai_token}\"}")"
    if [ "$sso_valid_code" = "200" ]; then
      pass "SSO 换票成功 (host JWT → vuln-ops token)"
    else
      fail "SSO 换票失败 HTTP ${sso_valid_code}: $(head -c 200 /tmp/sso.json)"
    fi
  fi

  echo ""
  if [ "${FAILED:-0}" -eq 0 ]; then
    info "========== 全部通过 =========="
    echo "  主系统: http://localhost:5173"
    echo "  漏洞运营嵌入: http://localhost:5173/vuln-ops/dashboard"
    echo "  系统列表同步: http://localhost:5173/systems"
    exit 0
  else
    info "========== 存在失败项，见上方日志 =========="
    echo "  后端日志: ${LOG_DIR}/"
    exit 1
  fi
}

main "$@"
