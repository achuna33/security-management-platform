# 将安装向导保存的 MySQL / Neo4j / Dify 连接信息写入后端 application-local.properties
# 需已设置 INSTALL_DIR，并已 source paths.sh + detect_install_layout

MYSQL_CREDS_FILE="${INSTALL_DIR}/.mysql-install.env"
NEO4J_CREDS_FILE="${INSTALL_DIR}/.neo4j-install.env"
DIFY_INSTALL_ENV="${INSTALL_DIR}/.dify-install.env"
AI_MARKER="${INSTALL_DIR}/.install-ai-enabled"

cred_trim() {
  printf '%s' "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
}

cred_read_key() {
  _file="$1"
  _key="$2"
  [ -f "$_file" ] || return 1
  grep "^${_key}=" "$_file" 2>/dev/null | head -n1 | cut -d= -f2- | tr -d '\r'
}

sync_set_spring_prop() {
  _key="$1"
  _val="$2"
  _file="$3"
  _tmp="${_file}.tmp.$$"
  awk -v k="$_key" -v v="$_val" '
    $0 ~ "^" k "=" { print k "=" v; found=1; next }
    { print }
    END { if (!found) print k "=" v }
  ' "$_file" >"$_tmp" && mv "$_tmp" "$_file"
}

sync_mysql_to_backend() {
  _local="$1"
  [ -f "$MYSQL_CREDS_FILE" ] || return 0
  _host="$(cred_trim "$(cred_read_key "$MYSQL_CREDS_FILE" MYSQL_HOST || echo 127.0.0.1)")"
  _port="$(cred_trim "$(cred_read_key "$MYSQL_CREDS_FILE" MYSQL_PORT || echo 3306)")"
  _db="$(cred_trim "$(cred_read_key "$MYSQL_CREDS_FILE" MYSQL_DATABASE || echo aicodeaudit)")"
  _user="$(cred_read_key "$MYSQL_CREDS_FILE" MYSQL_USER)"
  _pass="$(cred_trim "$(cred_read_key "$MYSQL_CREDS_FILE" MYSQL_PASSWORD || true)")"
  [ -n "$_user" ] || return 0
  [ -n "$_host" ] || _host="127.0.0.1"
  [ -n "$_port" ] || _port="3306"
  [ -n "$_db" ] || _db="aicodeaudit"
  sync_set_spring_prop "spring.datasource.url" "jdbc:mysql://${_host}:${_port}/${_db}?useSSL=false&serverTimezone=UTC&characterEncoding=UTF-8&allowPublicKeyRetrieval=true&createDatabaseIfNotExist=true&zeroDateTimeBehavior=convertToNull&tinyInt1isBit=true" "$_local"
  sync_set_spring_prop "spring.datasource.username" "$_user" "$_local"
  sync_set_spring_prop "spring.datasource.password" "$_pass" "$_local"
}

sync_neo4j_to_backend() {
  _local="$1"
  [ -f "$NEO4J_CREDS_FILE" ] || return 0
  _user="$(cred_trim "$(cred_read_key "$NEO4J_CREDS_FILE" NEO4J_USER || echo neo4j)")"
  _pass="$(cred_trim "$(cred_read_key "$NEO4J_CREDS_FILE" NEO4J_PASSWORD || true)")"
  _uri="$(cred_trim "$(cred_read_key "$NEO4J_CREDS_FILE" NEO4J_URI || echo bolt://127.0.0.1:7687)")"
  # 避免 jar 默认 bolt://localhost 在启用 IPv6 的机器上解析到 ::1，而 Neo4j 只听 127.0.0.1
  case "$_uri" in
    bolt://localhost:*|bolt://localhost|neo4j://localhost:*|neo4j://localhost)
      _uri="$(printf '%s\n' "$_uri" | sed 's/localhost/127.0.0.1/g')"
      ;;
  esac
  [ -n "$_uri" ] && sync_set_spring_prop "spring.neo4j.uri" "$_uri" "$_local"
  [ -n "$_user" ] && sync_set_spring_prop "spring.neo4j.authentication.username" "$_user" "$_local"
  [ -n "$_pass" ] && sync_set_spring_prop "spring.neo4j.authentication.password" "$_pass" "$_local"
}

sync_dify_to_backend() {
  _local="$1"
  [ -f "$AI_MARKER" ] || return 0
  sync_set_spring_prop "DIFY_API_URL" "http://127.0.0.1:5001/v1/chat-messages" "$_local"
  _email="$(cred_trim "$(cred_read_key "$INSTALL_CREDENTIALS_FILE" DIFY_EMAIL || true)")"
  _password="$(cred_trim "$(cred_read_key "$INSTALL_CREDENTIALS_FILE" DIFY_PASSWORD || true)")"
  [ -n "$_email" ] && sync_set_spring_prop "DIFY_EMAIL" "$_email" "$_local"
  [ -n "$_password" ] && sync_set_spring_prop "DIFY_PASSWORD" "$_password" "$_local"
}

# 将 .mysql-install.env / .neo4j-install.env 同步到 application-local.properties
sync_backend_credentials() {
  _local="$(config_local_file)"
  if [ ! -f "$_local" ]; then
    return 0
  fi
  sync_mysql_to_backend "$_local"
  sync_neo4j_to_backend "$_local"
  sync_dify_to_backend "$_local"
  return 0
}

sync_backend_credentials_verbose() {
  _local="$(config_local_file)"
  if [ ! -f "$_local" ]; then
    printf '%s\n' "后端配置尚未创建: $_local（请先运行 setup-local.sh）"
    return 1
  fi
  _n=0
  if [ -f "$MYSQL_CREDS_FILE" ]; then
    sync_mysql_to_backend "$_local"
    _n=$((_n + 1))
    printf '%s\n' "  [OK] MySQL 凭据 -> spring.datasource.*"
  fi
  if [ -f "$NEO4J_CREDS_FILE" ]; then
    sync_neo4j_to_backend "$_local"
    _n=$((_n + 1))
    printf '%s\n' "  [OK] Neo4j 凭据 -> spring.neo4j.authentication.*"
  fi
  if [ -f "$AI_MARKER" ]; then
    sync_dify_to_backend "$_local"
    _n=$((_n + 1))
    printf '%s\n' "  [OK] Dify API 地址与 Console 凭据 -> DIFY_API_URL / DIFY_EMAIL / DIFY_PASSWORD"
  fi
  if [ "$_n" -eq 0 ]; then
    printf '%s\n' "  [--] 无 install/native/.mysql-install.env 或 .neo4j-install.env"
    return 1
  fi
  return 0
}

read_spring_prop() {
  _key="$1"
  _file="$2"
  [ -f "$_file" ] || return 1
  grep "^${_key}=" "$_file" 2>/dev/null | tail -n1 | sed "s/^${_key}=//" | tr -d '\r'
}

_check_mysql_with_password() {
  _user="$1"
  _pass="$2"
  _host="${3:-127.0.0.1}"
  _port="${4:-3306}"
  _bin=""
  if command -v mysql >/dev/null 2>&1; then
    _bin="$(command -v mysql)"
  elif command -v mariadb >/dev/null 2>&1; then
    _bin="$(command -v mariadb)"
  else
    return 1
  fi
  if [ -n "$_pass" ]; then
    MYSQL_PWD="$_pass" "$_bin" -u "$_user" -h "$_host" -P "$_port" -e "SELECT 1" >/dev/null 2>&1 \
      || MYSQL_PWD="$_pass" "$_bin" -u "$_user" -e "SELECT 1" >/dev/null 2>&1
  else
    "$_bin" -u "$_user" -h "$_host" -P "$_port" -e "SELECT 1" >/dev/null 2>&1 \
      || "$_bin" -u "$_user" -e "SELECT 1" >/dev/null 2>&1
  fi
}

_check_neo4j_with_password() {
  _user="$1"
  _pass="$2"
  _cypher=""
  if command -v cypher-shell >/dev/null 2>&1; then
    _cypher="$(command -v cypher-shell)"
  else
    for _bin in /usr/local/bin/cypher-shell /opt/neo4j/bin/cypher-shell /usr/share/neo4j/bin/cypher-shell; do
      if [ -x "$_bin" ]; then
        _cypher="$_bin"
        break
      fi
    done
  fi
  [ -n "$_cypher" ] || return 1
  _jhome="$(resolve_neo4j_java_home 2>/dev/null || true)"
  if [ -z "$_jhome" ]; then
    _jhome="$(resolve_java11_home 2>/dev/null || true)"
  fi
  if [ -n "$_jhome" ]; then
    env JAVA_HOME="$_jhome" PATH="$_jhome/bin:$PATH" \
      "$_cypher" -u "$_user" -p "$_pass" "RETURN 1" >/dev/null 2>&1
  else
    "$_cypher" -u "$_user" -p "$_pass" "RETURN 1" >/dev/null 2>&1
  fi
}

# 检查 install 凭据、application-local 与数据库实例是否一致（需已 source lib/services.sh）
verify_installed_credentials() {
  _local="$(config_local_file)"
  _issues=0

  if [ -f "$MYSQL_CREDS_FILE" ] && [ -f "$_local" ]; then
    _iu="$(cred_read_key "$MYSQL_CREDS_FILE" MYSQL_USER)"
    _ip="$(cred_trim "$(cred_read_key "$MYSQL_CREDS_FILE" MYSQL_PASSWORD || true)")"
    _ih="$(cred_trim "$(cred_read_key "$MYSQL_CREDS_FILE" MYSQL_HOST || echo 127.0.0.1)")"
    _ipt="$(cred_trim "$(cred_read_key "$MYSQL_CREDS_FILE" MYSQL_PORT || echo 3306)")"
    _idb="$(cred_trim "$(cred_read_key "$MYSQL_CREDS_FILE" MYSQL_DATABASE || echo aicodeaudit)")"
    _lu="$(read_spring_prop spring.datasource.username "$_local")"
    _lp="$(cred_trim "$(read_spring_prop spring.datasource.password "$_local")")"
    _lurl="$(read_spring_prop spring.datasource.url "$_local")"
    [ -z "$_lu" ] && _lu="root"
    case "$_lurl" in
      *"://${_ih}:${_ipt}/${_idb}"*) _url_ok=1 ;;
      *) _url_ok=0 ;;
    esac
    if [ "$_ip" != "$_lp" ] || [ "$_iu" != "$_lu" ] || [ "$_url_ok" -ne 1 ]; then
      printf '%s\n' "  [FAIL] MySQL 凭据未同步到 $_local"
      _issues=$((_issues + 1))
    elif port_open "$_ipt" && ! _check_mysql_with_password "$_iu" "$_ip" "$_ih" "$_ipt"; then
      printf '%s\n' "  [FAIL] MySQL 密码与实例不匹配（见 .mysql-install.env）"
      _issues=$((_issues + 1))
    else
      printf '%s\n' "  [OK] MySQL 凭据已同步且可连接"
    fi
  fi

  if [ -f "$NEO4J_CREDS_FILE" ] && [ -f "$_local" ]; then
    _iu="$(cred_trim "$(cred_read_key "$NEO4J_CREDS_FILE" NEO4J_USER || echo neo4j)")"
    _ip="$(cred_trim "$(cred_read_key "$NEO4J_CREDS_FILE" NEO4J_PASSWORD || true)")"
    _iuri="$(cred_trim "$(cred_read_key "$NEO4J_CREDS_FILE" NEO4J_URI || echo bolt://127.0.0.1:7687)")"
    _lu="$(cred_trim "$(read_spring_prop spring.neo4j.authentication.username "$_local")")"
    _lp="$(cred_trim "$(read_spring_prop spring.neo4j.authentication.password "$_local")")"
    _luri="$(cred_trim "$(read_spring_prop spring.neo4j.uri "$_local")")"
    case "$_iuri" in
      *localhost*) _iuri="$(printf '%s\n' "$_iuri" | sed 's/localhost/127.0.0.1/g')" ;;
    esac
    if [ "$_ip" != "$_lp" ] || [ "$_iu" != "$_lu" ]; then
      printf '%s\n' "  [FAIL] Neo4j 凭据未同步到 $_local"
      _issues=$((_issues + 1))
    elif [ -n "$_luri" ] && [ "$_luri" != "$_iuri" ]; then
      printf '%s\n' "  [FAIL] Neo4j URI 未同步到 $_local（配置=$_luri 安装=$_iuri；请避免 localhost，改用 127.0.0.1）"
      _issues=$((_issues + 1))
    elif [ -z "$_luri" ] || printf '%s' "$_luri" | grep -q 'localhost'; then
      printf '%s\n' "  [FAIL] spring.neo4j.uri 缺失或仍为 localhost（易因 IPv6 连不上 Neo4j，应为 bolt://127.0.0.1:7687）"
      _issues=$((_issues + 1))
    elif port_open 7687 && ! _check_neo4j_with_password "$_iu" "$_ip"; then
      printf '%s\n' "  [FAIL] Neo4j 密码与实例不匹配或认证限流（见 .neo4j-install.env；可 systemctl restart neo4j 后重试）"
      _issues=$((_issues + 1))
    else
      printf '%s\n' "  [OK] Neo4j 凭据/URI 已同步且可连接"
    fi
  fi

  if [ -f "$AI_MARKER" ] && [ -f "$_local" ]; then
    _url="$(read_spring_prop DIFY_API_URL "$_local")"
    case "$_url" in
      http://127.0.0.1:5001*|http://localhost:5001*) printf '%s\n' "  [OK] DIFY_API_URL 已配置" ;;
      *)
        printf '%s\n' "  [WARN] DIFY_API_URL 未指向本机 Dify（Dify PG/Redis 密码不同步到后端，属正常）"
        ;;
    esac
  fi

  return "$_issues"
}
