#!/bin/sh
# AICodeaudit 扫描引擎安装（镜像版发布包）：导入引擎镜像 → 写入 .env → 拉起 worker 容器
#
# 「引擎程序」与「后端程序」同版本号配套发布：本脚本先校验引擎包与后端安装目录版本一致
# （后端与引擎之间没有运行时兼容门禁，规则包按任务内联下发，版本错配只会静默出错），
# 再复用后端安装目录内的 install/docker/compose-common.sh 操作同一套 compose。
#
# 安装逻辑唯一源码：AICodeaudit/install/docker/install-engines.sh；打包时拷入引擎安装包根目录。
# 前置：后端已用同版本的后端安装包安装（./install.sh --images ...）。
#
# 用法: ./install-engines.sh [选项]
#   --images 路径      引擎镜像包 aicodeaudit-engines-images-*.tar.gz（可重复；缺省按版本名在同级目录查找）
#   --backend-dir 路径 后端安装目录（缺省自动识别同级唯一的镜像版目录）
#   --engines 列表     要启用的引擎，逗号分隔（缺省 all；none 表示全部停用）：
#                        go,java,ai        三个常驻 worker（经 compose 的 engines profile）
#                        php,node,csharp,python,cpp   各自一个 *-deep overlay
#   --no-start         只导入镜像并写入配置，不启动
#   --force            跳过后端 / 引擎版本一致性校验（不推荐）
set -eu

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"

info()  { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
warn()  { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
error() { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; }

ENGINE_CORE="go java ai"                         # 三个常驻 worker，各挂在 compose 的 engine-<name> profile 下
ENGINE_CORE_PROFILES="engine-go,engine-java,engine-ai"
ENGINE_OVERLAYS="java-deep,php-deep,node-deep,csharp-deep,python-deep,cpp-deep"

IMAGES_TARBALLS=""
BACKEND_DIR_ARG=""
ENGINES_OPT="all"
NO_START=0
FORCE=0

usage() {
  cat <<'EOF'
用法: ./install-engines.sh [选项]

  导入引擎镜像并把扫描引擎接入同版本的后端安装目录。

  --images 路径      引擎镜像包 aicodeaudit-engines-images-*.tar.gz（可重复；缺省按版本名在同级目录查找）
  --backend-dir 路径 后端安装目录（缺省自动识别同级唯一的镜像版目录）
  --engines 列表     要启用的引擎，逗号分隔（缺省 all；none 表示全部停用）：
                        go,java,ai        三个常驻 worker
                        php,node,csharp,python,cpp   各自一个 overlay
  --no-start         只导入镜像并写入配置，不启动
  --force            跳过后端 / 引擎版本一致性校验（不推荐）
  -h, --help         显示帮助

前提：后端已用同版本的「后端安装包」安装完成（后端目录内已执行 ./install.sh --images ...）。
升级：先后端（./install.sh --images <新后端镜像包>），再用同版本引擎包执行本脚本。
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --images)
      [ -n "${2:-}" ] || { echo "未知参数: --images 需要镜像包路径" >&2; exit 1; }
      IMAGES_TARBALLS="${IMAGES_TARBALLS:+${IMAGES_TARBALLS}
}$2"
      shift 2
      ;;
    --backend-dir)
      [ -n "${2:-}" ] || { echo "未知参数: --backend-dir 需要目录路径" >&2; exit 1; }
      BACKEND_DIR_ARG="$2"
      shift 2
      ;;
    --engines)
      [ -n "${2:-}" ] || { echo "未知参数: --engines 需要引擎列表" >&2; exit 1; }
      ENGINES_OPT="$2"
      shift 2
      ;;
    --no-start) NO_START=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage; exit 1 ;;
  esac
done

manifest_value() {
  grep -E "^$2=" "$1" 2>/dev/null | tail -n1 | sed "s/^$2=//" | tr -d '\r'
}

# 换行分隔的列表 → 条数
count_lines() {
  printf '%s\n' "$1" | grep -c . || true
}

# 从逗号列表里去掉 drop（逗号分隔的若干项）
list_remove() {
  printf '%s\n' "$1" | tr ',;' '\n\n' | while IFS= read -r item; do
    [ -n "$item" ] || continue
    case ",$2," in
      *",$item,"*) continue ;;
    esac
    printf '%s\n' "$item"
  done | paste -sd, -
}

# 逗号列表追加 add（去重，保持顺序）
list_append_unique() {
  printf '%s\n' "$1" "$2" | tr ',;' '\n\n' | awk 'NF && !seen[$0]++' | paste -sd, -
}

# 空格分隔的词 → 逗号列表。注意：对未加引号的多词变量用 printf '%s' 不会加分隔，多个词会被直接粘在一起
join_csv() {
  # shellcheck disable=SC2086
  printf '%s\n' $1 | paste -sd, -
}

main() {
  # ── 1. 引擎包版本 ───────────────────────────────────────────────
  ENGINE_MANIFEST="$SELF_DIR/MANIFEST.txt"
  if [ ! -f "$ENGINE_MANIFEST" ] || ! grep -q '^edition=engines-docker-release$' "$ENGINE_MANIFEST"; then
    error "请在「引擎安装包」解压后的目录内执行本脚本（未找到引擎包的 MANIFEST.txt）"
    exit 1
  fi
  ENGINE_VERSION="$(manifest_value "$ENGINE_MANIFEST" version)"
  [ -n "$ENGINE_VERSION" ] || { error "引擎包 MANIFEST.txt 缺少 version 字段"; exit 1; }
  info "引擎安装：版本 ${ENGINE_VERSION}"

  # ── 2. 定位后端安装目录 ────────────────────────────────────────
  BACKEND_DIR="$BACKEND_DIR_ARG"
  if [ -z "$BACKEND_DIR" ]; then
    found=""
    for d in "$SELF_DIR"/../*/; do
      d="${d%/}"
      [ -f "$d/MANIFEST.txt" ] || continue
      grep -q '^edition=docker-release$' "$d/MANIFEST.txt" 2>/dev/null || continue
      found="${found}${found:+
}$d"
    done
    if [ "$(count_lines "$found")" != "1" ]; then
      error "未能在同级目录唯一确定后端安装目录（找到 $(count_lines "$found") 个），请用 --backend-dir 指定"
      [ -n "$found" ] && printf '%s\n' "$found" >&2
      exit 1
    fi
    BACKEND_DIR="$found"
  fi
  BACKEND_DIR="$(cd "$BACKEND_DIR" 2>/dev/null && pwd)" || {
    error "后端安装目录不存在: $BACKEND_DIR_ARG"
    exit 1
  }
  [ -f "$BACKEND_DIR/MANIFEST.txt" ] || { error "不是后端安装目录（缺 MANIFEST.txt）: $BACKEND_DIR"; exit 1; }
  BACKEND_VERSION="$(manifest_value "$BACKEND_DIR/MANIFEST.txt" version)"
  info "后端安装目录: ${BACKEND_DIR}（版本 ${BACKEND_VERSION:-未知}）"

  # ── 3. 版本一致性（后端与引擎必须同版本号） ─────────────────────
  if [ "$BACKEND_VERSION" != "$ENGINE_VERSION" ]; then
    if [ "$FORCE" = "1" ]; then
      warn "已跳过版本校验（--force）：后端 ${BACKEND_VERSION:-未知} 与引擎 ${ENGINE_VERSION} 版本不一致"
    else
      error "后端（${BACKEND_VERSION:-未知}）与引擎（${ENGINE_VERSION}）版本不一致，已中止。"
      error "后端与引擎必须使用同一版本的安装包；确要混用请加 --force（结果不保证正确）。"
      exit 1
    fi
  fi

  # ── 4. 复用后端安装目录的 compose 函数库 ───────────────────────
  ROOT_DIR="$BACKEND_DIR"
  if [ ! -f "$ROOT_DIR/install/docker/compose-common.sh" ]; then
    error "后端安装目录缺少 install/docker/compose-common.sh: $ROOT_DIR"
    exit 1
  fi
  . "$ROOT_DIR/install/docker/compose-common.sh"
  cd "$ROOT_DIR"
  check_docker
  COMPOSE="$(compose_cmd)"
  check_compose_for_release
  if ! is_release_layout; then
    error "后端安装目录不是镜像版发布包（缺少 docker-compose.release.yml）: $ROOT_DIR"
    exit 1
  fi
  if [ ! -f "$ROOT_DIR/.env" ]; then
    error "后端尚未安装（缺 .env）。请先在后端目录执行: ./install.sh --images <aicodeaudit-backend-images-*.tar.gz>"
    exit 1
  fi

  # ── 5. 引擎镜像包 ───────────────────────────────────────────────
  if [ -z "$IMAGES_TARBALLS" ]; then
    found=""
    for f in "$SELF_DIR"/aicodeaudit-engines-images-"$ENGINE_VERSION"-*.tar.gz \
             "$SELF_DIR"/../aicodeaudit-engines-images-"$ENGINE_VERSION"-*.tar.gz; do
      [ -f "$f" ] && found="${found}${found:+
}$f"
    done
    if [ "$(count_lines "$found")" = "1" ]; then
      IMAGES_TARBALLS="$found"
    else
      error "未找到引擎镜像包 aicodeaudit-engines-images-${ENGINE_VERSION}-*.tar.gz，请用 --images 指定"
      exit 1
    fi
  fi

  # ── 6. 引擎选择 → .env ─────────────────────────────────────────
  case "$ENGINES_OPT" in
    all) SELECTED="go java ai php node csharp python cpp" ;;
    none) SELECTED="" ;;
    *) SELECTED="$(printf '%s' "$ENGINES_OPT" | tr ',;' '  ')" ;;
  esac
  for e in $SELECTED; do
    case "$e" in
      go|java|ai|php|node|csharp|python|cpp) ;;
      *) error "未知引擎: ${e}（可选 go java ai php node csharp python cpp，或 all / none）"; exit 1 ;;
    esac
  done
  SELECTED_CSV=",$(join_csv "$SELECTED"),"

  # 常驻 worker：每个引擎对应 compose 里一个独立 profile（engine-<name>），只开所选的那几个
  core_profiles=""
  for e in $ENGINE_CORE; do
    if list_contains "$SELECTED_CSV" "$e"; then
      core_profiles="$(list_append_unique "$core_profiles" "engine-${e}")"
    fi
  done
  base_profiles="$(list_remove "$(read_env_var COMPOSE_PROFILES || true)" "$ENGINE_CORE_PROFILES")"
  set_env_var COMPOSE_PROFILES "$(list_append_unique "$base_profiles" "$core_profiles")"

  # overlay：只替换引擎类 overlay，redis / codeql 等非引擎 overlay 原样保留
  new_overlays="$(list_remove "$(read_env_var COMPOSE_OVERLAYS || true)" "$ENGINE_OVERLAYS")"
  for e in $SELECTED; do
    case "$e" in
      go|ai) ;;
      *) new_overlays="$(list_append_unique "$new_overlays" "${e}-deep")" ;;
    esac
  done
  set_env_var COMPOSE_OVERLAYS "$new_overlays"
  info ".env 已更新: COMPOSE_PROFILES=$(read_env_var COMPOSE_PROFILES || true)  COMPOSE_OVERLAYS=$(read_env_var COMPOSE_OVERLAYS || true)"

  ensure_worker_tokens

  # ── 7. 导入镜像并校验 ───────────────────────────────────────────
  __ifs="$IFS"
  IFS="
"
  # shellcheck disable=SC2086
  set -- $IMAGES_TARBALLS
  IFS="$__ifs"
  for __f in "$@"; do
    load_images_tarball "$__f"
  done

  detect_compose_mode
  info "校验 Compose 配置与镜像 ..."
  compose config >/dev/null
  ensure_release_images_loaded

  # ── 8. 启动 ─────────────────────────────────────────────────────
  if [ "$NO_START" = "1" ]; then
    info "已导入镜像并写入配置（--no-start，未启动）。启动请执行: $ROOT_DIR/start.sh"
    return 0
  fi
  info "启动 / 重建容器（backend 因环境变量变化会被重建，数据卷保留）..."
  sh "$ROOT_DIR/start.sh"

  echo ""
  info "========== 引擎安装完成 =========="
  echo "  引擎版本  : ${ENGINE_VERSION}（后端 ${BACKEND_VERSION}）"
  if [ -n "$SELECTED" ]; then
    echo "  已启用    : $(join_csv "$SELECTED")"
  else
    echo "  已启用    : 无（--engines none）"
  fi
  echo "  查看状态  : ${BACKEND_DIR}/status.sh | docker compose logs -f <worker 服务名>"
  echo "  上线确认  : 页面「运维监控 → 扫描引擎」中各实例应为在线（心跳 15s 一次）"
  echo ""
}

list_contains() {
  case "$1" in
    *",$2,"*) return 0 ;;
  esac
  return 1
}

main "$@"
