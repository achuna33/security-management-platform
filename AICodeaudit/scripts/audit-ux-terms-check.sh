#!/usr/bin/env bash
# 审计 UX 术语整改验收脚本（T9，方案见 docs/audit-ux-terminology-remediation-dev-design.md §2.2）
#
# 检查两项：
#   1. 退役词在「用户可见文案」中零残留（白名单除外）
#   2. 契约零变更：menuKey / 路由 path / API 路径 / 权限键（对比基线 commit）
#
# 用法：
#   scripts/audit-ux-terms-check.sh [基线commit]   # 默认基线 65fa030（整改前 master）
set -euo pipefail

BASELINE="${1:-65fa030}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

FAILED=0

echo "== 1. 退役词用户可见残留检查（主系统 + 漏洞运营子系统） =="
# 白名单（命中以下行属允许）：
#   - 注释（// /* * <!-- {/* 开头的行）
#   - 权限键 / menuKey / 数据键（defect_audit、'认证缺陷:' 等 map 键）
#   - 旧 Excel 格式兼容标记（isLegacyHeaderRow/isHeaderRow 中的 "战队名称"、case "战队" 解析键、TEAM_HEADER_ALIASES 兼容数组）
#   - 外部模板列名描述（预发容器清单.xlsx 的真实列头不由本系统控制）
#   - console.error / logger 开发日志
#   - 测试文件、node_modules、docs
SCAN_PATHS='AICodeaudit/frontend/src AICodeaudit/backend/src/main/java code-audit-report-system/frontend/src code-audit-report-system/backend-java/src/main'
scan() {
  local label="$1"; shift
  local hits
  hits=$(grep -rn "$1" $SCAN_PATHS \
      --include='*.ts' --include='*.tsx' --include='*.java' 2>/dev/null \
    | grep -v '\.test\.' \
    | grep -vE ':[0-9]+:\s*(//|/\*|\*|<!--|\{/\*)' \
    | grep -v 'console\.error' \
    | grep -v 'logger\.' \
    | grep -v '"战队名称"\.equals' \
    | grep -vE '(认证缺陷|访问控制缺陷):' \
    | grep -v '预发容器清单' \
    | grep -v '容器清单表头' \
    | grep -v '战队名称（选填）' \
    | grep -v '示例战队' \
    | grep -v '零售小微战队' \
    | grep -v '兼容旧列名' \
    | grep -v '兼容「战队名称」「战队」列' \
    | grep -v '"环境", "中心", "战队", "系统"' \
    | grep -v '"战队", "战队名称", "归属战队"' \
    | grep -v 'OwaspTop10Seed' \
    | grep -v 'case "战队' \
    | grep -v 'TEAM_HEADER_ALIASES' \
    || true)
  if [ -n "$hits" ]; then
    echo "❌ [$label] 发现残留："; echo "$hits"; FAILED=1
  else
    echo "✅ [$label] 用户可见文案零残留"
  fi
}

# 词组级检查（整词含义不受其他词干扰）
scan '缺陷' '缺陷'
scan '战队' '战队'
scan '运营看板' '运营看板'
scan '自动化审计' '自动化审计'
scan '项目漏洞列表' '项目漏洞列表'
scan '代码查看' '代码查看'

echo
echo "== 2. 契约零变更检查（对比 ${BASELINE}）=="

# 提取两个版本的键值集合做对比：只有集合出现差异（而非同行 label 改动）才算契约变更
extract_keys() { # extract_keys <commit> <file> <pattern>
  git show "$1":"$2" 2>/dev/null | grep -oE "$3" | sort -u || true
}

check_set() { # check_set <label> <file> <pattern>
  local label="$1" file="$2" pattern="$3"
  local base head removed
  base=$(extract_keys "$BASELINE" "$file" "$pattern")
  head=$(extract_keys HEAD "$file" "$pattern")
  removed=$(comm -23 <(echo "$base") <(echo "$head"))
  local added
  added=$(comm -13 <(echo "$base") <(echo "$head"))
  if [ -n "$removed" ] || [ -n "$added" ]; then
    echo "❌ [$label 集合有差异] 删除:[$removed] 新增:[$added]"; FAILED=1
  else
    echo "✅ [$label 集合零变更]"
  fi
}

check_set 'appMenuConfig menuKey' 'AICodeaudit/frontend/src/config/appMenuConfig.ts' "menuKey: '[^']+'"
check_set 'vulnOps 导航 key' 'AICodeaudit/frontend/src/config/vulnOps.ts' "key: '[a-z_-]+'"
check_set 'RbacDefaults 权限键' 'AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/config/RbacDefaults.java' '"[a-z_0-9]+"'
check_set '子系统菜单 permission' 'code-audit-report-system/frontend/src/config/menuConfig.ts' "permission: '[a-z-]+'"

# API 路径：只检查「被移除」的路径（新增对既有路径的调用不违约）
API_PATH_PATTERN='/api/[a-zA-Z0-9/_.-]*'
API_SCAN_PATHS='AICodeaudit/backend AICodeaudit/frontend/src code-audit-report-system/backend-java code-audit-report-system/frontend/src'
api_base=$(git grep -hoE "$API_PATH_PATTERN" "$BASELINE" -- $API_SCAN_PATHS 2>/dev/null | sort -u || true)
api_head=$(git grep -hoE "$API_PATH_PATTERN" HEAD -- $API_SCAN_PATHS 2>/dev/null | sort -u || true)
api_removed=$(comm -23 <(echo "$api_base") <(echo "$api_head"))
if [ -n "$api_removed" ]; then
  echo "❌ [API 路径被移除：]"; echo "$api_removed"; FAILED=1
else
  echo "✅ [API 路径零移除（/api/defects 等全部保留）]"
fi

echo
if [ "$FAILED" -eq 0 ]; then
  echo "🎉 验收全部通过（方案 §2.2 第 2、6 条可勾选）"
else
  echo "💥 存在验收失败项，见上"
fi
exit "$FAILED"
