#!/usr/bin/env bash
# php-analysis-worker 性能基线（执行方案 §13）：
#   合成 N 行 PHP 项目（含真实污点链/调用链/vendor 噪声/坏文件）→ docker composer:2 内
#   ① CLI 形态 bin/php-analyze 计时；② HTTP 形态 php -S + worker-v1 提交轮询计时。
# 用法：scripts/ci/php-sast-perf-baseline.sh [总行数 ...]   （默认 10000 100000）
# 输出：每档「行数/文件数/CLI 秒/HTTP 秒」表格 + 目标对照（1万≤60s、10万≤480s，§13）。
# 说明：仅产出基线报告，不作为门禁（准确性/工程验收门禁见 php-sast-gate.sh）。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORKER_DIR="$ROOT/php-analysis-worker"
SIZES=("${@:-}")
if [ "${#SIZES[@]}" -eq 0 ]; then SIZES=(10000 100000); fi

gen_project() { # $1=target_dir $2=total_lines
  python3 - "$1" "$2" <<'PYGEN'
import os, sys, random
target, total = sys.argv[1], int(sys.argv[2])
random.seed(20260912)
os.makedirs(target, exist_ok=True)
files = max(10, total // 200)          # 每文件约 200 行
per = max(40, total // files)
written = 0
for i in range(files):
    lines = [ '<?php' ]
    n = 1
    while n < per - 2:
        if i % 10 == 0:  # 每 10 个文件造一条真实污点链（source→sink 贯通）
            lines.append(f"function vuln_{i}(array $req) {{")
            lines.append(f"  $id = $req['id'];")
            lines.append(f"  $sql = 'SELECT * FROM t WHERE id = ' . $id;")
            lines.append(f"  mysqli_query($GLOBALS['link'], $sql);")
            lines.append("}")
            n += 5
            continue
        if i % 10 == 1:  # 调用边 + 中转函数（供调用图/跨方法传播）
            lines.append(f"function helper_{i}_a(array $q) {{ return helper_{i}_b($q); }}")
            lines.append(f"function helper_{i}_b(array $q) {{ return count($q); }}")
            n += 2
            continue
        # 普通噪声代码（解析/符号索引压力）
        lines.append(f"function plain_{i}_{n}(int $a{i}_{n}, string $b): string {{ return $b . (string) $a{i}_{n}; }}")
        n += 1
    lines.append('')
    body = "\n".join(lines)
    sub = f"src/mod{i % 20}"
    os.makedirs(os.path.join(target, sub), exist_ok=True)
    with open(os.path.join(target, sub, f"file_{i:05d}.php"), 'w') as fh:
        fh.write(body)
    written += len(lines)
# vendor 噪声：必须被排除（计入磁盘不计时负担一致性）
os.makedirs(os.path.join(target, 'vendor/pkg'), exist_ok=True)
for i in range(20):
    with open(os.path.join(target, 'vendor/pkg', f'noise_{i}.php'), 'w') as fh:
        fh.write("<?php\n" + "// vendor noise\n" * 100)
# 坏文件：parseErrors 路径
with open(os.path.join(target, 'src', 'broken.php'), 'w') as fh:
    fh.write("<?php\nfunction broken( {")
print(f"files={files + 1} lines~{written}")
PYGEN
}

run_cli() { # $1=host_gen_dir(挂载点) 返回秒
  docker run --rm -e http_proxy= -e https_proxy= -e HTTP_PROXY= -e HTTPS_PROXY= \
    -v "$WORKER_DIR":/app -v "$(dirname "$1")":/data -w /app composer:2 \
    php -r '
      $t0 = microtime(true);
      passthru("php bin/php-analyze --project " . escapeshellarg($argv[1]) . " --output /tmp/perf-facts.json --framework auto", $code);
      $t1 = microtime(true);
      fwrite(STDERR, sprintf("%.3f %d\n", $t1 - $t0, $code));
      exit($code);
    ' "/data/$(basename "$1")" 2>&1 >/dev/null | tail -1
}

run_http() { # $1=host_gen_dir 返回秒
  docker run --rm -e http_proxy= -e https_proxy= -e HTTP_PROXY= -e HTTPS_PROXY= \
    -v "$WORKER_DIR":/app -v "$(dirname "$1")":/data -w /app --entrypoint sh composer:2 -ec '
    GEN_DIR="$1"
    php -S 127.0.0.1:18087 bin/php-server >/dev/null 2>&1 &
    SRV=$!; sleep 1
    REQ="{\"analysisRunId\":\"perf-http\",\"engine\":\"PHP_SAST\",\"artifactPath\":\"$GEN_DIR\"}"
    T0=$(php -r "echo microtime(true);")
    wget -T 1800 -qO- --header="Content-Type: application/json" --post-data="$REQ" http://127.0.0.1:18087/worker/v1/analysis-runs >/dev/null
    for i in $(seq 1 3600); do
      OUT=$(wget -T 60 -qO- http://127.0.0.1:18087/worker/v1/analysis-runs/perf-http 2>/dev/null || true)
      echo "$OUT" | grep -q "COMPLETED\|FAILED" && break
      sleep 0.5
    done
    T1=$(php -r "echo microtime(true);")
    echo "$OUT" | grep -q COMPLETED || { echo "$OUT" | head -c 300 >&2; kill $SRV; exit 1; }
    php -r "printf(\"%.3f 0\\n\", $T1 - $T0);"
    kill $SRV 2>/dev/null || true
  ' 2>/dev/null -- "/data/$(basename "$1")" | tail -1
}

echo "php-analysis-worker 性能基线（docker composer:2，4C 上限随宿主，vendor 已排除）"
echo "| 目标行数 | 实际行数/文件 | CLI 秒 | HTTP 秒 | 目标秒 | 判定 |"
echo "|---:|---|---:|---:|---:|---|"
FAIL=0
for size in "${SIZES[@]}"; do
  GEN="$(mktemp -d)/php-perf-${size}"
  INFO=$(gen_project "$GEN" "$size")
  CLI=$(run_cli "$GEN"); CLI_S=$(echo "$CLI" | awk '{print $1}')
  HTTP=$(run_http "$GEN"); HTTP_S=$(echo "$HTTP" | awk '{print $1}')
  TARGET=0
  [ "$size" -le 10000 ] && TARGET=60
  [ "$size" -gt 10000 ] && [ "$size" -le 100000 ] && TARGET=480
  [ "$size" -gt 100000 ] && TARGET=1800
  VERDICT="PASS"
  SLOW=$(printf '%s\n' "$CLI_S" "$HTTP_S" | sort -rn | head -1)
  if [ "$TARGET" -gt 0 ]; then
    if awk "BEGIN{exit !($SLOW > $TARGET)}"; then VERDICT="OVER"; FAIL=1; fi
  else
    VERDICT="INFO(无目标档)"
  fi
  echo "| ${size} | ${INFO} | ${CLI_S:-?} | ${HTTP_S:-?} | ${TARGET:-—} | ${VERDICT} |"
  rm -rf "$(dirname "$GEN")"
done
exit $FAIL
