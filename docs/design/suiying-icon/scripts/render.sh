#!/bin/zsh
# render.sh <svg> <png> [size] —— 用无头 Chrome 把 SVG 栅格化为带透明通道的 PNG。
# 省略 size 时按 SVG 自带尺寸（1024）输出；给定 size 时按该尺寸等比渲染（矢量直出，不经缩放）。
set -e
SVG="$1"; PNG="$2"; SIZE="${3:-}"
CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
TMP=""
if [[ -n "$SIZE" ]]; then
  TMP="$(mktemp -t iconrender).svg"
  # 仅改根节点的 width/height，viewBox 不动
  sed -E "s/<svg ([^>]* )width=\"1024\" height=\"1024\"/<svg \1width=\"${SIZE}\" height=\"${SIZE}\"/" "$SVG" > "$TMP"
  SVG="$TMP"
  SIZE_ARG="${SIZE},${SIZE}"
else
  SIZE_ARG="1024,1024"
fi
"$CHROME" --headless --disable-gpu --hide-scrollbars --no-first-run \
  --force-device-scale-factor=1 --default-background-color=00000000 \
  --window-size="${SIZE_ARG}" --screenshot="$PNG" "file://${SVG:A}" >/dev/null 2>&1
[[ -n "$TMP" ]] && rm -f "$TMP"
echo "$PNG"
