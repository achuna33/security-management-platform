/**
 * AI 证据片段定位：call_stack_details[] 只有 file_path 与 code_snippet、没有行号，
 * 点击「定位」后在源码里找首个匹配片段的行。
 *
 * 匹配口径：每行去掉首尾空白、行内空白归一后比较；片段里的空行忽略。
 * 整段匹配不到时退回片段首个有效行；单独拿一行去匹配时至少 12 个字符才用
 * （避免拿「}」「return」这类短行乱定位——定位错比定位不到更糟）。
 * 都匹配不到返回 0，由调用方保留方法名锚定。
 */
const MIN_SINGLE_LINE = 12;
export const findSnippetLine = (code: string, snippet?: string | null): number => {
  const normalize = (value: string): string => value.replace(/\s+/g, ' ').trim();
  const targetLines = (snippet ?? '')
    .split(/\r?\n/)
    .map(normalize)
    .filter(Boolean);
  if (!code || targetLines.length === 0) {
    return 0;
  }
  // 单行片段太短（如「}」「return」）时几乎必然误配，不定位
  if (targetLines.length === 1 && targetLines[0].length < MIN_SINGLE_LINE) {
    return 0;
  }
  const entries = code
    .split(/\r?\n/)
    .map((text, index) => ({ index, text: normalize(text) }))
    .filter((entry) => entry.text.length > 0);
  const joined = entries.map((entry) => entry.text).join('\n');

  const whole = joined.indexOf(targetLines.join('\n'));
  if (whole >= 0) {
    // 匹配起点落在行首时切片以换行结尾、会多出一个空段，故减一；落在行中间时同样取到所在行
    const position = joined.slice(0, whole).split('\n').length - 1;
    return (entries[position]?.index ?? 0) + 1;
  }

  const first = targetLines[0];
  if (first.length >= MIN_SINGLE_LINE) {
    const matched = entries.find((entry) => entry.text.includes(first));
    if (matched) return matched.index + 1;
  }
  return 0;
};
