import React, { useEffect, useImperativeHandle, useRef } from 'react';

export type CypherEditorHandle = {
  focus: () => void;
};

const KEYWORDS = new Set([
  'MATCH', 'OPTIONAL', 'MANDATORY', 'WHERE', 'WITH', 'RETURN', 'ORDER', 'BY', 'SKIP', 'LIMIT', 'AS', 'AND', 'OR', 'NOT', 'XOR',
  'IN', 'IS', 'NULL', 'CONTAINS', 'STARTS', 'ENDS', 'EXISTS', 'UNWIND', 'DISTINCT', 'ASC', 'DESC', 'ASCENDING', 'DESCENDING',
  'CASE', 'WHEN', 'THEN', 'ELSE', 'END', 'DETACH', 'DELETE', 'SET', 'MERGE', 'CREATE', 'REMOVE', 'CALL', 'YIELD', 'UNION',
  'ALL', 'ANY', 'NONE', 'SINGLE', 'LOAD', 'CSV', 'USING', 'INDEX', 'ON', 'ASSERT', 'FOREACH', 'PROFILE', 'EXPLAIN', 'DROP', 'TRUE', 'FALSE',
]);

// 注释 | 字符串 | 数字 | 标签 :Label | 参数 $x | 单词 | 标点
const TOKEN_RE = /(\/\/[^\n]*|\/\*[\s\S]*?\*\/)|("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`[^`\n]*`)|(\b\d+(?:\.\d+)?\b)|(:[A-Za-z_]\w*)|(\$[A-Za-z_]\w*)|(\b[A-Za-z_]\w*\b)|([()[\]{},.<>=!+\-*/%|&^?:;]+)/g;

function renderHighlighted(text: string): React.ReactNode[] {
  const out: React.ReactNode[] = [];
  let last = 0;
  let key = 0;
  TOKEN_RE.lastIndex = 0;
  let match: RegExpExecArray | null = TOKEN_RE.exec(text);
  while (match) {
    if (match.index > last) out.push(text.slice(last, match.index));
    const token = match[0];
    if (match[1]) out.push(<span key={key++} className="tk-cm">{token}</span>);
    else if (match[2]) out.push(<span key={key++} className="tk-str">{token}</span>);
    else if (match[3]) out.push(<span key={key++} className="tk-num">{token}</span>);
    else if (match[4]) out.push(<span key={key++} className="tk-label">{token}</span>);
    else if (match[5]) out.push(<span key={key++} className="tk-param">{token}</span>);
    else if (match[6]) {
      // 关键字、以及 count()/collect() 这类聚合函数名
      const isKeyword = KEYWORDS.has(token.toUpperCase());
      const isCall = /^\s*\(/.test(text.slice(TOKEN_RE.lastIndex));
      out.push(isKeyword || isCall ? <span key={key++} className="tk-kw">{token}</span> : token);
    } else out.push(<span key={key++} className="tk-punc">{token}</span>);
    last = match.index + token.length;
    match = TOKEN_RE.exec(text);
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

type CypherEditorProps = {
  value: string;
  onChange: (next: string) => void;
  placeholder?: string;
  'aria-label'?: string;
};

/**
 * Cypher 编辑器：透明 textarea 叠在高亮层上。两层使用完全相同的字体、行高、
 * 换行与内边距，所以字形逐像素对齐；内容增高时容器跟着长高。
 */
const CypherEditor = React.forwardRef<CypherEditorHandle, CypherEditorProps>(({ value, onChange, placeholder, 'aria-label': ariaLabel }, ref) => {
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const hlRef = useRef<HTMLPreElement>(null);
  const highlighted = React.useMemo(() => renderHighlighted(value), [value]);

  useImperativeHandle(ref, () => ({ focus: () => inputRef.current?.focus() }), []);

  // 超过最大高度后 textarea 自己滚动，高亮层跟随
  useEffect(() => {
    const input = inputRef.current;
    const hl = hlRef.current;
    if (!input || !hl) return undefined;
    const sync = () => {
      hl.scrollTop = input.scrollTop;
      hl.scrollLeft = input.scrollLeft;
    };
    sync();
    input.addEventListener('scroll', sync);
    return () => input.removeEventListener('scroll', sync);
  }, [value]);

  const onKeyDown = (event: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key !== 'Tab') return;
    event.preventDefault();
    const input = event.currentTarget;
    const { selectionStart, selectionEnd } = input;
    const next = `${value.slice(0, selectionStart)}  ${value.slice(selectionEnd)}`;
    onChange(next);
    // 等受控值写回后再放光标
    requestAnimationFrame(() => {
      input.setSelectionRange(selectionStart + 2, selectionStart + 2);
    });
  };

  return (
    <div className="rgq-cypher">
      <pre ref={hlRef} className="rgq-cypher__hl" aria-hidden>
        {highlighted}
      </pre>
      <textarea
        ref={inputRef}
        className="rgq-cypher__input"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        onKeyDown={onKeyDown}
        placeholder={placeholder}
        aria-label={ariaLabel}
        spellCheck={false}
        autoCapitalize="off"
        autoCorrect="off"
      />
    </div>
  );
});

CypherEditor.displayName = 'CypherEditor';

export default CypherEditor;
