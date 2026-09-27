import React from 'react';
import { Prism as SyntaxHighlighter } from 'react-syntax-highlighter';
import { vscDarkPlus } from 'react-syntax-highlighter/dist/esm/styles/prism';
import { oneLight } from 'react-syntax-highlighter/dist/esm/styles/prism';
import { ghcolors } from 'react-syntax-highlighter/dist/esm/styles/prism';
import { useThemeTokens } from '../hooks/useThemeTokens';
import type { CodeHighlightTheme } from '../themes';
import type { CodeBlockProps } from './CodeBlock';

const HIGHLIGHT_STYLES: Record<CodeHighlightTheme, typeof vscDarkPlus> = {
  vscDarkPlus,
  oneLight,
  ghcolors,
};

const CodeBlockHighlighter: React.FC<CodeBlockProps> = ({
  language,
  children,
  showLineNumbers = false,
  wrapLines = false,
  startingLineNumber,
  lineNumberStyle,
  lineProps,
  customStyle,
  PreTag,
}) => {
  const tokens = useThemeTokens();
  const style = HIGHLIGHT_STYLES[tokens.code.theme] ?? vscDarkPlus;

  return (
    <SyntaxHighlighter
      language={language}
      style={style}
      showLineNumbers={showLineNumbers}
      wrapLines={wrapLines}
      startingLineNumber={startingLineNumber}
      lineNumberStyle={lineNumberStyle}
      lineProps={lineProps}
      PreTag={PreTag as React.ElementType}
      customStyle={{
        margin: 0,
        background: tokens.code.bg,
        ...customStyle,
      }}
    >
      {children}
    </SyntaxHighlighter>
  );
};

export default CodeBlockHighlighter;
