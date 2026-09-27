import React, { lazy, Suspense } from 'react';
import { useThemeTokens } from '../hooks/useThemeTokens';

const CodeBlockHighlighter = lazy(() => import('./CodeBlockHighlighter'));

export interface CodeBlockProps {
  language: string;
  children: string;
  showLineNumbers?: boolean;
  wrapLines?: boolean;
  startingLineNumber?: number;
  lineNumberStyle?: React.CSSProperties;
  lineProps?: (lineNumber: number) => React.HTMLAttributes<HTMLElement>;
  customStyle?: React.CSSProperties;
  PreTag?: React.ComponentType | keyof React.JSX.IntrinsicElements;
}

const CodeBlockFallback: React.FC<{ children: string; customStyle?: React.CSSProperties }> = ({
  children,
  customStyle,
}) => {
  const tokens = useThemeTokens();
  return (
    <pre
      style={{
        margin: 0,
        padding: 12,
        overflow: 'auto',
        background: tokens.code.bg,
        ...customStyle,
      }}
    >
      <code>{children}</code>
    </pre>
  );
};

const CodeBlock: React.FC<CodeBlockProps> = (props) => (
  <Suspense fallback={<CodeBlockFallback children={props.children} customStyle={props.customStyle} />}>
    <CodeBlockHighlighter {...props} />
  </Suspense>
);

export default CodeBlock;
