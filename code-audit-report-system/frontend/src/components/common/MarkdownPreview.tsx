import React, { type ReactNode } from 'react';
import { withAccessToken } from '../../utils/authenticatedImageUrl';

interface MarkdownPreviewProps {
  source?: string;
  className?: string;
}

type Block =
  | { type: 'heading'; level: number; content: string }
  | { type: 'paragraph'; content: string }
  | { type: 'unordered-list'; items: string[] }
  | { type: 'ordered-list'; items: string[] }
  | { type: 'blockquote'; content: string }
  | { type: 'code'; content: string; language?: string };

function unwrapMarkdownUrl(url?: string): string {
  if (!url) return '';
  let trimmed = url.trim();
  // Common markdown forms: <url>, "url", 'url'
  if (trimmed.startsWith('<') && trimmed.endsWith('>') && trimmed.length > 2) {
    trimmed = trimmed.slice(1, -1).trim();
  }
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"'))
    || (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    trimmed = trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

function sanitizeUrl(url?: string): string {
  if (!url) return '';
  const trimmed = unwrapMarkdownUrl(url);
  if (!trimmed) return '';
  if (
    trimmed.startsWith('http://')
    || trimmed.startsWith('https://')
    || trimmed.startsWith('mailto:')
    || trimmed.startsWith('#')
    || trimmed.startsWith('/')
  ) {
    return trimmed;
  }
  if (trimmed.startsWith('data:image/')) {
    return trimmed;
  }
  return '';
}

function resolveImageSrc(src?: string): string {
  if (!src) return '';
  const safeSrc = sanitizeUrl(src);
  if (safeSrc) return withAccessToken(safeSrc);
  // Relative legacy paths (e.g. files/image/xxx.png) go through /api rewrite.
  return withAccessToken(`/api/${src.replace(/^\//, '')}`);
}

function isSpecialLine(line: string): boolean {
  return /^#{1,6}\s+/.test(line)
    || /^>\s?/.test(line)
    || /^\s*[-*]\s+/.test(line)
    || /^\s*\d+\.\s+/.test(line)
    || /^```/.test(line);
}

function parseBlocks(markdown: string): Block[] {
  const lines = markdown.replace(/\r\n/g, '\n').split('\n');
  const blocks: Block[] = [];
  let index = 0;

  while (index < lines.length) {
    const line = lines[index];

    if (!line.trim()) {
      index += 1;
      continue;
    }

    const codeMatch = line.match(/^```([\w-]+)?\s*$/);
    if (codeMatch) {
      const contentLines: string[] = [];
      const language = codeMatch[1];
      index += 1;
      while (index < lines.length && !/^```/.test(lines[index])) {
        contentLines.push(lines[index]);
        index += 1;
      }
      if (index < lines.length) {
        index += 1;
      }
      blocks.push({ type: 'code', content: contentLines.join('\n'), language });
      continue;
    }

    const headingMatch = line.match(/^(#{1,6})\s+(.*)$/);
    if (headingMatch) {
      blocks.push({
        type: 'heading',
        level: headingMatch[1].length,
        content: headingMatch[2],
      });
      index += 1;
      continue;
    }

    if (/^>\s?/.test(line)) {
      const quoteLines: string[] = [];
      while (index < lines.length && /^>\s?/.test(lines[index])) {
        quoteLines.push(lines[index].replace(/^>\s?/, ''));
        index += 1;
      }
      blocks.push({ type: 'blockquote', content: quoteLines.join('\n') });
      continue;
    }

    if (/^\s*[-*]\s+/.test(line)) {
      const items: string[] = [];
      while (index < lines.length && /^\s*[-*]\s+/.test(lines[index])) {
        items.push(lines[index].replace(/^\s*[-*]\s+/, ''));
        index += 1;
      }
      blocks.push({ type: 'unordered-list', items });
      continue;
    }

    if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (index < lines.length && /^\s*\d+\.\s+/.test(lines[index])) {
        items.push(lines[index].replace(/^\s*\d+\.\s+/, ''));
        index += 1;
      }
      blocks.push({ type: 'ordered-list', items });
      continue;
    }

    const paragraphLines: string[] = [line];
    index += 1;
    while (index < lines.length && lines[index].trim() && !isSpecialLine(lines[index])) {
      paragraphLines.push(lines[index]);
      index += 1;
    }
    blocks.push({ type: 'paragraph', content: paragraphLines.join('\n') });
  }

  return blocks;
}

function renderInline(text: string, keyPrefix: string, depth = 0): ReactNode[] {
  if (!text) return [];
  if (depth > 4) return [text];

  const nodes: ReactNode[] = [];
  // Image/link destinations may be bare, angle-bracketed, or percent-encoded.
  // Avoid requiring "no whitespace" so `%20` / `<>` forms still parse.
  const pattern = /!\[([^\]]*)\]\((<[^>]+>|[^)\s]+)(?:\s+(?:"[^"]*"|'[^']*'))?\)|\[([^\]]+)\]\((<[^>]+>|[^)\s]+)(?:\s+(?:"[^"]*"|'[^']*'))?\)|`([^`]+)`|\*\*([^*]+)\*\*|__([^_]+)__|~~([^~]+)~~|\*([^*]+)\*|_([^_]+)_/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = pattern.exec(text)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }

    const key = `${keyPrefix}-${match.index}`;
    if (match[1] !== undefined && match[2] !== undefined) {
      const src = resolveImageSrc(match[2]);
      if (src) {
        nodes.push(
          <span key={key} className="markdown-preview-image">
            <img
              src={src}
              alt={match[1] || '图片'}
              style={{
                display: 'block',
                maxWidth: '100%',
                height: 'auto',
                marginTop: 8,
                marginBottom: 8,
                borderRadius: 8,
                border: '1px solid #f0f0f0',
              }}
            />
          </span>,
        );
      } else {
        nodes.push(match[0]);
      }
    } else if (match[3] !== undefined && match[4] !== undefined) {
      const href = sanitizeUrl(match[4]);
      if (href) {
        nodes.push(
          <a key={key} href={href} target="_blank" rel="noreferrer">
            {renderInline(match[3], `${key}-link`, depth + 1)}
          </a>,
        );
      } else {
        nodes.push(match[3]);
      }
    } else if (match[5] !== undefined) {
      nodes.push(<code key={key}>{match[5]}</code>);
    } else if (match[6] !== undefined || match[7] !== undefined) {
      const strongText = match[6] ?? match[7] ?? '';
      nodes.push(<strong key={key}>{renderInline(strongText, `${key}-strong`, depth + 1)}</strong>);
    } else if (match[8] !== undefined) {
      nodes.push(<del key={key}>{renderInline(match[8], `${key}-del`, depth + 1)}</del>);
    } else if (match[9] !== undefined || match[10] !== undefined) {
      const emText = match[9] ?? match[10] ?? '';
      nodes.push(<em key={key}>{renderInline(emText, `${key}-em`, depth + 1)}</em>);
    } else {
      nodes.push(match[0]);
    }

    lastIndex = match.index + match[0].length;
  }

  if (lastIndex < text.length) {
    nodes.push(text.slice(lastIndex));
  }

  return nodes;
}

function renderTextWithBreaks(text: string, keyPrefix: string): ReactNode[] {
  return text.split('\n').flatMap((line, index, all) => {
    const parts = renderInline(line, `${keyPrefix}-${index}`);
    if (index === all.length - 1) {
      return parts;
    }
    return [...parts, <br key={`${keyPrefix}-br-${index}`} />];
  });
}

const MarkdownPreview: React.FC<MarkdownPreviewProps> = ({ source, className }) => {
  if (!source?.trim()) {
    return null;
  }

  const blocks = parseBlocks(source);

  return (
    <div className={`markdown-preview ${className || ''}`.trim()}>
      {blocks.map((block, index) => {
        const key = `block-${index}`;
        if (block.type === 'heading') {
          const level = Math.min(Math.max(block.level, 1), 6);
          switch (level) {
            case 1:
              return <h1 key={key}>{renderInline(block.content, key)}</h1>;
            case 2:
              return <h2 key={key}>{renderInline(block.content, key)}</h2>;
            case 3:
              return <h3 key={key}>{renderInline(block.content, key)}</h3>;
            case 4:
              return <h4 key={key}>{renderInline(block.content, key)}</h4>;
            case 5:
              return <h5 key={key}>{renderInline(block.content, key)}</h5>;
            default:
              return <h6 key={key}>{renderInline(block.content, key)}</h6>;
          }
        }
        if (block.type === 'unordered-list') {
          return (
            <ul key={key}>
              {block.items.map((item, itemIndex) => (
                <li key={`${key}-${itemIndex}`}>{renderTextWithBreaks(item, `${key}-${itemIndex}`)}</li>
              ))}
            </ul>
          );
        }
        if (block.type === 'ordered-list') {
          return (
            <ol key={key}>
              {block.items.map((item, itemIndex) => (
                <li key={`${key}-${itemIndex}`}>{renderTextWithBreaks(item, `${key}-${itemIndex}`)}</li>
              ))}
            </ol>
          );
        }
        if (block.type === 'blockquote') {
          return <blockquote key={key}>{renderTextWithBreaks(block.content, key)}</blockquote>;
        }
        if (block.type === 'code') {
          return (
            <pre key={key}>
              <code className={block.language ? `language-${block.language}` : undefined}>
                {block.content}
              </code>
            </pre>
          );
        }
        return <p key={key}>{renderTextWithBreaks(block.content, key)}</p>;
      })}
      <style>{`
        .markdown-preview {
          line-height: 1.7;
          word-break: break-word;
          color: inherit;
          font-size: 14px;
        }
        .markdown-preview h1,
        .markdown-preview h2,
        .markdown-preview h3,
        .markdown-preview h4,
        .markdown-preview h5,
        .markdown-preview h6 {
          margin: 1em 0 0.5em;
          line-height: 1.4;
        }
        .markdown-preview p,
        .markdown-preview ul,
        .markdown-preview ol,
        .markdown-preview blockquote,
        .markdown-preview pre {
          margin: 0 0 12px;
        }
        .markdown-preview ul,
        .markdown-preview ol {
          padding-left: 24px;
        }
        .markdown-preview blockquote {
          margin-left: 0;
          padding: 8px 12px;
          border-left: 3px solid #d9d9d9;
          background: #fafafa;
          color: rgba(0, 0, 0, 0.72);
        }
        .markdown-preview pre {
          overflow-x: auto;
          background: #fafafa;
          border: 1px solid #f0f0f0;
          border-radius: 8px;
          padding: 12px;
        }
        .markdown-preview code {
          font-family: SFMono-Regular, Consolas, 'Liberation Mono', Menlo, monospace;
          background: #f5f5f5;
          border-radius: 4px;
          padding: 2px 6px;
        }
        .markdown-preview pre code {
          display: block;
          padding: 0;
          background: transparent;
          border-radius: 0;
        }
        .markdown-preview a {
          color: #1677ff;
        }
        .markdown-preview-image {
          display: block;
        }
      `}</style>
    </div>
  );
};

export default MarkdownPreview;
