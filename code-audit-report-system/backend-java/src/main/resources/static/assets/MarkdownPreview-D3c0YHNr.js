import{j as o}from"./vendor-RpZ9rR2I.js";import{g as w,e as g}from"./index-Dui3iaw5.js";function x(n){if(!n)return"";const t=n.trim();if(!t)return"";const s=(g()||"/api").replace(/\/$/,"");if(t.startsWith("/api/"))return`${s}${t.slice(4)}`;if(s!=="/api"&&typeof window<"u")try{const e=new URL(t,window.location.origin);if(e.origin===window.location.origin&&e.pathname.startsWith("/api/"))return e.pathname=`${s}${e.pathname.slice(4)}`,`${e.pathname}${e.search}${e.hash}`}catch{}return t}function h(n){return n.includes("/api/files/image/")||/\/files\/image\//.test(n)}function u(n){if(!n)return"";const t=x(n);if(!h(n)&&!h(t)||t.includes("access_token="))return t;const s=w();if(!s)return t;const e=t.includes("?")?"&":"?";return`${t}${e}access_token=${encodeURIComponent(s)}`}function v(n){if(!n)return"";let t=n.trim();return t.startsWith("<")&&t.endsWith(">")&&t.length>2&&(t=t.slice(1,-1).trim()),(t.startsWith('"')&&t.endsWith('"')||t.startsWith("'")&&t.endsWith("'"))&&(t=t.slice(1,-1).trim()),t}function f(n){if(!n)return"";const t=v(n);return t&&(t.startsWith("http://")||t.startsWith("https://")||t.startsWith("mailto:")||t.startsWith("#")||t.startsWith("/")||t.startsWith("data:image/"))?t:""}function $(n){if(!n)return"";const t=f(n);return u(t||`/api/${n.replace(/^\//,"")}`)}function k(n){return/^#{1,6}\s+/.test(n)||/^>\s?/.test(n)||/^\s*[-*]\s+/.test(n)||/^\s*\d+\.\s+/.test(n)||/^```/.test(n)}function j(n){const t=n.replace(/\r\n/g,`
`).split(`
`),s=[];let e=0;for(;e<t.length;){const c=t[e];if(!c.trim()){e+=1;continue}const i=c.match(/^```([\w-]+)?\s*$/);if(i){const a=[],m=i[1];for(e+=1;e<t.length&&!/^```/.test(t[e]);)a.push(t[e]),e+=1;e<t.length&&(e+=1),s.push({type:"code",content:a.join(`
`),language:m});continue}const r=c.match(/^(#{1,6})\s+(.*)$/);if(r){s.push({type:"heading",level:r[1].length,content:r[2]}),e+=1;continue}if(/^>\s?/.test(c)){const a=[];for(;e<t.length&&/^>\s?/.test(t[e]);)a.push(t[e].replace(/^>\s?/,"")),e+=1;s.push({type:"blockquote",content:a.join(`
`)});continue}if(/^\s*[-*]\s+/.test(c)){const a=[];for(;e<t.length&&/^\s*[-*]\s+/.test(t[e]);)a.push(t[e].replace(/^\s*[-*]\s+/,"")),e+=1;s.push({type:"unordered-list",items:a});continue}if(/^\s*\d+\.\s+/.test(c)){const a=[];for(;e<t.length&&/^\s*\d+\.\s+/.test(t[e]);)a.push(t[e].replace(/^\s*\d+\.\s+/,"")),e+=1;s.push({type:"ordered-list",items:a});continue}const d=[c];for(e+=1;e<t.length&&t[e].trim()&&!k(t[e]);)d.push(t[e]),e+=1;s.push({type:"paragraph",content:d.join(`
`)})}return s}function l(n,t,s=0){if(!n)return[];if(s>4)return[n];const e=[],c=/!\[([^\]]*)\]\((<[^>]+>|[^)\s]+)(?:\s+(?:"[^"]*"|'[^']*'))?\)|\[([^\]]+)\]\((<[^>]+>|[^)\s]+)(?:\s+(?:"[^"]*"|'[^']*'))?\)|`([^`]+)`|\*\*([^*]+)\*\*|__([^_]+)__|~~([^~]+)~~|\*([^*]+)\*|_([^_]+)_/g;let i=0,r;for(;(r=c.exec(n))!==null;){r.index>i&&e.push(n.slice(i,r.index));const d=`${t}-${r.index}`;if(r[1]!==void 0&&r[2]!==void 0){const a=$(r[2]);a?e.push(o.jsx("span",{className:"markdown-preview-image",children:o.jsx("img",{src:a,alt:r[1]||"图片",style:{display:"block",maxWidth:"100%",height:"auto",marginTop:8,marginBottom:8,borderRadius:8,border:"1px solid #f0f0f0"}})},d)):e.push(r[0])}else if(r[3]!==void 0&&r[4]!==void 0){const a=f(r[4]);a?e.push(o.jsx("a",{href:a,target:"_blank",rel:"noreferrer",children:l(r[3],`${d}-link`,s+1)},d)):e.push(r[3])}else if(r[5]!==void 0)e.push(o.jsx("code",{children:r[5]},d));else if(r[6]!==void 0||r[7]!==void 0){const a=r[6]??r[7]??"";e.push(o.jsx("strong",{children:l(a,`${d}-strong`,s+1)},d))}else if(r[8]!==void 0)e.push(o.jsx("del",{children:l(r[8],`${d}-del`,s+1)},d));else if(r[9]!==void 0||r[10]!==void 0){const a=r[9]??r[10]??"";e.push(o.jsx("em",{children:l(a,`${d}-em`,s+1)},d))}else e.push(r[0]);i=r.index+r[0].length}return i<n.length&&e.push(n.slice(i)),e}function p(n,t){return n.split(`
`).flatMap((s,e,c)=>{const i=l(s,`${t}-${e}`);return e===c.length-1?i:[...i,o.jsx("br",{},`${t}-br-${e}`)]})}const b=({source:n,className:t})=>{if(!n?.trim())return null;const s=j(n);return o.jsxs("div",{className:`markdown-preview ${t||""}`.trim(),children:[s.map((e,c)=>{const i=`block-${c}`;if(e.type==="heading")switch(Math.min(Math.max(e.level,1),6)){case 1:return o.jsx("h1",{children:l(e.content,i)},i);case 2:return o.jsx("h2",{children:l(e.content,i)},i);case 3:return o.jsx("h3",{children:l(e.content,i)},i);case 4:return o.jsx("h4",{children:l(e.content,i)},i);case 5:return o.jsx("h5",{children:l(e.content,i)},i);default:return o.jsx("h6",{children:l(e.content,i)},i)}return e.type==="unordered-list"?o.jsx("ul",{children:e.items.map((r,d)=>o.jsx("li",{children:p(r,`${i}-${d}`)},`${i}-${d}`))},i):e.type==="ordered-list"?o.jsx("ol",{children:e.items.map((r,d)=>o.jsx("li",{children:p(r,`${i}-${d}`)},`${i}-${d}`))},i):e.type==="blockquote"?o.jsx("blockquote",{children:p(e.content,i)},i):e.type==="code"?o.jsx("pre",{children:o.jsx("code",{className:e.language?`language-${e.language}`:void 0,children:e.content})},i):o.jsx("p",{children:p(e.content,i)},i)}),o.jsx("style",{children:`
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
      `})]})};export{b as M,u as w};
