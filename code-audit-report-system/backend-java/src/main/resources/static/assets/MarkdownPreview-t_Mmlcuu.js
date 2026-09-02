import{j as i,aZ as m}from"./vendor-Dd9tljnh.js";import{g as w}from"./index-Bid-SYT8.js";function h(r){if(!r)return"";if(!r.includes("/api/files/image/")||r.includes("access_token="))return r;const n=w();if(!n)return r;const a=r.includes("?")?"&":"?";return`${r}${a}access_token=${encodeURIComponent(n)}`}function u(r){if(!r)return"";const n=r.trim();return n&&(n.startsWith("http://")||n.startsWith("https://")||n.startsWith("mailto:")||n.startsWith("#")||n.startsWith("/")||n.startsWith("data:image/"))?n:""}function g(r){if(!r)return"";const n=u(r);return h(n||`/api/${r.replace(/^\//,"")}`)}function x(r){return/^#{1,6}\s+/.test(r)||/^>\s?/.test(r)||/^\s*[-*]\s+/.test(r)||/^\s*\d+\.\s+/.test(r)||/^```/.test(r)}function v(r){const n=r.replace(/\r\n/g,`
`).split(`
`),a=[];let e=0;for(;e<n.length;){const c=n[e];if(!c.trim()){e+=1;continue}const s=c.match(/^```([\w-]+)?\s*$/);if(s){const o=[],f=s[1];for(e+=1;e<n.length&&!/^```/.test(n[e]);)o.push(n[e]),e+=1;e<n.length&&(e+=1),a.push({type:"code",content:o.join(`
`),language:f});continue}const t=c.match(/^(#{1,6})\s+(.*)$/);if(t){a.push({type:"heading",level:t[1].length,content:t[2]}),e+=1;continue}if(/^>\s?/.test(c)){const o=[];for(;e<n.length&&/^>\s?/.test(n[e]);)o.push(n[e].replace(/^>\s?/,"")),e+=1;a.push({type:"blockquote",content:o.join(`
`)});continue}if(/^\s*[-*]\s+/.test(c)){const o=[];for(;e<n.length&&/^\s*[-*]\s+/.test(n[e]);)o.push(n[e].replace(/^\s*[-*]\s+/,"")),e+=1;a.push({type:"unordered-list",items:o});continue}if(/^\s*\d+\.\s+/.test(c)){const o=[];for(;e<n.length&&/^\s*\d+\.\s+/.test(n[e]);)o.push(n[e].replace(/^\s*\d+\.\s+/,"")),e+=1;a.push({type:"ordered-list",items:o});continue}const d=[c];for(e+=1;e<n.length&&n[e].trim()&&!x(n[e]);)d.push(n[e]),e+=1;a.push({type:"paragraph",content:d.join(`
`)})}return a}function l(r,n,a=0){if(!r)return[];if(a>4)return[r];const e=[],c=/!\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)|\[([^\]]+)\]\(([^)\s]+)(?:\s+"[^"]*")?\)|`([^`]+)`|\*\*([^*]+)\*\*|__([^_]+)__|~~([^~]+)~~|\*([^*]+)\*|_([^_]+)_/g;let s=0,t;for(;(t=c.exec(r))!==null;){t.index>s&&e.push(r.slice(s,t.index));const d=`${n}-${t.index}`;if(t[1]!==void 0&&t[2]!==void 0){const o=g(t[2]);o?e.push(i.jsx("span",{className:"markdown-preview-image",children:i.jsx(m,{src:o,alt:t[1]||"图片",style:{maxWidth:"100%",marginTop:8,marginBottom:8,borderRadius:8,border:"1px solid #f0f0f0"},preview:{mask:"预览"}})},d)):e.push(t[0])}else if(t[3]!==void 0&&t[4]!==void 0){const o=u(t[4]);o?e.push(i.jsx("a",{href:o,target:"_blank",rel:"noreferrer",children:l(t[3],`${d}-link`,a+1)},d)):e.push(t[3])}else if(t[5]!==void 0)e.push(i.jsx("code",{children:t[5]},d));else if(t[6]!==void 0||t[7]!==void 0){const o=t[6]??t[7]??"";e.push(i.jsx("strong",{children:l(o,`${d}-strong`,a+1)},d))}else if(t[8]!==void 0)e.push(i.jsx("del",{children:l(t[8],`${d}-del`,a+1)},d));else if(t[9]!==void 0||t[10]!==void 0){const o=t[9]??t[10]??"";e.push(i.jsx("em",{children:l(o,`${d}-em`,a+1)},d))}else e.push(t[0]);s=t.index+t[0].length}return s<r.length&&e.push(r.slice(s)),e}function p(r,n){return r.split(`
`).flatMap((a,e,c)=>{const s=l(a,`${n}-${e}`);return e===c.length-1?s:[...s,i.jsx("br",{},`${n}-br-${e}`)]})}const $=({source:r,className:n})=>{if(!r?.trim())return null;const a=v(r);return i.jsxs("div",{className:`markdown-preview ${n||""}`.trim(),children:[a.map((e,c)=>{const s=`block-${c}`;if(e.type==="heading")switch(Math.min(Math.max(e.level,1),6)){case 1:return i.jsx("h1",{children:l(e.content,s)},s);case 2:return i.jsx("h2",{children:l(e.content,s)},s);case 3:return i.jsx("h3",{children:l(e.content,s)},s);case 4:return i.jsx("h4",{children:l(e.content,s)},s);case 5:return i.jsx("h5",{children:l(e.content,s)},s);default:return i.jsx("h6",{children:l(e.content,s)},s)}return e.type==="unordered-list"?i.jsx("ul",{children:e.items.map((t,d)=>i.jsx("li",{children:p(t,`${s}-${d}`)},`${s}-${d}`))},s):e.type==="ordered-list"?i.jsx("ol",{children:e.items.map((t,d)=>i.jsx("li",{children:p(t,`${s}-${d}`)},`${s}-${d}`))},s):e.type==="blockquote"?i.jsx("blockquote",{children:p(e.content,s)},s):e.type==="code"?i.jsx("pre",{children:i.jsx("code",{className:e.language?`language-${e.language}`:void 0,children:e.content})},s):i.jsx("p",{children:p(e.content,s)},s)}),i.jsx("style",{children:`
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
      `})]})};export{$ as M,h as w};
