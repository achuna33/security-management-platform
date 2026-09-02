import{r as n,d as m,j as s,K as l,S as r,A as o,T as I,b as t,X as v,aF as S,J as R,a$ as A,bu as N,O as w,bv as C,s as T}from"./vendor-RpZ9rR2I.js";const{Text:j,Title:z}=I,{TextArea:E}=w,g={id:"1",content:"您好！我是AI助手，有什么可以帮助您的吗？",sender:"ai",timestamp:m().format("HH:mm:ss")},$=()=>{const[x,d]=n.useState([g]),[i,p]=n.useState(""),[c,u]=n.useState(!1),f=n.useRef(null);n.useEffect(()=>{f.current?.scrollIntoView({behavior:"smooth"})},[x,c]);const y=e=>{u(!0);let a="我正在思考您的问题...";e.includes("漏洞")||e.includes("安全")?a=`关于漏洞和安全问题，建议您：
1. 定期进行代码审计
2. 使用静态代码分析工具
3. 遵循安全编码规范
4. 定期更新依赖库

请问您需要更具体的帮助吗？`:e.includes("审计")||e.includes("代码")?a=`代码审计是确保软件安全的重要手段。主要包括：
1. 代码审查
2. 漏洞扫描
3. 安全测试
4. 合规检查

您可以使用我们系统的漏洞管理功能来跟踪和管理审计发现的问题。`:(e.includes("帮助")||e.includes("使用"))&&(a=`我可以帮助您：
1. 了解代码审计的最佳实践
2. 解答漏洞相关问题
3. 提供安全编码建议
4. 帮助您使用本系统的功能

请告诉我您需要哪方面的帮助？`),window.setTimeout(()=>{d(b=>[...b,{id:Date.now().toString(),content:a,sender:"ai",timestamp:m().format("HH:mm:ss")}]),u(!1)},1500)},h=()=>{if(!i.trim()||c)return;const e=i.trim();d(a=>[...a,{id:Date.now().toString(),content:e,sender:"user",timestamp:m().format("HH:mm:ss")}]),p(""),y(e)},_=()=>{d([g]),T.success("对话历史已清除")};return s.jsxs("div",{className:"ai-assistant-page",children:[s.jsx(l,{bordered:!1,className:"ai-assistant-page__header",children:s.jsxs("div",{className:"ai-assistant-page__header-main",children:[s.jsxs(r,{children:[s.jsx(o,{size:40,style:{backgroundColor:"#ede9fe",color:"#6f42c1"},children:"🤖"}),s.jsx(z,{level:4,style:{margin:0,color:"#fff"},children:"AI助手"})]}),s.jsxs(r,{children:[s.jsx(t,{icon:s.jsx(v,{}),onClick:_,ghost:!0,children:"清除历史"}),s.jsx(t,{icon:s.jsx(S,{}),ghost:!0,children:"导出对话"})]})]})}),s.jsxs("div",{className:"ai-assistant-page__messages",children:[x.map(e=>{const a=e.sender==="user";return s.jsxs("div",{className:`ai-assistant-page__message ${a?"is-user":"is-ai"}`,children:[!a&&s.jsx(o,{size:32,style:{backgroundColor:"#ede9fe",color:"#6f42c1"},children:"🤖"}),s.jsxs(l,{size:"small",className:`ai-assistant-page__bubble ${a?"is-user":"is-ai"}`,children:[s.jsx(j,{style:{whiteSpace:"pre-wrap"},children:e.content}),s.jsx("div",{className:"ai-assistant-page__timestamp",children:e.timestamp})]}),a&&s.jsx(o,{size:32,style:{backgroundColor:"#6f42c1",color:"#fff"},children:"👤"})]},e.id)}),c&&s.jsxs("div",{className:"ai-assistant-page__message is-ai",children:[s.jsx(o,{size:32,style:{backgroundColor:"#ede9fe",color:"#6f42c1"},children:"🤖"}),s.jsx(l,{size:"small",className:"ai-assistant-page__bubble is-ai",children:s.jsxs(r,{children:[s.jsx(R,{size:"small"}),s.jsx(j,{type:"secondary",children:"AI正在输入..."})]})})]}),s.jsx("div",{ref:f})]}),s.jsx(l,{bordered:!1,className:"ai-assistant-page__composer",children:s.jsxs(r,{align:"end",style:{width:"100%"},children:[s.jsx(t,{type:"text",icon:s.jsx(A,{})}),s.jsx(t,{type:"text",icon:s.jsx(N,{})}),s.jsx(E,{value:i,onChange:e=>p(e.target.value),placeholder:"输入您的问题...",autoSize:{minRows:2,maxRows:4},onPressEnter:e=>{e.shiftKey||(e.preventDefault(),h())}}),s.jsx(t,{type:"primary",icon:s.jsx(C,{}),onClick:h,disabled:!i.trim()||c,children:"发送"})]})})]})};export{$ as default};
