/**
 * 规则中心使用说明卡：整合原五个标签页底部的说明文档——
 * 通用字段说明、Go 规则与正则须知、PHP 规则维护语义、CodeQL 规则说明。
 */
import React from 'react';
import { Card, Collapse, Typography } from 'antd';
import { usePageStyles } from '../../hooks/usePageStyles';

const { Text, Paragraph } = Typography;

const RuleHelpCard: React.FC = () => {
  const ps = usePageStyles();

  return (
    <Card style={{ ...ps.card, marginTop: 16 }} title={<Text strong>使用说明</Text>}>
      <Collapse
        ghost
        items={[
          {
            key: 'fields',
            label: '规则字段说明',
            children: (
              <ul style={{ margin: 0, paddingLeft: 20 }}>
                <li>规则名称：规则的唯一标识符，用于区分不同的规则（PHP 规则名与引擎 findings 的 ruleCode 同源）</li>
                <li>规则类型：规则所属的类别，如注入攻击、XSS 等，与「漏洞类型」字典联动</li>
                <li>严重程度：漏洞的严重程度，分为严重、高危、中危、低危</li>
                <li>Method Sink 正则：匹配调用点的核心检测模式；Source / Sanitizer 正则表达污点入口与净化语义</li>
                <li>启用状态：控制规则是否在审计时生效（停用规则的 findings 复扫后不再落库）</li>
              </ul>
            ),
          },
          {
            key: 'go',
            label: 'Go 规则与正则书写须知',
            children: (
              <>
                <ul style={{ marginTop: 0, paddingLeft: 20 }}>
                  <li>
                    <b>内置检测器</b>：规则键对应后端内置检测器（如 go-ssrf、go-jwt-auth-bypass），支持启停、严重级别、漏洞类型和规则说明维护。
                  </li>
                  <li>
                    <b>自定义污点规则</b>：自行编写 Method Sink 正则（必填）与 Source/Sanitizer 正则（可选），可配置 Sink 参数位；仅支持污点类规则，模式类检测（不安全TLS、弱加密等）请使用内置检测器。
                  </li>
                </ul>
                <Paragraph style={{ marginBottom: 0 }}>
                  正则匹配的是<b>调用点源码文本</b>（如 db.Raw(、http.Get()），不是解析后的方法签名；大小写不敏感，且同时尝试去空格变体。注意包别名：import f
                  &quot;net/http&quot; 后写 f.Get( 不会被 \bhttp\. 命中。正则须使用 RE2
                  语法（与 Go 引擎一致）：不支持 lookahead（(?=）、lookbehind（(?&lt;=）与反向引用（\1）。多个正则可用换行分隔；Source
                  留空表示使用平台默认 Web 输入源。示例：GORM 原生查询 \.Raw\s*\(、os/exec \bexec\.(Command|CommandContext)\s*\(。
                </Paragraph>
              </>
            ),
          },
          {
            key: 'php',
            label: 'PHP 规则维护说明',
            children: (
              <ul style={{ margin: 0, paddingLeft: 20 }}>
                <li><b>启停</b>：停用后复扫不再产出该规则的 findings（本轮扫描已落库的历史数据不受影响）。</li>
                <li><b>严重级别</b>：复扫时以规则台账级别覆盖引擎默认级别（PROVEN findings 即时生效）。</li>
                <li><b>规则来源</b>：随 PHP_SAST 引擎种子初始化（php-sql-injection-raw-query 等 12 条）；Sink 摘要对应 worker TaintRules，暂不支持在前端改写正则。</li>
              </ul>
            ),
          },
          {
            key: 'javascript',
            label: 'JavaScript 规则维护说明',
            children: (
              <ul style={{ margin: 0, paddingLeft: 20 }}>
                <li><b>启停</b>：停用后复扫不再产出该规则的 findings。</li>
                <li><b>严重级别</b>：复扫时以规则台账级别覆盖引擎默认级别。</li>
                <li>
                  <b>规则来源</b>：NODE_SAST 引擎种子（js-command-injection 等 11 条），也可通过「初始化默认 → 默认
                  JavaScript 规则」补齐；Sink 摘要对应 worker 规格，暂不支持在前端改写正则。
                </li>
              </ul>
            ),
          },
          {
            key: 'csharp',
            label: 'C# 规则维护说明',
            children: (
              <ul style={{ margin: 0, paddingLeft: 20 }}>
                <li><b>启停</b>：停用后复扫不再产出该规则的 findings。</li>
                <li><b>严重级别</b>：复扫时以规则台账级别覆盖引擎默认级别。</li>
                <li>
                  <b>规则来源</b>：CSHARP_SAST 引擎种子（csharp-sql-injection 等 10 条，含 Classic ASP），也可通过「初始化默认
                  → 默认 C# 规则」补齐；Sink 摘要对应 worker YAML，暂不支持在前端改写正则。
                </li>
              </ul>
            ),
          },
          {
            key: 'codeql',
            label: 'CodeQL 规则说明',
            children: (
              <ul style={{ margin: 0, paddingLeft: 20 }}>
                <li>CodeQL 规则维护完整的 QL/QLS 查询文本，点击规则名或「全文」可在详情抽屉查看完整语句。</li>
                <li>系统提供默认 CodeQL 规则（SQL 注入检测、XSS 攻击检测等），可通过「初始化默认 → CodeQL 规则」添加。</li>
                <li>CodeQL 规则与 SAST 规则相互独立：启停走 /api/codeql-rules，不受 SAST 规则批量启停影响。</li>
              </ul>
            ),
          },
        ]}
      />
    </Card>
  );
};

export default RuleHelpCard;
