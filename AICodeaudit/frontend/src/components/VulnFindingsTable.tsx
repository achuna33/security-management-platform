import { useMemo, useState } from 'react';
import { Modal, message as antdMessage } from 'antd';
import {
  CopyOutlined,
  DownloadOutlined,
  ExpandAltOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';

/** 对话钩子脚本的结构化扫描结果（osv_chat data 契约）。 */
export type VulnScriptResult = {
  scan_method?: string;
  dependencies_total?: number;
  findings_total?: number;
  findings_by_severity?: Record<string, number>;
  manifests?: Array<{ file?: string; kind?: string; deps?: number }>;
  findings_head?: VulnFinding[];
};

export type VulnFinding = {
  id?: string;
  ecosystem?: string;
  name?: string;
  version?: string;
  fixed?: string[];
  cves?: string[];
  label?: string;
  score?: number | null;
  summary?: string;
  dev?: boolean;
  url?: string;
};

const SEVERITY_META: Record<string, { color: string; rank: number }> = {
  严重: { color: '#a020f0', rank: 4 },
  高危: { color: '#e5484d', rank: 3 },
  中危: { color: '#f58300', rank: 2 },
  低危: { color: '#2a7f62', rank: 1 },
  未标注: { color: '#8a8f98', rank: 0 },
};

const severityMeta = (label?: string) => SEVERITY_META[label || '未标注'] ?? SEVERITY_META['未标注'];

const asCsvCell = (v: unknown): string => {
  const s = v == null ? '' : String(v);
  return /[",\n]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s;
};

/** 漏洞明细结构化表格卡片：严重度彩点 + 依赖坐标 + 修复版本 + 蓝色漏洞链接 + 复制/下载/全屏。
 * exportInfo/onDownload 存在时下载按钮走服务端完整 CSV 报告（消息级产物），否则回退客户端拼表。 */
type VulnTableTheme = {
  bgPanel: string; borderSub: string; border: string; text: string; textSub: string;
  textMuted: string; accent: string; radius: string; fontMono: string;
};

type VulnTableProps = {
  result: VulnScriptResult;
  theme: VulnTableTheme;
  /** 服务端完整产物摘要（脚本声明 data.export 时由页面传入） */
  exportInfo?: { filename?: string; rows?: number };
  /** 服务端完整 CSV 下载回调（页面负责鉴权 fetch + blob 落地） */
  onDownload?: () => void;
};

const VulnFindingsTable = ({ result, theme: T, exportInfo, onDownload }: VulnTableProps) => {
  const [expanded, setExpanded] = useState(false);

  const findings = useMemo(() => {
    const list = Array.isArray(result.findings_head) ? result.findings_head : [];
    return [...list].sort((a, b) => severityMeta(b.label).rank - severityMeta(a.label).rank);
  }, [result]);

  const total = typeof result.findings_total === 'number' ? result.findings_total : findings.length;
  const shown = findings.length;

  const sevSummary = useMemo(() => {
    const src = result.findings_by_severity && Object.keys(result.findings_by_severity).length > 0
      ? result.findings_by_severity
      : findings.reduce<Record<string, number>>((acc, f) => {
        const key = f.label || '未标注';
        acc[key] = (acc[key] || 0) + 1;
        return acc;
      }, {});
    return Object.entries(src)
      .sort((a, b) => severityMeta(b[0]).rank - severityMeta(a[0]).rank);
  }, [result, findings]);

  if (shown === 0 && total === 0) {
    return (
      <div style={{
        marginBottom: 10, padding: '10px 14px', borderRadius: T.radius,
        background: T.bgPanel, border: `1px solid ${T.borderSub}`,
        fontSize: 12, color: T.textSub,
      }}>
        <ThunderboltOutlined style={{ color: T.accent, marginRight: 6 }} />
        确定性扫描结果：{result.dependencies_total ?? '—'} 个依赖，未发现已知漏洞
        {result.scan_method ? `（${result.scan_method}）` : ''}。
      </div>
    );
  }

  const copyJson = () => {
    navigator.clipboard?.writeText(JSON.stringify(result, null, 2))
      .then(() => antdMessage.success('扫描结果 JSON 已复制'))
      .catch(() => antdMessage.error('复制失败'));
  };

  const downloadCsv = () => {
    const header = ['严重程度', 'CVSS', '依赖', '生态', '当前版本', '修复版本', '漏洞编号', '范围', '简介', '链接'];
    const rows = findings.map((f) => [
      f.label || '未标注', f.score ?? '', f.name || '', f.ecosystem || '', f.version || '',
      Array.isArray(f.fixed) ? f.fixed.join(' / ') : (f.fixed || ''), (f.cves || []).join('; ') || f.id || '',
      f.dev ? 'dev' : 'prod', f.summary || '', f.url || '',
    ]);
    const csv = '\uFEFF' + [header, ...rows].map((r) => r.map(asCsvCell).join(',')).join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `dependency-vuln-findings-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDownload = () => {
    if (onDownload) {
      onDownload();
      return;
    }
    downloadCsv();
  };

  const downloadTitle = onDownload
    ? `下载完整 CSV 报告${typeof exportInfo?.rows === 'number' ? `（${exportInfo.rows} 行）` : ''}`
    : '下载 CSV（当前展示数据）';

  const actionIconStyle = {
    fontSize: 13, color: T.textMuted, cursor: 'pointer', padding: '2px 4px',
  } as const;

  const renderTable = (full: boolean) => (
    <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
      <thead>
        <tr>
          {['严重程度', '依赖', '当前版本', '修复版本', '漏洞编号', '简介'].map((h) => (
            <th key={h} style={{
              textAlign: 'left', padding: '7px 10px', whiteSpace: 'nowrap',
              fontFamily: T.fontMono, fontSize: 10.5, fontWeight: 600, letterSpacing: '0.05em',
              color: T.textMuted, borderBottom: `1px solid ${T.border}`,
            }}>{h}</th>
          ))}
        </tr>
      </thead>
      <tbody>
        {findings.map((f, idx) => {
          const meta = severityMeta(f.label);
          const ident = (f.cves && f.cves[0]) || f.id || '';
          const href = f.url || (f.id ? `https://osv.dev/vulnerability/${f.id}` : '');
          return (
            <tr key={`${f.id || idx}-${f.name || ''}`} style={{ borderBottom: `1px solid ${T.borderSub}` }}>
              <td style={{ padding: '7px 10px', whiteSpace: 'nowrap' }}>
                <span style={{
                  display: 'inline-block', width: 8, height: 8, borderRadius: '50%',
                  background: meta.color, marginRight: 6, verticalAlign: 'middle',
                }} />
                <span style={{ color: meta.rank >= 3 ? meta.color : T.textSub, fontWeight: 600 }}>
                  {f.label || '未标注'}{f.score != null ? ` ${f.score}` : ''}
                </span>
              </td>
              <td style={{ padding: '7px 10px', whiteSpace: 'nowrap', fontFamily: T.fontMono }}>
                {f.name}{f.dev ? <span style={{ color: T.textMuted, fontSize: 10 }}> (dev)</span> : null}
              </td>
              <td style={{ padding: '7px 10px', fontFamily: T.fontMono, color: T.textSub, whiteSpace: 'nowrap' }}>{f.version || '—'}</td>
              <td style={{ padding: '7px 10px', fontFamily: T.fontMono, color: (Array.isArray(f.fixed) ? f.fixed.length : f.fixed) ? '#2a7f62' : T.textMuted, whiteSpace: 'nowrap' }}>
                {Array.isArray(f.fixed) ? (f.fixed.length > 0 ? f.fixed[0] : '无修复版本') : (f.fixed || '无修复版本')}
              </td>
              <td style={{ padding: '7px 10px', whiteSpace: 'nowrap' }}>
                {href ? (
                  <a href={href} target="_blank" rel="noreferrer" style={{ color: T.accent, fontFamily: T.fontMono, fontSize: 11.5 }}>
                    {ident}
                  </a>
                ) : <span style={{ fontFamily: T.fontMono, fontSize: 11.5 }}>{ident || '—'}</span>}
              </td>
              <td style={{
                padding: '7px 10px', color: T.textSub, maxWidth: full ? 420 : 260,
                overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
              }} title={f.summary || ''}>{f.summary || '—'}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );

  return (
    <div style={{
      marginBottom: 10, borderRadius: T.radius, overflow: 'hidden',
      background: T.bgPanel, border: `1px solid ${T.borderSub}`,
    }}>
      <div style={{
        display: 'flex', alignItems: 'center', justifyContent: 'space-between',
        padding: '8px 12px', borderBottom: `1px solid ${T.borderSub}`,
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <ThunderboltOutlined style={{ color: T.accent, fontSize: 13 }} />
          <span style={{ fontFamily: T.fontMono, fontSize: 11, fontWeight: 700, color: T.text }}>
            依赖漏洞扫描结果
          </span>
          <span style={{ fontSize: 11, color: T.textMuted }}>
            {result.dependencies_total ?? '—'} 个依赖 · {total} 条漏洞
          </span>
          {sevSummary.map(([label, count]) => {
            const meta = severityMeta(label);
            return (
              <span key={label} style={{
                display: 'inline-flex', alignItems: 'center', gap: 4,
                fontSize: 10.5, color: T.textSub, fontFamily: T.fontMono,
              }}>
                <span style={{ width: 7, height: 7, borderRadius: '50%', background: meta.color, display: 'inline-block' }} />
                {label} {count}
              </span>
            );
          })}
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 2 }}>
          <span title="复制 JSON" onClick={copyJson} style={actionIconStyle}><CopyOutlined /></span>
          <span title={downloadTitle} onClick={handleDownload} style={actionIconStyle}><DownloadOutlined /></span>
          <span title="全屏查看" onClick={() => setExpanded(true)} style={actionIconStyle}><ExpandAltOutlined /></span>
        </div>
      </div>
      <div style={{ overflowX: 'auto' }}>{renderTable(false)}</div>
      {total > shown && (
        <div style={{ padding: '6px 12px', fontSize: 11, color: T.textMuted, borderTop: `1px solid ${T.borderSub}` }}>
          仅展示前 {shown} 条（共 {total} 条）{onDownload ? '，可下载完整 CSV 报告或全屏查看。' : '，可下载 CSV 或全屏查看。'}
        </div>
      )}
      <Modal
        open={expanded}
        onCancel={() => setExpanded(false)}
        footer={null}
        width={960}
        title={
          <span style={{ fontSize: 13 }}>
            依赖漏洞扫描结果
            <span style={{ marginLeft: 10, fontSize: 11, color: T.textMuted, fontWeight: 400 }}>
              {result.scan_method ? `${result.scan_method} · ` : ''}{result.dependencies_total ?? '—'} 个依赖 · {total} 条漏洞
            </span>
          </span>
        }
      >
        <div style={{ overflowX: 'auto', maxHeight: '68vh', overflowY: 'auto' }}>{renderTable(true)}</div>
      </Modal>
    </div>
  );
};

export default VulnFindingsTable;
