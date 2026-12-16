import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Alert,
  Card,
  Col,
  Input,
  Row,
  Select,
  Space,
  Spin,
  Table,
  Tag,
  Tooltip,
  Typography,
  Button,
  Empty,
  message,
  notification,
} from 'antd';
import type { SortOrder } from 'antd/es/table/interface';
import {
  SearchOutlined,
  BlockOutlined,
  LinkOutlined,
  HistoryOutlined,
  CopyOutlined,
  ClearOutlined,
  DownloadOutlined,
} from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import { get, getToken } from '../utils/api';
import { severityLabel } from '../utils/severityDisplay';
import { VULN_INTEL_ECOSYSTEMS } from '../constants/vulnIntelEcosystems';
import { useThemeTokens } from '../hooks/useThemeTokens';
import HoverExpandAlert from '../components/HoverExpandAlert';

const { Title, Text, Paragraph } = Typography;
const { Option } = Select;

interface MatchedPackage {
  ecosystem: string;
  packageName: string;
  latestVersion?: string;
  safeVersion?: string;
  latestIsSafe?: boolean | null;
  currentVersion?: string;
  currentVersionIsSafe?: boolean | null;
  knownVulnerabilityCount?: number;
}

interface ComponentFinding {
  ecosystem: string;
  packageName: string;
  vulnId: string;
  cveIds: string[];
  severity: string;
  summary: string;
  published?: string;
  detailsUrl?: string;
  cvssScore?: number;
  affectedVersions: string[];
}

interface SearchResult {
  keyword: string;
  ecosystem: string;
  searchType?: string;
  requestedVersion?: string;
  matchedPackages: MatchedPackage[];
  findings: ComponentFinding[];
  warnings: string[];
  dataSource?: string;
}

interface SystemOption {
  id: number;
  systemName: string;
  systemShortName?: string;
  businessLine?: string;
  systemOwner?: string;
}

interface ComponentSystemUsageRow {
  systemId: number;
  systemName?: string;
  systemShortName?: string;
  businessLine?: string;
  systemOwner?: string;
  projectId: number;
  projectName?: string;
  projectVersion?: string;
  taskId?: number;
  ecosystem: string;
  packageName: string;
  componentVersion?: string;
  scope?: string;
  direct?: boolean;
  versionResolved?: boolean;
  resolutionConfidence?: string;
  resolutionSource?: string;
  sourcePath?: string;
  vulnCount?: number;
  detectedTime?: string;
}

interface ComponentSystemUsageSystem {
  systemId: number;
  systemName?: string;
  systemShortName?: string;
  businessLine?: string;
  systemOwner?: string;
  componentCount: number;
}

interface ComponentSystemUsageResult {
  keyword: string;
  ecosystem: string;
  systemId?: number | null;
  total: number;
  truncated?: boolean;
  resultLimit?: number;
  systems: ComponentSystemUsageSystem[];
  rows: ComponentSystemUsageRow[];
}

const isSearchResult = (data: unknown): data is SearchResult => {
  if (!data || typeof data !== 'object') return false;
  const candidate = data as Partial<SearchResult>;
  return (
    typeof candidate.keyword === 'string' &&
    typeof candidate.ecosystem === 'string' &&
    Array.isArray(candidate.matchedPackages) &&
    Array.isArray(candidate.findings) &&
    Array.isArray(candidate.warnings)
  );
};

const VULN_ID_PATTERN = /^(CVE-\d{4}-\d+|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|GO-\d{4}-\d+|MAL-\d{4}-\d+)$/i;

const isVulnIdKeyword = (keyword: string) => VULN_ID_PATTERN.test(keyword.trim());

/** 组件名称模式下若输入为漏洞编号，自动切换为 CVE 搜索 */
const resolveSearchOptions = (opts: SearchOptions): { opts: SearchOptions; autoSwitched: boolean } => {
  const keyword = opts.keyword.trim();
  if (opts.searchType === 'component' && isVulnIdKeyword(keyword)) {
    return {
      opts: { ...opts, keyword, searchType: 'cve', version: '' },
      autoSwitched: true,
    };
  }
  return { opts: { ...opts, keyword }, autoSwitched: false };
};
const SEARCH_HISTORY_KEY = 'componentRisk.searchHistory';
const MAX_SEARCH_HISTORY = 8;

type SearchType = 'component' | 'cve';

interface SearchOptions {
  keyword: string;
  searchType: SearchType;
  ecosystem: string;
  version: string;
}

interface SearchHistoryEntry extends SearchOptions {
  searchedAt: number;
}

const normalizeSeverity = (severity: string) => (severity || 'UNKNOWN').toUpperCase();

const formatAffectedPreview = (versions: string[], maxTags = 2) => {
  if (!versions.length) return null;
  const preview = versions.slice(0, maxTags);
  const rest = versions.length - preview.length;
  return { preview, rest };
};

const severityRank = (severity: string) => {
  const s = (severity || '').toUpperCase();
  if (s === 'CRITICAL') return 4;
  if (s === 'HIGH') return 3;
  if (s === 'MEDIUM') return 2;
  if (s === 'LOW') return 1;
  return 0;
};

const severityColor = (severity: string) => {
  const s = (severity || '').toUpperCase();
  if (s === 'CRITICAL') return 'red';
  if (s === 'HIGH') return 'orange';
  if (s === 'MEDIUM') return 'gold';
  if (s === 'LOW') return 'blue';
  return 'default';
};

const dataSourceLabel = (source?: string) => {
  if (source === 'local') return { color: 'green', text: '本地漏洞库' };
  if (source === 'hybrid') return { color: 'cyan', text: '本地未命中 + 在线 OSV' };
  return { color: 'blue', text: '在线 OSV' };
};

const loadSearchHistory = (): SearchHistoryEntry[] => {
  try {
    const raw = localStorage.getItem(SEARCH_HISTORY_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as SearchHistoryEntry[];
    return Array.isArray(parsed) ? parsed.slice(0, MAX_SEARCH_HISTORY) : [];
  } catch {
    return [];
  }
};

const saveSearchHistory = (entry: SearchOptions) => {
  const keyword = entry.keyword.trim();
  if (!keyword) return;
  const nextEntry: SearchHistoryEntry = {
    keyword,
    searchType: entry.searchType,
    ecosystem: entry.ecosystem,
    version: entry.version.trim(),
    searchedAt: Date.now(),
  };
  const deduped = loadSearchHistory().filter(
    (item) =>
      !(
        item.keyword === nextEntry.keyword &&
        item.searchType === nextEntry.searchType &&
        item.ecosystem === nextEntry.ecosystem &&
        item.version === nextEntry.version
      )
  );
  deduped.unshift(nextEntry);
  localStorage.setItem(SEARCH_HISTORY_KEY, JSON.stringify(deduped.slice(0, MAX_SEARCH_HISTORY)));
};

const parseUrlSearchOptions = (params: URLSearchParams): SearchOptions | null => {
  const keyword = (params.get('q') || params.get('keyword') || '').trim();
  if (!keyword) return null;
  const typeParam = params.get('type');
  const searchType: SearchType = typeParam === 'cve' ? 'cve' : 'component';
  const ecosystem = params.get('eco') || params.get('ecosystem') || 'all';
  const version = searchType === 'component' ? (params.get('ver') || params.get('version') || '').trim() : '';
  return { keyword, searchType, ecosystem, version };
};

const buildShareSearchParams = (opts: SearchOptions) => {
  const params = new URLSearchParams();
  params.set('q', opts.keyword.trim());
  params.set('type', opts.searchType);
  params.set('eco', opts.ecosystem);
  if (opts.searchType === 'component' && opts.version.trim()) {
    params.set('ver', opts.version.trim());
  }
  return params;
};

const historyEntryLabel = (entry: SearchHistoryEntry) => {
  const parts = [entry.keyword];
  if (entry.searchType === 'component' && entry.version) {
    parts.push(`@${entry.version}`);
  }
  if (entry.ecosystem !== 'all') {
    parts.push(`[${entry.ecosystem}]`);
  }
  return parts.join(' ');
};

const ComponentRisk: React.FC = () => {
  const tokens = useThemeTokens();
  const [searchParams, setSearchParams] = useSearchParams();
  const autoSearchDone = useRef(false);

  const [keyword, setKeyword] = useState('');
  const [version, setVersion] = useState('');
  const [ecosystem, setEcosystem] = useState('all');
  const [searchType, setSearchType] = useState<SearchType>('component');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<SearchResult | null>(null);
  const [systems, setSystems] = useState<SystemOption[]>([]);
  const [systemUsageLoading, setSystemUsageLoading] = useState(false);
  const [systemUsage, setSystemUsage] = useState<ComponentSystemUsageResult | null>(null);
  const [systemUsageSearch, setSystemUsageSearch] = useState<SearchOptions | null>(null);
  const [systemUsagePackageNames, setSystemUsagePackageNames] = useState<string[]>([]);
  const [systemFilter, setSystemFilter] = useState<string>('all');
  const [error, setError] = useState<string | null>(null);
  const [searchHistory, setSearchHistory] = useState<SearchHistoryEntry[]>(() => loadSearchHistory());
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [findingEcoFilter, setFindingEcoFilter] = useState<string>('all');
  const [sortedInfo, setSortedInfo] = useState<{ columnKey?: string; order?: SortOrder }>({
    columnKey: 'severity',
    order: 'descend',
  });

  const vulnIdInComponentMode = useMemo(
    () => searchType === 'component' && isVulnIdKeyword(keyword),
    [searchType, keyword]
  );

  const applySearchOptionsToForm = useCallback((opts: SearchOptions) => {
    setKeyword(opts.keyword);
    setSearchType(opts.searchType);
    setEcosystem(opts.ecosystem);
    setVersion(opts.searchType === 'component' ? opts.version : '');
  }, []);

  useEffect(() => {
    get<SystemOption[]>('/api/systems')
      .then((data) => setSystems(Array.isArray(data) ? data : []))
      .catch(() => setSystems([]));
  }, []);

  const validateSearchOptions = (opts: SearchOptions): string | null => {
    const q = opts.keyword.trim();
    if (!q) {
      return opts.searchType === 'cve' ? '请输入 CVE / 漏洞编号' : '请输入组件名称';
    }
    if (opts.searchType === 'cve' && !VULN_ID_PATTERN.test(q)) {
      return '漏洞编号格式无效，支持 CVE、GHSA、GO、MAL 等 OSV 编号';
    }
    if (opts.searchType === 'component' && opts.version.trim().length > 64) {
      return '版本号过长（最多 64 字符）';
    }
    return null;
  };

  const fetchSystemUsage = useCallback(async (
    opts: SearchOptions,
    selectedSystemId: string,
    packageNames: string[] = []
  ) => {
    if (opts.searchType !== 'component') {
      setSystemUsage(null);
      setSystemUsageSearch(null);
      setSystemUsagePackageNames([]);
      return;
    }
    const q = opts.keyword.trim();
    if (!q) {
      setSystemUsage(null);
      setSystemUsageSearch(null);
      setSystemUsagePackageNames([]);
      return;
    }
    const uniquePackageNames = Array.from(new Set(packageNames.filter(Boolean))).slice(0, 30);
    setSystemUsageSearch({
      keyword: q,
      searchType: 'component',
      ecosystem: opts.ecosystem || 'all',
      version: opts.version || '',
    });
    setSystemUsagePackageNames(uniquePackageNames);
    setSystemUsageLoading(true);
    try {
      const params = new URLSearchParams({
        keyword: q,
        ecosystem: opts.ecosystem || 'all',
      });
      uniquePackageNames.forEach((packageName) => params.append('packageName', packageName));
      if (selectedSystemId !== 'all') {
        params.set('systemId', selectedSystemId);
      }
      const data = await get<ComponentSystemUsageResult>(
        `/api/component-risk/system-components?${params.toString()}`
      );
      setSystemUsage(data);
    } catch (err) {
      setSystemUsage(null);
      message.error(err instanceof Error ? err.message : '系统组件版本查询失败');
    } finally {
      setSystemUsageLoading(false);
    }
  }, []);

  const runSearch = useCallback(
    async (opts: SearchOptions, options?: { updateUrl?: boolean; saveHistory?: boolean }) => {
      const { opts: resolved, autoSwitched } = resolveSearchOptions(opts);
      const validationError = validateSearchOptions(resolved);
      if (validationError) {
        setError(validationError);
        return;
      }

      const normalized: SearchOptions = {
        keyword: resolved.keyword,
        searchType: resolved.searchType,
        ecosystem: resolved.ecosystem,
        version: resolved.searchType === 'component' ? resolved.version.trim() : '',
      };

      if (autoSwitched) {
        message.info(`已识别为漏洞编号，自动切换为「CVE / 漏洞编号」搜索`);
      }

      applySearchOptionsToForm(normalized);
      setLoading(true);
      setError(null);
      setSeverityFilter('all');
      setFindingEcoFilter('all');
      setSystemFilter('all');
      setSystemUsage(null);
      setSystemUsageSearch(null);
      setSystemUsagePackageNames([]);
      setSortedInfo({ columnKey: 'severity', order: 'descend' });

      if (options?.updateUrl !== false) {
        setSearchParams(buildShareSearchParams(normalized), { replace: true });
      }
      if (options?.saveHistory !== false) {
        saveSearchHistory(normalized);
        setSearchHistory(loadSearchHistory());
      }

      try {
        const params = new URLSearchParams({
          keyword: normalized.keyword,
          ecosystem: normalized.ecosystem,
          searchType: normalized.searchType,
        });
        if (normalized.searchType === 'component' && normalized.version) {
          params.set('version', normalized.version);
        }
        const data = await get<SearchResult>(`/api/component-risk/search?${params.toString()}`);
        if (!isSearchResult(data)) {
          throw new Error('查询响应格式异常，请稍后重试');
        }
        setResult(data);
        if (data.warnings?.length) {
          notification.warning({
            key: 'component-risk-warnings',
            message: '提示',
            description:
              data.warnings.length === 1 ? (
                data.warnings[0]
              ) : (
                <ul style={{ margin: 0, paddingLeft: 20 }}>
                  {data.warnings.map((w) => (
                    <li key={w}>{w}</li>
                  ))}
                </ul>
              ),
            placement: 'topRight',
            duration: 4.5,
          });
        }
        if (normalized.searchType === 'component') {
          const packageNames = data.matchedPackages
            .map((pkg) => pkg.packageName)
            .filter((name): name is string => Boolean(name));
          void fetchSystemUsage(normalized, 'all', packageNames);
        } else {
          setSystemUsage(null);
          setSystemUsageSearch(null);
          setSystemUsagePackageNames([]);
        }
      } catch (e: unknown) {
        const msg = e instanceof Error ? e.message : '查询失败';
        setError(msg);
        setResult(null);
      } finally {
        setLoading(false);
      }
    },
    [applySearchOptionsToForm, fetchSystemUsage, setSearchParams]
  );

  useEffect(() => {
    if (autoSearchDone.current) return;
    const urlOpts = parseUrlSearchOptions(searchParams);
    if (!urlOpts) return;
    autoSearchDone.current = true;
    applySearchOptionsToForm(urlOpts);
    void runSearch(urlOpts, { updateUrl: false, saveHistory: false });
  }, [applySearchOptionsToForm, runSearch, searchParams]);

  const handleSearch = () => {
    void runSearch({ keyword, searchType, ecosystem, version });
  };

  const handleHistorySearch = (entry: SearchHistoryEntry) => {
    void runSearch({
      keyword: entry.keyword,
      searchType: entry.searchType,
      ecosystem: entry.ecosystem,
      version: entry.version,
    });
  };

  const handleCopyShareLink = async () => {
    const q = keyword.trim();
    if (!q) {
      message.warning('请先输入查询条件');
      return;
    }
    const validationError = validateSearchOptions({ keyword, searchType, ecosystem, version });
    if (validationError) {
      message.warning(validationError);
      return;
    }
    const shareUrl = `${window.location.origin}${window.location.pathname}?${buildShareSearchParams({
      keyword: q,
      searchType,
      ecosystem,
      version,
    }).toString()}`;
    try {
      await navigator.clipboard.writeText(shareUrl);
      message.success('查询链接已复制');
    } catch {
      message.error('复制失败，请手动复制地址栏链接');
    }
  };

  const clearSearchHistory = () => {
    localStorage.removeItem(SEARCH_HISTORY_KEY);
    setSearchHistory([]);
    message.success('已清空搜索历史');
  };

  const handleSystemFilterChange = (value: string) => {
    setSystemFilter(value);
    if (!systemUsageSearch) {
      return;
    }
    void fetchSystemUsage(systemUsageSearch, value, systemUsagePackageNames);
  };

  const exportSystemUsage = async () => {
    if (!systemUsageSearch) {
      message.warning('请先按组件名称查询');
      return;
    }
    try {
      const params = new URLSearchParams({
        keyword: systemUsageSearch.keyword,
        ecosystem: systemUsageSearch.ecosystem || 'all',
        format: 'csv',
      });
      if (systemFilter !== 'all') {
        params.set('systemId', systemFilter);
      }
      systemUsagePackageNames.forEach((packageName) => params.append('packageName', packageName));
      const token = getToken();
      const response = await fetch(
        `/api/component-risk/system-components/export?${params.toString()}`,
        token ? { headers: { Authorization: `Bearer ${token}` } } : undefined
      );
      if (!response.ok) {
        const text = await response.text().catch(() => '');
        throw new Error(text || '导出失败');
      }
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `component-systems-${systemUsageSearch.keyword}${systemFilter !== 'all' ? '-' + systemFilter : ''}.csv`;
      anchor.click();
      window.URL.revokeObjectURL(url);
      if (response.headers.get('X-Result-Truncated') === 'true') {
        message.warning(`导出结果较多，当前文件仅包含前 ${response.headers.get('X-Result-Limit') || '若干'} 条。`);
      } else {
        message.success('导出完成');
      }
    } catch (err) {
      message.error(err instanceof Error ? err.message : '导出涉及系统失败');
    }
  };

  const findingStats = useMemo(() => {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
    result?.findings.forEach((finding) => {
      const key = normalizeSeverity(finding.severity) as keyof typeof counts;
      if (key in counts) {
        counts[key] += 1;
      } else {
        counts.UNKNOWN += 1;
      }
    });
    return counts;
  }, [result?.findings]);

  const availableFindingEcosystems = useMemo(() => {
    const ecoSet = new Set<string>();
    result?.findings.forEach((finding) => {
      if (finding.ecosystem) ecoSet.add(finding.ecosystem);
    });
    return Array.from(ecoSet).sort();
  }, [result?.findings]);

  const filteredFindings = useMemo(() => {
    if (!result?.findings) return [];
    return result.findings.filter((finding) => {
      if (severityFilter !== 'all' && normalizeSeverity(finding.severity) !== severityFilter) {
        return false;
      }
      if (findingEcoFilter !== 'all' && finding.ecosystem !== findingEcoFilter) {
        return false;
      }
      return true;
    });
  }, [result?.findings, severityFilter, findingEcoFilter]);

  const sortedFindings = useMemo(() => {
    const list = [...filteredFindings];
    const { columnKey, order } = sortedInfo;
    if (!columnKey || !order) return list;
    list.sort((a, b) => {
      let cmp = 0;
      if (columnKey === 'severity') {
        cmp = severityRank(a.severity) - severityRank(b.severity);
      } else if (columnKey === 'published') {
        cmp = (a.published || '').localeCompare(b.published || '');
      }
      return order === 'descend' ? -cmp : cmp;
    });
    return list;
  }, [filteredFindings, sortedInfo]);

  const findingColumns: ColumnsType<ComponentFinding> = [
    {
      title: '组件',
      key: 'package',
      width: 220,
      render: (_, row) => (
        <Space direction="vertical" size={0}>
          <Text strong>{row.packageName}</Text>
          <Tag color="purple">{row.ecosystem}</Tag>
        </Space>
      ),
    },
    {
      title: '漏洞 ID / CVE',
      key: 'ids',
      width: 200,
      render: (_, row) => (
        <Space direction="vertical" size={4}>
          <Text code>{row.vulnId}</Text>
          {row.cveIds?.map((cve) => (
            <Tag key={cve} color="volcano">{cve}</Tag>
          ))}
        </Space>
      ),
    },
    {
      title: '严重程度',
      key: 'severity',
      width: 120,
      sortOrder: sortedInfo.columnKey === 'severity' ? sortedInfo.order : null,
      sorter: true,
      render: (_, row) => (
        <Space direction="vertical" size={0}>
          {/* 统一词表：此前直接显示 HIGH / MEDIUM 等英文枚举 */}
          <Tag color={severityColor(row.severity)}>{severityLabel(row.severity)}</Tag>
          {row.cvssScore != null && (
            <Text type="secondary" style={{ fontSize: 12 }}>CVSS {row.cvssScore.toFixed(1)}</Text>
          )}
        </Space>
      ),
    },
    {
      title: '发布时间',
      dataIndex: 'published',
      key: 'published',
      width: 170,
      sortOrder: sortedInfo.columnKey === 'published' ? sortedInfo.order : null,
      sorter: true,
      render: (value?: string) =>
        value ? (
          <Text type="secondary" style={{ fontSize: 12 }}>
            {value.replace('T', ' ').replace('Z', ' UTC')}
          </Text>
        ) : (
          <Text type="secondary">—</Text>
        ),
    },
    {
      title: '影响范围',
      key: 'affectedVersions',
      width: 200,
      render: (_, row) => {
        const preview = formatAffectedPreview(row.affectedVersions || []);
        if (!preview) return <Text type="secondary">—</Text>;
        const fullText = row.affectedVersions.join(' · ');
        return (
          <Tooltip title={fullText}>
            <Space size={[4, 4]} wrap>
              {preview.preview.map((v) => (
                <Tag key={v}>{v}</Tag>
              ))}
              {preview.rest > 0 && <Tag>+{preview.rest}</Tag>}
            </Space>
          </Tooltip>
        );
      },
    },
    {
      title: '摘要',
      dataIndex: 'summary',
      ellipsis: true,
    },
    {
      title: '操作',
      key: 'action',
      width: 90,
      render: (_, row) =>
        row.detailsUrl ? (
          <a href={row.detailsUrl} target="_blank" rel="noopener noreferrer">
            <LinkOutlined /> 详情
          </a>
        ) : null,
    },
  ];

  const systemUsageColumns: ColumnsType<ComponentSystemUsageRow> = [
    {
      title: '系统',
      key: 'system',
      width: 220,
      render: (_, row) => (
        <Space direction="vertical" size={0}>
          <Text strong>{row.systemName || `系统 ${row.systemId}`}</Text>
          <Space size={4} wrap>
            {row.systemShortName && <Tag>{row.systemShortName}</Tag>}
            {row.businessLine && <Tag color="blue">{row.businessLine}</Tag>}
          </Space>
        </Space>
      ),
    },
    {
      title: '项目版本',
      key: 'project',
      width: 180,
      render: (_, row) => (
        <Space direction="vertical" size={0}>
          <Text>{row.projectName || `项目 ${row.projectId}`}</Text>
          <Text code>{row.projectVersion || '未记录'}</Text>
        </Space>
      ),
    },
    {
      title: '组件',
      key: 'component',
      width: 260,
      render: (_, row) => (
        <Space direction="vertical" size={0}>
          <Text strong>{row.packageName}</Text>
          <Tag color="purple">{row.ecosystem}</Tag>
        </Space>
      ),
    },
    {
      title: '组件版本',
      dataIndex: 'componentVersion',
      key: 'componentVersion',
      width: 130,
      render: (value: string | undefined, row: ComponentSystemUsageRow) => (
        <Space direction="vertical" size={0}>
          <Text code>{value || '未解析'}</Text>
          {row.versionResolved === false && <Tag color="warning">版本未确认</Tag>}
        </Space>
      ),
    },
    {
      title: '依赖类型',
      key: 'dependency',
      width: 120,
      render: (_, row) => (
        <Space direction="vertical" size={0}>
          <Tag color={row.direct === false ? 'default' : 'green'}>
            {row.direct === false ? '间接依赖' : '直接依赖'}
          </Tag>
          {row.scope && <Text type="secondary" style={{ fontSize: 12 }}>{row.scope}</Text>}
        </Space>
      ),
    },
    {
      title: '漏洞数',
      dataIndex: 'vulnCount',
      key: 'vulnCount',
      width: 90,
      render: (value?: number) =>
        value ? <Tag color="volcano">{value}</Tag> : <Tag>0</Tag>,
    },
    {
      title: '来源',
      dataIndex: 'sourcePath',
      key: 'sourcePath',
      ellipsis: true,
      render: (value?: string) => value || <Text type="secondary">—</Text>,
    },
  ];

  const ds = dataSourceLabel(result?.dataSource);
  const versionFilteredSafe =
    !!result?.requestedVersion &&
    (result.matchedPackages?.some((pkg) => pkg.currentVersionIsSafe === true) ?? false);
  const systemUsageCard = systemUsageSearch ? (
    <Card
      title={`系统组件版本（${systemUsage?.total ?? 0}）`}
      style={{ marginBottom: 16 }}
      extra={
        <Space wrap size={[8, 8]}>
          <Select
            size="small"
            showSearch
            style={{ width: 220 }}
            value={systemFilter}
            onChange={handleSystemFilterChange}
            optionFilterProp="label"
            options={[
              { value: 'all', label: '全部系统' },
              ...systems.map((item) => ({
                value: String(item.id),
                label: item.systemShortName
                  ? `${item.systemName}（${item.systemShortName}）`
                  : item.systemName,
              })),
            ]}
          />
          <Button
            size="small"
            icon={<DownloadOutlined />}
            onClick={() => void exportSystemUsage()}
            disabled={!systemUsage?.rows?.length}
          >
            导出涉及系统
          </Button>
        </Space>
      }
    >
      <Spin spinning={systemUsageLoading}>
        {systemUsage?.truncated ? (
          <HoverExpandAlert
            type="warning"
            style={{ marginBottom: 12 }}
            message={`结果较多，当前仅展示前 ${systemUsage.resultLimit || systemUsage.rows.length} 条；可选择系统后缩小范围再导出。`}
          />
        ) : null}
        {systemUsage?.systems?.length ? (
          <Space wrap size={[8, 8]} style={{ marginBottom: 12 }}>
            {systemUsage.systems.slice(0, 8).map((item) => (
              <Tag key={item.systemId} color="blue">
                {item.systemName || `系统 ${item.systemId}`} {item.componentCount}
              </Tag>
            ))}
            {systemUsage.systems.length > 8 && <Tag>+{systemUsage.systems.length - 8}</Tag>}
          </Space>
        ) : null}
        {systemUsage?.rows?.length ? (
          <Table
            rowKey={(row) =>
              `${row.systemId}:${row.projectId}:${row.taskId}:${row.ecosystem}:${row.packageName}:${row.componentVersion}:${row.sourcePath}`
            }
            columns={systemUsageColumns}
            dataSource={systemUsage.rows}
            pagination={{ pageSize: 10, showSizeChanger: true, showTotal: (total) => `共 ${total} 条` }}
          />
        ) : (
          <Empty description="未在最新成功扫描结果中找到使用该组件的系统" />
        )}
      </Spin>
    </Card>
  ) : null;

  return (
    <div style={{ padding: 0 }}>
      <Space align="center" style={{ marginBottom: 24 }}>
        <BlockOutlined style={{ fontSize: 28, color: tokens.color.secondary }} />
        <div>
          <Title level={2} style={{ margin: 0 }}>组件漏洞</Title>
          <Text type="secondary">支持按组件名称或 CVE/漏洞编号搜索；组件搜索可指定版本以判断该版本是否受影响</Text>
        </div>
      </Space>

      <Card style={{ marginBottom: 24 }}>
        <Row gutter={[16, 16]} align="middle">
          <Col xs={24} sm={8} md={5} lg={4}>
            <Select
              size="large"
              style={{ width: '100%' }}
              value={searchType}
              onChange={(v: 'component' | 'cve') => {
                setSearchType(v);
                if (v === 'cve') setVersion('');
              }}
            >
              <Option value="component">组件名称</Option>
              <Option value="cve">CVE / 漏洞编号</Option>
            </Select>
          </Col>
          <Col xs={24} md={12} lg={8}>
            <Input
              size="large"
              placeholder={
                searchType === 'cve'
                  ? '例如：CVE-2021-44228、GHSA-jjjj-aaaa-bbbb'
                  : '例如：log4j、spring-core、lodash'
              }
              prefix={<SearchOutlined />}
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              onPressEnter={handleSearch}
              allowClear
            />
          </Col>
          {searchType === 'component' && (
            <Col xs={24} sm={12} md={6} lg={4}>
              <Input
                size="large"
                placeholder="版本号（可选）"
                value={version}
                onChange={(e) => setVersion(e.target.value)}
                onPressEnter={handleSearch}
                allowClear
              />
            </Col>
          )}
          <Col xs={24} sm={12} md={searchType === 'component' ? 5 : 5} lg={4}>
            <Select
              size="large"
              style={{ width: '100%' }}
              value={ecosystem}
              onChange={setEcosystem}
            >
              <Option value="all">全部生态</Option>
              {VULN_INTEL_ECOSYSTEMS.map((eco) => (
                <Option key={eco.key} value={eco.key}>
                  {eco.key === 'Maven' ? 'Maven (Java)' :
                   eco.key === 'npm' ? 'npm (Node)' :
                   eco.key === 'PyPI' ? 'PyPI (Python)' :
                   eco.key === 'Packagist' ? 'Packagist (PHP)' :
                   eco.key === 'crates.io' ? 'crates.io (Rust)' :
                   eco.key === 'RubyGems' ? 'RubyGems (Ruby)' :
                   eco.key === 'NuGet' ? 'NuGet (.NET)' :
                   eco.key === 'Pub' ? 'Pub (Dart/Flutter)' :
                   eco.key === 'CocoaPods' ? 'CocoaPods (iOS)' :
                   eco.label}
                </Option>
              ))}
            </Select>
          </Col>
          <Col xs={24} sm={12} md={6} lg={4}>
            <Button type="primary" size="large" icon={<SearchOutlined />} onClick={handleSearch} loading={loading} block>
              查询
            </Button>
          </Col>
          <Col xs={24} sm={12} md={6} lg={4}>
            <Button size="large" icon={<CopyOutlined />} onClick={() => void handleCopyShareLink()} block>
              复制链接
            </Button>
          </Col>
        </Row>
        {vulnIdInComponentMode && (
          <HoverExpandAlert
            style={{ marginTop: 16 }}
            type="info"
            message={`检测到漏洞编号「${keyword.trim()}」`}
            description="当前为「组件名称」模式。点击「查询」将自动切换为「CVE / 漏洞编号」模式，直接查询该漏洞及受影响组件。"
          />
        )}
        {searchHistory.length > 0 && (
          <div style={{ marginTop: 16 }}>
            <Space wrap align="center" size={[8, 8]}>
              <Text type="secondary">
                <HistoryOutlined /> 最近搜索：
              </Text>
              {searchHistory.map((entry) => (
                <Tag
                  key={`${entry.keyword}|${entry.searchType}|${entry.ecosystem}|${entry.version}|${entry.searchedAt}`}
                  style={{ cursor: 'pointer', marginInlineEnd: 0 }}
                  onClick={() => handleHistorySearch(entry)}
                >
                  {historyEntryLabel(entry)}
                </Tag>
              ))}
              <Button type="link" size="small" icon={<ClearOutlined />} onClick={clearSearchHistory}>
                清空
              </Button>
            </Space>
          </div>
        )}
      </Card>

      {error && (
        <Alert type="error" message={error} showIcon style={{ marginBottom: 16 }} closable onClose={() => setError(null)} />
      )}

      <Spin spinning={loading}>
        {result && (
          <>
            <Space style={{ marginBottom: 12 }}>
              <Tag color={ds.color}>{ds.text}</Tag>
              {result.searchType === 'cve' && <Tag color="volcano">CVE 编号搜索</Tag>}
              {result.requestedVersion && (
                <Tag color="geekblue">检测版本：{result.requestedVersion}</Tag>
              )}
            </Space>
            <Card title={`匹配组件（${result.matchedPackages?.length ?? 0}）`} style={{ marginBottom: 16 }}>
              {result.matchedPackages?.length ? (
                <Space direction="vertical" size={12} style={{ width: '100%' }}>
                  {result.matchedPackages.map((pkg) => (
                    <div
                      key={`${pkg.ecosystem}:${pkg.packageName}`}
                      style={{
                        padding: '12px 16px',
                        border: `1px solid ${tokens.color.border.subtle}`,
                        borderRadius: 8,
                        background: tokens.color.bg.muted,
                      }}
                    >
                      <Space wrap align="center">
                        <Tag color="purple">{pkg.ecosystem}</Tag>
                        <Text strong>{pkg.packageName}</Text>
                      </Space>
                      <div style={{ marginTop: 8 }}>
                        <Space wrap size={[16, 4]}>
                          {pkg.currentVersion && (
                            <Text>
                              检测版本：<Text code>{pkg.currentVersion}</Text>
                              {pkg.currentVersionIsSafe === true && (
                                <Tag color="success" style={{ marginLeft: 8 }}>该版本已满足安全要求</Tag>
                              )}
                              {pkg.currentVersionIsSafe === false && pkg.safeVersion && (
                                <Tag color="error" style={{ marginLeft: 8 }}>
                                  该版本存在风险，建议升级至 {pkg.safeVersion}
                                </Tag>
                              )}
                            </Text>
                          )}
                          {pkg.latestVersion ? (
                            <Text>
                              最新版本：<Text code>{pkg.latestVersion}</Text>
                            </Text>
                          ) : (
                            <Text type="secondary">最新版本：暂无（需外网查询 registry）</Text>
                          )}
                          {pkg.safeVersion ? (
                            <Text>
                              安全版本：<Text code type="success">{pkg.safeVersion}</Text>
                              <Text type="secondary"> 及以上</Text>
                            </Text>
                          ) : (pkg.knownVulnerabilityCount ?? 0) > 0 ? (
                            <Text type="secondary">安全版本：暂无 fixed 信息</Text>
                          ) : (
                            <Text type="secondary">未发现已知漏洞</Text>
                          )}
                          {pkg.latestIsSafe === true && (
                            <Tag color="success">当前最新版已满足安全要求</Tag>
                          )}
                          {pkg.latestIsSafe === false && pkg.safeVersion && (
                            <Tag color="error">建议升级至 {pkg.safeVersion} 或更高版本</Tag>
                          )}
                        </Space>
                      </div>
                    </div>
                  ))}
                </Space>
              ) : (
                <Empty description="未匹配到组件，请尝试更精确的名称或完整 Maven 坐标（groupId:artifactId）" />
              )}
            </Card>

            <Card
              title={`相关漏洞（${sortedFindings.length}/${result.findings?.length ?? 0}${
                versionFilteredSafe ? '，指定版本未命中影响范围' : ''
              }）`}
              extra={
                result.findings?.length ? (
                  <Space wrap size={[8, 8]}>
                    <Select
                      size="small"
                      style={{ width: 120 }}
                      value={severityFilter}
                      onChange={setSeverityFilter}
                      options={[
                        { value: 'all', label: '全部严重程度' },
                        { value: 'CRITICAL', label: severityLabel('CRITICAL') },
                        { value: 'HIGH', label: severityLabel('HIGH') },
                        { value: 'MEDIUM', label: severityLabel('MEDIUM') },
                        { value: 'LOW', label: severityLabel('LOW') },
                        // 非四档枚举（UNKNOWN）不在 severityLabel 的四档内，保留「未知」
                        { value: 'UNKNOWN', label: '未知' },
                      ]}
                    />
                    {availableFindingEcosystems.length > 1 && (
                      <Select
                        size="small"
                        style={{ width: 120 }}
                        value={findingEcoFilter}
                        onChange={setFindingEcoFilter}
                        options={[
                          { value: 'all', label: '全部生态' },
                          ...availableFindingEcosystems.map((eco) => ({ value: eco, label: eco })),
                        ]}
                      />
                    )}
                  </Space>
                ) : null
              }
            >
              {result.findings?.length ? (
                <>
                  <Space wrap size={[8, 8]} style={{ marginBottom: 12 }}>
                    {findingStats.CRITICAL > 0 && <Tag color="red">严重 {findingStats.CRITICAL}</Tag>}
                    {findingStats.HIGH > 0 && <Tag color="orange">高危 {findingStats.HIGH}</Tag>}
                    {findingStats.MEDIUM > 0 && <Tag color="gold">中危 {findingStats.MEDIUM}</Tag>}
                    {findingStats.LOW > 0 && <Tag color="blue">低危 {findingStats.LOW}</Tag>}
                    {findingStats.UNKNOWN > 0 && <Tag>未知 {findingStats.UNKNOWN}</Tag>}
                  </Space>
                  {sortedFindings.length ? (
                <Table
                  rowKey={(row) => `${row.ecosystem}:${row.packageName}:${row.vulnId}`}
                  columns={findingColumns}
                  dataSource={sortedFindings}
                  pagination={{ pageSize: 10, showSizeChanger: true, showTotal: (total) => `共 ${total} 条` }}
                  onChange={(_pagination, _filters, sorter) => {
                    if (Array.isArray(sorter)) return;
                    setSortedInfo({
                      columnKey: (sorter.columnKey as string) || undefined,
                      order: sorter.order || undefined,
                    });
                  }}
                  expandable={{
                    expandedRowRender: (row) => (
                      <div style={{ padding: '8px 0' }}>
                        {row.published && (
                          <Paragraph type="secondary" style={{ marginBottom: 8 }}>
                            发布时间：{row.published}
                          </Paragraph>
                        )}
                        {row.affectedVersions?.length > 0 && (
                          <>
                            <Text type="secondary">受影响版本 / 范围：</Text>
                            <div style={{ marginTop: 4 }}>
                              {row.affectedVersions.map((v) => (
                                <Tag key={v}>{v}</Tag>
                              ))}
                            </div>
                          </>
                        )}
                        {row.summary && (
                          <Paragraph style={{ marginTop: 12, marginBottom: 0 }}>{row.summary}</Paragraph>
                        )}
                      </div>
                    ),
                  }}
                />
                  ) : (
                    <Empty description="当前筛选条件下无匹配漏洞，请调整严重程度或生态筛选" />
                  )}
                </>
              ) : (
                <Empty
                  description={
                    versionFilteredSafe
                      ? '指定版本未命中漏洞影响范围，该版本可能不受当前已知漏洞影响'
                      : result.requestedVersion
                        ? '指定版本未在检索结果中发现受影响漏洞'
                        : '未查询到已知漏洞记录'
                  }
                />
              )}
            </Card>
          </>
        )}

        {!result && !loading && !error && (
          <Card>
            <Empty description="输入组件名称或 CVE 编号，点击「查询」开始检索" />
          </Card>
        )}
      </Spin>

      {systemUsageCard}
    </div>
  );
};

export default ComponentRisk;
