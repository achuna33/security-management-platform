// @ts-nocheck
import React, { useState, useEffect, useMemo } from 'react';
import { Typography, Row, Col, Card, Spin, Select, Tag, Input, AutoComplete, message, DatePicker, Button } from 'antd';
import {
  LineChartOutlined,
  PieChartOutlined,
  SearchOutlined,
  WarningOutlined,
  CheckCircleOutlined,
  LinkOutlined,
  BarChartOutlined as DimensionStatsIcon,
} from '@ant-design/icons';
import { dashboardApi, systemApi } from '../services/api';
import { useNavigate } from 'react-router-dom';
import dayjs from 'dayjs';
import customParseFormat from 'dayjs/plugin/customParseFormat';
import { flattenSystemTrendRow } from '../utils/systemTrend';

dayjs.extend(customParseFormat);

const { RangePicker } = DatePicker;
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip as RechartsTooltip, ResponsiveContainer,
  LineChart, Line, Legend, PieChart, Pie, Cell
} from 'recharts';

// 定义仪表盘数据接口
interface SystemDistributionDTO {
  name: string;
  value: number;
}

interface MonthlyTrendDTO {
  month: string;
  count: number;
}

interface SystemTrendDTO {
  month: string;
  [systemName: string]: number | string;
}

interface SystemVulnerabilityDistributionDTO {
  system: string;
  count: number;
  percentage: number;
}

interface DashboardDimensionStatsDTO {
  dimension: string;
  label: string;
  total: number;
  items: {
    name: string;
    count: number;
    percentage: number;
  }[];
}

// 定义上周安全态势接口
interface Vulnerability {
  id: string;
  system: string;
  name: string;
  severity: '低' | '中' | '高' | '严重';
  type: string;
  discoveredAt: string;
  systemOwner?: string;
}

interface SystemNoVulnerability {
  systemName: string;
  systemVersion: string;
  date: string;
}

interface WeeklySecuritySituation {
  auditType: '渗透测试' | '代码审计';
  dateRange: {
    start: string;
    end: string;
  };
  vulnerabilities: Vulnerability[];
  systemsWithNoVulnerabilities: SystemNoVulnerability[];
  totalVulnerabilities: number;
  affectedSystems: number;
}

interface DashboardData {
  systemDistribution: SystemDistributionDTO[];
  monthlyTrend: MonthlyTrendDTO[];
  systemTrend: SystemTrendDTO[];
  systems: string[];
  availableYears: number[];
  selectedYear: number;
  unclaimedCount?: number;
}

// 英文月份转中文月份
const monthMap: Record<string, string> = {
  'January': '一月',
  'February': '二月',
  'March': '三月',
  'April': '四月',
  'May': '五月',
  'June': '六月',
  'July': '七月',
  'August': '八月',
  'September': '九月',
  'October': '十月',
  'November': '十一月',
  'December': '十二月',
  'Jan': '一月',
  'Feb': '二月',
  'Mar': '三月',
  'Apr': '四月',
  'Jun': '六月',
  'Jul': '七月',
  'Aug': '八月',
  'Sep': '九月',
  'Oct': '十月',
  'Nov': '十一月',
  'Dec': '十二月',
};

// 将月份转换为中文
const convertMonthToChinese = (month: string): string => {
  return monthMap[month] || month;
};

const Dashboard: React.FC = () => {
  const navigate = useNavigate();
  const [mySummary, setMySummary] = useState<any>(null);
  const [mySummaryLoading, setMySummaryLoading] = useState(true);
  const [compliance, setCompliance] = useState<any>(null);
  const [complianceLoading, setComplianceLoading] = useState(true);
  // 仪表盘数据状态
  const [dashboardData, setDashboardData] = useState<DashboardData | null>(null);
  const [systemVulnerabilityDistribution, setSystemVulnerabilityDistribution] = useState<SystemVulnerabilityDistributionDTO[]>([]);
  const [dimensionStats, setDimensionStats] = useState<DashboardDimensionStatsDTO | null>(null);
  const [dimensionStatsLoading, setDimensionStatsLoading] = useState(false);
  const [selectedDimension, setSelectedDimension] = useState('system');
  const [loading, setLoading] = useState(true);
  const [selectedYear, setSelectedYear] = useState<number>(() => {
    const savedYear = localStorage.getItem('dashboard_selected_year');
    if (savedYear) {
      const year = parseInt(savedYear, 10);
      if (!isNaN(year)) {
        return year;
      }
    }
    return dayjs().year();
  });
  const [availableYears, setAvailableYears] = useState<number[]>(() => {
    const currentYear = dayjs().year();
    const years: number[] = [];
    for (let i = currentYear - 5; i <= currentYear + 5; i++) {
      years.push(i);
    }
    return years;
  });
  
  // 选中系统的趋势数据状态
  const [selectedSystemTrend, setSelectedSystemTrend] = useState<SystemTrendDTO[] | null>(null);
  const [selectedSystem, setSelectedSystem] = useState<string | null>(null);
  const [systemTrendLoading, setSystemTrendLoading] = useState(false);
  
  // 系统名称搜索状态
  const [searchSystemName, setSearchSystemName] = useState<string>('');
  const [searchResultSystem, setSearchResultSystem] = useState<string | null>(null);
  const [autoCompleteOptions, setAutoCompleteOptions] = useState<{ value: string }[]>([]);
  const [systemIdByName, setSystemIdByName] = useState<Record<string, number>>({});
  
  // 上周安全态势状态
  const [weeklySecuritySituation, setWeeklySecuritySituation] = useState<WeeklySecuritySituation | null>(null);
  const [securitySituationLoading, setSecuritySituationLoading] = useState(false);
  const [selectedAuditType, setSelectedAuditType] = useState<'渗透测试' | '代码审计'>('渗透测试');
  const [lastWeekDateRange, setLastWeekDateRange] = useState<{ start: string; end: string }>({ start: '', end: '' });
  
  const { Option } = Select;
  const { Search } = Input;

  const dimensionOptions = [
    { value: 'system', label: '系统' },
    { value: 'subsystem', label: '子系统' },
    { value: 'businessLine', label: '业务线' },
    { value: 'owner', label: '负责人' },
    { value: 'type', label: '漏洞类型' },
    { value: 'severity', label: '严重等级' },
    { value: 'status', label: '状态' },
    { value: 'discoveryType', label: '发现来源' },
    { value: 'source', label: '扫描器来源' }
  ];
  
  // 计算上周时间范围（上周一至周五）
  const calculateLastWeekDateRange = () => {
    const today = dayjs();
    // 获取本周一
    const currentMonday = today.startOf('week').add(1, 'day'); // 周一为1
    // 上周一是本周一减去7天
    const lastMonday = currentMonday.subtract(7, 'day');
    // 上周五是本周一减去3天（周一到周五共5天）
    const lastFriday = currentMonday.subtract(3, 'day');
    
    return {
      start: lastMonday.format('YYYY-MM-DD'),
      end: lastFriday.format('YYYY-MM-DD')
    };
  };
  
  // 初始化时计算上周时间范围
  useEffect(() => {
    const dateRange = calculateLastWeekDateRange();
    setLastWeekDateRange(dateRange);
    fetchWeeklySecuritySituation(dateRange, selectedAuditType);
  }, [selectedAuditType]);
  
  // 获取所有可用的系统名称列表（用于自动完成）
  const allAvailableSystems = useMemo(() => {
    const systemsFromDashboard = dashboardData?.systems || [];
    const systemsFromDistribution = systemVulnerabilityDistribution.map(item => item.system);
    // 合并并去重
    const allSystems = [...new Set([...systemsFromDashboard, ...systemsFromDistribution])];
    return allSystems.sort();
  }, [dashboardData, systemVulnerabilityDistribution]);
  
  // 处理自动完成输入变化
  const handleAutoCompleteSearch = (value: string) => {
    setSearchSystemName(value);
    
    if (!value || value.trim() === '') {
      setAutoCompleteOptions([]);
      return;
    }
    
    // 根据输入过滤系统名称
    const filteredSystems = allAvailableSystems.filter(system =>
      system.toLowerCase().includes(value.toLowerCase().trim())
    );
    
    // 生成自动完成选项
    const options = filteredSystems.map(system => ({
      value: system
    }));
    
    setAutoCompleteOptions(options);
  };
  
  // 处理自动完成选项选择
  const handleAutoCompleteSelect = async (value: string) => {
    setSearchSystemName(value);
    setSearchResultSystem(value);
    await fetchSystemTrendByName(value);
  };
  
  // 根据系统名称搜索并获取趋势数据
  const handleSearchSystem = async (value: string) => {
    if (!value || value.trim() === '') {
      setSearchResultSystem(null);
      setSelectedSystemTrend(null);
      setSelectedSystem(null);
      return;
    }
    
    // 模糊搜索匹配系统名称
    const allSystems = dashboardData?.systems || [];
    const matchedSystem = allSystems.find(system => 
      system.toLowerCase().includes(value.toLowerCase().trim())
    );
    
    if (matchedSystem) {
      setSearchResultSystem(matchedSystem);
      await fetchSystemTrendByName(matchedSystem);
    } else {
      // 如果没有匹配的系统，尝试模糊匹配漏洞分布中的系统
      const distributionSystems = systemVulnerabilityDistribution.map(item => item.system);
      const matchedInDistribution = distributionSystems.find(system => 
        system.toLowerCase().includes(value.toLowerCase().trim())
      );
      
      if (matchedInDistribution) {
        setSearchResultSystem(matchedInDistribution);
        await fetchSystemTrendByName(matchedInDistribution);
      } else {
        // 显示所有系统供用户选择
        setSearchResultSystem(null);
        setSelectedSystemTrend(null);
        setSelectedSystem(null);
        message.warning(`未找到匹配 "${value}" 的系统`);
      }
    }
  };
  
  // 重置搜索结果
  const handleResetSearch = () => {
    setSearchSystemName('');
    setSearchResultSystem(null);
    setSelectedSystemTrend(null);
    setSelectedSystem(null);
    setAutoCompleteOptions([]);
  };
  
  // 根据系统名称获取趋势数据
  const fetchSystemTrendByName = async (systemName: string) => {
    setSystemTrendLoading(true);
    setSelectedSystem(systemName);
    try {
      // 调用新的API接口获取指定年份的1至12月完整漏洞数据
      const monthlyData = await dashboardApi.getSystemMonthlyVulnerabilityCount(systemName, selectedYear);
      
      // 将月度数据转换为SystemTrendDTO格式
      const systemTrendData = monthlyData.map(entry => {
        const trendEntry: SystemTrendDTO = {
          month: entry.month,
          [systemName]: entry.count
        };
        return trendEntry;
      });
      
      setSelectedSystemTrend(systemTrendData);
    } catch (err) {
      console.error('获取系统趋势数据失败:', err);
      // 如果API调用失败，尝试从dashboardData中提取数据作为后备
      if (dashboardData?.systemTrend) {
        // 提取指定系统的趋势数据，确保每个月都有数据（0或实际值）
        const systemTrendData = dashboardData.systemTrend.map(entry => {
          const trendEntry: SystemTrendDTO = {
            month: entry.month,
            // 确保每个月都有系统名称的键，即使值为0
            [systemName]: entry[systemName] || 0
          };
          return trendEntry;
        });
        setSelectedSystemTrend(systemTrendData);
      } else {
        // 如果dashboardData也没有数据，使用模拟数据作为最后后备
        const mockMonthNames = ['一月', '二月', '三月', '四月', '五月', '六月', '七月', '八月', '九月', '十月', '十一月', '十二月'];
        const mockTrendData: SystemTrendDTO[] = mockMonthNames.map(month => ({
          month,
          [systemName]: Math.floor(Math.random() * 10) + 2
        }));
        setSelectedSystemTrend(mockTrendData);
      }
    } finally {
      setSystemTrendLoading(false);
    }
  };
  
  // 获取上周安全态势数据
  const fetchWeeklySecuritySituation = async (dateRange: { start: string; end: string }, auditType: '渗透测试' | '代码审计') => {
    setSecuritySituationLoading(true);
    try {
      // 调用后端API获取上周安全态势数据
      const data = await dashboardApi.getWeeklySecuritySituation(dateRange.start, dateRange.end, auditType);
      setWeeklySecuritySituation(data);
    } catch (err) {
      console.error('获取上周安全态势数据失败:', err);
      
      // 使用模拟数据作为后备
      const mockSystems = ['用户管理系统', '订单处理系统', '支付网关', '内容管理系统', '数据分析平台', '报表系统', '消息队列服务', '缓存服务'];
      const mockVulnerabilities: Vulnerability[] = [
        {
          id: '1',
          system: '用户管理系统',
          name: 'SQL注入漏洞',
          severity: '高',
          type: auditType === '渗透测试' ? '输入验证' : '代码质量',
          discoveredAt: dateRange.start,
          systemOwner: '张三'
        },
        {
          id: '2',
          system: '订单处理系统',
          name: 'XSS跨站脚本漏洞',
          severity: '中',
          type: auditType === '渗透测试' ? '前端安全' : '代码质量',
          discoveredAt: dayjs(dateRange.start).add(1, 'day').format('YYYY-MM-DD'),
          systemOwner: '李四'
        },
        {
          id: '3',
          system: '支付网关',
          name: '敏感信息泄露',
          severity: '严重',
          type: auditType === '渗透测试' ? '数据安全' : '代码质量',
          discoveredAt: dayjs(dateRange.start).add(2, 'day').format('YYYY-MM-DD'),
          systemOwner: '王五'
        },
        {
          id: '4',
          system: '内容管理系统',
          name: '权限绕过漏洞',
          severity: '高',
          type: auditType === '渗透测试' ? '访问控制' : '代码逻辑',
          discoveredAt: dayjs(dateRange.start).add(3, 'day').format('YYYY-MM-DD'),
          systemOwner: '赵六'
        },
        {
          id: '5',
          system: '数据分析平台',
          name: '不安全的直接对象引用',
          severity: '中',
          type: auditType === '渗透测试' ? '访问控制' : '代码质量',
          discoveredAt: dateRange.end,
          systemOwner: '钱七'
        }
      ];
      
      // 随机选择一些系统作为未发现漏洞的系统
      const systemsWithNoVulnerabilities = mockSystems.filter(system => 
        !mockVulnerabilities.some(vuln => vuln.system === system)
      ).map(system => ({
        systemName: system,
        systemVersion: '2026年一月',
        date: '2026年01月08日'
      }));
      
      const mockData: WeeklySecuritySituation = {
        auditType,
        dateRange,
        vulnerabilities: mockVulnerabilities,
        systemsWithNoVulnerabilities,
        totalVulnerabilities: mockVulnerabilities.length,
        affectedSystems: new Set(mockVulnerabilities.map(vuln => vuln.system)).size
      };
      
      setWeeklySecuritySituation(mockData);
    } finally {
      setSecuritySituationLoading(false);
    }
  };
  
  // 处理审计类型变化
  const handleAuditTypeChange = (value: '渗透测试' | '代码审计') => {
    setSelectedAuditType(value);
  };
  
  // 转换月份数据为中文
  const convertTrendDataToChinese = useMemo(() => {
    if (!dashboardData) return null;
    
    const convertMonthlyTrend = (dashboardData.monthlyTrend || []).map(item => ({
      ...item,
      month: convertMonthToChinese(item.month)
    }));
    
    const convertSystemTrend = (dashboardData.systemTrend || []).map(item =>
      flattenSystemTrendRow(item, dashboardData.systems || []),
    ).map(item => ({
      ...item,
      month: convertMonthToChinese(item.month as string),
    }));
    
    return {
      ...dashboardData,
      monthlyTrend: convertMonthlyTrend,
      systemTrend: convertSystemTrend
    };
  }, [dashboardData]);
  
  useEffect(() => {
    systemApi.getAllSystemsWithSummary()
      .then((systems: any[]) => {
        const map: Record<string, number> = {};
        (systems || []).forEach((s) => {
          if (s.systemName && s.id != null) map[s.systemName] = s.id;
        });
        setSystemIdByName(map);
      })
      .catch(() => setSystemIdByName({}));
  }, []);

  useEffect(() => {
    const fetchMySummary = async () => {
      try {
        setMySummaryLoading(true);
        const data = await dashboardApi.getMySummary();
        setMySummary(data);
      } catch {
        setMySummary(null);
      } finally {
        setMySummaryLoading(false);
      }
    };
    fetchMySummary();
    const fetchCompliance = async () => {
      try {
        setComplianceLoading(true);
        const data = await dashboardApi.getCompliance();
        setCompliance(data);
      } catch {
        setCompliance(null);
      } finally {
        setComplianceLoading(false);
      }
    };
    fetchCompliance();
  }, []);

  // 从API获取仪表盘数据
  useEffect(() => {
    const fetchDashboardData = async () => {
      try {
        setLoading(true);
        
        // 调用后端API获取仪表盘数据
        const data = await dashboardApi.getDashboardStatistics(selectedYear);
        
        // 设置仪表盘数据
        setDashboardData(data);
        
        // 设置可用年份列表
        if (data.availableYears && data.availableYears.length > 0) {
          setAvailableYears(data.availableYears);
        }
        
        // 获取系统漏洞分布数据
        try {
          const distributionData = await dashboardApi.getSystemVulnerabilityDistribution(selectedYear);
          setSystemVulnerabilityDistribution(distributionData || []);
        } catch (distErr) {
          console.error('获取系统漏洞分布数据失败:', distErr);
          // 使用模拟数据作为后备
          const mockDistribution: SystemVulnerabilityDistributionDTO[] = [
            { system: '用户管理系统', count: 45, percentage: 25.43 },
            { system: '订单处理系统', count: 38, percentage: 21.59 },
            { system: '支付网关', count: 28, percentage: 15.91 },
            { system: '内容管理系统', count: 22, percentage: 12.50 },
            { system: '数据分析平台', count: 18, percentage: 10.23 },
            { system: '报表系统', count: 12, percentage: 6.82 },
            { system: '消息队列服务', count: 8, percentage: 4.55 },
            { system: '缓存服务', count: 5, percentage: 2.97 }
          ];
          setSystemVulnerabilityDistribution(mockDistribution);
        }
      } catch (err) {
        console.error('获取仪表盘数据失败:', err);
        
        // 使用模拟数据作为后备
        const mockMonthNames = ['一月', '二月', '三月', '四月', '五月', '六月', '七月', '八月', '九月', '十月', '十一月', '十二月'];
        const mockData: DashboardData = {
          systemDistribution: [
            { name: '系统A', value: 12 },
            { name: '系统B', value: 8 },
            { name: '系统C', value: 15 }
          ],
          monthlyTrend: mockMonthNames.map(month => ({
            month,
            count: Math.floor(Math.random() * 20) + 5
          })),
          systemTrend: mockMonthNames.map(month => ({
            month,
            '系统A': Math.floor(Math.random() * 10) + 2,
            '系统B': Math.floor(Math.random() * 8) + 3,
            '系统C': Math.floor(Math.random() * 12) + 1
          })),
          systems: ['系统A', '系统B', '系统C'],
          availableYears: [2026, 2025, 2024, 2023, 2022],
          selectedYear: selectedYear
        };
        
        setDashboardData(mockData);
        
        // 使用模拟的系统漏洞分布数据
        const mockDistribution: SystemVulnerabilityDistributionDTO[] = [
          { system: '用户管理系统', count: 45, percentage: 25.43 },
          { system: '订单处理系统', count: 38, percentage: 21.59 },
          { system: '支付网关', count: 28, percentage: 15.91 },
          { system: '内容管理系统', count: 22, percentage: 12.50 },
          { system: '数据分析平台', count: 18, percentage: 10.23 },
          { system: '报表系统', count: 12, percentage: 6.82 },
          { system: '消息队列服务', count: 8, percentage: 4.55 },
          { system: '缓存服务', count: 5, percentage: 2.97 }
        ];
        setSystemVulnerabilityDistribution(mockDistribution);
      } finally {
        setLoading(false);
      }
    };

    fetchDashboardData();
  }, [selectedYear]);

  useEffect(() => {
    const fetchDimensionStats = async () => {
      try {
        setDimensionStatsLoading(true);
        const data = await dashboardApi.getDimensionStats(selectedDimension, selectedYear);
        setDimensionStats(data);
      } catch (error) {
        console.error('获取多维统计失败:', error);
        setDimensionStats(null);
      } finally {
        setDimensionStatsLoading(false);
      }
    };

    fetchDimensionStats();
  }, [selectedDimension, selectedYear]);

  // 生成随机颜色数组
  const generateColors = (count: number) => {
    const colors = [
      '#1890ff', '#52c41a', '#ff7875', '#faad14', '#722ed1', '#13c2c2', '#eb2f96',
      '#fa8c16', '#a0d911', '#2f54eb', '#f5222d', '#fa541c', '#722ed1', '#eb2f96'
    ];
    return Array.from({ length: count }, (_, i) => colors[i % colors.length]);
  };

  return (
    <div style={{ padding: '24px', minHeight: '100vh', backgroundColor: '#f0f2f5' }}>
      {/* 页面标题和年份选择 */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '24px', flexWrap: 'wrap', gap: '16px' }}>
        <div style={{ display: 'flex', alignItems: 'center' }}>
          <LineChartOutlined style={{ fontSize: '32px', marginRight: '12px', color: '#1890ff' }} />
          <Typography.Title level={2} style={{ margin: 0, color: '#262626' }}>
            仪表盘
          </Typography.Title>
          {selectedYear && (
            <Tag color="blue" style={{ marginLeft: '12px', fontSize: '16px', padding: '4px 12px' }}>
              {selectedYear}年
            </Tag>
          )}
        </div>
        <Select
          value={selectedYear}
          onChange={(value) => {
            setSelectedYear(value);
            localStorage.setItem('dashboard_selected_year', String(value));
          }}
          style={{ width: '150px' }}
          placeholder="选择年份"
        >
          {availableYears.map(year => (
            <Option key={year} value={year}>{year}年</Option>
          ))}
        </Select>
      </div>

      {/* 个人漏洞待办摘要 */}
      <Row gutter={[16, 16]} style={{ marginBottom: '24px' }}>
        <Col xs={12} sm={8} md={4}>
          <Card size="small" loading={mySummaryLoading} hoverable onClick={() => navigate('/vulnerabilities/my')} style={{ cursor: 'pointer' }}>
            <Typography.Text type="secondary">待修复</Typography.Text>
            <Typography.Title level={3} style={{ margin: '4px 0 0', color: '#ff4d4f' }}>{mySummary?.assigned ?? 0}</Typography.Title>
          </Card>
        </Col>
        <Col xs={12} sm={8} md={4}>
          <Card size="small" loading={mySummaryLoading} hoverable onClick={() => navigate('/vulnerabilities/my')}>
            <Typography.Text type="secondary">修复中</Typography.Text>
            <Typography.Title level={3} style={{ margin: '4px 0 0', color: '#faad14' }}>{mySummary?.inProgress ?? 0}</Typography.Title>
          </Card>
        </Col>
        <Col xs={12} sm={8} md={4}>
          <Card size="small" loading={mySummaryLoading} hoverable onClick={() => navigate('/vulnerabilities/my')}>
            <Typography.Text type="secondary">待验证</Typography.Text>
            <Typography.Title level={3} style={{ margin: '4px 0 0', color: '#1890ff' }}>{mySummary?.pendingVerify ?? 0}</Typography.Title>
          </Card>
        </Col>
        <Col xs={12} sm={8} md={4}>
          <Card size="small" loading={mySummaryLoading} hoverable onClick={() => navigate('/vulnerabilities/my')}>
            <Typography.Text type="secondary"><WarningOutlined /> 已超期</Typography.Text>
            <Typography.Title level={3} style={{ margin: '4px 0 0', color: '#cf1322' }}>{mySummary?.overdue ?? 0}</Typography.Title>
          </Card>
        </Col>
        <Col xs={12} sm={8} md={4}>
          <Card size="small" loading={mySummaryLoading}>
            <Typography.Text type="secondary"><CheckCircleOutlined /> 本月已关闭</Typography.Text>
            <Typography.Title level={3} style={{ margin: '4px 0 0', color: '#52c41a' }}>{mySummary?.closedThisMonth ?? 0}</Typography.Title>
          </Card>
        </Col>
        {(mySummary?.pendingApprovals ?? 0) > 0 && (
          <Col xs={12} sm={8} md={4}>
            <Card size="small" loading={mySummaryLoading} hoverable onClick={() => navigate('/vulnerability-approvals')} style={{ cursor: 'pointer' }}>
              <Typography.Text type="secondary">待审批</Typography.Text>
              <Typography.Title level={3} style={{ margin: '4px 0 0', color: '#722ed1' }}>{mySummary.pendingApprovals}</Typography.Title>
            </Card>
          </Col>
        )}
      </Row>

      <Row gutter={[16, 16]} style={{ marginBottom: '24px' }}>
        <Col xs={12} sm={6}>
          <Card size="small" loading={complianceLoading}>
            <Typography.Text type="secondary">SLA 达标率</Typography.Text>
            <Typography.Title level={3} style={{ margin: '4px 0 0', color: '#1890ff' }}>
              {compliance ? `${compliance.slaComplianceRate?.toFixed(1) ?? 0}%` : '-'}
            </Typography.Title>
            <div style={{ fontSize: 12, color: '#999' }}>
              已关闭 {compliance?.totalClosed ?? 0} · 达标 {compliance?.slaCompliant ?? 0}
            </div>
          </Card>
        </Col>
        <Col xs={12} sm={6}>
          <Card size="small" loading={complianceLoading}>
            <Typography.Text type="secondary">平均 MTTR（天）</Typography.Text>
            <Typography.Title level={3} style={{ margin: '4px 0 0', color: '#52c41a' }}>
              {compliance ? compliance.avgMttrDays?.toFixed(1) ?? 0 : '-'}
            </Typography.Title>
            <div style={{ fontSize: 12, color: '#999' }}>从创建到关闭</div>
          </Card>
        </Col>
        <Col xs={12} sm={6}>
          <Card size="small" loading={complianceLoading} hoverable onClick={() => navigate('/vulnerabilities')}>
            <Typography.Text type="secondary">进行中超期</Typography.Text>
            <Typography.Title level={3} style={{ margin: '4px 0 0', color: '#cf1322' }}>
              {compliance?.activeOverdue ?? 0}
            </Typography.Title>
            <div style={{ fontSize: 12, color: '#999' }}>活跃漏洞 {compliance?.activeTotal ?? 0}</div>
          </Card>
        </Col>
        <Col xs={12} sm={6}>
          <Card size="small" loading={complianceLoading}>
            <Typography.Text type="secondary">SLA 违规关闭</Typography.Text>
            <Typography.Title level={3} style={{ margin: '4px 0 0', color: '#fa8c16' }}>
              {compliance?.slaViolated ?? 0}
            </Typography.Title>
            <div style={{ fontSize: 12, color: '#999' }}>超期后关闭</div>
          </Card>
        </Col>
        <Col xs={12} sm={6}>
          <Card
            size="small"
            loading={loading}
            hoverable
            onClick={() => navigate('/vulnerabilities?systemName=__EMPTY__')}
            style={{ cursor: 'pointer' }}
          >
            <Typography.Text type="secondary">未认领漏洞</Typography.Text>
            <Typography.Title level={3} style={{ margin: '4px 0 0', color: '#722ed1' }}>
              {dashboardData?.unclaimedCount ?? 0}
            </Typography.Title>
            <div style={{ fontSize: 12, color: '#999' }}>{selectedYear}年 · 点击查看清单</div>
          </Card>
        </Col>
      </Row>

      {compliance?.bySeverity?.length > 0 && (
        <Card title="按危害等级 SLA 达标率" size="small" style={{ marginBottom: 24 }}>
          <Row gutter={[16, 8]}>
            {compliance.bySeverity.map((item: any) => (
              <Col xs={12} sm={8} md={4} key={item.severity}>
                <div style={{ padding: '8px 0' }}>
                  <Typography.Text strong>{item.severity}</Typography.Text>
                  <div style={{ fontSize: 20, fontWeight: 600, color: '#1890ff' }}>
                    {item.complianceRate?.toFixed(0)}%
                  </div>
                  <div style={{ fontSize: 12, color: '#999' }}>
                    关闭 {item.closedCount} · MTTR {item.avgMttrDays?.toFixed(1)}天
                  </div>
                </div>
              </Col>
            ))}
          </Row>
        </Card>
      )}

      {(mySummary?.overdueItems?.length > 0 || mySummary?.recentItems?.length > 0) && (
        <Row gutter={[16, 16]} style={{ marginBottom: '24px' }}>
          {mySummary?.overdueItems?.length > 0 && (
            <Col xs={24} md={12}>
              <Card title="超期漏洞" size="small">
                {mySummary.overdueItems.map((item: any) => (
                  <div key={item.id} style={{ display: 'flex', justifyContent: 'space-between', padding: '8px 0', borderBottom: '1px solid #f0f0f0' }}>
                    <div>
                      <Typography.Text strong>{item.name}</Typography.Text>
                      <div style={{ fontSize: 12, color: '#999' }}>{item.systemName} · SLA {item.dueDate}</div>
                    </div>
                    <Tag color="red">{item.severity}</Tag>
                  </div>
                ))}
              </Card>
            </Col>
          )}
          {mySummary?.recentItems?.length > 0 && (
            <Col xs={24} md={12}>
              <Card title="最近待办" size="small">
                {mySummary.recentItems.map((item: any) => (
                  <div key={item.id} style={{ display: 'flex', justifyContent: 'space-between', padding: '8px 0', borderBottom: '1px solid #f0f0f0' }}>
                    <div>
                      <Typography.Text strong>{item.name}</Typography.Text>
                      <div style={{ fontSize: 12, color: '#999' }}>{item.systemName} · {item.statusLabel}</div>
                    </div>
                    <Tag>{item.severity}</Tag>
                  </div>
                ))}
              </Card>
            </Col>
          )}
        </Row>
      )}

      {loading ? (
        <div style={{ textAlign: 'center', padding: '100px 0' }}>
          <Spin size="large" tip="加载中..." />
        </div>
      ) : (
        <>
          {/* 第一行卡片 */}
          <Row gutter={[16, 16]} style={{ marginBottom: '24px' }}>
            <Col xs={24} md={12}>
              <Card 
                style={{ 
                  padding: '20px', 
                  borderRadius: '12px',
                  boxShadow: '0 4px 16px rgba(0,0,0,0.08)'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', marginBottom: '16px' }}>
                  <PieChartOutlined style={{ fontSize: '20px', marginRight: '8px', color: '#1890ff' }} />
                  <Typography.Title level={4} style={{ margin: 0, color: '#262626' }}>
                    漏洞分布
                  </Typography.Title>
                </div>
                <Spin spinning={loading} tip="加载中...">
                  <ResponsiveContainer width="100%" height={300}>
                    <PieChart>
                      <Pie
                        data={dashboardData?.systemDistribution || []}
                        cx="50%"
                        cy="50%"
                        innerRadius={60}
                        outerRadius={120}
                        paddingAngle={2}
                        dataKey="value"
                        nameKey="name"
                        label={({ name, percent }) => `${name}: ${(percent * 100).toFixed(0)}%`}
                        labelLine={{ stroke: '#8c8c8c' }}
                        animationDuration={1500}
                      >
                        {(dashboardData?.systemDistribution || []).map((entry, index) => {
                          const colors = generateColors((dashboardData?.systemDistribution || []).length);
                          return (
                            <Cell 
                              key={`cell-${index}`} 
                              fill={colors[index]} 
                              stroke="#fff"
                              strokeWidth={2}
                            />
                          );
                        })}
                      </Pie>
                      <RechartsTooltip 
                        formatter={(value) => [`${value} 个`, '漏洞数量']}
                        contentStyle={{ borderRadius: '8px', boxShadow: '0 4px 12px rgba(0,0,0,0.15)' }}
                      />
                      <Legend 
                        layout="horizontal"
                        verticalAlign="bottom"
                        align="center"
                        iconType="circle"
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </Spin>
              </Card>
            </Col>
            
            <Col xs={24} md={12}>
              <Card 
                style={{ 
                  padding: '20px', 
                  borderRadius: '12px',
                  boxShadow: '0 4px 16px rgba(0,0,0,0.08)'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', marginBottom: '16px' }}>
                  <LineChartOutlined style={{ fontSize: '20px', marginRight: '8px', color: '#52c41a' }} />
                  <Typography.Title level={4} style={{ margin: 0, color: '#262626' }}>
                    漏洞趋势
                  </Typography.Title>
                </div>
                <Spin spinning={loading} tip="加载中...">
                  <ResponsiveContainer width="100%" height={300}>
                    <BarChart
                      data={convertTrendDataToChinese?.monthlyTrend || []}
                      margin={{ top: 20, right: 30, left: 20, bottom: 5 }}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="#f0f0f0" />
                      <XAxis 
                        dataKey="month" 
                        tick={{ fontSize: '12px' }}
                        axisLine={{ stroke: '#e8e8e8' }}
                      />
                      <YAxis 
                        tick={{ fontSize: '12px' }}
                        axisLine={{ stroke: '#e8e8e8' }}
                        allowDecimals={false}
                      />
                      <RechartsTooltip 
                        formatter={(value) => [`${value} 个`, '漏洞数量']}
                        contentStyle={{ borderRadius: '8px', boxShadow: '0 4px 12px rgba(0,0,0,0.15)' }}
                      />
                      <Bar 
                        dataKey="count" 
                        fill="#52c41a" 
                        radius={[8, 8, 0, 0]} 
                        animationDuration={1500}
                        barSize={30}
                      />
                    </BarChart>
                  </ResponsiveContainer>
                </Spin>
              </Card>
            </Col>
          </Row>

          {/* 系统漏洞趋势图表 - 带搜索功能 */}
          <Row gutter={[16, 16]} style={{ marginBottom: '24px' }}>
            <Col xs={24}>
              <Card 
                style={{ 
                  padding: '20px', 
                  borderRadius: '12px',
                  boxShadow: '0 4px 16px rgba(0,0,0,0.08)'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '16px', flexWrap: 'wrap', gap: '16px' }}>
                  <div style={{ display: 'flex', alignItems: 'center' }}>
                    <LineChartOutlined style={{ fontSize: '20px', marginRight: '8px', color: '#722ed1' }} />
                    <Typography.Title level={4} style={{ margin: 0, color: '#262626' }}>
                      各系统漏洞趋势
                    </Typography.Title>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                    <AutoComplete
                      options={autoCompleteOptions}
                      onSearch={handleAutoCompleteSearch}
                      onSelect={handleAutoCompleteSelect}
                      value={searchSystemName}
                      placeholder="输入系统名称进行联想"
                      style={{ width: 300 }}
                      allowClear
                    >
                      <Input
                        size="large"
                        suffix={<SearchOutlined style={{ color: '#1890ff' }} />}
                      />
                    </AutoComplete>
                    {searchResultSystem && (
                      <Tag 
                        color="blue" 
                        style={{ cursor: 'pointer' }}
                        onClick={handleResetSearch}
                      >
                        已选择: {searchResultSystem} ×
                      </Tag>
                    )}
                    {searchResultSystem && systemIdByName[searchResultSystem] && (
                      <Button
                        type="primary"
                        icon={<LinkOutlined />}
                        onClick={() => navigate(`/systems/${systemIdByName[searchResultSystem]}`)}
                      >
                        查看系统详情
                      </Button>
                    )}
                  </div>
                </div>
                <Spin spinning={loading} tip="加载中...">
                  <ResponsiveContainer width="100%" height={400}>
                    <LineChart
                      data={selectedSystemTrend || convertTrendDataToChinese?.systemTrend || []}
                      margin={{ top: 20, right: 30, left: 20, bottom: 5 }}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="#f0f0f0" />
                      <XAxis 
                        dataKey="month" 
                        tick={{ fontSize: '12px' }}
                        axisLine={{ stroke: '#e8e8e8' }}
                      />
                      <YAxis 
                        tick={{ fontSize: '12px' }}
                        axisLine={{ stroke: '#e8e8e8' }}
                        allowDecimals={false}
                      />
                      <RechartsTooltip 
                        formatter={(value) => [`${value} 个`, '漏洞数量']}
                        contentStyle={{ borderRadius: '8px', boxShadow: '0 4px 12px rgba(0,0,0,0.15)' }}
                      />
                      <Legend 
                        layout="horizontal"
                        verticalAlign="top"
                        align="center"
                        iconType="line"
                      />
                      {/* 为每个系统添加一条线 */}
                      {(dashboardData?.systems || []).map((system, index) => {
                        const colors = generateColors((dashboardData?.systems || []).length);
                        // 如果有搜索结果，只显示匹配的系统和当前选中的系统
                        if (searchResultSystem && system !== searchResultSystem) {
                          return null;
                        }
                        return (
                          <Line
                            key={system}
                            type="monotone"
                            dataKey={system}
                            stroke={colors[index]}
                            strokeWidth={system === searchResultSystem ? 3 : 2}
                            dot={{ r: system === searchResultSystem ? 6 : 4 }}
                            activeDot={{ r: 8 }}
                            animationDuration={1500}
                          />
                        );
                      })}
                    </LineChart>
                  </ResponsiveContainer>
                </Spin>
              </Card>
            </Col>
          </Row>

          <Row gutter={[16, 16]} style={{ marginBottom: '24px' }}>
            <Col xs={24}>
              <Card
                style={{
                  padding: '20px',
                  borderRadius: '12px',
                  boxShadow: '0 4px 16px rgba(0,0,0,0.08)'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 16, flexWrap: 'wrap', gap: 12 }}>
                  <div style={{ display: 'flex', alignItems: 'center' }}>
                    <DimensionStatsIcon style={{ fontSize: '20px', marginRight: '8px', color: '#13c2c2' }} />
                    <Typography.Title level={4} style={{ margin: 0, color: '#262626' }}>
                      多维漏洞统计
                    </Typography.Title>
                  </div>
                  <Select value={selectedDimension} onChange={setSelectedDimension} style={{ width: 180 }}>
                    {dimensionOptions.map(option => (
                      <Option key={option.value} value={option.value}>{option.label}</Option>
                    ))}
                  </Select>
                </div>
                <Spin spinning={dimensionStatsLoading}>
                  <Row gutter={[16, 16]}>
                    <Col xs={24} lg={16}>
                      <ResponsiveContainer width="100%" height={320}>
                        <BarChart data={dimensionStats?.items || []}>
                          <CartesianGrid strokeDasharray="3 3" stroke="#f0f0f0" />
                          <XAxis dataKey="name" interval={0} angle={-20} textAnchor="end" height={80} tick={{ fontSize: 12 }} />
                          <YAxis allowDecimals={false} />
                          <RechartsTooltip formatter={(value: any, name: any, props: any) => [`${value} 个（${props?.payload?.percentage ?? 0}%）`, dimensionStats?.label || '维度']} />
                          <Bar dataKey="count" fill="#13c2c2" radius={[4, 4, 0, 0]} />
                        </BarChart>
                      </ResponsiveContainer>
                    </Col>
                    <Col xs={24} lg={8}>
                      <div style={{ background: '#fafafa', borderRadius: 8, padding: 16, height: '100%' }}>
                        <Typography.Text type="secondary">统计维度</Typography.Text>
                        <Typography.Title level={4} style={{ margin: '4px 0 12px' }}>
                          {dimensionStats?.label || '-'}
                        </Typography.Title>
                        <Typography.Text type="secondary">纳入统计漏洞数</Typography.Text>
                        <Typography.Title level={4} style={{ margin: '4px 0 16px', color: '#13c2c2' }}>
                          {dimensionStats?.total ?? 0}
                        </Typography.Title>
                        {(dimensionStats?.items || []).slice(0, 8).map(item => (
                          <div key={item.name} style={{ display: 'flex', justifyContent: 'space-between', gap: 12, padding: '8px 0', borderBottom: '1px solid #f0f0f0' }}>
                            <Typography.Text ellipsis style={{ maxWidth: 180 }}>{item.name}</Typography.Text>
                            <Typography.Text strong>{item.count} · {item.percentage}%</Typography.Text>
                          </div>
                        ))}
                        {(!dimensionStats || dimensionStats.items.length === 0) && (
                          <div style={{ color: '#999', padding: '32px 0', textAlign: 'center' }}>暂无统计数据</div>
                        )}
                      </div>
                    </Col>
                  </Row>
                </Spin>
              </Card>
            </Col>
          </Row>

          {/* 系统漏洞分布图表 - 显示漏洞最多的前10个系统 */}
          <Row gutter={[16, 16]}>
            <Col xs={24}>
              <Card 
                style={{ 
                  padding: '20px', 
                  borderRadius: '12px',
                  boxShadow: '0 4px 16px rgba(0,0,0,0.08)'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', marginBottom: '16px' }}>
                  <PieChartOutlined style={{ fontSize: '20px', marginRight: '8px', color: '#52c41a' }} />
                  <Typography.Title level={4} style={{ margin: 0, color: '#262626' }}>
                    系统漏洞分布（漏洞最多的前10个系统）
                  </Typography.Title>
                </div>
                <Spin spinning={loading} tip="加载中...">
                  <Row gutter={[16, 16]} align="middle">
                    <Col xs={24} md={16}>
                      <ResponsiveContainer width="100%" height={400}>
                        <PieChart>
                          <Pie
                            data={systemVulnerabilityDistribution}
                            cx="50%"
                            cy="50%"
                            innerRadius={60}
                            outerRadius={150}
                            paddingAngle={2}
                            dataKey="count"
                            nameKey="system"
                            label={({ system, percentage }) => `${system}: ${percentage.toFixed(1)}%`}
                            labelLine={{ stroke: '#8c8c8c' }}
                            animationDuration={1500}
                            onClick={(entry) => {
                              fetchSystemTrendByName(entry.system);
                              setSearchSystemName(entry.system);
                              setSearchResultSystem(entry.system);
                            }}
                            style={{ cursor: 'pointer' }}
                          >
                            {systemVulnerabilityDistribution.map((entry, index) => {
                              const colors = generateColors(systemVulnerabilityDistribution.length);
                              return (
                                <Cell 
                                  key={`cell-${index}`} 
                                  fill={colors[index]} 
                                  stroke="#fff"
                                  strokeWidth={2}
                                />
                              );
                            })}
                          </Pie>
                          <RechartsTooltip
                            formatter={(value, name, props) => {
                              const percentage = props.payload.percentage;
                              return [
                                <span>
                                  <span style={{ marginRight: '8px' }}>{value} 个</span>
                                  <span style={{ color: '#52c41a' }}>({percentage.toFixed(2)}%)</span>
                                </span>,
                                '漏洞数量'
                              ];
                            }}
                            contentStyle={{ 
                              borderRadius: '8px', 
                              boxShadow: '0 4px 12px rgba(0,0,0,0.15)',
                              border: 'none'
                            }}
                          />
                          <Legend 
                            layout="vertical"
                            verticalAlign="middle"
                            align="right"
                            iconType="circle"
                            iconSize={12}
                            formatter={(value) => <span style={{ color: '#595959', fontSize: '12px' }}>{value}</span>}
                          />
                        </PieChart>
                      </ResponsiveContainer>
                    </Col>
                    <Col xs={24} md={8}>
                      <div style={{ 
                        background: '#fafafa', 
                        borderRadius: '12px', 
                        padding: '20px',
                        height: '100%',
                        display: 'flex',
                        flexDirection: 'column',
                        justifyContent: 'center'
                      }}>
                        <Typography.Title level={5} style={{ marginBottom: '16px', color: '#262626' }}>
                          统计摘要
                        </Typography.Title>
                        <div style={{ marginBottom: '12px' }}>
                          <Typography.Text type="secondary">系统总数</Typography.Text>
                          <Typography.Title level={4} style={{ margin: '4px 0 0 0', color: '#1890ff' }}>
                            {systemVulnerabilityDistribution.length}
                          </Typography.Title>
                        </div>
                        <div style={{ marginBottom: '12px' }}>
                          <Typography.Text type="secondary">漏洞总数</Typography.Text>
                          <Typography.Title level={4} style={{ margin: '4px 0 0 0', color: '#52c41a' }}>
                            {systemVulnerabilityDistribution.reduce((sum, item) => sum + item.count, 0)}
                          </Typography.Title>
                        </div>
                        <div>
                          <Typography.Text type="secondary">平均占比</Typography.Text>
                          <Typography.Title level={4} style={{ margin: '4px 0 0 0', color: '#722ed1' }}>
                            {(systemVulnerabilityDistribution.reduce((sum, item) => sum + item.percentage, 0) / systemVulnerabilityDistribution.length).toFixed(1)}%
                          </Typography.Title>
                        </div>
                      </div>
                    </Col>
                  </Row>
                </Spin>
              </Card>
            </Col>
          </Row>



          {/* 上周安全态势卡片 */}
          <Row gutter={[16, 16]} style={{ marginBottom: '24px' }}>
            <Col xs={24}>
              <Card 
                style={{ 
                  padding: '20px', 
                  borderRadius: '12px',
                  boxShadow: '0 4px 16px rgba(0,0,0,0.08)'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '24px', flexWrap: 'wrap', gap: '16px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: '16px' }}>
                    <div style={{ display: 'flex', alignItems: 'center' }}>
                      <PieChartOutlined style={{ fontSize: '20px', marginRight: '8px', color: '#fa541c' }} />
                      <Typography.Title level={4} style={{ margin: 0, color: '#262626' }}>
                        安全态势
                      </Typography.Title>
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                      <RangePicker
                        value={[
                          dayjs(lastWeekDateRange.start, 'YYYY-MM-DD'),
                          dayjs(lastWeekDateRange.end, 'YYYY-MM-DD')
                        ]}
                        onChange={(dates, dateStrings) => {
                          if (dates && dates.length === 2) {
                            const newDateRange = {
                              start: dateStrings[0],
                              end: dateStrings[1]
                            };
                            setLastWeekDateRange(newDateRange);
                            fetchWeeklySecuritySituation(newDateRange, selectedAuditType);
                          }
                        }}
                        format="YYYY-MM-DD"
                        style={{ width: '260px' }}
                      />
                      <Select
                        value={selectedAuditType}
                        onChange={(value) => {
                          setSelectedAuditType(value);
                          fetchWeeklySecuritySituation(lastWeekDateRange, value);
                        }}
                        style={{ width: '180px' }}
                        placeholder="选择审计类型"
                      >
                        <Option value="渗透测试">渗透测试</Option>
                        <Option value="代码审计">代码审计</Option>
                      </Select>
                    </div>
                  </div>
                </div>
                
                <Spin spinning={securitySituationLoading} tip="加载中...">
                  {weeklySecuritySituation && (
                    <div>
                      {/* 统计信息 */}
                      <div style={{ display: 'flex', gap: '20px', marginBottom: '24px', flexWrap: 'wrap' }}>
                        <div style={{ background: '#fafafa', borderRadius: '8px', padding: '16px', flex: 1, minWidth: '150px' }}>
                          <Typography.Text type="secondary">总漏洞数</Typography.Text>
                          <Typography.Title level={4} style={{ margin: '4px 0 0 0', color: '#fa541c' }}>
                            {weeklySecuritySituation.totalVulnerabilities}
                          </Typography.Title>
                        </div>
                        <div style={{ background: '#fafafa', borderRadius: '8px', padding: '16px', flex: 1, minWidth: '150px' }}>
                          <Typography.Text type="secondary">受影响系统数</Typography.Text>
                          <Typography.Title level={4} style={{ margin: '4px 0 0 0', color: '#1890ff' }}>
                            {weeklySecuritySituation.affectedSystems}
                          </Typography.Title>
                        </div>
                        <div style={{ background: '#fafafa', borderRadius: '8px', padding: '16px', flex: 1, minWidth: '150px' }}>
                          <Typography.Text type="secondary">无漏洞系统数</Typography.Text>
                          <Typography.Title level={4} style={{ margin: '4px 0 0 0', color: '#52c41a' }}>
                            {weeklySecuritySituation.systemsWithNoVulnerabilities.length}
                          </Typography.Title>
                        </div>
                      </div>
                      
                      {/* 发现的漏洞列表 */}
                      <Typography.Title level={5} style={{ marginBottom: '16px', color: '#262626' }}>
                        发现的漏洞
                      </Typography.Title>
                      <div style={{ background: '#fff', borderRadius: '8px', padding: '16px', marginBottom: '24px', overflowX: 'auto' }}>
                        <table style={{ width: '100%', borderCollapse: 'collapse' }}>
                          <thead>
                            <tr style={{ borderBottom: '2px solid #f0f0f0' }}>
                              <th style={{ padding: '12px', textAlign: 'left', fontSize: '14px', fontWeight: '600', color: '#595959' }}>系统</th>
                              <th style={{ padding: '12px', textAlign: 'left', fontSize: '14px', fontWeight: '600', color: '#595959' }}>漏洞名称</th>
                              <th style={{ padding: '12px', textAlign: 'left', fontSize: '14px', fontWeight: '600', color: '#595959' }}>危害等级</th>
                              <th style={{ padding: '12px', textAlign: 'left', fontSize: '14px', fontWeight: '600', color: '#595959' }}>类型</th>
                              <th style={{ padding: '12px', textAlign: 'left', fontSize: '14px', fontWeight: '600', color: '#595959' }}>发现时间</th>
                              <th style={{ padding: '12px', textAlign: 'left', fontSize: '14px', fontWeight: '600', color: '#595959' }}>系统负责人</th>
                            </tr>
                          </thead>
                          <tbody>
                            {weeklySecuritySituation.vulnerabilities.map((vuln) => (
                              <tr key={vuln.id} style={{ borderBottom: '1px solid #f0f0f0' }}>
                                <td style={{ padding: '12px', fontSize: '14px', color: '#262626' }}>{vuln.system}</td>
                                <td style={{ padding: '12px', fontSize: '14px', color: '#262626' }}>{vuln.name}</td>
                                <td style={{ padding: '12px', fontSize: '14px' }}>
                                  <Tag 
                                    color={
                                      vuln.severity === '严重' || vuln.severity === '高' || vuln.severity === '高危' ? 'red' :
                                      vuln.severity === '中' || vuln.severity === '中危' ? 'gold' : 'green'
                                    }
                                  >
                                    {vuln.severity}
                                  </Tag>
                                </td>
                                <td style={{ padding: '12px', fontSize: '14px', color: '#262626' }}>{vuln.type}</td>
                                <td style={{ padding: '12px', fontSize: '14px', color: '#8c8c8c' }}>{vuln.discoveredAt}</td>
                                <td style={{ padding: '12px', fontSize: '14px', color: '#262626' }}>{vuln.systemOwner || '-'}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                        {weeklySecuritySituation.vulnerabilities.length === 0 && (
                          <div style={{ textAlign: 'center', padding: '24px', color: '#8c8c8c' }}>
                            未发现漏洞
                          </div>
                        )}
                      </div>
                      
                      {/* 未发现漏洞的系统列表 */}
                      <Typography.Title level={5} style={{ marginBottom: '16px', color: '#262626' }}>
                        未发现漏洞的系统
                      </Typography.Title>
                      <div style={{ background: '#fff', borderRadius: '8px', padding: '16px', marginBottom: '24px', overflowX: 'auto' }}>
                        <table style={{ width: '100%', borderCollapse: 'collapse' }}>
                          <thead>
                            <tr style={{ borderBottom: '2px solid #f0f0f0' }}>
                              <th style={{ padding: '12px', textAlign: 'left', fontSize: '14px', fontWeight: '600', color: '#595959' }}>系统名称</th>
                              <th style={{ padding: '12px', textAlign: 'left', fontSize: '14px', fontWeight: '600', color: '#595959' }}>系统版本</th>
                              <th style={{ padding: '12px', textAlign: 'left', fontSize: '14px', fontWeight: '600', color: '#595959' }}>时间</th>
                            </tr>
                          </thead>
                          <tbody>
                            {weeklySecuritySituation.systemsWithNoVulnerabilities.map((system, index) => (
                              <tr key={index} style={{ borderBottom: '1px solid #f0f0f0' }}>
                                <td style={{ padding: '12px', fontSize: '14px', color: '#262626' }}>{system.systemName}</td>
                                <td style={{ padding: '12px', fontSize: '14px', color: '#262626' }}>{system.systemVersion}</td>
                                <td style={{ padding: '12px', fontSize: '14px', color: '#8c8c8c' }}>{system.date}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                        {weeklySecuritySituation.systemsWithNoVulnerabilities.length === 0 && (
                          <div style={{ textAlign: 'center', padding: '24px', color: '#8c8c8c' }}>
                            所有系统均发现漏洞
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </Spin>
              </Card>
            </Col>
          </Row>
        </>
      )}
    </div>
  );
};

export default Dashboard;
