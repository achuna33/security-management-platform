import React, { useEffect, useState } from 'react';
import { Alert, Card, Col, Progress, Row, Spin, Statistic, Typography } from 'antd';
import { get } from '../utils/api';

interface HostResourceData {
  systemCpuLoad?: number;
  processCpuLoad?: number;
  cpuCores?: number;
  systemLoadAverage?: number;
  totalPhysicalMemory?: number;
  usedPhysicalMemory?: number;
  freePhysicalMemory?: number;
  heapUsed?: number;
  heapCommitted?: number;
  heapMax?: number;
  nonHeapUsed?: number;
  nonHeapCommitted?: number;
  threadCount?: number;
  daemonThreadCount?: number;
}

const bytesToGB = (bytes?: number) => {
  if (!bytes) return '0.00';
  return (bytes / 1024 / 1024 / 1024).toFixed(2);
};

const HostResourceMonitor: React.FC = () => {
  const [data, setData] = useState<HostResourceData | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorText, setErrorText] = useState('');

  useEffect(() => {
    let mounted = true;

    const fetchData = async () => {
      try {
        const response = await get<HostResourceData>('/api/system-monitor/host-resources');
        if (mounted) {
          setData(response);
          setErrorText('');
        }
      } catch (error) {
        if (mounted) {
          setErrorText(error instanceof Error ? error.message : '加载主机资源数据失败');
        }
      } finally {
        if (mounted) {
          setLoading(false);
        }
      }
    };

    fetchData();
    const timer = window.setInterval(fetchData, 5000);
    return () => {
      mounted = false;
      window.clearInterval(timer);
    };
  }, []);

  const { Title } = Typography;

  return (
    <div style={{ padding: 20 }}>
      <Title level={3}>主机资源监控</Title>

      {errorText && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 16 }}
          message="主机资源数据获取异常"
          description={errorText}
        />
      )}

      {loading ? (
        <div style={{ minHeight: 180, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
          <Spin size="large" />
        </div>
      ) : (
        <>
          <Row gutter={16} style={{ marginBottom: 16 }}>
            <Col span={6}><Card><Statistic title="系统 CPU 使用率" value={data?.systemCpuLoad ?? 0} suffix="%" precision={2} /></Card></Col>
            <Col span={6}><Card><Statistic title="进程 CPU 使用率" value={data?.processCpuLoad ?? 0} suffix="%" precision={2} /></Card></Col>
            <Col span={6}><Card><Statistic title="CPU 核数" value={data?.cpuCores ?? 0} /></Card></Col>
            <Col span={6}><Card><Statistic title="系统负载均值" value={data?.systemLoadAverage ?? 0} precision={2} /></Card></Col>
          </Row>

          <Row gutter={16} style={{ marginBottom: 16 }}>
            <Col span={12}>
              <Card title="物理内存">
                <Statistic title="总内存 (GB)" value={Number(bytesToGB(data?.totalPhysicalMemory))} precision={2} />
                <Statistic title="已用内存 (GB)" value={Number(bytesToGB(data?.usedPhysicalMemory))} precision={2} />
                <Statistic title="空闲内存 (GB)" value={Number(bytesToGB(data?.freePhysicalMemory))} precision={2} />
                <Progress
                  percent={data?.totalPhysicalMemory ? Math.min(100, Number((((data.usedPhysicalMemory || 0) * 100) / data.totalPhysicalMemory).toFixed(2))) : 0}
                  status="active"
                />
              </Card>
            </Col>
            <Col span={12}>
              <Card title="JVM 内存">
                <Statistic title="Heap 已用 (GB)" value={Number(bytesToGB(data?.heapUsed))} precision={2} />
                <Statistic title="Heap 提交 (GB)" value={Number(bytesToGB(data?.heapCommitted))} precision={2} />
                <Statistic title="Heap 最大 (GB)" value={Number(bytesToGB(data?.heapMax))} precision={2} />
                <Statistic title="Non-Heap 已用 (GB)" value={Number(bytesToGB(data?.nonHeapUsed))} precision={2} />
              </Card>
            </Col>
          </Row>

          <Row gutter={16}>
            <Col span={12}><Card><Statistic title="线程总数" value={data?.threadCount ?? 0} /></Card></Col>
            <Col span={12}><Card><Statistic title="守护线程数" value={data?.daemonThreadCount ?? 0} /></Card></Col>
          </Row>
        </>
      )}
    </div>
  );
};

export default HostResourceMonitor;
