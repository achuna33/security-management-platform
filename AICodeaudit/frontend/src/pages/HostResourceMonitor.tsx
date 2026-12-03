import React, { useEffect, useState } from 'react';
import { Progress, Spin, Typography } from 'antd';
import OpsRefreshStamp from '../components/OpsRefreshStamp';
import { localClockTime } from '../utils/localClock';
import { get } from '../utils/api';
import { useThemeTokens } from '../hooks/useThemeTokens';
import HoverExpandAlert from '../components/HoverExpandAlert';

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
  if (!bytes) return 0;
  return Number((bytes / 1024 / 1024 / 1024).toFixed(2));
};

const pct = (used?: number, total?: number) => {
  if (!total) return 0;
  return Math.min(100, Number((((used || 0) * 100) / total).toFixed(1)));
};

type Props = { embedded?: boolean };

const HostResourceMonitor: React.FC<Props> = ({ embedded = false }) => {
  const tokens = useThemeTokens();
  const [data, setData] = useState<HostResourceData | null>(null);
  const [updatedAt, setUpdatedAt] = useState('');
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
          setUpdatedAt(localClockTime());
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

  const memPct = pct(data?.usedPhysicalMemory, data?.totalPhysicalMemory);
  const heapPct = pct(data?.heapUsed, data?.heapMax);
  const sysCpu = data?.systemCpuLoad ?? 0;
  const procCpu = data?.processCpuLoad ?? 0;

  const gaugeTone = (value: number) => {
    if (value >= 85) return tokens.color.status.error;
    if (value >= 70) return tokens.color.status.warning;
    return tokens.color.primary;
  };

  return (
    <div>
      <div style={{ textAlign: 'right', marginBottom: 4 }}>
        <OpsRefreshStamp at={updatedAt} intervalMs={5000} note="数值为容器内当前采样，Docker Desktop 环境下 CPU 与负载口径可能不一致" />
      </div>
      {!embedded && <Title level={3}>主机资源</Title>}

      {errorText && (
        <HoverExpandAlert
          type="warning"
          style={{ marginBottom: 14 }}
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
          <div className="ops-gauge-grid">
            <div className="ops-gauge">
              <div className="ops-gauge__head">
                <span className="ops-gauge__label">系统 CPU</span>
                <span className="ops-gauge__value data-mono" style={{ color: gaugeTone(sysCpu) }}>
                  {sysCpu.toFixed(1)}%
                </span>
              </div>
              <Progress
                percent={Math.min(100, sysCpu)}
                showInfo={false}
                strokeColor={gaugeTone(sysCpu)}
                trailColor={tokens.color.border.subtle}
              />
              <div className="ops-gauge__meta data-mono">
                {data?.cpuCores ?? 0} 核 · 负载 {Number(data?.systemLoadAverage ?? 0).toFixed(2)}
              </div>
            </div>

            <div className="ops-gauge">
              <div className="ops-gauge__head">
                <span className="ops-gauge__label">进程 CPU</span>
                <span className="ops-gauge__value data-mono" style={{ color: gaugeTone(procCpu) }}>
                  {procCpu.toFixed(1)}%
                </span>
              </div>
              <Progress
                percent={Math.min(100, procCpu)}
                showInfo={false}
                strokeColor={gaugeTone(procCpu)}
                trailColor={tokens.color.border.subtle}
              />
              <div className="ops-gauge__meta data-mono">
                线程 {data?.threadCount ?? 0} · 守护 {data?.daemonThreadCount ?? 0}
              </div>
            </div>

            <div className="ops-gauge">
              <div className="ops-gauge__head">
                <span className="ops-gauge__label">物理内存</span>
                <span className="ops-gauge__value data-mono" style={{ color: gaugeTone(memPct) }}>
                  {memPct}%
                </span>
              </div>
              <Progress
                percent={memPct}
                showInfo={false}
                strokeColor={gaugeTone(memPct)}
                trailColor={tokens.color.border.subtle}
              />
              <div className="ops-gauge__meta data-mono">
                {bytesToGB(data?.usedPhysicalMemory)} / {bytesToGB(data?.totalPhysicalMemory)} GB
              </div>
            </div>

            <div className="ops-gauge">
              <div className="ops-gauge__head">
                <span className="ops-gauge__label">JVM Heap</span>
                <span className="ops-gauge__value data-mono" style={{ color: gaugeTone(heapPct) }}>
                  {heapPct}%
                </span>
              </div>
              <Progress
                percent={heapPct}
                showInfo={false}
                strokeColor={gaugeTone(heapPct)}
                trailColor={tokens.color.border.subtle}
              />
              <div className="ops-gauge__meta data-mono">
                {bytesToGB(data?.heapUsed)} / {bytesToGB(data?.heapMax)} GB
                {data?.nonHeapUsed ? ` · NonHeap ${bytesToGB(data.nonHeapUsed)} GB` : ''}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
};

export default HostResourceMonitor;
