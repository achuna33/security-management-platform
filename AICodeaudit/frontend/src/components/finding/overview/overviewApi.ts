import { get } from '../../../utils/api';
import { getPatrolJobs } from '../../entryPatrol/api';
import type { PatrolJobBrief } from '../../entryPatrol/types';
import type { ScanTaskRecord } from './overviewModel';

/**
 * 扫描概览专用的取数封装（既有接口路径，不改后端）。
 * 台账、指标、差异、待复核的客户端直接复用 `src/api/findings.ts`。
 */

export const getScanTask = async (taskId: number): Promise<ScanTaskRecord> =>
  get<ScanTaskRecord>(`/api/audit-tasks/${taskId}`);

export const listProjectScanTasks = async (projectId: number): Promise<ScanTaskRecord[]> =>
  get<ScanTaskRecord[]>(`/api/audit-tasks?projectId=${projectId}`);

/** 项目最近几批入口巡检（与漏洞审计工作台的摘要带同一接口）。 */
export const listRecentPatrolJobs = async (projectId: number): Promise<PatrolJobBrief[]> =>
  getPatrolJobs(projectId, 3);
