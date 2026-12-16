import { useCallback } from 'react';
import type { Dispatch, SetStateAction } from 'react';
import { message } from 'antd';
import {
  acceptAiSuggestion,
  assignFinding,
  dissentAi,
  requestRetest,
  updateFindingStatus,
} from '../../../api/findings';
import type { FindingStatus, ProjectFindingRow } from '../../../types/finding';
import type { DefectAuditRecord } from '../../../types/defectAudit';
import { put } from '../../../utils/api';
import { vulnerabilityStatusLabel } from '../../../utils/vulnerabilityStatus';
import {
  hasLinkedFinding,
  normalizeStatus,
  statusOrDefault,
  type DispositionKind,
} from './dispositionModel';
import { describeSubmitError } from './submitError';

/**
 * 处置提交（全部走台账接口 /api/projects/{id}/findings/{findingId}/…；未关联台账的快照行
 * 退回快照接口 PUT /api/vulnerabilities/{id}/status）。
 *
 * 成功后同步本地状态：setDefects 里所有 findingId 相同的行、以及当前选中行，都更新
 * status / resolutionType / aiSuggestedStatus——以接口返回行为准，返回里没有的才用发送值；
 * 然后调用 onDispositionChanged(findingId) 让父组件刷新其它页签。
 */

export type DispositionFormValues = {
  /** 备注 / 理由（≤500 字） */
  remark?: string;
  assigneeUserId?: number;
  /** YYYY-MM-DD */
  dueDate?: string;
  /** YYYY-MM-DD；只对风险接受 / 已忽略有意义 */
  statusExpiresAt?: string;
};

export type DispositionRequest = {
  kind: DispositionKind;
  record: DefectAuditRecord;
  /** 同一动作连续触发时递增，弹窗据此重新打开 */
  nonce: number;
  /** 快照行（未关联台账）路径下要写入的状态与修复方式 */
  snapshot?: { status: FindingStatus; resolutionType?: string };
};

/** 撤销：改回上一状态并写备注「撤销」。 */
export type UndoRequest = { record: DefectAuditRecord; previousStatus: FindingStatus };

export const UNDO_REMARK = '撤销';

export const DISPOSITION_SUCCESS_TEXT: Record<DispositionKind, string> = {
  confirm_assign: '已确认',
  false_positive: '已标记为误报',
  ignored: '已忽略',
  risk_accept: '已标记为风险接受',
  assign: '已指派',
  retest: '已记录复测申请',
  confirm_fixed: '已确认修复',
  still_present: '已标记为仍在，状态回到待处理',
  accept_suggestion: '已采纳 AI 建议',
  ai_dissent: '已记录：不认同 AI',
  manual_close: '已标记为已修复（未经复测）',
  reopen: '已重开',
};

/** DefectAuditRecord 类型上还没有 resolutionType：处置后以运行期附加字段承载，读取方用 recordResolutionType。 */
type RowWithResolution = DefectAuditRecord & { resolutionType?: string | null };

export const recordResolutionType = (record: DefectAuditRecord | null | undefined): string | null =>
  (record as RowWithResolution | null | undefined)?.resolutionType ?? null;

type RowPatch = {
  status?: string;
  resolutionType?: string | null;
  aiSuggestedStatus?: string | null;
};

const sameFinding = (left: DefectAuditRecord, right: DefectAuditRecord): boolean =>
  left.findingId != null && right.findingId != null ? left.findingId === right.findingId : left.id === right.id;

/** 以接口返回行为准；返回里没有的字段才用发送值。 */
const patchFromRow = (row: ProjectFindingRow | null | undefined, fallback: RowPatch): RowPatch => ({
  status: row?.status ?? fallback.status,
  resolutionType: row && row.resolutionType !== undefined ? row.resolutionType ?? null : (fallback.resolutionType ?? null),
  aiSuggestedStatus:
    row && 'aiSuggestedStatus' in row ? (row.aiSuggestedStatus ?? null) : (fallback.aiSuggestedStatus ?? null),
});

/** 只记流水、不改台账行的动作：不触发父组件刷新其它页签。 */
const ACTIVITY_ONLY_KINDS = new Set<DispositionKind>(['retest', 'ai_dissent']);

export const useFindingDisposition = (options: {
  projectId?: string | null;
  setDefects: Dispatch<SetStateAction<DefectAuditRecord[]>>;
  setSelectedVulnerability: Dispatch<SetStateAction<DefectAuditRecord | null>>;
  /** 处置成功（只记流水的动作不调）；kind 是动作类型，调用方据此决定后续（如自动打开下一条） */
  onDispositionChanged?: (findingId: number, kind: DispositionKind) => void;
  onRequestScan?: () => void;
  /** 每次台账写入成功后调用（详情面板据此重取台账与流水）。 */
  onLedgerChanged?: () => void;
}): {
  submit: (request: DispositionRequest, values: DispositionFormValues) => Promise<void>;
  acceptSuggestion: (record: DefectAuditRecord) => Promise<void>;
  undo: (request: UndoRequest) => Promise<void>;
  snapshotDirect: (record: DefectAuditRecord, target: FindingStatus) => Promise<void>;
} => {
  const { projectId, setDefects, setSelectedVulnerability, onDispositionChanged, onRequestScan, onLedgerChanged } = options;

  const applyPatch = useCallback(
    (record: DefectAuditRecord, patch: RowPatch) => {
      // 运行期附加 resolutionType（类型上暂无此字段），读取方用 recordResolutionType
      const next = {
        status: patch.status,
        resolutionType: patch.resolutionType ?? null,
        aiSuggestedStatus: patch.aiSuggestedStatus ?? null,
      };
      setDefects((prev) => prev.map((row) => (sameFinding(row, record) ? ({ ...row, ...next } as RowWithResolution) : row)));
      setSelectedVulnerability((prev) =>
        prev && sameFinding(prev, record) ? ({ ...prev, ...next } as RowWithResolution) : prev
      );
    },
    [setDefects, setSelectedVulnerability]
  );

  const notifyChanged = useCallback(
    (record: DefectAuditRecord, kind: DispositionKind) => {
      onLedgerChanged?.();
      if (ACTIVITY_ONLY_KINDS.has(kind)) return;
      if (hasLinkedFinding(record.findingId)) {
        onDispositionChanged?.(record.findingId as number, kind);
      }
    },
    [onLedgerChanged, onDispositionChanged]
  );

  /** 快照行：只改状态；请求体带上 remark、resolutionType（已修复且未经复测时为 manual_closed）。 */
  const submitSnapshot = useCallback(
    async (request: DispositionRequest, remark: string): Promise<void> => {
      const { record, snapshot } = request;
      if (!snapshot) {
        throw new Error('该行未关联台账，只能通过改状态来处置');
      }
      const updated = await put<{ status?: string }>(`/api/vulnerabilities/${record.id}/status`, {
        status: snapshot.status,
        ...(remark ? { remark } : {}),
        ...(snapshot.resolutionType ? { resolutionType: snapshot.resolutionType } : {}),
      });
      const nextStatus = normalizeStatus(updated?.status) ?? updated?.status ?? snapshot.status;
      applyPatch(record, { status: nextStatus, resolutionType: snapshot.resolutionType ?? null });
      notifyChanged(record, request.kind);
    },
    [applyPatch, notifyChanged]
  );

  const run = useCallback(
    async (request: DispositionRequest, values: DispositionFormValues): Promise<string | undefined> => {
      const { record, kind } = request;
      const remark = (values.remark ?? '').trim();
      const findingId = record.findingId;

      if (!hasLinkedFinding(findingId) || !projectId) {
        await submitSnapshot(request, remark);
        return undefined;
      }
      const pid = projectId;
      const fid = findingId as number;

      let assigneeNote: string | undefined;
      switch (kind) {
        case 'confirm_assign': {
          const row = await updateFindingStatus(pid, fid, {
            status: 'confirmed',
            ...(remark ? { remark } : {}),
          });
          applyPatch(record, patchFromRow(row, { status: 'confirmed' }));
          if (values.assigneeUserId) {
            try {
              const assigned = await assignFinding(pid, fid, {
                assigneeUserId: values.assigneeUserId,
                ...(values.dueDate ? { dueDate: values.dueDate } : {}),
                ...(remark ? { remark } : {}),
              });
              applyPatch(record, patchFromRow(assigned, { status: 'confirmed' }));
              assigneeNote = '，并已指派';
            } catch (error) {
              message.warning(`已确认，但指派失败：${describeSubmitError(error, '指派失败')}`);
            }
          }
          break;
        }
        case 'false_positive':
          applyPatch(
            record,
            patchFromRow(await updateFindingStatus(pid, fid, { status: 'false_positive', remark }), { status: 'false_positive' })
          );
          break;
        case 'ignored':
          applyPatch(
            record,
            patchFromRow(
              await updateFindingStatus(pid, fid, {
                status: 'ignored',
                ...(remark ? { remark } : {}),
                ...(values.statusExpiresAt ? { statusExpiresAt: values.statusExpiresAt } : {}),
              }),
              { status: 'ignored' }
            )
          );
          break;
        case 'risk_accept':
          applyPatch(
            record,
            patchFromRow(
              await updateFindingStatus(pid, fid, {
                status: 'risk_accepted',
                statusExpiresAt: values.statusExpiresAt,
                remark,
              }),
              { status: 'risk_accepted', resolutionType: 'risk_accepted' }
            )
          );
          break;
        case 'assign': {
          if (!values.assigneeUserId) {
            throw new Error('请选择负责人');
          }
          applyPatch(
            record,
            patchFromRow(
              await assignFinding(pid, fid, {
                assigneeUserId: values.assigneeUserId,
                ...(values.dueDate ? { dueDate: values.dueDate } : {}),
                ...(remark ? { remark } : {}),
              }),
              { status: record.status }
            )
          );
          break;
        }
        case 'retest':
          await requestRetest(pid, fid, remark || undefined);
          break;
        case 'confirm_fixed':
          applyPatch(
            record,
            patchFromRow(
              await updateFindingStatus(pid, fid, {
                status: 'fixed',
                resolutionType: 'code_fixed',
                ...(remark ? { remark } : {}),
              }),
              { status: 'fixed', resolutionType: 'code_fixed' }
            )
          );
          break;
        case 'still_present':
          applyPatch(
            record,
            patchFromRow(await updateFindingStatus(pid, fid, { status: 'open', remark }), { status: 'open' })
          );
          break;
        case 'accept_suggestion': {
          const row = await acceptAiSuggestion(pid, fid);
          applyPatch(
            record,
            patchFromRow(row, {
              status: record.aiSuggestedStatus ?? record.status,
              resolutionType: null,
              aiSuggestedStatus: null,
            })
          );
          break;
        }
        case 'ai_dissent':
          await dissentAi(pid, fid, remark);
          break;
        case 'manual_close':
          applyPatch(
            record,
            patchFromRow(
              await updateFindingStatus(pid, fid, {
                status: 'fixed',
                remark,
                resolutionType: 'manual_closed',
              }),
              { status: 'fixed', resolutionType: 'manual_closed' }
            )
          );
          break;
        case 'reopen':
          applyPatch(
            record,
            patchFromRow(await updateFindingStatus(pid, fid, { status: 'open', remark }), { status: 'open' })
          );
          break;
        default:
          break;
      }
      notifyChanged(record, kind);
      return assigneeNote;
    },
    [projectId, applyPatch, notifyChanged, submitSnapshot]
  );

  const submit = useCallback(
    async (request: DispositionRequest, values: DispositionFormValues) => {
      const note = await run(request, values);
      if (request.kind === 'retest') {
        message.success(DISPOSITION_SUCCESS_TEXT.retest);
        onRequestScan?.();
        return;
      }
      message.success(`${DISPOSITION_SUCCESS_TEXT[request.kind]}${note ?? ''}`);
    },
    [run, onRequestScan]
  );

  const acceptSuggestion = useCallback(
    async (record: DefectAuditRecord) => {
      await run({ kind: 'accept_suggestion', record, nonce: 0 }, {});
      message.success(`已采纳 AI 建议，处理状态改为「${vulnerabilityStatusLabel(statusOrDefault(record.aiSuggestedStatus))}」`);
    },
    [run]
  );

  const undo = useCallback(
    async (request: UndoRequest) => {
      const { record, previousStatus } = request;
      if (!hasLinkedFinding(record.findingId) || !projectId) {
        throw new Error('未关联台账的行没有处置流水，无法撤销');
      }
      const row = await updateFindingStatus(projectId, record.findingId as number, {
        status: previousStatus,
        remark: UNDO_REMARK,
      });
      applyPatch(record, patchFromRow(row, { status: previousStatus, resolutionType: null }));
      notifyChanged(record, 'reopen');
      message.success(`已撤销，处理状态回到「${vulnerabilityStatusLabel(previousStatus)}」`);
    },
    [projectId, applyPatch, notifyChanged]
  );

  /** 未关联台账的快照行：矩阵内无需理由的转换直接改状态（不带备注）。 */
  const snapshotDirect = useCallback(
    async (record: DefectAuditRecord, target: FindingStatus) => {
      const request: DispositionRequest = { kind: 'reopen', record, nonce: 0, snapshot: { status: target } };
      await submitSnapshot(request, '');
      message.success(`已标记为「${vulnerabilityStatusLabel(target)}」`);
    },
    [submitSnapshot]
  );

  return { submit, acceptSuggestion, undo, snapshotDirect };
};
