/**
 * 证据面板的连续处置（评审 B2）：翻页、键盘让路、处置后自动跳下一条的规则。
 */
import { describe, expect, it } from 'vitest';
import { AUTO_NEXT_DISPOSITIONS, isTypingTarget, nextNavItem, prevNavItem, type EvidenceNav } from './evidenceNav';

const nav = (index: number, kind: EvidenceNav['kind'] = 'list'): EvidenceNav => ({
  items: [
    { findingId: 1, snapshotId: 11 },
    { findingId: 2, snapshotId: 12 },
    { findingId: 3, snapshotId: null },
  ],
  index,
  kind,
});

describe('证据面板的翻页', () => {
  it('上一条 / 下一条：两端返回 null，其余按队列给出的顺序', () => {
    expect(prevNavItem(nav(0))).toBeNull();
    expect(prevNavItem(nav(1))).toEqual({ findingId: 1, snapshotId: 11 });
    expect(nextNavItem(nav(1))).toEqual({ findingId: 3, snapshotId: null });
    expect(nextNavItem(nav(2))).toBeNull();
  });

  it('只有一条时两头都没有', () => {
    const single: EvidenceNav = { items: [{ findingId: 9, snapshotId: 90 }], index: 0, kind: 'list' };
    expect(prevNavItem(single)).toBeNull();
    expect(nextNavItem(single)).toBeNull();
  });
});

describe('键盘翻页的让路', () => {
  it('焦点在输入框、文本域、下拉、可编辑区域（含其内部）里时不响应；正文里照常响应', () => {
    document.body.innerHTML = `
      <div>
        <input id="i" />
        <textarea id="t"></textarea>
        <select id="s"></select>
        <div id="c" contenteditable="true"><span id="c-in">x</span></div>
        <div id="p">正文</div>
      </div>
    `;
    const el = (id: string) => document.getElementById(id);
    expect(isTypingTarget(el('i'))).toBe(true);
    expect(isTypingTarget(el('t'))).toBe(true);
    expect(isTypingTarget(el('s'))).toBe(true);
    expect(isTypingTarget(el('c'))).toBe(true);
    expect(isTypingTarget(el('c-in'))).toBe(true);
    expect(isTypingTarget(el('p'))).toBe(false);
    expect(isTypingTarget(null)).toBe(false);
  });
});

describe('处置后自动打开下一条', () => {
  it('确认、误报、已忽略、风险接受、采纳建议、标记已修复会跳；指派、复测、重开、不认同 AI 不跳', () => {
    for (const kind of ['confirm_assign', 'false_positive', 'ignored', 'risk_accept', 'accept_suggestion', 'confirm_fixed', 'manual_close']) {
      expect(AUTO_NEXT_DISPOSITIONS.has(kind), kind).toBe(true);
    }
    for (const kind of ['assign', 'retest', 'still_present', 'reopen', 'ai_dissent']) {
      expect(AUTO_NEXT_DISPOSITIONS.has(kind), kind).toBe(false);
    }
  });
});
