import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import AuditEvidenceSourceButton from './AuditEvidenceSourceButton';
import { get } from '../../utils/api';

vi.mock('../../utils/api', () => ({ get: vi.fn() }));

describe('snapshot receipt source', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    const computedStyle = window.getComputedStyle.bind(window);
    vi.spyOn(window, 'getComputedStyle').mockImplementation((element) => computedStyle(element));
  });
  afterEach(() => { cleanup(); vi.restoreAllMocks(); });
  const props = { planId: 17, assessmentId: 21, receiptId: 'receipt-one', file: 'Orders.java', snapshotId: 3 };

  it('loads on demand from the assessment receipt and renders source as text', async () => {
    vi.mocked(get).mockResolvedValue({ sourceVerified: true, displayOnly: true, content: '<script>sourceText</script>' });
    render(<AuditEvidenceSourceButton {...props} />);
    expect(get).not.toHaveBeenCalled();
    fireEvent.click(screen.getByText('查看快照原始送达片段'));
    await waitFor(() => expect(screen.getByText('<script>sourceText</script>')).toBeInTheDocument());
    expect(get).toHaveBeenCalledWith('/api/ai-audit/plans/17/assessments/21/evidence/receipt-one/source');
    expect(document.querySelectorAll('script')).toHaveLength(0);
    expect(screen.getByText('快照 3 · Orders.java · 原始送达片段')).toBeInTheDocument();
  });

  it('does not fall back to mutable project source on read failure', async () => {
    vi.mocked(get).mockRejectedValue(new Error('409'));
    render(<AuditEvidenceSourceButton {...props} />);
    fireEvent.click(screen.getByText('查看快照原始送达片段'));
    await waitFor(() => expect(screen.getByText('源码读取失败或回执不匹配，未替换为当前项目源码')).toBeInTheDocument());
    expect(get).toHaveBeenCalledTimes(1);
  });

  it('rejects unverified payload and discards an obsolete in-flight response', async () => {
    let resolveOld: ((value: unknown) => void) | undefined;
    vi.mocked(get).mockImplementationOnce(() => new Promise(resolve => { resolveOld = resolve; }))
      .mockResolvedValueOnce({ content: 'unverified', sourceVerified: false, displayOnly: true });
    const { rerender } = render(<AuditEvidenceSourceButton {...props} />);
    fireEvent.click(screen.getByText('查看快照原始送达片段'));
    rerender(<AuditEvidenceSourceButton {...props} receiptId="receipt-two" assessmentId={22} />);
    await waitFor(() => expect(screen.getByText('源码读取失败或回执不匹配，未替换为当前项目源码')).toBeInTheDocument());
    resolveOld?.({ sourceVerified: true, displayOnly: true, content: 'obsolete response' });
    await waitFor(() => expect(get).toHaveBeenCalledTimes(2));
    expect(screen.queryByText('obsolete response')).not.toBeInTheDocument();
    expect(screen.queryByText('unverified')).not.toBeInTheDocument();
  });
});
