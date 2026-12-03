import { describe, expect, it } from 'vitest';
import dayjs from 'dayjs';
import { aiLogRangeParams } from '../../utils/aiLogRange';

describe('AI 日志日期范围参数（TODO-241 / OPS-08）', () => {
  it('按本地日期传参，不做时区换算', () => {
    const params = aiLogRangeParams([dayjs('2026-12-02'), dayjs('2026-12-03')]);

    expect(params.startTime).toBe('2026-12-02T00:00:00');
    expect(params.endTime).toBe('2026-12-03T23:59:59.999');
  });

  it('与 toISOString 的换算结果不同（UTC+8 下曾整体前移 8 小时）', () => {
    const day = dayjs('2026-12-02');
    expect(aiLogRangeParams([day, day]).startTime).not.toBe(day.startOf('day').toISOString());
  });

  it('未选范围时不带参数', () => {
    expect(aiLogRangeParams(null)).toEqual({ startTime: '', endTime: '' });
    expect(aiLogRangeParams([null, null])).toEqual({ startTime: '', endTime: '' });
  });
});
