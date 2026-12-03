import type { Dayjs } from 'dayjs';

/**
 * AI 日志的时间范围参数：本地日期 [零点, 当天最后一毫秒]，以不带时区的 ISO 本地时间表示。
 * TODO-241（运维验收 OPS-08）：后端按 LocalDateTime 解释该参数、日志时间也按服务器本地时间保存；
 * 不能用 toISOString()——它会把本地零点换成 UTC（减 8 小时），晚间调用的记录被算到前一天。
 */
export const aiLogRangeParams = (range?: [Dayjs | null, Dayjs | null] | null) => ({
  startTime: range?.[0] ? range[0].startOf('day').format('YYYY-MM-DDTHH:mm:ss') : '',
  endTime: range?.[1] ? range[1].endOf('day').format('YYYY-MM-DDTHH:mm:ss.SSS') : '',
});

