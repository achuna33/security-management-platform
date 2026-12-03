/** 浏览器本地时间 HH:mm:ss（不带日期，面板上只用于标注「刚更新」）。 */
export const localClockTime = (): string => {
  const now = new Date();
  const pad = (value: number) => String(value).padStart(2, '0');
  return `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
};
