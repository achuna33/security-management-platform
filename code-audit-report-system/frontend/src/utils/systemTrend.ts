export interface SystemTrendItem {
  month: string;
  systemCounts?: Record<string, number>;
  [key: string]: string | number | Record<string, number> | undefined;
}

export function getSystemTrendCount(item: SystemTrendItem, systemName: string): number {
  if (item.systemCounts && systemName in item.systemCounts) {
    return Number(item.systemCounts[systemName]) || 0;
  }
  const direct = item[systemName];
  return typeof direct === 'number' ? direct : 0;
}

export function flattenSystemTrendRow(
  item: SystemTrendItem,
  systemNames: string[],
): Record<string, string | number> {
  const row: Record<string, string | number> = { month: item.month };
  systemNames.forEach((name) => {
    row[name] = getSystemTrendCount(item, name);
  });
  return row;
}
