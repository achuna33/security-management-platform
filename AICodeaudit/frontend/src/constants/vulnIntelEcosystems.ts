/** OSV 生态 key 与组件风险页展示标签（与后端 vuln.intel.sync.ecosystems 一致） */
export const VULN_INTEL_ECOSYSTEMS: { key: string; label: string }[] = [
  { key: 'Maven', label: 'Maven' },
  { key: 'npm', label: 'npm' },
  { key: 'PyPI', label: 'PyPI' },
  { key: 'Packagist', label: 'Packagist' },
  { key: 'Go', label: 'Go' },
  { key: 'crates.io', label: 'Rust' },
  { key: 'RubyGems', label: 'RubyGems' },
  { key: 'NuGet', label: 'NuGet' },
  { key: 'Pub', label: 'Pub' },
  { key: 'CocoaPods', label: 'CocoaPods' },
];

export function sumEcosystemEntries(entriesByEcosystem?: Record<string, number>): number {
  if (!entriesByEcosystem) return 0;
  return VULN_INTEL_ECOSYSTEMS.reduce((sum, eco) => sum + (entriesByEcosystem[eco.key] ?? 0), 0);
}
