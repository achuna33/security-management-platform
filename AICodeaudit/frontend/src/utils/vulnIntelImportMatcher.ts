import { VULN_INTEL_ECOSYSTEMS } from '../constants/vulnIntelEcosystems';

export interface DetectedImportPackage {
  ecosystem: string;
  label: string;
  file: File;
  relativePath: string;
  size: number;
  matchReason: string;
}

export interface FolderScanResult {
  matched: DetectedImportPackage[];
  unmatched: { relativePath: string; file: File; size: number }[];
}

const KNOWN_ECOSYSTEMS = new Set(VULN_INTEL_ECOSYSTEMS.map((e) => e.key));

const ECOSYSTEM_ALIASES: Record<string, string> = {
  maven: 'Maven',
  java: 'Maven',
  npm: 'npm',
  node: 'npm',
  javascript: 'npm',
  pypi: 'PyPI',
  python: 'PyPI',
  pip: 'PyPI',
  packagist: 'Packagist',
  php: 'Packagist',
  composer: 'Packagist',
  go: 'Go',
  golang: 'Go',
  gomod: 'Go',
  rust: 'crates.io',
  cargo: 'crates.io',
  'crates.io': 'crates.io',
  ruby: 'RubyGems',
  rubygems: 'RubyGems',
  gem: 'RubyGems',
  nuget: 'NuGet',
  dotnet: 'NuGet',
  '.net': 'NuGet',
  pub: 'Pub',
  dart: 'Pub',
  flutter: 'Pub',
  cocoapods: 'CocoaPods',
  ios: 'CocoaPods',
  pod: 'CocoaPods',
};

interface MatchCandidate {
  ecosystem: string;
  file: File;
  relativePath: string;
  size: number;
  matchReason: string;
  priority: number;
}

function labelFor(ecosystem: string): string {
  return VULN_INTEL_ECOSYSTEMS.find((e) => e.key === ecosystem)?.label ?? ecosystem;
}

function normalizeSegment(segment: string): string | null {
  const trimmed = segment.trim();
  if (!trimmed) return null;
  if (KNOWN_ECOSYSTEMS.has(trimmed)) return trimmed;
  const alias = ECOSYSTEM_ALIASES[trimmed.toLowerCase()];
  return alias ?? null;
}

function getRelativePath(file: File): string {
  const withPath = file as File & { webkitRelativePath?: string };
  return (withPath.webkitRelativePath || file.name).replace(/\\/g, '/');
}

function detectFromPath(relativePath: string, file: File): MatchCandidate | null {
  const parts = relativePath.replace(/\\/g, '/').split('/').filter(Boolean);
  if (!relativePath.toLowerCase().endsWith('.zip')) return null;

  const fileName = parts[parts.length - 1] ?? file.name;
  const lowerName = fileName.toLowerCase();

  // 优先：{生态}/all.zip（与 OSV 桶目录结构一致）
  if (parts.length >= 2 && lowerName === 'all.zip') {
    const parentEco = normalizeSegment(parts[parts.length - 2]);
    if (parentEco) {
      return {
        ecosystem: parentEco,
        file,
        relativePath,
        size: file.size,
        matchReason: `目录 ${parts[parts.length - 2]}/all.zip`,
        priority: 100,
      };
    }
  }

  // {生态}.zip
  const baseName = fileName.replace(/\.zip$/i, '');
  const nameEco = normalizeSegment(baseName);
  if (nameEco) {
    return {
      ecosystem: nameEco,
      file,
      relativePath,
      size: file.size,
      matchReason: `文件名 ${fileName}`,
      priority: 80,
    };
  }

  // 路径中含生态目录且文件为 all.zip：如 osv-data/Maven/all.zip
  if (lowerName === 'all.zip') {
    for (let i = parts.length - 2; i >= 0; i -= 1) {
      const pathEco = normalizeSegment(parts[i]);
      if (pathEco) {
        return {
          ecosystem: pathEco,
          file,
          relativePath,
          size: file.size,
          matchReason: `路径 ${parts.slice(0, i + 2).join('/')}`,
          priority: 60 + i,
        };
      }
    }
  }

  return null;
}

/** 扫描文件夹内 zip，按生态去重（优先 all.zip 标准目录结构） */
export function scanOsvImportFolder(files: File[]): FolderScanResult {
  const candidates: MatchCandidate[] = [];
  const unmatched: FolderScanResult['unmatched'] = [];

  for (const file of files) {
    const relativePath = getRelativePath(file);
    const match = detectFromPath(relativePath, file);
    if (match) {
      candidates.push(match);
    } else if (relativePath.toLowerCase().endsWith('.zip')) {
      unmatched.push({ relativePath, file, size: file.size });
    }
  }

  const bestByEco = new Map<string, MatchCandidate>();
  for (const candidate of candidates) {
    const existing = bestByEco.get(candidate.ecosystem);
    if (!existing || candidate.priority > existing.priority
        || (candidate.priority === existing.priority && candidate.size > existing.size)) {
      bestByEco.set(candidate.ecosystem, candidate);
    }
  }

  const matched = Array.from(bestByEco.values())
    .sort((a, b) => a.ecosystem.localeCompare(b.ecosystem))
    .map((c) => ({
      ecosystem: c.ecosystem,
      label: labelFor(c.ecosystem),
      file: c.file,
      relativePath: c.relativePath,
      size: c.size,
      matchReason: c.matchReason,
    }));

  return { matched, unmatched };
}

export function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}
