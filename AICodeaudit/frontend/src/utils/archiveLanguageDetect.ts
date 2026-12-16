import {
  LANGUAGE_CPP,
  LANGUAGE_CSHARP,
  LANGUAGE_GO,
  LANGUAGE_JAVA_BYTECODE,
  LANGUAGE_JAVA_SOURCE,
  LANGUAGE_JAVASCRIPT,
  LANGUAGE_PHP,
  LANGUAGE_PYTHON,
} from './analysisEngine';

/**
 * 上传后自动识别编程语言。
 *
 * 只读压缩包的「中央目录」（文件名清单），不解压、不读文件内容：
 * zip 与 zip 同构的 jar/war/ear/apk/aar 可读；rar/7z/tar 等读不了目录，
 * 如实返回 inspectable=false，由用户手选，不猜。
 */

export interface DetectedLanguageCandidate {
  language: string;
  label: string;
  /** 源文件数 + 带清单文件时的加成 */
  score: number;
  sourceFiles: number;
  /** 命中的清单文件（go.mod / pom.xml / package.json …） */
  manifests: string[];
}

export interface ArchiveLanguageDetection {
  /** 自动识别出的语言值；没有把握时为 null */
  language: string | null;
  /** 识别到的语言，把握从高到低 */
  candidates: DetectedLanguageCandidate[];
  /** 给用户看的一句话依据 */
  reason: string;
  /** 目录是否可读（false = 无法自动识别，需手选） */
  inspectable: boolean;
  /** 是否为编译后的 Java 制品包（jar/war/ear/apk/aar） */
  artifactPackage: boolean;
  /** 识别出的语言不止一种时为 true：已按代码量取第一种，提示用户可改选 */
  ambiguous: boolean;
}

/** 编译制品包：按字节码口径处理（apk/aar 同属 Java 系制品） */
const ARTIFACT_PACKAGE_EXTENSIONS = new Set(['jar', 'war', 'ear', 'apk', 'aar']);
/** zip 同构格式：目录结构可读。rar/7z/tar 即使后缀写成 zip，也会在读目录时失败并如实返回 */
const ZIP_LIKE_EXTENSIONS = new Set(['zip', 'jar', 'war', 'ear', 'apk', 'aar']);

const LANGUAGE_LABELS: Record<string, string> = {
  [LANGUAGE_JAVA_SOURCE]: 'Java 源码',
  [LANGUAGE_JAVA_BYTECODE]: 'Java 字节码',
  [LANGUAGE_GO]: 'Go',
  [LANGUAGE_PHP]: 'PHP',
  [LANGUAGE_JAVASCRIPT]: 'JavaScript',
  [LANGUAGE_CSHARP]: 'C#',
  [LANGUAGE_PYTHON]: 'Python',
  [LANGUAGE_CPP]: 'C/C++',
};

const SOURCE_EXTENSION_LANGUAGE: Record<string, string> = {
  go: LANGUAGE_GO,
  java: LANGUAGE_JAVA_SOURCE,
  js: LANGUAGE_JAVASCRIPT,
  jsx: LANGUAGE_JAVASCRIPT,
  mjs: LANGUAGE_JAVASCRIPT,
  cjs: LANGUAGE_JAVASCRIPT,
  ts: LANGUAGE_JAVASCRIPT,
  tsx: LANGUAGE_JAVASCRIPT,
  vue: LANGUAGE_JAVASCRIPT,
  svelte: LANGUAGE_JAVASCRIPT,
  php: LANGUAGE_PHP,
  py: LANGUAGE_PYTHON,
  cs: LANGUAGE_CSHARP,
  c: LANGUAGE_CPP,
  cc: LANGUAGE_CPP,
  cpp: LANGUAGE_CPP,
  cxx: LANGUAGE_CPP,
  h: LANGUAGE_CPP,
  hh: LANGUAGE_CPP,
  hpp: LANGUAGE_CPP,
  hxx: LANGUAGE_CPP,
};

/** 按文件名（小写）匹配的清单文件；Makefile 太通用（各种语言的项目都有），不算依据 */
const MANIFEST_FILENAME_LANGUAGE: Record<string, string> = {
  'go.mod': LANGUAGE_GO,
  'pom.xml': LANGUAGE_JAVA_SOURCE,
  'build.gradle': LANGUAGE_JAVA_SOURCE,
  'build.gradle.kts': LANGUAGE_JAVA_SOURCE,
  'settings.gradle': LANGUAGE_JAVA_SOURCE,
  'settings.gradle.kts': LANGUAGE_JAVA_SOURCE,
  'package.json': LANGUAGE_JAVASCRIPT,
  'composer.json': LANGUAGE_PHP,
  'requirements.txt': LANGUAGE_PYTHON,
  'pyproject.toml': LANGUAGE_PYTHON,
  'setup.py': LANGUAGE_PYTHON,
  'pipfile': LANGUAGE_PYTHON,
  'cmakelists.txt': LANGUAGE_CPP,
  'configure.ac': LANGUAGE_CPP,
  'meson.build': LANGUAGE_CPP,
};

/** 按扩展名（小写）匹配的清单文件 */
const MANIFEST_EXTENSION_LANGUAGE: Record<string, string> = {
  csproj: LANGUAGE_CSHARP,
  fsproj: LANGUAGE_CSHARP,
  sln: LANGUAGE_CSHARP,
};

/** 第三方自带目录：里面的代码不代表项目本身的语言（Go 的 vendor、前端的 node_modules 等） */
const VENDOR_PATH_PATTERN = /(^|\/)(node_modules|vendor|third_?party|external|externals|\.git|\.svn|\.hg|__pycache__|site-packages|\.venv|venv|bower_components|webjars|pods|carthage)(\/|$)/i;
/** 构建产物目录：源码包里若带了编译输出，不应据此把源码项目判成字节码 */
const BUILD_OUTPUT_PATH_PATTERN = /(^|\/)(target|build|out|dist|bin)(\/|$)/i;

const MANIFEST_BONUS = 100;
/** 第二名达到第一名的这个比例（或自带工程清单），且双方都有源文件 → 提醒「项目里不止一种语言」 */
const AMBIGUOUS_RATIO = 0.2;

const EOCD_SIGNATURE = 0x06054b50;
const CENTRAL_DIRECTORY_SIGNATURE = 0x02014b50;
const ZIP64_EOCD_LOCATOR_SIGNATURE = 0x07064b50;
const ZIP64_EOCD_SIGNATURE = 0x06064b50;
const EOCD_MIN_LENGTH = 22;
const EOCD_MAX_COMMENT_LENGTH = 0xffff;
const CENTRAL_DIRECTORY_HEADER_LENGTH = 46;
const UTF8_FLAG = 0x0800;
const MAX_ENTRIES = 250000;

const extensionOf = (name: string): string => {
  const basename = name.slice(name.lastIndexOf('/') + 1).toLowerCase();
  const dot = basename.lastIndexOf('.');
  return dot <= 0 ? '' : basename.slice(dot + 1);
};

const basenameOf = (name: string): string => name.slice(name.lastIndexOf('/') + 1).toLowerCase();

const decodeName = (bytes: Uint8Array, utf8Flagged: boolean): string => {
  try {
    // 带 UTF-8 标志、或内容恰好是合法 UTF-8：按 UTF-8 解
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    if (utf8Flagged) return '';
    // 旧工具打包的本地编码文件名：逐字节还原，识别只看 ASCII 扩展名，不依赖中文部分
    return Array.from(bytes, (byte) => String.fromCharCode(byte)).join('');
  }
};

/** 只读取文件的指定区间（目录在文件尾部，不必把整个包读进内存） */
const readSlice = (blob: Blob, start: number, end: number): Promise<DataView> =>
  new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(new DataView(reader.result as ArrayBuffer));
    reader.onerror = () => reject(reader.error ?? new Error('读取压缩包失败'));
    reader.readAsArrayBuffer(blob.slice(start, end));
  });

/**
 * 读取 zip 中央目录里的文件名清单（不含目录项）。
 * 不是 zip、分卷、结构损坏时抛错，调用方按「无法识别」处理。
 */
export const listZipEntryNames = async (blob: Blob): Promise<string[]> => {
  const size = blob.size;
  if (size < EOCD_MIN_LENGTH) {
    throw new Error('文件太小，不是压缩包');
  }
  // 末尾找 EOCD（End of Central Directory）：注释最长 64KB，从尾部向前扫
  const tailStart = Math.max(0, size - EOCD_MAX_COMMENT_LENGTH - EOCD_MIN_LENGTH);
  const tail = await readSlice(blob, tailStart, size);
  let eocdOffset = -1;
  let fallbackOffset = -1;
  for (let offset = tail.byteLength - EOCD_MIN_LENGTH; offset >= 0; offset -= 1) {
    if (tail.getUint32(offset, true) !== EOCD_SIGNATURE) continue;
    const commentLength = tail.getUint16(offset + 20, true);
    if (offset + EOCD_MIN_LENGTH + commentLength === tail.byteLength) {
      eocdOffset = offset;
      break;
    }
    if (fallbackOffset < 0) fallbackOffset = offset;
  }
  if (eocdOffset < 0) eocdOffset = fallbackOffset;
  if (eocdOffset < 0) {
    throw new Error('不是 zip 格式的压缩包');
  }
  if (tail.getUint16(eocdOffset + 4, true) !== 0 || tail.getUint16(eocdOffset + 6, true) !== 0) {
    throw new Error('不支持分卷压缩包');
  }

  let totalEntries = tail.getUint16(eocdOffset + 10, true);
  let directorySize = tail.getUint32(eocdOffset + 12, true);
  let directoryOffset = tail.getUint32(eocdOffset + 16, true);

  const needsZip64 = totalEntries === 0xffff
    || directorySize === 0xffffffff
    || directoryOffset === 0xffffffff;
  if (needsZip64) {
    // zip64：EOCD 紧前面是定位符，指向 64 位的 EOCD；找不到则按普通 zip 的值继续（恰好 65535 项的包）
    const locatorOffset = tailStart + eocdOffset - 20;
    if (locatorOffset >= 0) {
      const locator = await readSlice(blob, locatorOffset, locatorOffset + 20);
      if (locator.getUint32(0, true) === ZIP64_EOCD_LOCATOR_SIGNATURE) {
        const zip64EocdOffset = Number(locator.getBigUint64(8, true));
        const zip64Eocd = await readSlice(blob, zip64EocdOffset, zip64EocdOffset + 56);
        if (zip64Eocd.getUint32(0, true) !== ZIP64_EOCD_SIGNATURE
          || zip64Eocd.getUint32(16, true) !== 0
          || zip64Eocd.getUint32(20, true) !== 0) {
          throw new Error('zip64 结构损坏或为分卷压缩包');
        }
        totalEntries = Number(zip64Eocd.getBigUint64(32, true));
        directorySize = Number(zip64Eocd.getBigUint64(40, true));
        directoryOffset = Number(zip64Eocd.getBigUint64(48, true));
      }
    }
  }
  if (totalEntries === 0 || directoryOffset + directorySize > size) {
    throw new Error('压缩包目录结构异常');
  }

  const directory = await readSlice(blob, directoryOffset, Math.min(size, directoryOffset + directorySize));
  const names: string[] = [];
  const limit = Math.min(totalEntries, MAX_ENTRIES);
  let position = 0;
  while (position + CENTRAL_DIRECTORY_HEADER_LENGTH <= directory.byteLength && names.length < limit) {
    if (directory.getUint32(position, true) !== CENTRAL_DIRECTORY_SIGNATURE) break;
    const flags = directory.getUint16(position + 8, true);
    const nameLength = directory.getUint16(position + 28, true);
    const extraLength = directory.getUint16(position + 30, true);
    const commentLength = directory.getUint16(position + 32, true);
    const nameStart = position + CENTRAL_DIRECTORY_HEADER_LENGTH;
    if (nameStart + nameLength > directory.byteLength) break;
    const nameBytes = new Uint8Array(directory.buffer, directory.byteOffset + nameStart, nameLength);
    const name = decodeName(nameBytes, (flags & UTF8_FLAG) !== 0);
    if (name && !name.endsWith('/')) {
      names.push(name);
    }
    position = nameStart + nameLength + extraLength + commentLength;
  }
  if (names.length === 0) {
    throw new Error('压缩包内没有文件');
  }
  return names;
};

interface LanguageEvidence {
  language: string;
  sourceFiles: number;
  manifests: Set<string>;
}

const collectEvidence = (names: string[]): Map<string, LanguageEvidence> => {
  const evidence = new Map<string, LanguageEvidence>();
  const entry = (language: string): LanguageEvidence => {
    let item = evidence.get(language);
    if (!item) {
      item = { language, sourceFiles: 0, manifests: new Set<string>() };
      evidence.set(language, item);
    }
    return item;
  };
  for (const name of names) {
    if (VENDOR_PATH_PATTERN.test(name) || BUILD_OUTPUT_PATH_PATTERN.test(name)) continue;
    const basename = basenameOf(name);
    const manifestLanguage = MANIFEST_FILENAME_LANGUAGE[basename]
      || MANIFEST_EXTENSION_LANGUAGE[extensionOf(name)];
    if (manifestLanguage) {
      entry(manifestLanguage).manifests.add(basename);
    }
    const sourceLanguage = SOURCE_EXTENSION_LANGUAGE[extensionOf(name)];
    if (sourceLanguage) {
      entry(sourceLanguage).sourceFiles += 1;
    }
  }
  return evidence;
};

const describeCandidates = (candidates: DetectedLanguageCandidate[]): string => candidates
  .map((candidate) => {
    const basis = candidate.manifests.length > 0
      ? candidate.manifests.join('、')
      : `${candidate.sourceFiles} 个源文件`;
    const files = candidate.manifests.length > 0 && candidate.sourceFiles > 0
      ? `和 ${candidate.sourceFiles} 个源文件`
      : '';
    return `${candidate.label}（${basis}${files}）`;
  })
  .join('、');

/** 单个候选语言的依据，只说证据不下结论，如「go.mod 和 62 个源文件」；结论由调用方拼进句子 */
const describeEvidence = (candidate: DetectedLanguageCandidate): string => {
  const parts: string[] = [];
  if (candidate.manifests.length > 0) parts.push(candidate.manifests.join('、'));
  if (candidate.sourceFiles > 0) parts.push(`${candidate.sourceFiles} 个源文件`);
  return parts.join(' 和 ');
};

/** 依据压缩包的文件清单判断语言；zip/jar/war 等可读目录的包才给结论。 */
export const detectLanguageFromEntryNames = (names: string[], fileExtension: string): ArchiveLanguageDetection => {
  const ext = fileExtension.toLowerCase();
  const isArtifactByExtension = ARTIFACT_PACKAGE_EXTENSIONS.has(ext);
  // 第三方自带目录和构建产物目录不参与判断
  const projectNames = names.filter((name) => !VENDOR_PATH_PATTERN.test(name) && !BUILD_OUTPUT_PATH_PATTERN.test(name));
  const countExtension = (list: string[], extension: string): number =>
    list.filter((name) => extensionOf(name) === extension).length;
  const classCount = countExtension(projectNames, 'class');
  const sourceCount = countExtension(projectNames, 'java');
  const hasWebInf = projectNames.some((name) => /(^|\/)WEB-INF\//.test(name));

  const bytecodeResult = (reason: string): ArchiveLanguageDetection => ({
    language: LANGUAGE_JAVA_BYTECODE,
    candidates: [{
      language: LANGUAGE_JAVA_BYTECODE,
      label: LANGUAGE_LABELS[LANGUAGE_JAVA_BYTECODE],
      score: MANIFEST_BONUS + classCount,
      sourceFiles: classCount,
      manifests: [],
    }],
    reason,
    inspectable: true,
    artifactPackage: true,
    ambiguous: false,
  });
  const sourceResult = (reason: string): ArchiveLanguageDetection => ({
    language: LANGUAGE_JAVA_SOURCE,
    candidates: [{
      language: LANGUAGE_JAVA_SOURCE,
      label: LANGUAGE_LABELS[LANGUAGE_JAVA_SOURCE],
      score: MANIFEST_BONUS + sourceCount,
      sourceFiles: sourceCount,
      manifests: [],
    }],
    reason,
    inspectable: true,
    artifactPackage: false,
    ambiguous: false,
  });

  // 编译后的 Java 包：制品扩展名、含 .class、或带 WEB-INF 部署目录
  const compiledSignals = isArtifactByExtension || classCount > 0 || hasWebInf;
  if (compiledSignals) {
    // 源码项目里夹带了构建输出（老式 web 工程的 WEB-INF/classes 等）：源文件够多就按源码
    if (sourceCount > 0 && sourceCount >= classCount / 5) {
      return sourceResult(`包内有 ${sourceCount} 个 .java 源文件`);
    }
    if (isArtifactByExtension) {
      return bytecodeResult(`编译后的 Java 包${classCount > 0 ? `，含 ${classCount} 个 .class 文件` : ''}`);
    }
    return bytecodeResult(classCount > 0
      ? `编译后的 class 文件（${classCount} 个）`
      : '包内是 WEB-INF 部署目录');
  }

  const evidence = collectEvidence(names);
  const candidates: DetectedLanguageCandidate[] = [...evidence.values()]
    .map((item) => ({
      language: item.language,
      label: LANGUAGE_LABELS[item.language] ?? item.language,
      score: item.sourceFiles + (item.manifests.size > 0 ? MANIFEST_BONUS : 0),
      sourceFiles: item.sourceFiles,
      manifests: [...item.manifests],
    }))
    .filter((item) => item.score > 0)
    .sort((left, right) => right.score - left.score || right.sourceFiles - left.sourceFiles);

  if (candidates.length === 0) {
    return {
      language: null,
      candidates: [],
      reason: '包里没有认得出的源文件或工程清单，请手动选择语言',
      inspectable: true,
      artifactPackage: false,
      ambiguous: false,
    };
  }

  const top = candidates[0];
  const runnerUp = candidates[1];
  // 只有清单、没有一行源文件，且还有别的语言在场：不下结论
  const confident = top.sourceFiles > 0 || candidates.length === 1;
  // 项目里还有另一种语言的代码（有自己的工程清单，或体量达到第一名的两成）：提醒用户可改选
  const ambiguous = Boolean(
    confident
    && runnerUp
    && runnerUp.sourceFiles > 0
    && (runnerUp.manifests.length > 0 || runnerUp.score >= top.score * AMBIGUOUS_RATIO),
  );
  const reason = confident
    ? `根据 ${describeEvidence(top)}`
      + (ambiguous ? `；项目里不止一种语言，已按代码量选 ${top.label}，可改选` : '')
    : `只找到 ${describeCandidates(candidates)}，没有对应的源文件，请手动选择语言`;
  return {
    language: confident ? top.language : null,
    candidates,
    reason,
    inspectable: true,
    artifactPackage: false,
    ambiguous,
  };
};

/** 对用户选中的压缩包文件做语言识别；读不了目录的格式返回 inspectable=false。 */
export const detectLanguageFromFile = async (file: Blob, fileName: string): Promise<ArchiveLanguageDetection> => {
  const extension = extensionOf(fileName);
  if (!ZIP_LIKE_EXTENSIONS.has(extension)) {
    return {
      language: null,
      candidates: [],
      reason: '这种压缩格式读不了文件目录，请手动选择语言',
      inspectable: false,
      artifactPackage: false,
      ambiguous: false,
    };
  }
  try {
    const names = await listZipEntryNames(file);
    return detectLanguageFromEntryNames(names, extension);
  } catch (error) {
    return {
      language: null,
      candidates: [],
      reason: error instanceof Error ? `${error.message}，请手动选择语言` : '无法读取压缩包，请手动选择语言',
      inspectable: false,
      artifactPackage: false,
      ambiguous: false,
    };
  }
};
