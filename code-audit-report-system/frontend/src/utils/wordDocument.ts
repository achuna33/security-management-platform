export const DOC_ATTACHMENT_ACCEPT = '.doc,.docx';

export const DOC_ATTACHMENT_MIME_TYPES = [
  'application/msword',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
];

export const MAX_WORD_ATTACHMENT_SIZE = 20 * 1024 * 1024;

const DOC_MAGIC = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const ZIP_MAGIC = [0x50, 0x4B];

const DANGEROUS_EXTENSIONS = new Set([
  'php', 'jsp', 'asp', 'aspx', 'exe', 'sh', 'bat', 'cmd', 'js', 'html', 'htm', 'svg', 'xml',
]);

export const isDocxFile = (fileName: string) => fileName.toLowerCase().endsWith('.docx');

export const isDocFile = (fileName: string) => {
  const lower = fileName.toLowerCase();
  return lower.endsWith('.doc') && !lower.endsWith('.docx');
};

export const isWordDocument = (fileName: string) => isDocxFile(fileName) || isDocFile(fileName);

export const formatFileSize = (size?: number) => {
  if (!size) return '-';
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MB`;
};

const hasDangerousExtensionInName = (fileName: string) => {
  const lower = fileName.toLowerCase().trim();
  const lastDot = lower.lastIndexOf('.');
  if (lastDot <= 0) return true;
  const baseName = lower.slice(0, lastDot);
  return baseName.split('.').some((part) => DANGEROUS_EXTENSIONS.has(part));
};

const matchesDocxMagic = (header: Uint8Array) =>
  header.length >= 2 && header[0] === ZIP_MAGIC[0] && header[1] === ZIP_MAGIC[1];

const matchesDocMagic = (header: Uint8Array) =>
  header.length >= DOC_MAGIC.length && DOC_MAGIC.every((byte, index) => header[index] === byte);

export const validateWordAttachment = async (file: File): Promise<string | null> => {
  const fileName = file.name.trim();
  if (!fileName) {
    return '文件名不能为空';
  }
  if (hasDangerousExtensionInName(fileName)) {
    return '文件名包含不允许的类型';
  }
  if (!isWordDocument(fileName)) {
    return '仅支持上传 .doc 和 .docx 文件';
  }
  if (file.size <= 0) {
    return '文件不能为空';
  }
  if (file.size > MAX_WORD_ATTACHMENT_SIZE) {
    return '单个附件不能超过 20MB';
  }

  const header = new Uint8Array(await file.slice(0, 8).arrayBuffer());
  if (isDocxFile(fileName)) {
    if (!matchesDocxMagic(header)) {
      return '文件内容与 .docx 格式不匹配';
    }
    return null;
  }

  if (!matchesDocMagic(header)) {
    return '文件内容与 .doc 格式不匹配';
  }
  return null;
};
