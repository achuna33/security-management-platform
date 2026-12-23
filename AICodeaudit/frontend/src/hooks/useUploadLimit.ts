/**
 * 当前生效的代码包大小上限（MB），给上传区的提示文字用（预检本身在 utils/scanUpload 里做）。
 * 加载完成前为 null：调用方此时隐藏数字、只保留通用提示。取不到时显示兜底值（与服务端硬上限同口径）。
 */
import { useEffect, useState } from 'react';
import { loadUploadLimitBytes } from '../utils/scanUpload';

export const useUploadLimitMb = (): number | null => {
  const [maxSizeMb, setMaxSizeMb] = useState<number | null>(null);

  useEffect(() => {
    let cancelled = false;
    loadUploadLimitBytes()
      .then((bytes) => {
        if (!cancelled) {
          setMaxSizeMb(Math.round(bytes / (1024 * 1024)));
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, []);

  return maxSizeMb;
};
