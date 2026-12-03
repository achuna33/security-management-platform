import { describe, expect, it } from 'vitest';
import { buildFixClusters, clusterSizeById, fixClusterKeyOf } from './fixCluster';

describe('修复点归组', () => {
  it('同规则同文件归为一组，不同文件分开', () => {
    const clusters = buildFixClusters([
      { id: 1, vulnType: 'INSECURE_ENCRYPTION', lastSeenFile: 'a/MD5Util.java', severity: 'HIGH' },
      { id: 2, vulnType: 'INSECURE_ENCRYPTION', lastSeenFile: 'a/MD5Util.java', severity: 'CRITICAL' },
      { id: 3, vulnType: 'INSECURE_ENCRYPTION', lastSeenFile: 'b/SHA1Util.java', severity: 'HIGH' },
      { id: 4, vulnType: 'SQL_INJECTION', lastSeenFile: 'a/MD5Util.java', severity: 'LOW' },
    ]);
    expect(clusters.map((cluster) => [cluster.rule, cluster.file, cluster.count])).toEqual([
      ['INSECURE_ENCRYPTION', 'a/MD5Util.java', 2],
      ['INSECURE_ENCRYPTION', 'b/SHA1Util.java', 1],
      ['SQL_INJECTION', 'a/MD5Util.java', 1],
    ]);
    expect(clusters[0].severity).toBe('CRITICAL');
    expect(clusterSizeById(clusters).get(2)).toBe(2);
  });

  it('没有类型码时从自动生成的标题里取类名，没有文件时归到 no-file', () => {
    const key = fixClusterKeyOf({ id: 1, title: 'FileUtils.appendMethod:L325_ARBITRARY_FILE_UPLOAD' });
    expect(key).toBe('FileUtils|no-file');
  });

  it('归组不丢行、不改顺序', () => {
    const rows = [
      { id: 9, vulnType: 'X', lastSeenFile: 'f', severity: 'LOW' },
      { id: 8, vulnType: 'X', lastSeenFile: 'f', severity: 'LOW' },
    ];
    expect(buildFixClusters(rows)[0].rows.map((row) => row.id)).toEqual([9, 8]);
  });
});
