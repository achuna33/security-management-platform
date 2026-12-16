/**
 * 权限显示名只许有一种写法：四处界面文案都引用常量，旧写法一旦回归立即失败。
 * 显示名与后端权限目录一致（install/docker/sql/seed-rbac.sql、DataInitializer.seedPermission）。
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { UPDATE_STATUS_PERMISSION_NAME } from './permissionDisplay';

/** 引用 `vulnerability:update_status` 显示名的界面文件（相对本目录）。 */
const CONSUMER_SOURCES = [
  '../pages/WorkQueue.tsx',
  '../components/finding/queue/GlobalLedgerQueue.tsx',
  '../components/finding/queue/RowActions.tsx',
  '../components/finding/detail/FindingActionBar.tsx',
];

/** 曾出现过的旧写法，一个都不许再回来。 */
const FORBIDDEN_NAMES = ['更新漏洞状态', '漏洞状态更新', '漏洞状态修改'];

describe('权限显示名常量', () => {
  it('vulnerability:update_status 的显示名是「修改漏洞状态」（角色与授权页展示的后端名）', () => {
    expect(UPDATE_STATUS_PERMISSION_NAME).toBe('修改漏洞状态');
  });

  it('所有界面文案都引用常量，不再出现旧写法', () => {
    for (const relative of CONSUMER_SOURCES) {
      const source = readFileSync(new URL(relative, import.meta.url), 'utf8');
      expect(source, `${relative} 应引用 UPDATE_STATUS_PERMISSION_NAME`).toContain('UPDATE_STATUS_PERMISSION_NAME');
      for (const forbidden of FORBIDDEN_NAMES) {
        expect(source, `${relative} 不应再硬编码「${forbidden}」`).not.toContain(forbidden);
      }
    }
  });
});
