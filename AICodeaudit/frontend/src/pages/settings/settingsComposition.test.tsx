import { cleanup, render } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

// 三个合并页只做组合，子面板各自有测试；这里验证"合并后两块都在、顺序正确"
vi.mock('../../components/SystemInfoSettings', () => ({ default: () => <div>name-and-icon</div> }));
vi.mock('../../components/SystemAppearanceSettings', () => ({ default: () => <div>default-skin</div> }));
vi.mock('./VersionInfoCard', () => ({ default: () => <div>version-info</div> }));
vi.mock('./LicenseSettings', () => ({ default: () => <div>license</div> }));
vi.mock('./PatrolSettings', () => ({ default: () => <div>patrol-budget</div> }));
vi.mock('./SkillEngineSettings', () => ({ default: () => <div>skill-engine-params</div> }));

import AboutLicenseSettings from './AboutLicenseSettings';
import BrandingAppearanceSettings from './BrandingAppearanceSettings';
import RuntimeParamsSettings from './RuntimeParamsSettings';

const order = (container: HTMLElement) => (container.textContent ?? '').replace(/\s+/g, '');

describe('合并后的三个设置页', () => {
  afterEach(cleanup);

  it('「外观与品牌」= 系统名称与图标 + 默认皮肤', () => {
    expect(order(render(<BrandingAppearanceSettings />).container)).toBe('name-and-icondefault-skin');
  });

  it('「关于与授权」= 版本信息在上、授权许可在下', () => {
    expect(order(render(<AboutLicenseSettings />).container)).toBe('version-infolicense');
  });

  it('「运行参数」= 巡检 Token 预算 + 技能引擎采样参数', () => {
    const { container } = render(<RuntimeParamsSettings />);
    const text = order(container);
    expect(text).toContain('运行参数');
    expect(text.indexOf('patrol-budget')).toBeLessThan(text.indexOf('skill-engine-params'));
  });
});
