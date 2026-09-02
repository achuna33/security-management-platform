import type { SkinDefinition, SkinId } from '../types';
import { defaultDarkSkin } from './default-dark';
import { defaultLightSkin } from './default-light';
import { softLightSkin } from './soft-light';

export const SKIN_LIST: SkinDefinition[] = [
  defaultLightSkin,
  defaultDarkSkin,
  softLightSkin,
];

export const SKIN_REGISTRY: Record<SkinId, SkinDefinition> = {
  'default-light': defaultLightSkin,
  'default-dark': defaultDarkSkin,
  'soft-light': softLightSkin,
};

export function isSkinId(value: string | null | undefined): value is SkinId {
  return value === 'default-light' || value === 'default-dark' || value === 'soft-light';
}
