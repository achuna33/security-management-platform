export type AssetType = 'host' | 'container';

export const ASSET_TYPE_LABELS: Record<AssetType, string> = {
  host: '主机',
  container: '容器',
};

export const ASSET_TYPE_COLORS: Record<AssetType, string> = {
  host: 'blue',
  container: 'cyan',
};

export const formatAssetTypeLabel = (assetType?: string | null): string | null => {
  if (!assetType) {
    return null;
  }
  return ASSET_TYPE_LABELS[assetType as AssetType] || null;
};

export const getAssetTypeColor = (assetType?: string | null): string => {
  if (!assetType) {
    return 'default';
  }
  return ASSET_TYPE_COLORS[assetType as AssetType] || 'default';
};
