import React, { useEffect, useMemo, useState } from 'react';
import { Spin } from 'antd';
import { withAccessToken } from '../../utils/authenticatedImageUrl';

type MDEditorModule = typeof import('@uiw/react-md-editor/nohighlight');
type EditorProps = React.ComponentProps<MDEditorModule['default']>;

const loadingFallback = (
  <div style={{ display: 'flex', justifyContent: 'center', padding: '24px 0' }}>
    <Spin size="small" />
  </div>
);

const AuthenticatedImg: React.FC<React.ImgHTMLAttributes<HTMLImageElement>> = ({ src, alt, ...rest }) => (
  // eslint-disable-next-line jsx-a11y/alt-text
  <img {...rest} alt={alt} src={withAccessToken(typeof src === 'string' ? src : undefined)} />
);

const LazyMDEditor: React.FC<EditorProps> = (props) => {
  const [Editor, setEditor] = useState<MDEditorModule['default'] | null>(null);

  useEffect(() => {
    let mounted = true;
    import('@uiw/react-md-editor/nohighlight').then((mod) => {
      if (mounted) {
        setEditor(() => mod.default);
      }
    });
    return () => {
      mounted = false;
    };
  }, []);

  const previewOptions = useMemo(() => {
    const existing = props.previewOptions || {};
    return {
      ...existing,
      components: {
        ...(existing as { components?: Record<string, unknown> }).components,
        img: AuthenticatedImg,
      },
    };
  }, [props.previewOptions]);

  if (!Editor) {
    return loadingFallback;
  }

  return <Editor {...props} previewOptions={previewOptions} />;
};

export default LazyMDEditor;
