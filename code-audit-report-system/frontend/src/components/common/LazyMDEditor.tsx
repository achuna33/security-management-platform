import React, { useEffect, useState } from 'react';
import { Spin } from 'antd';

type MDEditorModule = typeof import('@uiw/react-md-editor/nohighlight');
type EditorProps = React.ComponentProps<MDEditorModule['default']>;

const loadingFallback = (
  <div style={{ display: 'flex', justifyContent: 'center', padding: '24px 0' }}>
    <Spin size="small" />
  </div>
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

  if (!Editor) {
    return loadingFallback;
  }

  return <Editor {...props} />;
};

export default LazyMDEditor;
