import { useEffect } from 'react';
import { useLocation } from 'react-router-dom';
import { isEmbeddedMode, notifyParentNavigation, notifyParentReady } from '../config/embedConfig';

/** 嵌入模式下将子应用路由变化同步给父页面 */
export function useEmbedNavigationSync() {
  const location = useLocation();

  useEffect(() => {
    if (!isEmbeddedMode()) {
      return;
    }
    notifyParentNavigation(location.pathname, location.search);
    notifyParentReady(location.pathname, location.search);
  }, [location.pathname, location.search]);
}
