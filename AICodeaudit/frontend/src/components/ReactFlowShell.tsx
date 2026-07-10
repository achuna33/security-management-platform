import React from 'react';
import { ReactFlowProvider } from 'reactflow';

export function withReactFlowProvider<P extends object>(
  Component: React.ComponentType<P>,
): React.FC<P> {
  const Wrapped: React.FC<P> = (props) => (
    <ReactFlowProvider>
      <Component {...props} />
    </ReactFlowProvider>
  );
  Wrapped.displayName = `WithReactFlowProvider(${Component.displayName ?? Component.name ?? 'Component'})`;
  return Wrapped;
}
