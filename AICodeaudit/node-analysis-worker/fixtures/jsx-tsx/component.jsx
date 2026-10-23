'use strict';

export function RiskyComponent(props) {
  const computed = 'x' + props.expr;
  return computed.length;
}
