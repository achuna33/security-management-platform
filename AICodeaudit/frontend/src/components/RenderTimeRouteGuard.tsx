import React from 'react';
import { Navigate } from 'react-router-dom';

type Props = {
  /** 渲染时才调用的准入判断（读 localStorage 里的登录态）。 */
  allowed: () => boolean;
  children: React.ReactNode;
};

/**
 * 路由级准入守卫：在「路由真正渲染时」求值，而不是在父组件拼装 `<Route element>` 时求值。
 *
 * `<Route element={cond() ? <Page/> : <Navigate/>}>` 里的三元只在父组件（App）渲染时算一次。
 * 登录不会整页刷新，App 也不会因为登录而重新渲染，于是判断停留在「未登录」时的结果：
 * 侧栏按当前登录态显示了入口，点进去却落到 403，只有手动刷新才恢复（TODO-241 部署复测发现）。
 */
const RenderTimeRouteGuard: React.FC<Props> = ({ allowed, children }) =>
  allowed() ? <>{children}</> : <Navigate to="/403" replace />;

export default RenderTimeRouteGuard;
