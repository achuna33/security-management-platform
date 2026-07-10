import React, { createContext, useContext } from 'react';
import type { PanelMessage } from '../components/AIThinkingPanel.types';

export type AiPanelStreamParams = {
  type: string;
  slink: string;
  stack: string;
  code: string;
  systemId?: string | number;
  projectId?: string | number;
};

export type AiPanelContextValue = {
  visible: boolean;
  loading: boolean;
  messages: PanelMessage[];
  currentStreamThinking: string;
  currentStreamAnswer: string;
  /** 开始新审计：清空消息并进入 loading */
  openPanel: () => void;
  /** 仅展开面板，不清空已有/即将加载的历史 */
  reopenPanel: () => void;
  /** 仅隐藏面板 UI，保留消息与流式缓冲 */
  hidePanel: () => void;
  closePanel: () => void;
  togglePanel: () => void;
  setLoading: (loading: boolean) => void;
  setMessages: (messages: PanelMessage[]) => void;
  addMessage: (message: PanelMessage) => void;
  /** 将实际发给模型的原始 prompt 挂到最近一条用户提问上（悬停查看） */
  attachUserRawQuestion: (rawPrompt: string) => void;
  startNewMessage: () => void;
  appendStreamThinking: (text: string) => void;
  appendStreamAnswer: (text: string) => void;
  completeStreamMessage: () => void;
  openAnalysis: (params: AiPanelStreamParams) => void;
};

const noop = () => {};

const defaultValue: AiPanelContextValue = {
  visible: false,
  loading: false,
  messages: [],
  currentStreamThinking: '',
  currentStreamAnswer: '',
  openPanel: noop,
  reopenPanel: noop,
  hidePanel: noop,
  closePanel: noop,
  togglePanel: noop,
  setLoading: noop,
  setMessages: noop,
  addMessage: noop,
  attachUserRawQuestion: noop,
  startNewMessage: noop,
  appendStreamThinking: noop,
  appendStreamAnswer: noop,
  completeStreamMessage: noop,
  openAnalysis: noop,
};

export const AiPanelContext = createContext<AiPanelContextValue>(defaultValue);

export function useAiPanel() {
  return useContext(AiPanelContext);
}
