export interface PanelMessage {
  /** user = 提问，assistant = 回答（默认 assistant） */
  role?: 'user' | 'assistant';
  /** 用户提问正文（role=user 时使用；可为摘要） */
  question?: string;
  /** 实际发给模型的原始 prompt（悬停查看；有则优先于摘要） */
  rawQuestion?: string;
  thinking?: string;
  answer?: string;
  content?: string;
  message?: string;
  isLoading?: boolean;
}
