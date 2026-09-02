import React, { useEffect, useRef, useState } from 'react';
import {
  Avatar,
  Button,
  Card,
  Input,
  Space,
  Spin,
  Typography,
  message,
} from 'antd';
import {
  DownloadOutlined,
  PaperClipOutlined,
  AudioOutlined,
  ReloadOutlined,
  SendOutlined,
} from '@ant-design/icons';
import dayjs from 'dayjs';

const { Text, Title } = Typography;
const { TextArea } = Input;

interface ChatMessage {
  id: string;
  content: string;
  sender: 'user' | 'ai';
  timestamp: string;
}

const INITIAL_MESSAGE: ChatMessage = {
  id: '1',
  content: '您好！我是AI助手，有什么可以帮助您的吗？',
  sender: 'ai',
  timestamp: dayjs().format('HH:mm:ss'),
};

const AIAssistant: React.FC = () => {
  const [messages, setMessages] = useState<ChatMessage[]>([INITIAL_MESSAGE]);
  const [inputValue, setInputValue] = useState('');
  const [isTyping, setIsTyping] = useState(false);
  const messagesEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, isTyping]);

  const simulateAIResponse = (userMessage: string) => {
    setIsTyping(true);

    let aiResponse = '我正在思考您的问题...';
    if (userMessage.includes('漏洞') || userMessage.includes('安全')) {
      aiResponse =
        '关于漏洞和安全问题，建议您：\n1. 定期进行代码审计\n2. 使用静态代码分析工具\n3. 遵循安全编码规范\n4. 定期更新依赖库\n\n请问您需要更具体的帮助吗？';
    } else if (userMessage.includes('审计') || userMessage.includes('代码')) {
      aiResponse =
        '代码审计是确保软件安全的重要手段。主要包括：\n1. 代码审查\n2. 漏洞扫描\n3. 安全测试\n4. 合规检查\n\n您可以使用我们系统的漏洞管理功能来跟踪和管理审计发现的问题。';
    } else if (userMessage.includes('帮助') || userMessage.includes('使用')) {
      aiResponse =
        '我可以帮助您：\n1. 了解代码审计的最佳实践\n2. 解答漏洞相关问题\n3. 提供安全编码建议\n4. 帮助您使用本系统的功能\n\n请告诉我您需要哪方面的帮助？';
    }

    window.setTimeout(() => {
      setMessages((prev) => [
        ...prev,
        {
          id: Date.now().toString(),
          content: aiResponse,
          sender: 'ai',
          timestamp: dayjs().format('HH:mm:ss'),
        },
      ]);
      setIsTyping(false);
    }, 1500);
  };

  const handleSendMessage = () => {
    if (!inputValue.trim() || isTyping) return;

    const content = inputValue.trim();
    setMessages((prev) => [
      ...prev,
      {
        id: Date.now().toString(),
        content,
        sender: 'user',
        timestamp: dayjs().format('HH:mm:ss'),
      },
    ]);
    setInputValue('');
    simulateAIResponse(content);
  };

  const handleClearHistory = () => {
    setMessages([INITIAL_MESSAGE]);
    message.success('对话历史已清除');
  };

  return (
    <div className="ai-assistant-page">
      <Card bordered={false} className="ai-assistant-page__header">
        <div className="ai-assistant-page__header-main">
          <Space>
            <Avatar size={40} style={{ backgroundColor: '#ede9fe', color: '#6f42c1' }}>
              🤖
            </Avatar>
            <Title level={4} style={{ margin: 0, color: '#fff' }}>
              AI助手
            </Title>
          </Space>
          <Space>
            <Button icon={<ReloadOutlined />} onClick={handleClearHistory} ghost>
              清除历史
            </Button>
            <Button icon={<DownloadOutlined />} ghost>
              导出对话
            </Button>
          </Space>
        </div>
      </Card>

      <div className="ai-assistant-page__messages">
        {messages.map((item) => {
          const isUser = item.sender === 'user';
          return (
            <div
              key={item.id}
              className={`ai-assistant-page__message ${isUser ? 'is-user' : 'is-ai'}`}
            >
              {!isUser && (
                <Avatar size={32} style={{ backgroundColor: '#ede9fe', color: '#6f42c1' }}>
                  🤖
                </Avatar>
              )}
              <Card size="small" className={`ai-assistant-page__bubble ${isUser ? 'is-user' : 'is-ai'}`}>
                <Text style={{ whiteSpace: 'pre-wrap' }}>{item.content}</Text>
                <div className="ai-assistant-page__timestamp">{item.timestamp}</div>
              </Card>
              {isUser && (
                <Avatar size={32} style={{ backgroundColor: '#6f42c1', color: '#fff' }}>
                  👤
                </Avatar>
              )}
            </div>
          );
        })}

        {isTyping && (
          <div className="ai-assistant-page__message is-ai">
            <Avatar size={32} style={{ backgroundColor: '#ede9fe', color: '#6f42c1' }}>
              🤖
            </Avatar>
            <Card size="small" className="ai-assistant-page__bubble is-ai">
              <Space>
                <Spin size="small" />
                <Text type="secondary">AI正在输入...</Text>
              </Space>
            </Card>
          </div>
        )}
        <div ref={messagesEndRef} />
      </div>

      <Card bordered={false} className="ai-assistant-page__composer">
        <Space align="end" style={{ width: '100%' }}>
          <Button type="text" icon={<PaperClipOutlined />} />
          <Button type="text" icon={<AudioOutlined />} />
          <TextArea
            value={inputValue}
            onChange={(e) => setInputValue(e.target.value)}
            placeholder="输入您的问题..."
            autoSize={{ minRows: 2, maxRows: 4 }}
            onPressEnter={(e) => {
              if (!e.shiftKey) {
                e.preventDefault();
                handleSendMessage();
              }
            }}
          />
          <Button
            type="primary"
            icon={<SendOutlined />}
            onClick={handleSendMessage}
            disabled={!inputValue.trim() || isTyping}
          >
            发送
          </Button>
        </Space>
      </Card>
    </div>
  );
};

export default AIAssistant;
