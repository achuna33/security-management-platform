import React, { useMemo } from 'react';
import {
  Card,
  Col,
  Menu,
  Row,
  Typography,
  Tag,
  Space,
  Breadcrumb,
} from 'antd';
import {
  ApiOutlined,
  CloudSyncOutlined,
  RightOutlined,
  BookOutlined,
  SafetyCertificateOutlined,
  UnorderedListOutlined,
} from '@ant-design/icons';
import { useNavigate, useParams } from 'react-router-dom';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import CodeBlock from '../components/CodeBlock';
import DocsIcon from '../components/DocsIcon';
import {
  DOC_SECTIONS,
  getDocSection,
  resolveDocLink,
  type DocSection,
} from '../content/docsRegistry';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { usePageStyles } from '../hooks/usePageStyles';

const { Title, Text, Paragraph } = Typography;

const DocMarkdown: React.FC<{ section: DocSection; onNavigate: (id: string) => void }> = ({
  section,
  onNavigate,
}) => {
  const tokens = useThemeTokens();
  const ps = usePageStyles();
  const markdownStyles: React.CSSProperties = {
    fontSize: 14,
    lineHeight: 1.85,
    color: tokens.color.text.primary,
    wordBreak: 'break-word',
  };

  return (
  <div className="docs-markdown" style={markdownStyles}>
    <ReactMarkdown
      remarkPlugins={[remarkGfm]}
      components={{
        pre: ({ children }) => <>{children}</>,
        a({ href, children }) {
          const target = resolveDocLink(href);
          if (target) {
            return (
              <a
                href={`/docs/${target}`}
                onClick={(e) => {
                  e.preventDefault();
                  onNavigate(target);
                }}
                style={ps.link}
              >
                {children}
              </a>
            );
          }
          return (
            <a href={href} target="_blank" rel="noopener noreferrer" style={ps.link}>
              {children}
            </a>
          );
        },
        code({ className, children }) {
          const match = /language-(\w+)/.exec(className || '');
          if (match) {
            return (
              <CodeBlock
                language={match[1]}
                PreTag="div"
                customStyle={{ borderRadius: 8, fontSize: 12.5, margin: '12px 0' }}
              >
                {String(children).replace(/\n$/, '')}
              </CodeBlock>
            );
          }
          return (
            <code
              style={{
                background: 'rgba(24, 144, 255, 0.08)',
                padding: '1px 6px',
                borderRadius: 4,
                fontSize: '0.88em',
                fontFamily: '"SFMono-Regular", Consolas, monospace',
              }}
            >
              {children}
            </code>
          );
        },
        table({ children }) {
          return (
            <div style={{ overflowX: 'auto', margin: '16px 0' }}>
              <table
                style={{
                  width: '100%',
                  borderCollapse: 'collapse',
                  fontSize: 13,
                }}
              >
                {children}
              </table>
            </div>
          );
        },
        th({ children }) {
          return (
            <th
              style={{
                border: '1px solid rgba(0,0,0,0.08)',
                padding: '10px 12px',
                background: 'rgba(24, 144, 255, 0.06)',
                textAlign: 'left',
                fontWeight: 600,
              }}
            >
              {children}
            </th>
          );
        },
        td({ children }) {
          return (
            <td
              style={{
                border: '1px solid rgba(0,0,0,0.08)',
                padding: '10px 12px',
                verticalAlign: 'top',
              }}
            >
              {children}
            </td>
          );
        },
        h1: ({ children }) => (
          <Title level={2} style={{ marginTop: 0, marginBottom: 16 }}>
            {children}
          </Title>
        ),
        h2: ({ children }) => (
          <Title level={3} style={{ marginTop: 28, marginBottom: 12 }}>
            {children}
          </Title>
        ),
        h3: ({ children }) => (
          <Title level={4} style={{ marginTop: 20, marginBottom: 8 }}>
            {children}
          </Title>
        ),
        blockquote: ({ children }) => (
          <blockquote
            style={{
              margin: '16px 0',
              padding: '12px 16px',
              borderLeft: `4px solid ${tokens.color.primary}`,
              background: tokens.color.interactive.selectedBg,
              borderRadius: '0 8px 8px 0',
            }}
          >
            {children}
          </blockquote>
        ),
        hr: () => <hr style={{ border: 'none', borderTop: `1px solid ${tokens.color.border.subtle}`, margin: '24px 0' }} />,
      }}
    >
      {section.markdown}
    </ReactMarkdown>
  </div>
  );
};

const HubView: React.FC<{ onNavigate: (id: string) => void }> = ({ onNavigate }) => {
  const tokens = useThemeTokens();
  const ps = usePageStyles();
  const ciSections = DOC_SECTIONS.filter((s) => s.group === 'ci');
  const apiSections = DOC_SECTIONS.filter((s) => s.group === 'api');

  const hubCardBase: React.CSSProperties = {
    cursor: 'pointer',
    height: '100%',
    transition: 'transform 0.2s, box-shadow 0.2s',
  };

  const listItemStyle: React.CSSProperties = {
    display: 'flex',
    justifyContent: 'space-between',
    alignItems: 'center',
    padding: '14px 12px',
    marginBottom: 8,
    borderRadius: 8,
    cursor: 'pointer',
    border: `1px solid ${tokens.color.border.subtle}`,
    background: tokens.color.bg.surface,
  };

  return (
    <div>
      <Space align="center" size="middle" style={{ marginBottom: 8 }}>
        <DocsIcon size={28} />
        <Title level={2} style={{ margin: 0 }}>
          文档中心
        </Title>
      </Space>
      <Paragraph type="secondary" style={{ fontSize: 15, marginBottom: 28 }}>
        接入 CI/CD 流水线或对接 REST API？从下方选择主题，左侧目录可随时切换章节。
      </Paragraph>

      <Row gutter={[20, 20]} style={{ marginBottom: 32 }}>
        <Col xs={24} md={12}>
          <Card
            hoverable
            style={{ ...ps.statCard('primary'), ...hubCardBase, borderRadius: 12 }}
            styles={{ body: { padding: 24 } }}
            onClick={() => onNavigate('ci-integration')}
          >
            <Space direction="vertical" size="middle" style={{ width: '100%' }}>
              <CloudSyncOutlined style={{ fontSize: 36, color: tokens.color.primary }} />
              <div>
                <Title level={4} style={{ margin: 0 }}>
                  CI/CD 集成
                </Title>
                <Text type="secondary">GitHub Actions、GitLab CI 扫描与门禁接入</Text>
              </div>
              <Tag color="blue">推荐先看</Tag>
              <Text style={{ color: tokens.color.primary }}>
                进入 CI 集成指南 <RightOutlined />
              </Text>
            </Space>
          </Card>
        </Col>
        <Col xs={24} md={12}>
          <Card
            hoverable
            style={{ ...ps.statCard('secondary'), ...hubCardBase, borderRadius: 12 }}
            styles={{ body: { padding: 24 } }}
            onClick={() => onNavigate('rest-api-overview')}
          >
            <Space direction="vertical" size="middle" style={{ width: '100%' }}>
              <ApiOutlined style={{ fontSize: 36, color: tokens.color.secondary }} />
              <div>
                <Title level={4} style={{ margin: 0 }}>
                  REST API
                </Title>
                <Text type="secondary">全平台接口索引、认证与错误约定</Text>
              </div>
              <Tag color="purple">二次开发</Tag>
              <Text style={{ color: tokens.color.secondary }}>
                查看 API 总览 <RightOutlined />
              </Text>
            </Space>
          </Card>
        </Col>
      </Row>

      <Row gutter={[24, 24]}>
        <Col xs={24} lg={12}>
          <Card
            title={
              <Space>
                <CloudSyncOutlined style={{ color: tokens.color.primary }} />
                CI/CD 文档
              </Space>
            }
            style={{ borderRadius: 12 }}
          >
            {ciSections.map((s) => (
              <div
                key={s.id}
                role="button"
                tabIndex={0}
                onClick={() => onNavigate(s.id)}
                onKeyDown={(e) => e.key === 'Enter' && onNavigate(s.id)}
                style={listItemStyle}
              >
                <div>
                  <Text strong>{s.title}</Text>
                  <br />
                  <Text type="secondary" style={{ fontSize: 13 }}>
                    {s.description}
                  </Text>
                </div>
                <RightOutlined style={{ color: tokens.color.primary }} />
              </div>
            ))}
          </Card>
        </Col>
        <Col xs={24} lg={12}>
          <Card
            title={
              <Space>
                <ApiOutlined style={{ color: tokens.color.secondary }} />
                REST API 文档
              </Space>
            }
            style={{ borderRadius: 12 }}
          >
            {apiSections.map((s) => (
              <div
                key={s.id}
                role="button"
                tabIndex={0}
                onClick={() => onNavigate(s.id)}
                onKeyDown={(e) => e.key === 'Enter' && onNavigate(s.id)}
                style={listItemStyle}
              >
                <div>
                  <Text strong>{s.title}</Text>
                  <br />
                  <Text type="secondary" style={{ fontSize: 13 }}>
                    {s.description}
                  </Text>
                </div>
                <RightOutlined style={{ color: tokens.color.secondary }} />
              </div>
            ))}
          </Card>
        </Col>
      </Row>
    </div>
  );
};

const DocsPage: React.FC = () => {
  const navigate = useNavigate();
  const { sectionId } = useParams<{ sectionId?: string }>();
  const activeSection = sectionId ? getDocSection(sectionId) : undefined;
  const isHub = !sectionId;

  const menuItems = useMemo(
    () => [
      {
        key: 'hub',
        icon: <BookOutlined />,
        label: '文档概览',
      },
      {
        type: 'group' as const,
        label: 'CI/CD 集成',
        children: DOC_SECTIONS.filter((s) => s.group === 'ci').map((s) => ({
          key: s.id,
          icon: <CloudSyncOutlined />,
          label: s.title,
        })),
      },
      {
        type: 'group' as const,
        label: 'REST API',
        children: DOC_SECTIONS.filter((s) => s.group === 'api').map((s) => ({
          key: s.id,
          icon:
            s.id === 'authentication' ? (
              <SafetyCertificateOutlined />
            ) : s.id === 'errors-and-conventions' ? (
              <UnorderedListOutlined />
            ) : (
              <ApiOutlined />
            ),
          label: s.title,
        })),
      },
    ],
    [],
  );

  const goToSection = (id: string) => {
    if (id === 'hub') {
      navigate('/docs');
    } else {
      navigate(`/docs/${id}`);
    }
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const selectedKey = isHub ? 'hub' : sectionId;

  return (
    <div style={{ margin: '-8px -4px' }}>
      <Row gutter={[24, 24]}>
        <Col xs={24} lg={6}>
          <Card
            style={{
              borderRadius: 12,
              position: 'sticky',
              top: 88,
              border: '1px solid rgba(24, 144, 255, 0.15)',
            }}
            styles={{ body: { padding: '8px 0' } }}
          >
            <div style={{ padding: '8px 16px 12px' }}>
              <Space size="small">
                <DocsIcon size={20} />
                <Text strong>目录</Text>
              </Space>
            </div>
            <Menu
              mode="inline"
              selectedKeys={[selectedKey || 'hub']}
              items={menuItems}
              onClick={({ key }) => goToSection(key)}
              style={{ border: 'none', background: 'transparent' }}
            />
          </Card>
        </Col>

        <Col xs={24} lg={18}>
          <Card
            style={{
              borderRadius: 12,
              minHeight: 480,
              border: '1px solid rgba(0,0,0,0.06)',
            }}
            styles={{ body: { padding: '28px 32px' } }}
          >
            {!isHub && activeSection && (
              <Breadcrumb
                style={{ marginBottom: 20 }}
                items={[
                  { title: <a onClick={() => goToSection('hub')}>文档中心</a> },
                  {
                    title:
                      activeSection.group === 'ci' ? (
                        <span>CI/CD 集成</span>
                      ) : (
                        <span>REST API</span>
                      ),
                  },
                  { title: activeSection.title },
                ]}
              />
            )}

            {isHub ? (
              <HubView onNavigate={(id) => goToSection(id)} />
            ) : activeSection ? (
              <DocMarkdown section={activeSection} onNavigate={goToSection} />
            ) : (
              <div style={{ textAlign: 'center', padding: '48px 0' }}>
                <Title level={4}>未找到该文档</Title>
                <Paragraph type="secondary">请从左侧目录选择章节，或返回文档概览。</Paragraph>
                <a onClick={() => goToSection('hub')}>返回文档中心</a>
              </div>
            )}
          </Card>
        </Col>
      </Row>
    </div>
  );
};

export default DocsPage;
