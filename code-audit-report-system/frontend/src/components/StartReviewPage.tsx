// @ts-nocheck
import React, { useEffect, useState, useMemo } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { Layout, Typography, Checkbox, Button, Card, message, Modal, Space, Tag, Select, Tabs } from 'antd';
import { securityDesignApi, requirementReviewApi, requirementApi } from '../services/api';
import { CheckOutlined, EditOutlined, CopyOutlined, EyeOutlined, DownOutlined } from '@ant-design/icons';
import LazyMDEditor from './common/LazyMDEditor';
import MarkdownPreview from './common/MarkdownPreview';

const { Header, Content } = Layout;
const { Title, Text } = Typography;
const { Option } = Select;
const { TabPane } = Tabs;

// 定义安全设计数据类型（与SecurityDesignManager.tsx保持一致）
interface SecurityDesign {
  id: number;
  firstCategory: string;
  secondCategory: string;
  name: string;
  requirementDescription: string;
  scenarioDescription: string;
  designSolution: string;
  testSolution: string;
  testType: string;
}

// 定义需求接口
interface Requirement {
  id: number;
  name: string;
  description: string;
  project: {
    id: number;
    name: string;
  };
  system?: {
    id: number;
    systemName: string;
  };
}

// 定义需求评审接口
interface RequirementReview {
  id?: number;
  requirementId: number;
  selectedItems: number[];
  selectedSubcategories?: string[];
  reviewStatus: string;
  systemId?: number;
  projectId?: number;
  reviewComments?: string;
}

// 定义评审项接口（用于前端展示）
interface ReviewItem {
  id: number;
  firstCategory: string;
  secondCategory: string;
  name: string;
  requirementDescription: string;
  scenarioDescription: string;
  designSolution: string;
  testSolution: string;
  testType: string;
}

const StartReviewPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [securityDesigns, setSecurityDesigns] = useState<SecurityDesign[]>([]);
  const [reviewItems, setReviewItems] = useState<ReviewItem[]>([]);
  const [selectedItems, setSelectedItems] = useState<number[]>([]);
  const [loading, setLoading] = useState(false);
  const [isReviewed, setIsReviewed] = useState(false);
  const [requirement, setRequirement] = useState<Requirement | null>(null);
  const [conclusionModalVisible, setConclusionModalVisible] = useState(false);
  const [markdownContent, setMarkdownContent] = useState<string>('');
  const [selectedCategory, setSelectedCategory] = useState<string>('');
  const [selectedSecondCategories, setSelectedSecondCategories] = useState<string[]>([]);
  const [selectedItemNames, setSelectedItemNames] = useState<string[]>([]);
  const [expandedItems, setExpandedItems] = useState<number[]>([]);
  const [reviewComments, setReviewComments] = useState<string>('');
  const [reviewId, setReviewId] = useState<number | undefined>(undefined);

  // 获取所有安全设计数据和需求信息
  useEffect(() => {
    const fetchData = async () => {
      try {
        setLoading(true);
        
        // 并行请求数据
        const [designsResponse, requirementResponse] = await Promise.all([
          securityDesignApi.getAllSecurityDesigns(),
          id ? requirementApi.getRequirementById(id) : Promise.resolve(null)
        ]);
        
        // 处理安全设计数据
        const designsData = designsResponse.data || designsResponse;
        setSecurityDesigns(designsData);
        
        // 转换为评审项格式
        const items: ReviewItem[] = designsData.map((design: any) => ({
          id: design.id,
          firstCategory: design.firstCategory,
          secondCategory: design.secondCategory,
          name: design.name,
          requirementDescription: design.requirementDescription,
          scenarioDescription: design.scenarioDescription,
          designSolution: design.designSolution,
          testSolution: design.testSolution,
          testType: design.testType
        }));
        setReviewItems(items);
        
        // 处理需求信息
        if (requirementResponse) {
          const requirementData = requirementResponse.data || requirementResponse;
          setRequirement(requirementData);
        }
        
        // 在数据加载完成后加载评审记录
        if (id) {
          await fetchReviewRecord(items);
        } else if (designsData.length > 0) {
          setSelectedCategory(designsData[0].firstCategory);
        }
      } catch (error) {
        console.error('获取数据失败:', error);
        message.error('获取数据失败');
      } finally {
        setLoading(false);
      }
    };
    
    fetchData();
  }, [id]);

  // 加载已保存的评审记录
  const fetchReviewRecord = async (items: ReviewItem[]) => {
    if (!id) return;

    try {
      const requirementId = parseInt(id, 10);
      const response = await requirementReviewApi.getRequirementReviewByRequirementId(requirementId);
      const reviewData = response.data || response;

      if (!Array.isArray(reviewData) || reviewData.length === 0) {
        if (items.length > 0) {
          setSelectedCategory(items[0].firstCategory);
        }
        return;
      }

      const latestReview = reviewData[reviewData.length - 1];

      if (latestReview.id) {
        setReviewId(latestReview.id);
      }
      if (latestReview.selectedItems?.length) {
        setSelectedItems(latestReview.selectedItems);
      }
      setIsReviewed(latestReview.reviewStatus === 'completed');
      if (latestReview.reviewComments) {
        setReviewComments(latestReview.reviewComments);
        setMarkdownContent(latestReview.reviewComments);
      }

      if (latestReview.selectedSubcategories?.length) {
        setSelectedSecondCategories(latestReview.selectedSubcategories);
        const firstSecondCategory = latestReview.selectedSubcategories[0];
        const correspondingItem = items.find(item => item.secondCategory === firstSecondCategory);
        if (correspondingItem) {
          setSelectedCategory(correspondingItem.firstCategory);
        }
      } else if (items.length > 0) {
        setSelectedCategory(items[0].firstCategory);
      }
    } catch (error) {
      console.error('获取评审记录失败:', error);
    }
  };

  const toggleItemExpansion = (itemId: number) => {
    setExpandedItems(prev =>
      prev.includes(itemId) ? prev.filter(id => id !== itemId) : [...prev, itemId]
    );
  };

  // 处理评审项勾选变化
  const handleItemChange = (id: number, checked: boolean) => {
    let newSelectedItems: number[];
    if (checked) {
      newSelectedItems = [...selectedItems, id];
    } else {
      newSelectedItems = selectedItems.filter(itemId => itemId !== id);
    }
    
    setSelectedItems(newSelectedItems);
  };

  // 处理全选/取消全选
  const handleSelectAllInCategory = (category: string, checked: boolean) => {
    const categoryItems = reviewItems.filter(item => 
      item.firstCategory === category && 
      selectedSecondCategories.includes(item.secondCategory) &&
      (selectedItemNames.length === 0 || selectedItemNames.includes(item.name))
    );
    const categoryItemIds = categoryItems.map(item => item.id);
    
    let newSelectedItems: number[];
    if (checked) {
      // 全选
      const currentSelected = new Set(selectedItems);
      categoryItemIds.forEach(id => currentSelected.add(id));
      newSelectedItems = Array.from(currentSelected);
    } else {
      // 取消全选
      newSelectedItems = selectedItems.filter(id => !categoryItemIds.includes(id));
    }
    
    setSelectedItems(newSelectedItems);
  };

  // 提交评审结果
  const handleSubmit = async () => {
    // 如果没有选择评审项，但编辑器中包含不涉及安全需求的结论，则允许提交
    if (selectedItems.length === 0 && 
        !(markdownContent && markdownContent.includes('经评估不涉及安全需求'))) {
      message.warning('请至少选择一个评审项');
      return;
    }

    try {
      setLoading(true);
      
      // 构建需求评审数据
      const reviewData: RequirementReview = {
        id: reviewId, // 如果是更新评审，添加已存在的评审记录ID
        requirementId: parseInt(id || '0', 10),
        selectedItems,
        selectedSubcategories: selectedSecondCategories,
        reviewStatus: 'completed',
        reviewComments: markdownContent || reviewComments
      };
      
      // 如果需求有系统信息，添加到评审数据中
      if (requirement && requirement.system) {
        reviewData.systemId = requirement.system.id;
      }
      
      // 如果需求有项目信息，添加到评审数据中
      if (requirement && requirement.project) {
        reviewData.projectId = requirement.project.id;
      }
      
      // 保存需求评审信息（后端在勾选安全设计且涉及安全需求时自动创建安全审计任务）
      await requirementReviewApi.saveRequirementReview(reviewData);

      const involvesSecurityTest = selectedItems.length > 0
        && !(markdownContent && markdownContent.includes('经评估不涉及安全需求'));
      if (involvesSecurityTest) {
        message.success(isReviewed
          ? '评审已更新，已同步安全审计任务'
          : '需求评审已完成，已为安全人员创建安全审计任务');
      } else {
        message.success(isReviewed ? '评审信息已更新' : '需求评审已完成');
      }
      // 保存成功后导航回需求评审页面
      navigate('/requirements');
    } catch (error) {
      console.error('保存评审结果失败:', error);
      message.error('保存评审结果失败');
    } finally {
      setLoading(false);
    }
  };

  // 取消评审并返回
  const handleCancel = () => {
    navigate('/requirements');
  };

  // 按一级分类分组评审项
  const groupedItems = reviewItems.reduce<Record<string, ReviewItem[]>>((acc, item) => {
    if (!acc[item.firstCategory]) {
      acc[item.firstCategory] = [];
    }
    acc[item.firstCategory].push(item);
    return acc;
  }, {});

  // 获取一级分类列表
  const firstCategories = Object.keys(groupedItems);
  
  // 获取当前一级分类下的所有二级分类
  const [currentSecondCategories, setCurrentSecondCategories] = useState<string[]>([]);
  const [secondCategoriesLoading, setSecondCategoriesLoading] = useState(false);
  
  // 当一级分类变化时，获取对应的二级分类
  useEffect(() => {
    if (!selectedCategory) {
      setCurrentSecondCategories([]);
      // 不清空selectedSecondCategories，允许保留之前的选择
      return;
    }
    
    const fetchSecondCategories = async () => {
      try {
        setSecondCategoriesLoading(true);
        const data = await securityDesignApi.getSecondCategoriesByFirstCategory(selectedCategory);
        setCurrentSecondCategories(data);
        
        // 在获取到二级分类后，如果已有选中的二级分类，过滤并更新选择
        if (selectedSecondCategories.length > 0) {
          // 过滤出在当前一级分类中存在的二级分类
          const validSecondCategories = selectedSecondCategories.filter(cat => data.includes(cat));
          
          // 如果有效分类与之前选择的不同，更新选择
          if (validSecondCategories.length !== selectedSecondCategories.length || validSecondCategories.length === 0) {
            const missingCategories = selectedSecondCategories.filter(cat => !data.includes(cat));
            if (missingCategories.length > 0) {
              console.warn('以下二级分类在当前一级分类中不存在:', missingCategories);
            }
            // 更新为有效的分类
            if (validSecondCategories.length > 0) {
              setSelectedSecondCategories(validSecondCategories);
            } else {
              // 如果没有有效分类，可能是数据加载时序问题，延迟设置
              console.log('没有有效的二级分类选择，等待数据加载完成');
            }
          }
        }
      } catch (error) {
        console.error('获取二级分类失败:', error);
        message.error('获取二级分类失败，请稍后重试');
        // 如果获取失败，回退到客户端过滤方式
        const categories = new Set<string>();
        reviewItems.forEach(item => {
          if (item.firstCategory === selectedCategory) {
            categories.add(item.secondCategory);
          }
        });
        setCurrentSecondCategories(Array.from(categories));
      } finally {
        setSecondCategoriesLoading(false);
      }
    };
    
    fetchSecondCategories();
  }, [selectedCategory, reviewItems]);

  // 当currentSecondCategories变化时，检查是否需要更新selectedSecondCategories
  useEffect(() => {
    // 二级分类默认不选择，保持空数组状态
    // 注释掉自动恢复选择的逻辑
    /*
    // 如果currentSecondCategories有数据，尝试恢复或更新selectedSecondCategories
    if (currentSecondCategories.length > 0) {
      // 情况1：selectedSecondCategories为空，但currentSecondCategories有数据
      if (selectedSecondCategories.length === 0 && selectedCategory) {
        // 获取当前一级分类下已有的二级分类
        const existingSecondCategories = new Set<string>();
        reviewItems.forEach(item => {
          if (item.firstCategory === selectedCategory) {
            existingSecondCategories.add(item.secondCategory);
          }
        });
        const existingSecondCategoriesArray = Array.from(existingSecondCategories);
        
        if (existingSecondCategoriesArray.length > 0) {
          // 使用当前一级分类下的所有二级分类作为默认值
          const defaultSecondCategories = currentSecondCategories.filter(cat => existingSecondCategoriesArray.includes(cat));
          if (defaultSecondCategories.length > 0) {
            console.log('恢复二级分类选择:', defaultSecondCategories);
            setSelectedSecondCategories(defaultSecondCategories);
          }
        }
      }
      
      // 情况2：selectedSecondCategories有值，但可能需要根据currentSecondCategories过滤
      if (selectedSecondCategories.length > 0) {
        const invalidSelections = selectedSecondCategories.filter(cat => !currentSecondCategories.includes(cat));
        if (invalidSelections.length > 0) {
          // 过滤出有效的选择
          const validSelections = selectedSecondCategories.filter(cat => currentSecondCategories.includes(cat));
          if (validSelections.length > 0 && validSelections.length !== selectedSecondCategories.length) {
            console.log('更新二级分类选择:', selectedSecondCategories, '->', validSelections);
            setSelectedSecondCategories(validSelections);
          } else if (validSelections.length === 0) {
            // 如果没有有效选择，设置为当前所有可用分类
            console.log('没有有效的二级分类选择，使用所有可用分类');
            setSelectedSecondCategories(currentSecondCategories);
          }
        }
      }
    }
    */
  }, [currentSecondCategories]);

  // 监听selectedCategory变化，确保在加载已保存评审时正确恢复二级分类
  useEffect(() => {
    // 当selectedCategory变化且selectedSecondCategories不为空时
    // 可能是fetchReviewRecord刚刚设置了selectedCategory，需要确保currentSecondCategories同步
    if (selectedCategory && selectedSecondCategories.length > 0 && currentSecondCategories.length === 0) {
      // currentSecondCategories还没有数据，需要重新获取
      const fetchSecondCategories = async () => {
        try {
          setSecondCategoriesLoading(true);
          const data = await securityDesignApi.getSecondCategoriesByFirstCategory(selectedCategory);
          setCurrentSecondCategories(data);
        } catch (error) {
          console.error('获取二级分类失败:', error);
          // 如果获取失败，回退到客户端过滤方式
          const categories = new Set<string>();
          reviewItems.forEach(item => {
            if (item.firstCategory === selectedCategory) {
              categories.add(item.secondCategory);
            }
          });
          setCurrentSecondCategories(Array.from(categories));
        } finally {
          setSecondCategoriesLoading(false);
        }
      };
      
      fetchSecondCategories();
    }
  }, [selectedCategory, selectedSecondCategories]);

  // 当前一级分类和二级分类下的所有评审项名称
  const currentItemNames = useMemo(() => {
    if (!selectedCategory || selectedSecondCategories.length === 0) return [];
    const names = new Set<string>();
    reviewItems.forEach(item => {
      if (item.firstCategory === selectedCategory && selectedSecondCategories.includes(item.secondCategory)) {
        names.add(item.name);
      }
    });
    return Array.from(names);
  }, [selectedCategory, selectedSecondCategories, reviewItems]);

  // 生成评审结论
  const generateConclusion = async () => {
    if (selectedItems.length === 0) {
      message.warning('请至少选择一个评审项');
      return;
    }

    try {
      setLoading(true);
      const response = await requirementReviewApi.generateReviewConclusion({
        requirementId: parseInt(id || '0', 10),
        selectedItems
      });
      
      // 直接使用返回的文本作为Markdown内容
      setMarkdownContent(response);
      message.success('评审结论生成成功');
    } catch (error) {
      console.error('生成评审结论失败:', error);
      message.error('生成评审结论失败');
    } finally {
      setLoading(false);
    }
  };

  // 复制评审结论到剪贴板
  const handleCopyConclusion = async () => {
    try {
      if (!markdownContent) {
        message.warning('没有可复制的内容');
        return;
      }
      await navigator.clipboard.writeText(markdownContent);
      message.success('结论已复制到剪贴板');
    } catch (error) {
      console.error('复制失败:', error);
      message.error('复制失败，请手动复制');
    }
  };

  // 复制单个评审项内容到剪贴板
  const handleCopyItem = async (item: ReviewItem) => {
    const text = [
      `### ${item.name}`,
      `一级分类：${item.firstCategory}`,
      `二级分类：${item.secondCategory}`,
      `测试类型：${item.testType}`,
      '',
      '**需求描述**',
      item.requirementDescription || '-',
      '',
      '**场景描述**',
      item.scenarioDescription || '-',
      '',
      '**设计方案**',
      item.designSolution || '-',
      '',
      '**测试方案**',
      item.testSolution || '-',
    ].join('\n');

    try {
      await navigator.clipboard.writeText(text);
      message.success(`「${item.name}」已复制到剪贴板`);
    } catch (error) {
      console.error('复制评审项失败:', error);
      message.error('复制失败，请手动复制');
    }
  };

  // 检查分类下是否全部选中
  const isAllSelectedInCategory = (category: string) => {
    const categoryItems = reviewItems.filter(item => 
      item.firstCategory === category && 
      selectedSecondCategories.includes(item.secondCategory) &&
      (selectedItemNames.length === 0 || selectedItemNames.includes(item.name))
    );
    if (categoryItems.length === 0) return false;
    
    const selectedCategoryItems = categoryItems.filter(item => selectedItems.includes(item.id));
    return selectedCategoryItems.length === categoryItems.length;
  };

  // 检查分类下是否部分选中
  const isPartiallySelectedInCategory = (category: string) => {
    const categoryItems = reviewItems.filter(item => 
      item.firstCategory === category && 
      selectedSecondCategories.includes(item.secondCategory) &&
      (selectedItemNames.length === 0 || selectedItemNames.includes(item.name))
    );
    if (categoryItems.length === 0) return false;
    
    const selectedCategoryItems = categoryItems.filter(item => selectedItems.includes(item.id));
    return selectedCategoryItems.length > 0 && selectedCategoryItems.length < categoryItems.length;
  };

  return (
    <Layout style={{ minHeight: '100vh' }}>
      <Header style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', background: '#fff', padding: '0 24px', boxShadow: '0 2px 8px rgba(0, 0, 0, 0.1)' }}>
        <div style={{ display: 'flex', alignItems: 'center' }}>
          <Title level={3} style={{ margin: 0, color: '#1890ff' }}>需求评审系统</Title>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
          {requirement && (
            <Space size="middle">
              <Tag color="blue">需求: {requirement.name}</Tag>
              {requirement.project && <Tag color="green">项目: {requirement.project.name}</Tag>}
              {requirement.system && <Tag color="orange">系统: {requirement.system.systemName}</Tag>}
            </Space>
          )}
        </div>
      </Header>
      
      <Content style={{ padding: '24px', backgroundColor: '#f0f2f5' }}>
        <div style={{ maxWidth: 1400, margin: '0 auto', backgroundColor: 'white', padding: '24px', borderRadius: '8px', boxShadow: '0 2px 8px rgba(0, 0, 0, 0.1)' }}>
          {/* 页面标题和基本信息 */}
          <div style={{ marginBottom: '32px' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '16px' }}>
              <Title level={2} style={{ margin: 0 }}>需求评审</Title>
              {isReviewed && (
                <Tag color="success" icon={<CheckOutlined />} style={{ fontSize: '14px', padding: '6px 12px' }}>
                  已评审通过
                </Tag>
              )}
            </div>
            <Text type="secondary">请根据安全设计库选择需要评审的项目，并完成评审。</Text>
          </div>

          {/* 评审项选择区域 */}
          <Card title="选择评审项目" style={{ marginBottom: '24px' }}>
            <div style={{ marginBottom: '16px', display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '16px' }}>
              <div>
                <Text strong>选择一级分类：</Text>
                <Select
                  value={selectedCategory}
                  onChange={setSelectedCategory}
                  style={{ width: 300, marginLeft: '12px' }}
                  size="large"
                  placeholder="请选择一级分类"
                  suffixIcon={<DownOutlined />}
                >
                  {firstCategories.map((category, index) => (
                    <Option key={category} value={category}>
                      {index + 1}. {category}
                    </Option>
                  ))}
                </Select>
              </div>
              <Checkbox 
                checked={isAllSelectedInCategory(selectedCategory)}
                indeterminate={isPartiallySelectedInCategory(selectedCategory)}
                onChange={(e) => handleSelectAllInCategory(selectedCategory, e.target.checked)}
              >
                <Text strong>全选/取消全选</Text>
              </Checkbox>
            </div>
            
            {/* 二级分类选择 */}
            {selectedCategory && (
              <div style={{ marginBottom: '16px', display: 'flex', alignItems: 'center', gap: '12px' }}>
                <Text strong>选择二级分类：</Text>
                <Select
                  value={selectedSecondCategories}
                  onChange={setSelectedSecondCategories}
                  style={{ width: 300 }}
                  size="large"
                  placeholder={secondCategoriesLoading ? "加载中..." : "请选择二级分类"}
                  mode="multiple"
                  suffixIcon={<DownOutlined />}
                  loading={secondCategoriesLoading}
                  disabled={secondCategoriesLoading}
                >
                  {currentSecondCategories.map((category, index) => (
                    <Option key={category} value={category}>
                      {category}
                    </Option>
                  ))}
                </Select>
                <div>
                  <Button 
                    type="link" 
                    onClick={() => setSelectedSecondCategories(currentSecondCategories)}
                    size="small"
                  >
                    全选
                  </Button>
                  <Button 
                    type="link" 
                    onClick={() => setSelectedSecondCategories([])}
                    size="small"
                    style={{ marginLeft: '8px' }}
                  >
                    清空
                  </Button>
                </div>
              </div>
            )}

            {/* 名称选择 */}
            {selectedCategory && selectedSecondCategories.length > 0 && currentItemNames.length > 0 && (
              <div style={{ marginBottom: '16px', display: 'flex', alignItems: 'center', gap: '12px' }}>
                <Text strong>选择名称：</Text>
                <Select
                  value={selectedItemNames}
                  onChange={setSelectedItemNames}
                  style={{ width: 300 }}
                  size="large"
                  placeholder="请选择评审项名称"
                  mode="multiple"
                  suffixIcon={<DownOutlined />}
                >
                  {currentItemNames.map((name, index) => (
                    <Option key={name} value={name}>
                      {name}
                    </Option>
                  ))}
                </Select>
                <div>
                  <Button 
                    type="link" 
                    onClick={() => setSelectedItemNames(currentItemNames)}
                    size="small"
                  >
                    全选
                  </Button>
                  <Button 
                    type="link" 
                    onClick={() => setSelectedItemNames([])}
                    size="small"
                    style={{ marginLeft: '8px' }}
                  >
                    清空
                  </Button>
                </div>
              </div>
            )}

            {selectedCategory && (
              <div>
                {(() => {
                  const categoryItems = reviewItems.filter(item => 
                    item.firstCategory === selectedCategory && 
                    selectedSecondCategories.includes(item.secondCategory) &&
                    (selectedItemNames.length === 0 || selectedItemNames.includes(item.name))
                  );
                  // 按二级分类分组
                  const groupedBySecondCategory = categoryItems.reduce<Record<string, ReviewItem[]>>((acc, item) => {
                    if (!acc[item.secondCategory]) {
                      acc[item.secondCategory] = [];
                    }
                    acc[item.secondCategory].push(item);
                    return acc;
                  }, {});
                  
                  return Object.entries(groupedBySecondCategory).map(([secondCategory, items]) => (
                    <div key={secondCategory} style={{ marginBottom: '24px' }}>
                      <Title level={5} style={{ marginBottom: '16px', color: '#1890ff' }}>
                        {secondCategory}
                      </Title>
                      
                      <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                        {items.map(item => (
                          <Card 
                            key={item.id}
                            size="small"
                            style={{ 
                              borderLeft: selectedItems.includes(item.id) ? '4px solid #52c41a' : '4px solid #d9d9d9',
                              transition: 'all 0.3s'
                            }}
                            actions={[
                              <Button 
                                type="text" 
                                icon={<EyeOutlined />} 
                                onClick={() => toggleItemExpansion(item.id)}
                                size="small"
                              >
                                {expandedItems.includes(item.id) ? '收起' : '查看'}
                              </Button>,
                              <Button
                                type="text"
                                icon={<CopyOutlined />}
                                onClick={() => handleCopyItem(item)}
                                size="small"
                              >
                                复制
                              </Button>
                            ]}
                          >
                            <div style={{ display: 'flex', alignItems: 'flex-start', gap: '12px' }}>
                              <Checkbox 
                                checked={selectedItems.includes(item.id)}
                                onChange={(e) => handleItemChange(item.id, e.target.checked)}
                                style={{ marginTop: '4px' }}
                              />
                              
                              <div style={{ flex: 1 }}>
                                <div style={{ fontWeight: 'bold', marginBottom: '4px' }}>{item.name}</div>
                                <div style={{ fontSize: '12px', color: '#666', marginBottom: '8px' }}>
                                  测试类型: <Tag color="blue">{item.testType}</Tag>
                                </div>
                                
                                {expandedItems.includes(item.id) && (
                                  <div style={{ marginTop: '16px', paddingTop: '16px', borderTop: '1px solid #f0f0f0' }}>
                                    <Tabs defaultActiveKey="requirement" size="small">
                                      <TabPane tab="需求描述" key="requirement">
                                        <Text type="secondary">{item.requirementDescription}</Text>
                                      </TabPane>
                                      <TabPane tab="场景描述" key="scenario">
                                        <Text type="secondary">{item.scenarioDescription}</Text>
                                      </TabPane>
                                      <TabPane tab="设计方案" key="design">
                                        <Text type="secondary">{item.designSolution}</Text>
                                      </TabPane>
                                      <TabPane tab="测试方案" key="test">
                                        <Text type="secondary">{item.testSolution}</Text>
                                      </TabPane>
                                    </Tabs>
                                  </div>
                                )}
                              </div>
                            </div>
                          </Card>
                        ))}
                      </Space>
                    </div>
                  ));
                })()}
              </div>
            )}
          </Card>

          {/* 评审结论编辑区域 */}
          <Card title="评审结论编辑" style={{ marginBottom: '24px' }}>
            <div style={{ marginBottom: '16px' }}>
              <Space>
                <Button type="primary" icon={<EditOutlined />} onClick={generateConclusion}>
                  生成结论
                </Button>
                <Button type="default" onClick={() => setMarkdownContent("经评估不涉及安全需求")}>
                  生成不涉及安全结论
                </Button>
                <Button icon={<CopyOutlined />} onClick={handleCopyConclusion}>
                  复制结论
                </Button>
              </Space>
            </div>
            
            <LazyMDEditor
              value={markdownContent}
              onChange={setMarkdownContent}
              height={500}
              style={{ border: '1px solid #d9d9d9', borderRadius: '4px' }}
              previewOptions={{
                disallowedElements: ['style'],
                allowedIframeHostnames: []
              }}
            />
          </Card>

          {/* 操作按钮 */}
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '12px' }}>
            <Button onClick={handleCancel} size="large">取消</Button>
            <Button type="primary" onClick={handleSubmit} loading={loading} size="large">
              确认完成评审
            </Button>
          </div>
        </div>
      </Content>

      {/* 结论预览模态框 */}
      <Modal
        title="评审结论预览"
        visible={conclusionModalVisible}
        onCancel={() => setConclusionModalVisible(false)}
        footer={[
          <Button key="copy" type="primary" icon={<CopyOutlined />} onClick={handleCopyConclusion}>
            复制结论
          </Button>,
          <Button key="close" onClick={() => setConclusionModalVisible(false)}>
            关闭
          </Button>
        ]}
        width={900}
        destroyOnHidden
      >
          <div style={{ maxHeight: '600px', overflowY: 'auto' }}>
            <MarkdownPreview source={markdownContent} />
          </div>
        </Modal>
      </Layout>
  );
};

export default StartReviewPage;
