## PR 信息

- 任务编号：TODO-0xx（对应 `TODO.md` 台账条目）
- 分支：`<type>/todo-0xx-<slug>` → `main`

## 合并前自查

- [ ] 标题符合 Conventional Commits：`<type>: 描述（TODO-0xx）`
- [ ] `TODO.md` 已回写：状态、完成内容、验证结果，「提交记录」追加一行
- [ ] 已运行相关测试/构建（命令与结果记录在台账）
- [ ] 无敏感信息（密钥 / 密码 / 内网地址 / 离线包 / 数据库文件）
- [ ] 残留事项已写入台账「残留」或另立新编号

> 仓库合并策略为 squash-only，合并后远程分支自动删除；本地定期 `git fetch --prune`。
