# customer-service working notes

## 2026-04-07 07:46 UTC
- mobile-admin.html：补上移动端会话速览面板 `conversationQuickSummary`，避免详情加载时报空节点。
- mobile-admin.html：新增 `mobileSummaryText` 与“复制摘要”按钮，接入 `/api/admin/conversations/:id/summary`。
- mobile-admin.html：修正移动端发送回复接口，从不存在的 `/api/admin/reply` 改为已存在的 `/api/admin/message`。
- mobile-admin.html：补齐移动端内部备注输入框、文件上传输入框、上传状态提示，并接入 `/api/admin/internal-note`、`/api/admin/upload`。
- mobile-admin.html：增强文件消息展示，补充文件类型/大小信息，并给回复、内部备注、上传动作补实时成功/失败反馈。
- mobile-admin.html：新增移动端快捷操作，支持跳到最新访客消息、复制会话ID、复制访客ID。
- mobile-admin.html：新增移动端列表筛选开关，支持仅未读、仅待回复。
- 下一步：继续补移动端会话列表的信息密度与优先级识别，仍然围绕移动客服工作台补齐桌面端关键闭环。
