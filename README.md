# Customer Service MVP

一个自托管的轻量客服系统 MVP，当前已支持：

- 访客端发起会话
- 访客发送消息
- 后台查看会话列表
- 后台查看消息记录
- 管理员回复消息
- 会话筛选（open / closed）
- 未读消息计数
- 指派客服
- 关闭 / 重新打开会话
- 会话搜索
- 统计卡片
- 标签 / 内部备注
- 批量状态 / 优先级 / 指派 / 标签 / 置顶操作
- 最新访客消息实时提醒 / 快速跳转
- 访客资料（手机号 / 邮箱 / 来源 / 引荐页 / 备注）
- 会话处理时间线 / 操作轨迹
- 快捷回复增强（搜索 / 分类 / 常用收藏）
- 客服工作量统计 / 简易报表
- 消息内容检索（综合搜索 / 仅搜消息）
- 会话列表交互增强（状态徽标 / 紧凑模式 / 来源展示 / 优先级可视化 / 首响与等待时长）
- 当前会话处理重点摘要栏（含最后访客消息 / 最后客服回复）
- 消息区时间分隔展示
- 会话列表消息方向提示（访客最后发言 / 客服最后回复 / 首次未处理状态 / 回复阶段标签 / 来源设备压缩展示 / 更新时间区分 / 首屏排布优化）
- SLA 超时统计 / 筛选
- 健康检查
- 动态签名管理员 token
- 后台可视化系统设置（默认客服 / 待回复 SLA / 刷新频率 / 实时轮询频率）
- 客服资料 / 在线状态 / 值班面板
- 管理员工作台偏好持久化（筛选条件 / 搜索 / 排序 / 紧凑模式）
- 会话稍后处理（snooze）与回队列展示
- 会话内部备注流（仅客服可见，支持交接班记录）
- 热门标签 / 会话标签一键点击筛选
- 会话关注（watch）与仅关注筛选
- 多账号后台基础版（账号、角色、显示名、启用状态）
- 基础角色权限拦截（账号管理 / 系统设置 / 导出）
- 会话认领 / 抢单 / 转交基础流程

## 启动

```bash
npm install
npm start
```

运行后可用下面命令做快速自检：

```bash
npm run check
```

默认监听：`http://127.0.0.1:3400`

- 访客端：`/visitor.html`
- 登录页：`/`
- 后台：`/admin.html`

## 环境变量

见 `.env.example`：

- `PORT`
- `MONGO_URL`
- `DB_NAME`
- `ADMIN_USER`
- `ADMIN_PASS`
- `ADMIN_TOKEN_SECRET`
- `TOKEN_EXPIRE_MS`
- `DEFAULT_AGENT`
- `WAITING_SLA_MS`（待回复超时阈值，默认 10 分钟）

### 安全建议

- 生产环境务必修改 `ADMIN_PASS`
- 生产环境务必设置强随机 `ADMIN_TOKEN_SECRET`
- 如需更短会话时长，可调小 `TOKEN_EXPIRE_MS`

## systemd

示例服务文件：`customer-service.service`

部署：

```bash
cp customer-service.service /etc/systemd/system/customer-service.service
systemctl daemon-reload
systemctl enable --now customer-service
systemctl status customer-service
```

## 当前状态

这是 MVP，不含：

- WebSocket 实时推送
- 客服权限分级
- 文件上传
- 真正多坐席权限体系
- 完整审计日志

但当前已经可以跑通一套基础客服消息闭环。

## 公网直连（当前可用）

当前已验证可以直接通过端口访问：

- 访客端：`http://103.23.148.126:3400/visitor.html`
- 后台登录：`http://103.23.148.126:3400/`
- 后台页：`http://103.23.148.126:3400/admin.html`
- 健康检查：`http://103.23.148.126:3400/api/health`

> 由于 `hk.jsvpn999.shop` 当前被 OpenClaw 控制台占用，客服系统暂时优先走独立端口入口。
