# FAQ 知识库接入企业微信客服部署说明（方案A）

## 已新增能力

- FAQ 知识库 CRUD API
- FAQ 搜索 API
- AI 基于 FAQ 自动回答 API
- 企业微信客服回调 URL：`/api/wecom/kf/callback`
- 企业微信客服消息同步 `sync_msg`
- 企业微信客服文本回复 `send_msg`
- AI 低置信度 / 风险关键词自动转人工
- 企业微信会话接入现有客服后台
- 人工客服回复时自动回传企业微信

## 需要填写的环境变量

```env
PUBLIC_BASE_URL=https://你的域名

WECOM_CORP_ID=
WECOM_KF_SECRET=
WECOM_KF_TOKEN=
WECOM_KF_ENCODING_AES_KEY=
WECOM_KF_OPEN_KFID=

AI_BASE_URL=
AI_API_KEY=
AI_MODEL=deepseek-chat
AI_AUTO_REPLY_ENABLED=true
AI_CONFIDENCE_THRESHOLD=0.75
AI_FALLBACK_MESSAGE=这个问题我需要帮您转人工确认，请稍等。
AI_RISK_KEYWORDS=退款,投诉,报警,律师,发票,合同,验证码,密码,冻结,封号,赔偿,价格,优惠,账单,财务
```

## 企业微信后台配置

企业微信客服回调地址：

```text
https://你的域名/api/wecom/kf/callback
```

填写同一组：

```text
Token = WECOM_KF_TOKEN
EncodingAESKey = WECOM_KF_ENCODING_AES_KEY
```

## 管理接口

所有 `/api/admin/*` 需要后台登录 token。

### FAQ

```text
GET    /api/admin/faqs
POST   /api/admin/faqs
DELETE /api/admin/faqs/:id
POST   /api/admin/faqs/search
```

### AI

```text
GET  /api/admin/ai/settings
POST /api/admin/ai/settings
POST /api/admin/ai/answer
GET  /api/admin/ai/logs
```

## 自动回复逻辑

1. 企业微信推送客服事件到 `/api/wecom/kf/callback`。
2. 系统解密事件，调用企业微信 `sync_msg` 拉取消息。
3. 文本消息进入现有会话系统。
4. 检索 FAQ。
5. 如果分数 >= `AI_CONFIDENCE_THRESHOLD` 且无风险关键词，AI 自动回复。
6. 如果分数低或命中风险关键词，标记 `need_human=true`，进入人工客服后台。
7. 人工客服从后台回复时，系统调用企业微信客服 `send_msg` 发回客户。

## 上线检查

```bash
npm install
node --check server/index.js
npm run check
npm start
```

健康检查：

```text
GET /api/health
```



## FAQ 批量导入

后台右侧「FAQ 知识库 / AI 客服」支持批量导入。

支持 JSON 数组：

```json
[
  {
    "question": "怎么充值？",
    "aliases": ["如何充值", "充值入口在哪"],
    "answer": "请进入首页点击充值按钮，选择金额后完成支付。",
    "category": "充值支付",
    "tags": ["充值", "支付"]
  }
]
```

也支持每行 CSV/TSV 简单格式：

```text
问题,答案,分类,标签
怎么充值？,请进入首页点击充值按钮完成支付。,充值支付,充值|支付
```

导入模式默认 `upsert`：同名 question 会更新，不同 question 会新增。

## 后台标识

企业微信会话会在列表显示：

- `企业微信`
- `AI待人工`
- `AI已回复`

当前处理重点里也会显示渠道和 AI 状态。


## 自检和统计接口

后台右侧新增：

- `企业微信自检`：检查企业微信和 AI 环境变量是否填全，AESKey 是否合法，并显示回调 URL。
- `FAQ命中统计`：查看最近 7 天问题总数、自动回复数、转人工数、高频问题、常转人工问题、FAQ 命中排行。

接口：

```text
GET /api/admin/wecom/status
GET /api/admin/ai/stats?days=7
POST /api/admin/wecom/send-test
```

上线前重点看 `/api/admin/wecom/status`：

```text
ready=true 才表示企业微信 + AI 参数都填完。
```

如果只是先跑系统，参数留空也可以，客服后台和 FAQ 管理仍能正常使用。
