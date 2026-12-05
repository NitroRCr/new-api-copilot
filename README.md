# New-API Copilot

面向 [new-api](https://github.com/QuantumNous/new-api) 的外部智能管理与风控服务（Go + SQLite + Vue 3 Material 3 WebUI），支持 Docker Compose 单容器部署。

## 核心功能

1. **智能风控（反多号薅羊毛）**
   - 两阶段增量扫描：新注册用户准入扫描 + 首次产生请求后补充 API Key / 模型特征复检。
   - 程序化特征与图关联：Gmail 去点/去 `+alias` 归一化、临时邮箱域名识别、随机乱码用户名/Token 识别、GitHub API 精确注册时间/仓库数查询（带本地缓存）、同 IP / `/24` 网段 / 同归一化邮箱 / 同 UA 历史滥用关联。
   - LLM 结构化研判：规则分超阈值才调用独立 OpenAI 兼容 LLM 综合裁决。
   - 硬性安全护栏：绝不操作已充值用户（`quota + used_quota <= 初始赠送 + ε` 额度上限 + 单用户 `LogTypeTopup` 日志校验）、绝不操作管理员或白名单用户、10 分钟熔断上限、支持 **Dry-Run 观察模式** 与 **一键回滚+加白**。
   - 自动化处置：通过 `POST /api/user/manage` (`action: "add_quota", mode: "override", value: 0`) 清零余额（无需二次安全验证），并可选写入用户 `remark` 备注。

2. **异常监测与提醒**
   - 以用户最终结果为口径：按 `request_id` 聚合，渠道 fallback 后最终成功不计入失败；识别 `LogTypeError`、流式异常结束（`timeout` / `eof` / `scanner_error` / `panic`）以及长时间无输出导致的卡死 `client_gone`。
   - 网关存活探针（`/api/status`）+ 可选同机宿主机 CPU / 内存 / 磁盘采集（也可关闭，退回 new-api 内置 `/api/performance/stats`）。
   - SMTP 邮件告警（支持隐式 TLS 465 / STARTTLS 587、同类告警冷却防抖、可选 LLM 根因摘要）。

3. **上游余额监控**
   - 定期检测支持数值余额查询的启用渠道，持久化余额时序快照。
   - 自动剔除充值跳变，计算小时消耗速率与预计可用时间（Runway / ETA）。
   - 支持全局默认与单渠道覆盖的「静态余额 + 动态剩余小时数」双阈值提醒。

## 快速开始（Docker Compose）

1. 在 new-api 后台为管理员账号创建一个 Access Token，建议授予以下 scope：
   `user:read`, `user:write`, `log:read`, `audit:read`, `channel:read`, `channel:operate`（如需读取 new-api 性能/节点接口，需 Root 账号额外授予 `ops:read`）
2. 复制环境变量并修改密码：
   ```bash
   cp .env.example .env
   ```
3. 启动服务：
   ```bash
   docker compose up -d --build
   ```
4. 访问 `http://<host>:8090` 登录 WebUI，在「系统设置」中配置 new-api、LLM 和 SMTP 并点击测试。
   > 风控默认开启 **观察模式（Dry-Run）**，建议先观察 1~2 天确认研判准确后再关闭 Dry-Run 开启自动清零。
