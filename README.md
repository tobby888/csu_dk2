# csu-dk（Go 版）

一个妙妙道具。用户在网页上用用户名和密码注册、登录（注册需要管理员发放的注册码），添加并验证学号后，系统自动完成每日打卡。不使用邮箱，也不需要配置任何邮件服务。

本仓库是 [Python 版 csu_dk](https://github.com/barkure/csu_dk) 的 Go 重写：打卡、调度、学校登录、账号管理的接口、页面、
数据库结构、配置项、日志格式和提示文案都与原版保持一致，可以直接沿用原版的 `data/csu_dk.db` 和 `data/master.key`。
不同之处在于：去掉了邮箱验证码登录和邮件通知，改为**网页用户名密码注册**；新增了**注册码**和**管理后台**。

基于 Go 1.26、`net/http`、SQLite（[modernc.org/sqlite](https://modernc.org/sqlite)，纯 Go，无需 CGO）、
`html/template` 和 htmx。

## 启动

```bash
cp .env.example .env
go build -o csu-dk .
./csu-dk register-code          # 生成第一个注册码
./csu-dk                        # HTTP + 调度器同进程
```

第一次部署：

1. 用 `csu-dk register-code` 生成注册码；
2. 打开网页，切到「注册」，填用户名、密码和注册码；
3. 把这个用户名写进 `.env` 的 `CSU_DK_ADMINS`，重启服务，即可访问 `/admin`，之后在后台发放注册码。

命令行：

```text
csu-dk                      启动服务
csu-dk db-init              按最新结构建库（已存在则只核对结构）
csu-dk db-check             核对当前库结构
csu-dk register-code [-n 数量] [-uses 每个可用次数] [-days 有效天数，0=永久] [-note 备注]
                            生成注册码
csu-dk set-password 用户名   重置网页登录密码（从标准输入读一行；直接回车则随机生成）
csu-dk -h                   显示帮助
```

配置见 [`.env.example`](.env.example)。

## 注册与登录

- 注册：用户名（3-32 位小写字母、数字、`_`、`.`、`-`，不区分大小写）+ 密码（8-128 位）+ 注册码。
  `CSU_DK_REQUIRE_REGISTER_CODE=true`（默认）时所有新用户都必须填注册码，包括管理员自己。
- 登录：用户名 + 密码。同一用户名连续输错 `CSU_DK_LOGIN_FAIL_MAX` 次、或同一 IP 输错
  `CSU_DK_LOGIN_FAIL_MAX_IP` 次后，暂停 `CSU_DK_LOGIN_FAIL_COOLDOWN` 秒；同一 IP 每天最多注册 `CSU_DK_REGISTER_DAILY_MAX` 个用户。
- 密码用 PBKDF2-SHA256（60 万次迭代、随机盐）保存，数据库里没有明文。
- 登录后在面板底部可以修改密码，修改后其他设备上的会话会退出。忘记密码请找管理员在后台「重置密码」，
  或在服务器上运行 `csu-dk set-password 用户名`。
- 注册码可设置可用次数、有效期和备注，可随时作废；用户名已被占用时注册码不会被消耗。使用记录（用户名、IP、时间）可在后台查看。
- API：`POST /api/auth/register`（`username`、`password`、`registerCode`），`POST /api/auth/login`（`username`、`password`），
  `POST /api/auth/password`（`currentPassword`、`newPassword`），`POST /api/auth/logout`，`GET /api/auth/me`。

### 从 Python 版迁移

用户名保存在原来的 `users.email` 列，旧库启动时会自动加上 `password_hash` 列。旧用户的用户名就是原来的邮箱，
但还没有密码，登录会提示联系管理员；管理员在后台用户详情页点「重置密码」（或 `csu-dk set-password 邮箱`）后即可登录，
之后用户可以自己修改密码。原版的邮件相关配置（`PLUNK_*`、`MAIL_FROM`、`CSU_DK_ALLOWED_EMAILS`、`CSU_DK_CODE_*`）不再使用，可以删除。

密码失效、打卡时段被学校调整等原本通过邮件发出的提醒，现在只体现在面板的账号状态和后台事件日志中。

## 管理后台

用 `CSU_DK_ADMINS` 中的用户名登录后访问 `/admin`（前台右上角也有入口）：

| 页面 | 内容 |
| --- | --- |
| 概览 `/admin` | 用户、账号、会话、今日打卡、等待确认、注册码、日志等统计；今日开启账号状态分布；近 14 天打卡趋势；调度租约、登录暂停、失败冷却、出口状态；运行配置摘要；最近错误和警告 |
| 用户 `/admin/users` | 全部用户（可按用户名搜索）及是否设置密码、账号数、故障数、有效会话数、注册码、最近打卡 |
| 用户详情 `/admin/users/{id}` | 基本信息与注册码使用记录；全部会话（令牌摘要、浏览器、过期时间）；每个账号的完整状态（登录态、时段、楼栋坐标、等待确认、最近 20 条记录）；与该用户相关的日志。可重置密码（新密码只在页面上显示一次）、注销全部会话、删除用户、暂停/开启/立即打卡 |
| 账号 `/admin/accounts` | 全部打卡账号，可按学号/用户名和状态（开启、暂停、故障、确认中、无登录态）筛选 |
| 打卡记录 `/admin/records` | 全站打卡记录，按结果、触发方式、学号、日期、账号筛选并分页 |
| 日志 `/admin/logs` | 全部结构化事件日志（已脱敏，与标准输出的 JSON 行一致），按事件、级别、关键字、账号、用户筛选并分页，可展开查看完整字段 |
| 注册码 `/admin/codes` | 生成、作废、删除注册码，查看每个注册码的使用者 |

事件日志写入数据库表 `event_logs`，超过 `CSU_DK_EVENT_LOG_RETENTION_DAYS`（默认 30 天）后由维护任务清理。
管理操作本身也会记入日志（`admin.*` 事件）。

## 与 Python 版的差异

- 图形验证码识别：Go 版不内置 ddddocr 模型，通过 `CSU_DK_OCR_CMD` 调用外部命令（stdin 图片、stdout 文本）。
  [`tools/ocr_helper.py`](tools/ocr_helper.py) 封装了 ddddocr，可直接使用；不配置时与原版未安装 ddddocr 的行为相同。
- 登录方式：去掉邮箱验证码登录、邮件通知和 Plunk 邮件服务，改为网页用户名密码注册登录（见上文）。`/api/auth/request-code`、`/api/auth/verify` 已移除。
- 新增数据表 `register_codes`、`register_code_uses`、`event_logs` 和 `users.password_hash` 列：旧库启动时会自动补建，不影响原有数据。
- 第三方库自身的报错文本（如网络错误、配置校验错误）为近似还原；HTML 的空白与转义细节和 Jinja2 略有不同。

## 项目结构

```text
.
├── main.go                         命令行入口
├── cmd/
│   ├── e2e/                        端到端检查（对应 tools/e2e.py）
│   └── sync-buildings/             楼栋坐标缓存检查（对应 tools/sync_buildings.py）
├── internal/
│   ├── pyjson/                     与 Python json/repr 一致的有序 JSON 与格式化
│   └── app/
│       ├── server.go / api.go / ui.go     HTTP 入口、API 与网页
│       ├── admin.go / admin_db.go         管理后台
│       ├── registercodes.go / eventlog.go 注册码与事件日志
│       ├── accounts.go / auth.go          账号管理与用户名密码登录
│       ├── checkin.go                     学校登录与打卡
│       ├── scheduler.go / stats.go        自动调度与公开统计
│       ├── buildings.go                   楼栋定位与坐标缓存
│       ├── db.go / schema.sql             数据访问与表结构
│       ├── config.go / crypto.go          配置与凭据加密
│       ├── csu_*.go                       学校接口客户端
│       ├── data/                          楼栋种子与捐赠名单
│       └── web/                           页面模板与静态资源
└── tools/ocr_helper.py             可选的验证码识别助手
```

## 测试

```bash
go vet ./...
go test ./...
CSU_USERNAME=学号 CSU_PASSWORD=密码 go run ./cmd/e2e http://127.0.0.1:8443   # 对运行中的服务做端到端检查（会临时注册 e2e-test 用户，结束后删除）
```

## 致谢

- 原版项目：[barkure/csu_dk](https://github.com/barkure/csu_dk)
- CAS 登录流程参考自 [@Dislink](https://github.com/Dislink)
- 界面使用 [htmx](https://htmx.org/)（MIT License）

## 许可证

[MIT](LICENSE)
