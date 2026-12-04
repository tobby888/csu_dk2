# csu-dk（Go 版）

一个妙妙道具。用户通过邮箱验证码登录，添加并验证学号后，系统自动完成每日打卡。

本仓库是 [Python 版 csu_dk](https://github.com/barkure/csu_dk) 的 Go 重写：接口、页面、数据库结构、配置项、
日志格式和各类提示文案都与原版保持一致，可以直接沿用原版的 `.env`、`data/csu_dk.db` 和 `data/master.key`。
在此之上新增了**注册码**和**管理后台**。

基于 Go 1.26、`net/http`、SQLite（[modernc.org/sqlite](https://modernc.org/sqlite)，纯 Go，无需 CGO）、
`html/template` 和 htmx。

## 启动

```bash
cp .env.example .env        # 至少填好 CSU_DK_ADMIN_EMAILS
go build -o csu-dk .
./csu-dk                    # HTTP + 调度器同进程
```

命令行：

```text
csu-dk                      启动服务
csu-dk db-init              按最新结构建库（已存在则只核对结构）
csu-dk db-check             核对当前库结构
csu-dk register-code [-n 数量] [-uses 每个可用次数] [-days 有效天数，0=永久] [-note 备注]
                            生成注册码（还没有管理员账号时用它）
csu-dk -h                   显示帮助
```

配置见 [`.env.example`](.env.example)。

## 注册码

- `CSU_DK_REQUIRE_REGISTER_CODE=true`（默认）时，**新邮箱**第一次登录必须在登录表单里填写注册码；
  已注册的用户、以及 `CSU_DK_ADMIN_EMAILS` 里的管理员邮箱不需要。
- 注册码与邮箱验证码在同一个事务里核销：注册码无效时，邮箱验证码不会被消耗，改正后可以直接重试。
- 每个注册码可设置可用次数、有效期和备注，可随时作废；使用记录（邮箱、IP、时间）可在后台查看。
- API：`POST /api/auth/verify` 的请求体新增可选字段 `registerCode`。

## 管理后台

用 `CSU_DK_ADMIN_EMAILS` 中的邮箱登录后访问 `/admin`（前台右上角也有入口）：

| 页面 | 内容 |
| --- | --- |
| 概览 `/admin` | 用户、账号、会话、今日打卡、等待确认、注册码、日志等统计；今日开启账号状态分布；近 14 天打卡趋势；调度租约、登录暂停、失败冷却、出口状态；运行配置摘要；最近错误和警告 |
| 用户 `/admin/users` | 全部用户及账号数、故障数、有效会话数、注册码、最近打卡 |
| 用户详情 `/admin/users/{id}` | 基本信息与注册码使用记录；全部会话（令牌摘要、浏览器、过期时间）；每个账号的完整状态（登录态、时段、楼栋坐标、等待确认、待发通知、最近 20 条记录）；与该用户相关的日志。可注销全部会话、删除用户、暂停/开启/立即打卡 |
| 账号 `/admin/accounts` | 全部打卡账号，可按学号/邮箱和状态（开启、暂停、故障、确认中、无登录态）筛选 |
| 打卡记录 `/admin/records` | 全站打卡记录，按结果、触发方式、学号、日期、账号筛选并分页 |
| 日志 `/admin/logs` | 全部结构化事件日志（已脱敏，与标准输出的 JSON 行一致），按事件、级别、关键字、账号、用户筛选并分页，可展开查看完整字段 |
| 注册码 `/admin/codes` | 生成、作废、删除注册码，查看每个注册码的使用者 |

事件日志写入数据库表 `event_logs`，超过 `CSU_DK_EVENT_LOG_RETENTION_DAYS`（默认 30 天）后由维护任务清理。
管理操作本身也会记入日志（`admin.*` 事件）。

## 与 Python 版的差异

- 图形验证码识别：Go 版不内置 ddddocr 模型，通过 `CSU_DK_OCR_CMD` 调用外部命令（stdin 图片、stdout 文本）。
  [`tools/ocr_helper.py`](tools/ocr_helper.py) 封装了 ddddocr，可直接使用；不配置时与原版未安装 ddddocr 的行为相同。
- 新增数据表 `register_codes`、`register_code_uses`、`event_logs`：旧库启动时会自动补建，不影响原有数据。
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
│       ├── accounts.go / auth.go          账号管理与邮箱登录
│       ├── checkin.go                     学校登录与打卡
│       ├── scheduler.go / stats.go        自动调度与公开统计
│       ├── buildings.go                   楼栋定位与坐标缓存
│       ├── db.go / schema.sql             数据访问与表结构
│       ├── config.go / crypto.go          配置与凭据加密
│       ├── csu_*.go                       学校接口客户端
│       ├── data/                          楼栋种子与捐赠名单
│       └── web/                           页面、邮件模板与静态资源
└── tools/ocr_helper.py             可选的验证码识别助手
```

## 测试

```bash
go vet ./...
go test ./...
CSU_USERNAME=学号 CSU_PASSWORD=密码 go run ./cmd/e2e http://127.0.0.1:8443   # 对运行中的服务做端到端检查
```

## 致谢

- 原版项目：[barkure/csu_dk](https://github.com/barkure/csu_dk)
- CAS 登录流程参考自 [@Dislink](https://github.com/Dislink)
- 界面使用 [htmx](https://htmx.org/)（MIT License）

## 许可证

[MIT](LICENSE)
