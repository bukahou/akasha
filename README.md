# Akasha

自研的 **OpenID Connect Provider / OAuth 2.0 授权服务器**，用 Go 实现。一个部署服务一个组织。

它做两件事：

1. **登录**：为部署者自己的应用提供第三方登录聚合与跨应用的统一身份编号。对下游应用它是 IdP，对上游（Google）它是联邦 broker。
2. **授权**：用户可以允许一个外部程序（例如 MCP 客户端）代表自己调用某个应用的接口；akasha 签一张只能用在那个应用上的访问令牌（RFC 8707 的 `resource`）。

> 名字取自「阿卡夏记录」——记载一切存在的档案。

## 边界

akasha 服务**不开本地账号**——没有注册页，没有找回密码，认证入口只有上游联邦。
接入的应用保留各自的本地账号体系，akasha 是它们登录页上的一个额外按钮。
把登录编进自己服务的应用用身份内核库里三个互相独立的入口（见下「应用的三个入口」）：第三方登录（`pkg/idp/sociallogin`）、
本地注册（`pkg/idp/localaccount`）、外部程序连接（`pkg/idp/mcpaccess`）。前两种账号不互通；给别的应用当登录服务的只有 akasha 服务。
akasha 服务自己不引用这三个入口（依赖方向测试守着）。

akasha **不保留登录态**：没有会话 cookie，也就没有单点登录。每一次 `/authorize` 都重新走一遍上游认证
（上游自己的会话通常让这一步只是一次选账号）。

用户表只承担一个职责：**跨应用的统一身份编号**。同一个上游账号对应同一个 akasha 账号；
签给每个应用的 `sub` 各不相同（pairwise），应用之间不能凭 `sub` 认出同一个人。
申请了邮箱（`email` scope）的应用之间，仍可按邮箱比对。

## 设计要点

- **RS256 非对称签名**：中枢独占私钥签发，下游经 `/jwks` 取公钥各自验签。在用的公钥集可以以数据库为准，也可以只认随部署挂载的公钥
- **强制 PKCE**：所有客户端都要求 `S256`，防前信道授权码截获
- **授权码与 refresh token 原子消费**：靠受影响行数判定；重放时整条令牌链一起作废
- **回调白名单精确匹配**：不做前缀或通配；本机回调（RFC 8252）只放宽端口
- **不透明凭证只存哈希**：授权码与 refresh token 入库前一律 SHA-256
- **客户端名单是文件**：随部署挂载、启动时校验，运行时没有写入它的路径
- **零凭证入库**：私钥只存挂载文件，配置全走环境变量
- **同意页**：用户点「允许」之后才签码；同意可以在「已授权的应用」页撤销。标了 `skip_consent` 的客户端（部署者自己的应用）登录与访问自己的资源时不问，申请别的应用的资源照样要问

## 架构

身份协议本身（发证、收证、同意、登录页）在 `pkg/idp`（一个单独的 Go 模块，见下），
由它的入口 `idp.NewEngine` 按依赖顺序把各包拼起来，函数经注入在包之间传递。
`cmd/akasha` 与 `internal/` 是 akasha 服务的外壳：配置、数据库、HTTP 服务、追踪与命令行。

`pkg/idp` 里的包与它们之间的依赖：

```
idp         akasha 服务的签发方 (idp.NewEngine: 一次装配, 对外只有一个 Engine) → 下面各包 (conformance、sociallogin、localaccount、mcpaccess 除外)
op          协议核心 (authorize / token / userinfo / end_session / revoke / 发现文档 / jwks)
            → consent / account / audit / client / keys / ratelimit / resource / rp
consent     同意页与同意记录、「已授权的应用」页、共用的提示页 → account / audit / i18n / securityheaders
federation  上游 broker (akasha 当 RP; 协议部分用 rp)         → account / audit / rp
audit       事件通知 (上游登录、同意、签发令牌)               → account
login       登录页、说明页、隐私政策 (纯渲染器)                → i18n
clientmeta  按网址认客户端 (取客户端的说明文档; 默认关)         → client / ratelimit
store       协议状态的存储合在一起 (Records)、内存实现、契约测试 → account / consent / op / sqlschema
            (store/sqlstore: database/sql 上的现成实现, SQLite 与 MySQL / TiDB; 不带驱动、不建表)
sociallogin 第三方登录入口 (应用画按钮; 不签发、不保存登录状态) → account / audit / federation / internal / rp
internal    后台任务的看守与就绪检查项 (idp 与 sociallogin 共用) → audit / federation
localaccount 本地注册入口 (只给门面与接口, 不给页面)            → account / audit / i18n / sqlschema
            (localaccount/sqlstore、memstore: 现成的存储; localaccount/redisstore 是单独的 Go 模块)
mcpaccess   外部程序连接入口 (应用给连上来的程序签令牌、自己核对; 不给页面)
            → account / audit / client / clientmeta / consent / federation / internal / op / resource / store
```

以下几个不依赖库里别的包：

```
account          账号规则 = 身份权威 (存储经接口 account.Store 由调用方实现)
client           客户端名单
conformance      HTTP 黑盒测试 (只经 HTTP 观察被测服务; 任何宿主都能跑)
i18n             界面文案与语言协商
keys             签名、验签、在用公钥集 (公钥登记簿经接口 keys.KeyRegistry 由调用方实现)
ratelimit        按键限流 (进程内)
resource         资源登记 (能给哪些应用接口签访问令牌)
rp               RP 一侧的协议 (跟任意 OIDC Provider 走一遍登录)
securityheaders  页面的安全响应头 (CSP)
sqlschema        编号的建表步骤、版本表与版本核对 (两个 sqlstore 共用)
```

`op` 的授权记录与 pairwise 映射（`op.GrantRecords`、`op.PairwiseSubStore`）、`consent` 的同意记录（`consent.Store`）
同样经接口由调用方实现，`store` 包把它们合成一个 `store.Records`，另给内存实现（`store.NewMemory`）。
这些接口只管存取（每个方法一条语句）；授权码只能用一次、重放作废整组、过期无效等判定在 `op` 里，不随存储实现变。
任何实现都要跑的契约测试：`account/accounttest`（账号存储）、`store/storetest`（逐个方法，用户编号由实现方给出）
与 `op/optest`（判定与存储合起来）。
现成的 `store/sqlstore` 用标准库 `database/sql` 实现 `store.Records` 与 `account.Store`（方言 SQLite 与 MySQL / TiDB）：
库不带 SQL 驱动、不建表；编号的建表步骤由 `Dialect.Migrations` 给出（已发布的步骤逐字节不变，库升级只追加），
由应用放进自己的迁移，启动时用 `CheckSchema` 核对版本。早先按 `RecordsSchema()` 整段语句建好表的库，
执行 `AdoptExistingSchema` 给的语句补登版本。

入口 `idp.NewEngine(idp.Config{…})` 校验配置并装配各包（不访问网络、不读写存储）；得到的 `Engine` 有
`Register(mux)`（挂上全部端点）、`Endpoints()`（协议端点的种类，宿主据此配全局限流与跨源）、
`Run(ctx)`（后台任务：清理过期记录、刷新在用公钥集、取上游的发现文档）、`Readiness()`（就绪检查项）。
上游由库按说明构造（`Config.Upstreams` 是 `federation.OIDCUpstream`，Google 用 `federation.Google`）。
库里的日志写进 `Config.Logger`，事件（上游登录、同意、签发令牌）交给 `Config.Events`。
`conformance.Run` 是 HTTP 黑盒测试，任何宿主都能对着自己的服务跑。

`Engine` 是 akasha 服务的签发方：授权请求停车后去库的登录页，每次都经上游登录，
回来后库自己续跑；同意页、「已授权的应用」页也是库的。端点挂在根下。账号的起名、准入与登录通知可以经
`Config.AccountPolicy` 换；签名私钥的生成与保存读回用 `keys` 包的 `GenerateSigningKey`、`MarshalPrivateKey` /
`ParsePrivateKey`、`MarshalPublicKeys` / `ParsePublicKeys`。

外壳：`cmd/akasha` 读配置、连库并核对表结构版本、建存储与在用公钥集、给出上游的说明，交给 `idp.NewEngine`，
再挂健康探针、套全局中间件、起服务；命令行子命令也在这里。`internal/` 下的包（`idp/` 开头的是 `pkg/idp` 里的包）：

```
storage      数据库连接、表结构迁移, 以及库里各存储接口的 GORM 实现
             → idp/account / idp/consent / idp/keys / idp/op / idp/store
server       HTTP 生命周期、全局中间件、健康探针              → idp/ratelimit / idp/securityheaders
telemetry    OpenTelemetry 追踪 (只读标准 OTEL_*)           → idp/ratelimit / server
config       环境变量配置                                    (不依赖任何内部包)
integration  只有测试: 库与外壳拼在一起、连真实数据库的端到端测试
```

依赖方向单向，由 `cmd/akasha/arch_test.go` 与 `pkg/idp/arch_test.go` 在测试里比对。
`op` 与 `federation` 是同一套 OIDC 概念的镜像两侧：前者发授权码给下游（当 Provider），
后者拿授权码找上游换（当 Relying Party），中间同为 `account` 裁决身份。

`pkg/idp`（`github.com/bukahou/akasha/pkg/idp`）不从环境变量读配置、不连数据库，也不带数据库驱动与迁移工具；
要持久化的东西经小接口交给调用方。akasha 服务在它上面加配置、数据库（`internal/storage` 里的实现）与 HTTP 服务。

### 应用的三个入口

| 应用想要的 | 用哪个包 |
|---|---|
| 登录页上「用 Google 登录」之类的按钮 | `pkg/idp/sociallogin` |
| 用户名或邮箱 + 口令，自己管账号 | `pkg/idp/localaccount` |
| 让 Claude 这类外部程序（MCP 客户端）代表用户调应用自己的 MCP 地址 | `pkg/idp/mcpaccess` |

三个入口互不引用，用一个、两个还是三个由应用定。`mcpaccess` 不管登录，只问「现在登录的是哪个账号」，
所以前两种账号、以至应用自己原有的账号都能用它。

应用的登录页上：自己画的「用 Google 登录」按钮（以后加别的上游 = 多配一项），旁边是「用户名或邮箱 + 口令」的表单
和「注册」「忘记口令」。这是两条互不相干的路。

**两种账号不互通**：第三方账号没有口令（谁都不能给它设，管理员也不能），本地账号不能绑上游；同一个邮箱可以在两边各有
一个账号，不合并、不互相找。两种账号放一张用户表时，交给本地注册入口的读取只看本地账号
（`localaccounttest.RunLocalView` 核对），交给第三方登录入口的 `account.Store` 只看第三方账号；注销各走各的入口。

**第三方登录**（`pkg/idp/sociallogin`）：`sociallogin.NewSocialLogin(cfg)` 装配；`Register` 挂上出发与回调两个端点，
`StartURL` 给按钮的地址，在上游登记的回调地址是 `<PublicURL><Mount>/federation/<上游名>/callback`。库核对回调
（state 绑定浏览器、PKCE、nonce、验 id_token），第一次登录自动建号（准不准由 `Policy.Admit` 定，不准时什么都不建；
也可以先建后审），每次登录按上游刷新邮箱、名字、头像；成功交给 `AfterSignIn`（应用建自己的会话），失败交给 `Failed`
（原因码）。注销：`DeleteAccount`（要「刚登录过」，默认 10 分钟）、`AdminDeleteAccount`。不签发令牌、不保存登录状态。

**本地注册**（`pkg/idp/localaccount`）：应用自己的账号（用户名、邮箱、口令）的注册、认证、找回、会话与管理，只给 Go 门面
（`localaccount.NewAccounts` → `SignIn`、`StepUp`、`Registration`、`Recovery`、`Password`、`Identifiers`、`Methods`、
`Sessions`、`Deletion`、`Admin`）与应用要实现的小接口，不给页面与 HTTP 处理器。用户模型（表、编号、角色、状态）归应用，
库只看 `account.User` 的几个字段。本模块不认识上游身份。

登录与近期认证是流程：每一步说下一步能做什么（只开口令、没有待办时一次调用就走完）。口令新哈希用 argon2id、
存量 bcrypt 登录时就地升级；内置常用口令表；失败按账号与来源两维计数；各种码只存 HMAC、一次性；
管理员不替别人定口令（发一次性的设定码，本人凭码自己设）；注销是一个编排（停用 → 清库里的数据 → 删用户 → 应用的业务数据）。
短期状态（流程、计数、码、会话、吊销纪元）每一样单独选后端：内存、SQL（SQLite、MySQL / TiDB）、Redis（单独的模块，Redis 7 起）。

**外部程序连接**（`pkg/idp/mcpaccess`）：`mcpaccess.NewMCPAccess(cfg)` 装配；`Register` 挂上授权、令牌、撤销三个端点与
两份发现文件，`Protect` 包住应用的 MCP 地址（核对令牌、来源与这次调用要的权限，用 `CallerFrom` 取出是哪个账号）。程序发起连接后，
用户在应用自己的登录页登录，再在应用自己的允许页点允许（`ContinueRequest` 给出要显示的内容，`Allow` / `Deny` 收下决定）。
程序按它的网址认（说明文件，默认一个都不信，信哪些网址前缀由应用列出）；令牌是随机串、每次调用查库，断开之后下一次调用就被拒。
`Connections`、`Disconnect`、`DisconnectAll`、`EraseUser` 给「已连接的程序」页、改口令与注销用。不签 `id_token`。

示例：`pkg/idp/examples/signinapp`（第三方登录与本地注册并排的页面应用：一张用户表放两种账号、两个适配层各看各的那一种、
各自注销；经 HTTP 的黑盒测试，第三方登录走假上游）；`pkg/idp/examples/localapp`（只用本地注册入口的 JSON 接口应用）；
`pkg/idp/examples/mcpapp`（在 `signinapp` 上面加外部程序连接：允许页、「已连接的程序」页与一个便签 MCP 服务；
`go run ./cmd/mcpapp` 在本机跑起来，可以拿真的程序连一次）。

`pkg/oidcrp` 是一个单独发布的 Go 模块：接 akasha（或任何 OIDC Provider）的 RP 一侧，给下游应用用。
它已并入 `pkg/idp/rp`（akasha 自己用的就是那一份），新接入的应用直接用 `pkg/idp/rp`。

### 一次登录的流程

```
应用 → 302 /authorize → 校验后停车, 原请求带进 /login?next=...
     → /federation/{provider}/start → 上游 → /federation/{provider}/callback
     → (需要时) /consent → 签发一次性授权码 → 302 回应用
应用后端 → POST /token (授权码 + PKCE verifier + 客户端凭证) → id_token / access_token
                                                               (+ 申请了 offline_access 时的 refresh_token)
```

**前信道**（浏览器跳转，只传一次性授权码）与**后信道**（服务器直连，传凭证与令牌）分开：
秘密不经过浏览器可见的路径。

## 快速开始

需要的 Go 版本以 `go.mod` 为准；数据库用 MySQL 协议（TiDB 或 MySQL 8）。

```bash
# 1. 建库并执行表结构迁移 (账号要有建表、改表权限)
#    COLLATE 不能省: 上游的用户编号与 client_id 区分大小写, 而 MySQL 8 默认的排序规则不区分
mysql -u root -p -e "CREATE DATABASE akasha DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin"
AKASHA_DB_DSN="..." go run ./cmd/akasha migrate up    # 查看状态: migrate status

# 2. 生成签名密钥
./scripts/genkey.sh ./signing-key.pem

# 3. 配置
cp .env.example .env && vim .env        # 填齐必填项 (见文件内注释)
set -a && source .env && set +a

# 4. 登记一个下游应用 (客户端名单是文件, 不是数据库表)
cp scripts/clients.example.yaml ./clients.yaml
openssl rand -hex 32 > secret.txt                   # client_secret: 交给下游应用
go run ./scripts/secrethash < secret.txt            # 输出填进 secret_hash (人编的短 secret 改用 scripts/bcryptgen)
vim ./clients.yaml                                  # 填 client_id / name / redirect_uris
go run ./cmd/akasha validate-clients ./clients.yaml # 与启动同一套校验, 先自查
go run ./cmd/akasha validate-config                 # 检查当前环境里的配置

# 5. 运行
go run ./cmd/akasha
curl -s localhost:9100/.well-known/openid-configuration | jq
```

## 子命令

| 子命令 | 说明 |
|---|---|
| `akasha` | 启动服务（只有不带任何参数时才启动） |
| `akasha help` | 列出全部子命令（`-h`、`--help` 同） |
| `akasha version` | 打印版本号（构建时由 `-ldflags "-X main.version=…"` 注入，没注入时是 `dev`） |
| `akasha validate-config` | 用与启动相同的校验检查当前环境里的配置（不连库、不访问上游） |
| `akasha validate-clients <clients.yaml>` | 校验客户端名单 |
| `akasha validate-resources <resources.yaml> <clients.yaml>` | 校验资源登记 |
| `akasha migrate <status\|up>` | 表结构迁移：查看状态 / 执行未执行的迁移（服务启动时只核对版本，不自动迁移） |
| `akasha public-keys diff` | 对比挂载的公钥集与数据库里在用的公钥（只读） |
| `akasha account <find\|delete>` | 按邮箱找账号（只读）；删除一个账号的全部数据（默认只预览，加 `--confirm` 才删） |

第一个参数不是上表里的子命令、或子命令的参数个数不对时，打印用法并以退出码 2 退出，不启动服务。

## 端点

| 端点 | 说明 |
|---|---|
| `GET /.well-known/openid-configuration` | 发现文档 |
| `GET /.well-known/oauth-authorization-server` | 同一份元数据（RFC 8414 的地址） |
| `GET /jwks` | 在用公钥集（下游验签用） |
| `GET /authorize`、`POST /authorize` | 授权入口（code + PKCE；带 `resource` 时是给某个应用接口的授权；带 `id_token_hint` 时回来的不是同一个人就不签） |
| `POST /token` | 令牌端点（`authorization_code` / `refresh_token`） |
| `GET`、`POST /userinfo` | 用 access_token 换用户资料 |
| `GET`、`POST /end_session` | RP 发起的登出：只负责把人送回登记过的地址；不回跳时显示已登出页（按 `ui_locales` 挑语言） |
| `POST /revoke` | 客户端作废自己的 refresh token（RFC 7009）；交来的是自己的访问令牌时回 `unsupported_token_type`（收不回，到期为止） |
| `GET /federation/{provider}/start`、`/callback` | 上游联邦往返 |
| `GET`、`POST /consent` | 同意页 |
| `GET /account/authorized-apps`、`POST …/revoke` | 已授权的应用：查看与撤销 |
| `GET /`、`GET /login`、`GET /privacy` | 说明页 / 登录入口 / 隐私政策 |
| `GET /healthz`、`GET /readyz` | 存活探针（不查依赖）/ 就绪探针（查数据库与签名公钥；上游没就绪只标明，不算未就绪） |

## 配置

全部经环境变量，`.env.example` 有逐项说明。必填项缺失、为空或只有空白字符都会拒绝启动。

| 变量 | 含义 | 默认值 |
|---|---|---|
| `AKASHA_ISSUER` | 写进每张令牌的 `iss`，上线后不可更改 | 必填 |
| `AKASHA_DB_DSN` | 数据库连接串 | 必填 |
| `AKASHA_CLIENTS_FILE` | 客户端名单 | 必填 |
| `AKASHA_PAIRWISE_SALT` | 计算 pairwise `sub` 的密钥，至少 32 字节；丢了或换了，所有下游的用户关联失效 | 必填 |
| `AKASHA_GOOGLE_CLIENT_ID` / `_CLIENT_SECRET` | Google 上游的客户端凭证 | 必填 |
| `AKASHA_ADDR` | 监听地址 | `:9100` |
| `AKASHA_RESOURCES_FILE` | 资源登记 | 不配 = 没有资源 |
| `AKASHA_CLIENT_METADATA_TRUSTED_PREFIXES` | 按网址认客户端时信任的网址前缀（逗号分隔） | 不配 = 不按网址认 |
| `AKASHA_DEFAULT_LOCALE` | 页面语言都认不出时用的语言 | `en` |
| `AKASHA_OPERATOR_NAME` | 部署者的名称，显示在登录页、说明页与隐私页上 | 不配 = 页面不指名 |
| `AKASHA_OPERATOR_CONTACT_EMAIL` | 隐私页上「查询、更正、删除账号信息」的联系邮箱（必须正好是一个地址） | 不配 = 隐私页不显示那一句 |
| `AKASHA_SIGNING_KEY_PATH` | 签名私钥（PEM） | `./signing-key.pem` |
| `AKASHA_PUBLIC_KEY_SOURCE` | 在用公钥集以哪里为准：`database` / `compare` / `mounted`。以数据库为准时，当前私钥的公钥在库里已停用就拒绝启动 | `database` |
| `AKASHA_ADDITIONAL_PUBLIC_KEYS_FILE` | 附加公钥文件：除当前私钥的公钥之外还要公布并认可的公钥（轮换的上一把或下一把） | 不配 = 没有 |
| `AKASHA_FEDERATION_TTL` | 一次上游往返的有效期 | `10m` |
| `AKASHA_ID_TOKEN_TTL` / `_ACCESS_TOKEN_TTL` / `_REFRESH_TTL` / `_AUTH_CODE_TTL` | 各种令牌与授权码的有效期：都不短于 1 秒，授权码最长 10 分钟，访问令牌最长 24 小时，超出拒绝启动 | `10m` / `1h` / `720h` / `60s` |
| `AKASHA_REFRESH_MAX_LIFETIME` | 一条 refresh 链从第一次签发起的总寿命 | `2160h` |
| `AKASHA_REFRESH_REUSE_GRACE` | 续期的重用宽限：刚换掉的 refresh 在这段时间内又来，交回已经发过的同一张，不当重放（`1s`–`1m`） | `0s` = 不开 |
| `AKASHA_RATE_LIMIT_ENABLED` | 应用内限流的总开关 | `true` |
| `AKASHA_RATE_LIMIT_MAX_KEYS` | 每一类限流表最多记多少个键 | `10000` |
| `AKASHA_RATE_LIMIT_{TOKEN,CLIENT,USERINFO,PUBLIC,BROWSER}_{RATE,BURST}` | 各类端点的每秒平均放行数与突发上限（每个实例各算各的） | 见 `.env.example` |
| `AKASHA_TRUSTED_PROXY_HEADER` / `_NETWORKS` | 在反向代理后面时：来源地址在哪个请求头、代理在哪些网段（两项都配才读请求头） | 不配 = 用连接的对端地址 |
| `AKASHA_DB_LOG_LEVEL` | 数据库日志级别：`silent` / `error` / `warn` / `info` | `warn` |
| `OTEL_*` | 追踪按 OpenTelemetry 的标准环境变量配置；没配导出端点时不启用 | 不启用 |

换签名私钥（公钥集以数据库为准时）按这个次序：

1. 给**所有部署的所有实例**换上新私钥并重启。新公钥启动时自动登记，别的实例 30 秒内公布它。
2. 再停用旧的那一把（给 `signing_keys` 里它那一行写 `retired_at`）。平时等它签的令牌都过期；私钥泄漏时第 1 步做完就停用。

停用只对已经换过私钥的实例生效：还拿着旧私钥的实例会继续公布它、继续用它签（日志 `event=keyset.rejected`），重启时才拒绝启动。所以私钥泄漏时也要先换私钥，只停用公钥止不住；漏换一处，那一处签的令牌照样有效。

## 测试

```bash
go test -short ./...                 # 只跑不需要数据库的测试
AKASHA_TEST_DB_DSN="..." go test -race -count=1 ./...   # 全部测试
(cd pkg/idp && go test -race -count=1 ./...)           # 嵌套模块单独跑 (身份内核库, 不需要数据库)
(cd pkg/idp/examples && IDP_TEST_MYSQL_DSN="..." IDP_TEST_TIDB_DSN="..." go test -race -count=1 ./...)
                                                       # 不发布的嵌套模块: 示例应用、两个 sqlstore 在 SQLite、MySQL 8、TiDB 上的契约测试
(cd pkg/idp/localaccount/redisstore && IDP_TEST_REDIS_ADDR="..." go test -race -count=1 ./...)  # 单独的模块: Redis 上的契约测试
(cd pkg/oidcrp && go test -race -count=1 ./...)        # 嵌套模块单独跑
```

- 需要数据库的测试不会静默跳过：没设 `AKASHA_TEST_DB_DSN` 就失败，只有 `-short` 才跳过。
- HTTP 黑盒测试在库里（`pkg/idp/conformance`）；`cmd/akasha` 的 `TestConformance` 对着进程内起的完整 akasha
  （真实的临时库、假的上游）跑它，库里的 `TestConformance_内存存储的宿主` 对着只用库装起来的
  `idp.Engine`（内存存储、假的上游）跑它。`pkg/idp/examples/signinapp` 的黑盒测试经 HTTP 走一遍两种登录并排的各条路（含两种账号
  不互通、各自注销），`pkg/idp/examples/localapp` 的走一遍本地账号的各个流程，
  `pkg/idp/examples/mcpapp` 的用官方 Go 开发包当程序，走一遍连接、调用、补权限、断开、停用与注销。
- `pkg/idp/examples` 是不发布的嵌套模块（自带 `go.mod`，不打 tag，库不引用它）：SQL 驱动只在它的依赖里。
  它的带库测试与 Redis 的测试同一个规矩：没配连接就失败，只有 `-short` 才跳过；MySQL / TiDB 上每次测试另建
  `akasha_scratch_` 开头的临时库，结束时删掉。
- `AKASHA_TEST_DB_DSN` 指向一个 MySQL 协议的数据库服务（流水线里用 TiDB，`internal/storage` 另在 MySQL 8 上跑一遍）。连接串里的那个库不读也不写：测试都在自己新建的、
  名字以 `akasha_scratch_` 开头的临时库里跑（表结构由程序里的迁移建出），结束时删掉，所以这个账号要有建库、删库的权限。
- 依赖都在 `go.mod` / `go.sum` 里，模块缓存齐全时加 `GOPROXY=off` 也能构建和测试。
- 页面有基准文件（各包 `testdata/golden/<页面>.<语言>.html`，可直接在浏览器里打开），测试逐字节比对。
  有意改了页面之后用 `(cd pkg/idp && AKASHA_UPDATE_GOLDEN=1 go test ./<包> -run TestPages_基准)` 重写，再看 `git diff`。

## 技术选型

标准库 `net/http` + `html/template`；GORM（MySQL 协议）；`golang-jwt/v5`；`coreos/go-oidc` + `x/oauth2`（上游一侧）；
`caarlos0/env`；`log/slog`；goose（表结构迁移）；OpenTelemetry（追踪）。散件组合，不用框架全家桶。
表结构用带版本号的迁移文件管理（`internal/storage/migrations/`），`akasha migrate up` 由人执行，
服务启动时只核对版本，不调用 `AutoMigrate`。`scripts/schema.sql` 是迁移之后的结构抄本，只供阅读。

## License

MIT
