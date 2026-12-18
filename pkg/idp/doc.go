// Package idp 是 akasha 的身份内核, 做成别的 Go 程序也能导入的库
// (独立模块 github.com/bukahou/akasha/pkg/idp)。
//
// 入口是本包的 NewEngine: 调用方给一个 Config (签名私钥与在用公钥集、密钥、账号与协议状态的存储、
// 客户端名单、资源、上游、时长、语言、logger), 得到一个 Engine —— Register 把全部端点挂到 mux 上,
// Endpoints 列出协议端点的种类 (宿主据此配全局限流与跨源), Run 跑后台任务 (清理过期记录、刷新在用
// 公钥集、取上游的发现文档), Readiness 给出就绪检查项。库不读环境变量: Config 是结构体, 值从哪来
// 由调用方决定。
//
// 子包各管一件事: 协议核心 (op)、同意页与同意记录 (consent)、上游 broker (federation)、
// 托管的登录页 (login)、按网址认客户端 (clientmeta)、签名、验签与在用公钥集 (keys)、客户端名单 (client)、
// 资源登记 (resource)、账号规则 (account)、界面文案与语言协商 (i18n)、按键限流 (ratelimit)、
// RP 一侧的协议 (rp)、页面的安全响应头 (securityheaders)、协议状态的存储合在一起 (store)、
// HTTP 黑盒测试 (conformance: 任何宿主都能对着自己跑)。
// 各包之间的依赖方向由本目录的 arch_test.go 比对。
//
// 库不连数据库、不带数据库驱动与迁移工具: 要持久化的东西经子包里的小接口
// (account.Store、keys.KeyRegistry、op.GrantRecords、op.PairwiseSubStore、consent.Store) 交给调用方实现;
// 协议状态的几个存储由 store 包合成一个 store.Records。每种存储都有内存实现与契约测试
// (account/accounttest、store/storetest 逐个方法、op/optest 判定与存储合起来), 调用方的实现跑同一组。
// 日志写进 Config.Logger (nil = slog.Default()), 请求内的日志都带请求的 ctx。
// akasha 服务自己就是「库 + 外壳」: 外壳负责配置、数据库、表结构与进程, 用的是同一套接口。
//
// 本模块不引用 akasha 主模块; 依赖方向单向, 主模块用本模块。
package idp
