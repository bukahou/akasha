// Package idp 是 akasha 的身份内核, 做成别的 Go 程序也能导入的库
// (独立模块 github.com/bukahou/akasha/pkg/idp)。
//
// 子包各管一件事: 协议核心 (op)、同意页与同意记录 (consent)、上游 broker (federation)、
// 托管的登录页 (login)、按网址认客户端 (clientmeta)、签名、验签与在用公钥集 (keys)、客户端名单 (client)、
// 资源登记 (resource)、账号规则 (account)、界面文案与语言协商 (i18n)、按键限流 (ratelimit)、
// RP 一侧的协议 (rp)、页面的安全响应头 (securityheaders)、协议状态的存储合在一起 (store)。
// 各子包之间的依赖方向由本目录的 arch_test.go 比对。
//
// 库不从环境变量读配置、不连数据库、不带数据库驱动与迁移工具: 要持久化的东西经子包里的小接口
// (如 account.Store、keys.KeyRegistry、op.GrantRecords、consent.Store) 交给调用方实现,
// 协议状态的几个存储由 store 包合成一个 store.Records, 另有内存实现与契约测试 (store/storetest 逐个方法、
// op/optest 判定与存储合起来)。akasha 服务自己就是「库 + 外壳」:
// 外壳负责配置、数据库、表结构与进程, 用的是同一套接口。
//
// 本模块不引用 akasha 主模块; 依赖方向单向, 主模块用本模块。
package idp
