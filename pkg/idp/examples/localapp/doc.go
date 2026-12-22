// Package localapp 示例应用: 只用本地注册入口 (pkg/idp/localaccount) 的 JSON 接口应用。
// 第三方登录不在这个示例里: 要的话用第三方登录入口 (pkg/idp/sociallogin), 两个入口并排的样子见 signinapp ——
// 两种账号不互通; 放一张用户表时, 交给本地注册入口的读取只看本地账号 (localaccounttest.RunLocalView 核对)。
//
// 它演示应用要做的全部事情:
//   - 用户模型是应用自己的表 (users.go: 编号、用户名、只对验证过的邮箱唯一、角色、状态), 实现库要的几个小接口;
//     口令、流程状态、计数、码、会话、吊销纪元放进本地账号模块的表 (localaccount/sqlstore, SQLite)
//   - 迁移: 应用的表 + 库给的编号建表步骤 (Migrations); 启动时核对版本, 不够就拒绝启动
//   - 启动时建第一个管理员 (Admin.Bootstrap; 首次登录必须改口令 —— 这是登录后的待办)
//   - 登录过的设备的凭据存进 cookie (device_cookie.go): 别人连续输错锁不住它; 找回信里另有一个长链接, 新设备凭它走得通
//   - 注册、登录、找回、改邮箱 (近期认证不够新时先走一遍近期认证)、凭设定码设口令
//   - 会话用库管的那一块: refresh 在 HttpOnly、SameSite=Strict、Path 只到 /session/ 的 cookie 里, 每次续期轮换、
//     重放即吊销全部; access 令牌由应用签 (tokens.go), 每次请求按 iat 查吊销纪元
//   - 管理面 (写操作要近期认证): 建号 (不带口令) → 发设定码 (没配发信时交回给管理员转交; 别的管理员的只发到本人邮箱) →
//     本人凭码设口令; 封禁; 删人走注销编排; 至少留一个能用的管理员 (判断与改写是一条语句)
//   - 请求来源只信配置的可信代理, 代理的头格式不对时按代理的地址计, IPv6 按 /64 计 (source.go); 跨站的非安全请求一律拒绝
//     (http.CrossOriginProtection)
//   - 事件写进日志并按种类计数 (指标由事件派生)
//
// 发信用内存里的替身 (Outbox)。黑盒测试 (localapp_test.go 等) 经 HTTP 走一遍上面这些。
package localapp
