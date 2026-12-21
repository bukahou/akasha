package idp

// Run 的后台任务的名字 (事件的 Reason; 字符串值稳定)。上游发现的任务名是 background.TaskUpstreamDiscovery;
// 看守 (panic 拦下、退避重启) 在 internal/background, 与第三方登录入口共用。
const (
	taskJanitor    = "janitor"
	taskPublicKeys = "public_keys"
)
