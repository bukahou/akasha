package op

// 留痕日志的事件名 (固定, 便于检索)。
//
// 字段里没有令牌、授权码、密钥, 也没有内部用户编号; 认人用的是记录编号
// (同意记录的行号由同意页记) 或应用看到的 sub。
const (
	// eventAuthorizeRejected 授权请求没走到签码就失败了 (客户端认不出、回调对不上、
	// 资源没登记、参数不合规等); reason 是回投给客户端的错误码
	eventAuthorizeRejected = "authorize.rejected"
	// eventConsentReused 已有的同意覆盖了这次请求, 没再问
	eventConsentReused = "consent.reused"
	// eventTokenRejected 换令牌时请求的资源与授权不一致或没登记, 或续期时同意已撤销
	eventTokenRejected = "token.rejected"
	// eventTokenRevoked 客户端经撤销接口 (RFC 7009) 作废了 refresh
	eventTokenRevoked = "token.revoked"
	// eventRefreshReuseGrace 刚换掉的 refresh 在重用宽限内又来, 交回了同一张 (见 RefreshReuse)
	eventRefreshReuseGrace = "token.refresh_reuse_grace"
	// eventAuthorizeClientMetadata 按网址认的客户端取不到说明文档或文档不合格, 授权请求
	// 在本站显示错误、没有回跳; reason 是失败的类别。这条日志有节制 (见 ratelimit.LogGate)
	eventAuthorizeClientMetadata = "authorize.client_metadata_failed"
)
