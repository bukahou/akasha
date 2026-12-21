package op

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// 令牌头部的 typ (RFC 7515 §4.1.9)。
const (
	// typAccessToken RFC 9068 §2.1: JWT 格式的 access_token 带这个 typ;
	// 资源服务器据此拒绝其他种类的令牌 (§4)。
	typAccessToken = "at+jwt"
	// typIDToken id_token 用通用的 JWT (OIDC Core 没有为它另定 typ)。
	typIDToken = "JWT"
)

// accessTokenClaims 组装 access_token 的 claims (RFC 9068 §2.2 的必填项齐全)。
//
// # 不带身份 claims
//
// 理由是暴露窗口: access_token 的 TTL 是 id_token 的 6 倍 (1h vs 10min), 且它是
// 那张"到处跑"的票 —— 发给资源服务器、可能被存进日志。把 PII 放在跑得最远、
// 活得最久的那张票上, 方向是反的。要用户资料就去调 /userinfo。
//
// 保留 scope 是因为 /userinfo 必须知道该返回哪些字段, 而 access_token 是它唯一的
// 输入。scope 不是身份信息, 放这里不违反上面那条 (RFC 9068 §2.2.3 的标准 claim)。
//
// # aud 指资源服务器, 不是 client
//
// aud 回答的是"这张票能拿去哪里用", azp 回答的是"这张票发给了谁" ——
// 两个问题, 两个 claim。两者都填 client_id 的话, 等于把"用在哪"这个问题答成了
// "谁拿着", 校验方就无从判断一张票是不是给自己的。
//
// 登录时 akasha 自己就是资源服务器 (/userinfo), aud = issuer; 给资源的授权
// aud 是资源地址 (RFC 8707), 校验方各认各的 aud。
//
// ⚠️ id_token 的 aud 【不能】这样改 —— OIDC Core §2 明确 REQUIRED 它等于 client_id。
// 两张票的 aud 从此不同, 这是对的, 不是不一致。
//
// ⚠️ 往这里加字段前先想清楚: 加进来的东西会在网络上多待 50 分钟。
//
// # client_id 与 jti (RFC 9068 §2.2)
//
// client_id: 这张票发给了哪个 client, /userinfo 用它 (而非 aud) 反查 pairwise 映射。
// azp 与它同值, 一并保留。jti: 每张票唯一的随机标识, 由调用方生成传入。
func accessTokenClaims(base jwt.MapClaims, g tokenGrant, resourceAud, jti string, exp time.Time) jwt.MapClaims {
	c := cloneClaims(base)
	c["aud"] = resourceAud
	c["client_id"] = g.ClientID
	c["azp"] = g.ClientID
	c["jti"] = jti
	c["exp"] = exp.Unix()
	// 没有范围 (资源没登记任何范围) 时不带这个 claim, 不给空串 (RFC 9068 §2.2.3)
	if g.Scope != "" {
		c["scope"] = g.Scope
	}
	return c
}

// idTokenClaims 组装 id_token 的 claims (at_hash 除外 —— 它依赖已签好的
// access_token 字符串, 只能由调用方补上)。
func idTokenClaims(base jwt.MapClaims, u *account.User, g tokenGrant, exp time.Time) jwt.MapClaims {
	c := cloneClaims(base)
	// aud = client_id: OIDC Core §2 对 id_token 的 REQUIRED 规定, 不可更改。
	// (access_token 的 aud 指资源服务器, 两者不同是刻意的 —— 见 accessTokenClaims)
	c["aud"] = g.ClientID
	c["exp"] = exp.Unix()
	// 身份 claims 按 scope 分发 (OIDC Core §5.4) —— 只申请了 openid 的 RP
	// 不该收到一堆 PII。Keycloak / Auth0 / Google 都是这个行为。
	for k, v := range identityClaims(u, g.Scope) {
		c[k] = v
	}
	// auth_time: 用户完成认证的时刻 (OIDC Core §2), 刷新签发时沿用最初那次的
	// (§12.2)。时刻未知 (该记录出现在记录这项之前) 就不下发, 不编一个。
	if g.AuthTime != nil {
		c["auth_time"] = g.AuthTime.Unix()
	}
	// amr: 用户是怎么认证的 (OIDC Core §2, RFC 8176), 内置形由应用给; 没给就不下发 (托管形的令牌逐字不变)。
	// 与 auth_time 一样, 刷新签发时沿用最初那次的
	if g.AMR != "" {
		c["amr"] = strings.Fields(g.AMR)
	}
	// azp (authorized party): 拿到这张票的是谁。aud 单值且等于 client_id 时规范上
	// 可省, 但主流 OP 一律发送, 严格的 RP 也会读它做交叉校验。
	c["azp"] = g.ClientID
	// nonce 原样回显 —— RP 拿它跟自己发起时存的值比对, 防 id_token 重放。
	// 刷新签发时 g.Nonce 为空 (刷新不是新的认证事件), 此时不该出现这个 claim
	if g.Nonce != "" {
		c["nonce"] = g.Nonce
	}
	return c
}

// identityClaims 按 scope 挑出该发的身份 claims (OIDC Core §5.4)。
//
// # 为什么不无条件全发
//
// scope 是 RP 声明"我需要什么"的唯一手段。收下它却全发, 等于把这个机制变成
// 装饰 —— 只申请 openid 的 RP 会拿到一堆它没要、也没打算保管的 PII。
// 部署者自己的应用都申请全套时看不出差别; 对面是通用 RP 时, 它会按规范预期行事。
//
// # 未申请的 scope 为什么不报错
//
// 无法识别的 scope 一律忽略 —— OAuth 2.0 (RFC 6749 §3.3) 明说服务端 MAY 这么做,
// 报错反而会让宽松的 RP 接不上。缺 openid 是另一回事, 那在 ParseAuthorizeRequest
// 就已经拒了 (没有 openid 就不是一个 OIDC 请求)。
//
// 同一份映射也供 /userinfo 使用, 保证两个出口给出的字段集完全一致。
//
// # 没有值的字段不下发
//
// OIDC Core §5.3.2: 没有值的 claim 应当省略, 而不是给空串 —— 空串会被 RP 当成
// "值就是空", 例如拿 "" 去覆盖自己库里的邮箱。email_verified 只描述 email,
// 没有 email 时一并省略。
//
// # 不下发 preferred_username
//
// 用户名全库唯一, 每个应用拿到的都是同一个值: 应用之间凭它就能认出同一个人,
// 抵消了 pairwise sub 的隔离。展示名用 name。
func identityClaims(u *account.User, scope string) map[string]any {
	claims := map[string]any{}
	if hasScope(scope, "email") && u.Email != "" {
		claims["email"] = u.Email
		claims["email_verified"] = u.EmailVerified
	}
	if hasScope(scope, "profile") {
		if u.Name != "" {
			claims["name"] = u.Name
		}
		if u.AvatarURL != "" {
			claims["picture"] = u.AvatarURL
		}
	}
	return claims
}

func cloneClaims(src jwt.MapClaims) jwt.MapClaims {
	dst := jwt.MapClaims{}
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// accessTokenHash 计算 at_hash (OIDC Core §3.1.3.6)。
//
// 算法由 id_token 的签名算法决定: RS256 用 SHA-256, 取哈希的【左半边】
// (前 128 位) 再 base64url。取左半边不是随意裁剪 —— 规范如此规定,
// RP 会按同样的规则算, 少取或多取都会导致校验失败。
func accessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}
