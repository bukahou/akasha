package rp

import "encoding/json"

// profileClaims 展示用的资料 (id_token 或 /userinfo 里的)。
type profileClaims struct {
	email             string
	emailVerified     bool
	name              string
	preferredUsername string
	picture           string
}

// profileClaimsOf 从一组 claims 里取展示用的资料。类型不对的当没给: 它们只用来展示, 不该让登录失败。
// 字段名区分大小写 (OIDC Core §5.1)。
func profileClaimsOf(raw map[string]json.RawMessage) profileClaims {
	c := profileClaims{
		email:             stringClaim(raw["email"]),
		name:              stringClaim(raw["name"]),
		preferredUsername: stringClaim(raw["preferred_username"]),
		picture:           stringClaim(raw["picture"]),
	}
	// 规范里是布尔; 有的上游给字符串。别的写法当没验证过。没有 (可用的) 邮箱时, 「验证过」没有意义
	switch string(raw["email_verified"]) {
	case `true`, `"true"`:
		c.emailVerified = c.email != ""
	}
	return c
}

// stringClaim 不是字符串 (或没有) 时返回空串。
func stringClaim(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}
