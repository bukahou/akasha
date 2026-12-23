package consent

import "encoding/hex"

// 同意页的表单带回两样东西, 放在同一个隐藏字段里 (整串都是 hex): 防跨站令牌, 和这个页面上显示过的范围。
//
// 点「允许」时范围要重新算一遍 (资源的登记可能变了), 而同意只对看过的内容成立, 所以要知道页面上显示的是什么。
// 不放进凭证 cookie: 同一张凭证的页面可以开着两个, 显示的内容可能不同, 只有页面自己说得准。用户改得动它, 但只骗得了
// 自己 —— 别的网站提交不了这个表单 (防跨站令牌)。

// shownPrefix 显示过的范围前面的标记: 分得开「显示的是空的 (不分范围)」与「没有带」。
const shownPrefix = "="

// formToken 表单的隐藏字段: 防跨站令牌 + 显示过的范围。
func formToken(csrf, scope string) string {
	return csrf + hex.EncodeToString([]byte(shownPrefix+scope))
}

// splitFormToken 拆出防跨站令牌 (长 csrfLen, 真伪由调用方核对) 与显示过的范围。shown 为 nil = 没有带 (这一项加上之前
// 打开的页面)。写坏的返回 false。
func splitFormToken(value string, csrfLen int) (csrf string, shown *string, ok bool) {
	if len(value) <= csrfLen {
		return value, nil, true
	}
	raw, err := hex.DecodeString(value[csrfLen:])
	if err != nil || len(raw) < len(shownPrefix) || string(raw[:len(shownPrefix)]) != shownPrefix {
		return "", nil, false
	}
	scope := string(raw[len(shownPrefix):])
	return value[:csrfLen], &scope, true
}
