package passwordhash

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

var defaultRules = Rules{MinLength: 8, MaxLength: 128, RejectCommon: true}

func kinds(ps []Problem) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.Kind)
	}
	return out
}

func TestCheckNew_长度按规范化后的码点数(t *testing.T) {
	cases := []struct {
		name string
		pw   string
		want string // 空 = 没有长度问题
	}{
		{"7 个字符", "kq7#vz2", ProblemTooShort},
		{"8 个字符刚好", "kq7#vz2m", ""},
		{"8 个汉字 (24 字节) 算 8 个字符", "口令口令口令口令", ""},
		{"7 个汉字", "口令口令口令口", ProblemTooShort},
		{"128 个字符刚好", strings.Repeat("kq7#vz2m", 16), ""},
		{"129 个字符", strings.Repeat("kq7#vz2m", 16) + "x", ProblemTooLong},
		{"远超上限: 规范化之前就挡下", strings.Repeat("x", 10000), ProblemTooLong},
		{"空串", "", ProblemTooShort},
		{"组合字符按规范化之后数: e + 重音 = 一个字符", strings.Repeat("é", 8), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := CheckNew(c.pw, defaultRules)
			var lengthProblem string
			for _, p := range got {
				if p.Kind == ProblemTooShort || p.Kind == ProblemTooLong {
					lengthProblem = p.Kind
				}
			}
			if lengthProblem != c.want {
				t.Fatalf("得到 %v, 期望长度问题 %q", kinds(got), c.want)
			}
		})
	}
	if p := CheckNew("short", defaultRules); len(p) == 0 || p[0].Params["min"] != 8 {
		t.Fatalf("太短时应带出下限参数, 得到 %+v", p)
	}
	if p := CheckNew(strings.Repeat("x", 129), defaultRules); len(p) == 0 || p[0].Params["max"] != 128 {
		t.Fatalf("太长时应带出上限参数, 得到 %+v", p)
	}
}

func TestCheckNew_常用口令表整串且不分大小写(t *testing.T) {
	for _, pw := range []string{"password1", "PASSWORD1", "Password1", "123456789", "qwertyuiop"} {
		if got := kinds(CheckNew(pw, defaultRules)); !contains(got, ProblemCommon) {
			t.Errorf("%q 在常用口令表里, 得到 %v", pw, got)
		}
	}
	// 整串比对: 包含常用口令的更长口令不算
	if got := kinds(CheckNew("password1-but-much-longer", defaultRules)); contains(got, ProblemCommon) {
		t.Errorf("只比整串, 不比子串: 得到 %v", got)
	}
	off := defaultRules
	off.RejectCommon = false
	if got := kinds(CheckNew("password1", off)); contains(got, ProblemCommon) {
		t.Errorf("关掉常用口令表后不该报 common: %v", got)
	}
}

func TestCheckNew_与标识相同(t *testing.T) {
	for _, c := range []struct{ pw, id string }{
		{"alice-the-admin", "alice-the-admin"},
		{"ALICE-THE-ADMIN", "alice-the-admin"},
		{"alice.wonderland", "alice.wonderland@example.com"},
		{"alice.wonderland@example.com", "alice.wonderland@example.com"},
	} {
		if got := kinds(CheckNew(c.pw, defaultRules, c.id)); !contains(got, ProblemSameAsIdentifier) {
			t.Errorf("口令 %q 与标识 %q 相同, 得到 %v", c.pw, c.id, got)
		}
	}
	if got := kinds(CheckNew("unrelated-secret", defaultRules, "alice", "", "bob@example.com")); len(got) != 0 {
		t.Errorf("无关的口令不该有问题: %v", got)
	}
}

func TestCheckNew_不允许的字符(t *testing.T) {
	if got := kinds(CheckNew("abc\x00defgh", defaultRules)); !contains(got, ProblemInvalidCharacters) {
		t.Errorf("含控制字符应报 invalid_characters, 得到 %v", got)
	}
}

// 表的条数与指纹: 内容变了 (换表、误改) 这里会红, 同时更新 common_passwords_NOTICE.txt 里的出处与筛法。
func TestCommonList_条数与指纹(t *testing.T) {
	sum := sha256.Sum256([]byte(commonPasswordsFile))
	if got := hex.EncodeToString(sum[:]); got != "bae375e6cf1b5706606f32ddc4ffd0e6b120a93e152d2725aa9e2877255a1585" {
		t.Fatalf("常用口令表的 SHA-256 变了: %s", got)
	}
	if n := strings.Count(commonPasswordsFile, "\n"); n != 10000 {
		t.Fatalf("常用口令表应有 10000 行, 得到 %d", n)
	}
	for _, l := range strings.Split(strings.TrimRight(commonPasswordsFile, "\n"), "\n") {
		if n := len([]rune(l)); n < 8 {
			t.Fatalf("表里有短于 8 个字符的条目 %q: 默认规则下它根本设不上, 白占位置", l)
		}
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
