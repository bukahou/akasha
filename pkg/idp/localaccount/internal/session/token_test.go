package session

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func mustToken(t *testing.T) RefreshToken {
	t.Helper()
	tok, err := NewRefreshToken()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestRefreshToken_格式(t *testing.T) {
	tok := mustToken(t)
	parts := strings.Split(tok.Plaintext(), ".")
	if len(parts) != 2 {
		t.Fatalf("令牌应是「家族.本次」两段, 得到 %d 段", len(parts))
	}
	for _, p := range parts {
		if raw, err := base64.RawURLEncoding.DecodeString(p); err != nil || len(raw) != 32 {
			t.Fatalf("每一段应为 32 字节随机数的 base64url 无填充 (%d 字节, %v)", len(raw), err)
		}
	}
	if parts[0] == parts[1] || tok.Plaintext() == mustToken(t).Plaintext() {
		t.Fatal("随机数重复了")
	}
	h := tok.Hashes()
	whole, family := sha256.Sum256([]byte(tok.Plaintext())), sha256.Sum256([]byte(parts[0]))
	if !bytes.Equal(h.Token, whole[:]) || !bytes.Equal(h.Family, family[:]) {
		t.Fatal("哈希应为整张令牌与家族密钥的 SHA-256 (持久格式)")
	}
}

func TestRefreshToken_下一张家族不变(t *testing.T) {
	first := mustToken(t)
	next, err := first.Next()
	if err != nil {
		t.Fatal(err)
	}
	a, b := first.Hashes(), next.Hashes()
	if !bytes.Equal(a.Family, b.Family) || bytes.Equal(a.Token, b.Token) {
		t.Fatal("续期应只换本次的随机数, 家族不变")
	}
	if other := mustToken(t).Hashes(); bytes.Equal(a.Family, other.Family) {
		t.Fatal("两条会话的家族相同")
	}
}

// gokit 签的令牌只有一段: 照样认、哈希与原来相同、没有家族; 下一张换成现在的格式。
func TestRefreshToken_旧格式(t *testing.T) {
	old := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32))
	tok, ok := ParseRefreshToken(old)
	if !ok || tok.Plaintext() != old {
		t.Fatalf("旧格式的令牌不认: %v", ok)
	}
	h, sum := tok.Hashes(), sha256.Sum256([]byte(old))
	if !bytes.Equal(h.Token, sum[:]) || h.Family != nil {
		t.Fatalf("旧格式的哈希应是整张的 SHA-256、没有家族: %+v", h)
	}
	next, err := tok.Next()
	if err != nil || len(next.Hashes().Family) != 32 || strings.Contains(next.Plaintext(), old) {
		t.Fatalf("旧格式的下一张应起一个新的家族 (%v)", err)
	}
	if _, ok := ParseRefreshToken(next.Plaintext()); !ok {
		t.Fatal("换成的新格式自己认不出")
	}
}

func TestParseRefreshToken(t *testing.T) {
	good := mustToken(t).Plaintext()
	if tok, ok := ParseRefreshToken(good); !ok || tok.Plaintext() != good {
		t.Fatalf("自己签的认不出: %v", ok)
	}
	part := good[:43]
	for name, s := range map[string]string{
		"空串":        "",
		"随便填的":      "not-a-token",
		"少一个字符":     good[:len(good)-1],
		"多一个字符":     good + "A",
		"分隔符换了":     part + "~" + part,
		"三段":        good + "." + part,
		"标准 base64": strings.Repeat("+", 43),
		"带填充":       part[:42] + "=",
		"带换行":       part[:20] + "\n" + part[21:],
		"后一段带换行":    good[:60] + "\r\n" + good[62:],
		"非 ASCII":   strings.Repeat("é", 21) + "a",
		"NUL":       part[:42] + "\x00",
		"很长":        strings.Repeat("A", 1<<20),
	} {
		if _, ok := ParseRefreshToken(s); ok {
			t.Errorf("%s: 不该认", name)
		}
	}
}

// 打印、写日志都不露出令牌的任何一段。
func TestRefreshToken_打印不露出明文(t *testing.T) {
	tok := mustToken(t)
	var log bytes.Buffer
	slog.New(slog.NewTextHandler(&log, nil)).Info("x", "token", tok)
	out := fmt.Sprintf("%v %+v %#v %s %q", tok, tok, tok, tok, tok) + log.String()
	for _, part := range strings.Split(tok.Plaintext(), ".") {
		if strings.Contains(out, part) {
			t.Fatal("打印出了令牌的一段")
		}
	}
}

// 提升会话的下一张与续期的下一张: 同一条会话 (家族相同)、各自总是同一张、彼此不同 —— 分得出换掉它的是哪一种。
func TestElevatedSuccessor(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	for name, token := range map[string]RefreshToken{"新格式": mustToken(t), "旧格式": {secret: strings.Repeat("a", partChars)}} {
		renewed, raised := token.Successor(key), token.ElevatedSuccessor(key)
		if raised != token.ElevatedSuccessor(key) {
			t.Errorf("%s: 同一张算出了两张", name)
		}
		if raised.secret == renewed.secret || raised.family != renewed.family || raised.family == "" {
			t.Errorf("%s: 提升与续期的下一张应同一家族、不同的一张", name)
		}
		if _, ok := ParseRefreshToken(raised.Plaintext()); !ok {
			t.Errorf("%s: 算出的不像令牌", name)
		}
	}
}
