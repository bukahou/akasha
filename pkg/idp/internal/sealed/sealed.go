// Package sealed 交给应用保管、原样交回的短内容: 「内容 + HMAC」。应用与浏览器看得到、改不了。
//
// 另把「给谁的」(bound) 算进签名, 却不写进内容: 拿去给别人用, 签名对不上; 编号也不会出现在网址里。
// 只用标准库与 HKDF。
package sealed

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"

	"golang.org/x/crypto/hkdf"
)

// KeyBytes DeriveKey 给出的密钥长度。
const KeyBytes = 32

// DeriveKey 由服务端密钥经 HKDF 派生一把 info 专用的密钥: 每种用途一把, 互相独立。
func DeriveKey(secret, info string) []byte {
	key := make([]byte, KeyBytes)
	// HKDF 的输出长度远低于上限, 读不满只可能是实现错误
	if _, err := io.ReadFull(hkdf.New(sha256.New, []byte(secret), nil, []byte(info)), key); err != nil {
		panic("派生密钥失败: " + err.Error())
	}
	return key
}

// Seal base64url(body 的 JSON) "." base64url(HMAC(key, bound \0 前一段))。body 只含字符串与整数。
func Seal(key []byte, bound string, body any) string {
	raw, err := json.Marshal(body)
	if err != nil {
		panic("编码句柄失败: " + err.Error())
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac(key, bound, payload))
}

// Open 核对签名并解出内容; 签名对不上、写坏了的返回 false。过期由调用方按内容里的时刻判。
func Open(key []byte, bound, handle string, body any) bool {
	payload, sig, ok := strings.Cut(handle, ".")
	if !ok {
		return false
	}
	// 严格解码: 末位多余的比特不为零的写法不认, 一个句柄只有一种写法
	got, err := strictBase64.DecodeString(sig)
	if err != nil || !hmac.Equal(got, mac(key, bound, payload)) {
		return false
	}
	raw, err := strictBase64.DecodeString(payload)
	return err == nil && json.Unmarshal(raw, body) == nil
}

var strictBase64 = base64.RawURLEncoding.Strict()

func mac(key []byte, bound, payload string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(bound))
	m.Write([]byte{0})
	m.Write([]byte(payload))
	return m.Sum(nil)
}
