package consent

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/crypto/hkdf"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// # 为什么是加密的 cookie
//
// 同意页与「已授权的应用」页都要在两次请求之间记住「这是谁」(内部用户编号)。
// akasha 不保留登录态, 不另建表, 就放进浏览器的 cookie。用户编号是内部标识, 不能让
// 任何人读到 (只签名的 cookie 内容是可读的), 所以用 JWE 加密: dir + A256GCM,
// 同时保证不可篡改。密钥由 pairwise 盐经 HKDF 派生 (每种用途一个 info, 互相独立),
// 不新增配置项; 盐换了, 在途的 cookie 全部失效, 用户重来一次即可。
//
// 内容里另有过期时刻 (服务端自己判, 不信浏览器的 Max-Age) 与防跨站令牌 (表单要带回
// 同一个值; cookie 本身是 SameSite=Lax, 两道一起挡跨站提交)。

var (
	errTicketMissing = errors.New("凭证 cookie 缺失")
	errTicketInvalid = errors.New("凭证 cookie 解密失败或已被改动")
	errTicketExpired = errors.New("凭证已过期")
	errEmptySalt     = errors.New("pairwise salt 不能为空")
)

// ticketUserID 凭证里的用户编号: 写成 JSON 字符串 (编号是应用给的不透明字符串)。
//
// 读的时候也认 JSON 整数: 编号改成字符串之前写出的凭证存的是整数, 换版本的那一刻它们
// 还在有效期内 (同意页 consentTTL、「已授权的应用」页 accountTTL)。整数按十进制换成字符串,
// 与外壳把表内主键交给库时的写法相同。别的形状 (小数、对象……) 解不出来, 凭证按无效处理。
type ticketUserID account.UserID

func (u *ticketUserID) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*u = ticketUserID(s)
		return nil
	}
	var n int64
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*u = ticketUserID(strconv.FormatInt(n, 10))
	return nil
}

// sealer 把一段 JSON 加密成 JWE 紧凑串, 或反过来。
type sealer struct {
	key []byte
}

func newSealer(pairwiseSalt, info string) (*sealer, error) {
	if pairwiseSalt == "" {
		return nil, errEmptySalt
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, []byte(pairwiseSalt), nil, []byte(info)), key); err != nil {
		return nil, fmt.Errorf("派生 cookie 密钥失败: %w", err)
	}
	return &sealer{key: key}, nil
}

func (s *sealer) seal(v any) (string, error) {
	payload, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	enc, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.DIRECT, Key: s.key}, nil)
	if err != nil {
		return "", err
	}
	obj, err := enc.Encrypt(payload)
	if err != nil {
		return "", err
	}
	return obj.CompactSerialize()
}

func (s *sealer) open(token string, v any) error {
	obj, err := jose.ParseEncryptedCompact(token, []jose.KeyAlgorithm{jose.DIRECT}, []jose.ContentEncryption{jose.A256GCM})
	if err != nil {
		return errTicketInvalid
	}
	payload, err := obj.Decrypt(s.key)
	if err != nil {
		return errTicketInvalid
	}
	if err := json.Unmarshal(payload, v); err != nil {
		return errTicketInvalid
	}
	return nil
}

// cookieJar 一种用途的加密 cookie: 名字、作用路径、时长。
type cookieJar struct {
	sealer *sealer
	path   string
	ttl    time.Duration
	secure bool
}

func (j *cookieJar) set(w http.ResponseWriter, name string, v any) error {
	value, err := j.sealer.seal(v)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: j.path, MaxAge: int(j.ttl.Seconds()),
		HttpOnly: true, Secure: j.secure,
		// Lax: 同意页是从上游登录回来的一串跳转里到达的 (跨站发起的顶级导航),
		// Strict 会让浏览器在这一跳不带 cookie; 表单提交是同站的, Lax 照样带
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

// read 取出并解密; 过期时刻由调用方的 expiry 给出 (各用途的内容结构不同)。
func (j *cookieJar) read(r *http.Request, name string, v any, expiry func() int64) error {
	c, err := r.Cookie(name)
	if err != nil || c.Value == "" {
		return errTicketMissing
	}
	if err := j.sealer.open(c.Value, v); err != nil {
		return err
	}
	if time.Now().Unix() > expiry() {
		return errTicketExpired
	}
	return nil
}

// clear 让浏览器丢弃这个 cookie; 属性须与写入时一致, 否则删不掉。
func (j *cookieJar) clear(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: j.path, MaxAge: -1,
		HttpOnly: true, Secure: j.secure, SameSite: http.SameSiteLaxMode,
	})
}

// randomHex n 字节随机数的 hex。
func randomHex(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// sameToken 防跨站令牌的定长比较 (令牌是攻击者可控的输入)。
func sameToken(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// errTicketUserTooLong 用户编号超过上限, 放进凭证后 cookie 可能超过浏览器的上限 (会被悄悄丢掉)。
var errTicketUserTooLong = fmt.Errorf("用户编号超过 %d 字节, 不能放进凭证", account.MaxUserIDBytes)

// checkTicketUser 发凭证之前核对用户编号的长度 (见 account.MaxUserIDBytes)。
func checkTicketUser(userID account.UserID) error {
	if len(userID) > account.MaxUserIDBytes {
		return errTicketUserTooLong
	}
	return nil
}
