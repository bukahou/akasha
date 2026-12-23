package localaccount

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
)

// KeySet 一类用途的密钥: 签发只用 Current; 校验先试 Current, 再依次试 Previous (表里不存密钥编号, 轮换不改表)。
//
// 轮换: 新密钥放 Current、旧的移进 Previous → 等最长的码有效期过去 (默认 24 小时) → 从 Previous 拿掉。
// 在途的码在这段时间里照常可用。
type KeySet struct {
	Current  []byte
	Previous [][]byte
}

// KeyRing 各用途的密钥; 只在开了对应功能时必填。
type KeyRing struct {
	// Codes 验证码与设定码的 HMAC 密钥 (配了 Codes 存储时必填, 每把至少 16 字节; 新配的用 DeriveKey 得到 32 字节)。
	// 从 gokit localauth 换过来的应用: 原来的 pepper 原样放进 Current, 在途的码照常可用。
	Codes KeySet
	// RefreshTokens 续期重用宽限的密钥 (库管会话、又开着 SessionPolicy.RefreshReuseGrace 时必填, 每把至少 32 字节; 用 DeriveKey
	// 得到): 宽限开着时, 下一张 refresh 由它从交来的那一张算出来, 同一张再来才交得回同一张。续期只用 Current; 宽限期内的重试先试
	// Current、再依次试 Previous。轮换: 先把新密钥加进每个副本的 Previous, 再换成 Current、旧的移进 Previous, 等宽限期过去即可拿掉。
	// 泄露了它、又偷到过某条会话旧令牌的人, 能算出那条会话现在的令牌: 与根秘密同级保管。
	RefreshTokens KeySet
	// Devices 登录过的设备凭据 (DeviceCredentials) 的密钥, 每把至少 32 字节 (用 DeriveKey 得到); 给了就开。没给时与没有这个功能一样:
	// 知道登录名的人连续输错, 能把本人一直锁在外面 (启动日志提醒)。签发只用 Current; 核对先试 Current、再依次试 Previous。
	// 轮换: 新密钥放 Current、旧的移进 Previous, 留 DeviceCredentialsMaxAge; 提早拿掉的后果只是那些设备要重新登录一次才又认得。
	Devices KeySet
}

// configured 给了没有。
func (k KeySet) configured() bool { return len(k.Current) > 0 || len(k.Previous) > 0 }

// minKeyBytes 验证码的密钥的最短长度: 与 gokit localauth 对 pepper 的要求相同, 原来的 pepper 能原样放进来。
const minKeyBytes = 16

// minRootBytes DeriveKey 的根秘密的最短长度。
const minRootBytes = 32

var errKey = errors.New("密钥不合法")

func (k KeySet) validate(name string, minBytes int) error {
	if len(k.Current) < minBytes {
		return fmt.Errorf("%w: %s.Current 至少 %d 字节", errKey, name, minBytes)
	}
	for i, prev := range k.Previous {
		if len(prev) < minBytes {
			return fmt.Errorf("%w: %s.Previous[%d] 至少 %d 字节", errKey, name, i, minBytes)
		}
	}
	return nil
}

// DeriveKey 从应用已有的任意根秘密 (至少 32 字节的高熵值) 派生一把用途专用的 32 字节密钥:
// HKDF-SHA256, 用途标签进 info。同一个根秘密、不同标签得到互不相关的密钥, 应用不必为每个用途多配一个秘密。
func DeriveKey(root []byte, label string) ([]byte, error) {
	if len(root) < minRootBytes {
		return nil, fmt.Errorf("%w: 根秘密至少 %d 字节", errKey, minRootBytes)
	}
	if label == "" {
		return nil, fmt.Errorf("%w: 用途标签不能为空", errKey)
	}
	return hkdf.Key(sha256.New, root, nil, "akasha-idp/localaccount/"+label, 32)
}
