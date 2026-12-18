package op

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// PairwiseSub 计算面向某个 sector 的 sub (OIDC Core §8 pairwise)。
//
// # sector
//
// 同一个 sector 内 sub 相同, 不同 sector 之间互不相关。登录时 sector 就是拿令牌的
// client_id; 给资源 (应用的接口) 签的访问令牌, sector 是资源登记里写明的那个应用
// 登录客户端的 client_id —— 于是应用经登录拿到的 sub 与外部程序代它调接口时令牌里的
// sub 是同一个。给不同资源服务器的令牌用互不相关的 sub 见 RFC 9068 §6。
//
// # 为什么是 pairwise 而不是所有 client 共用一个 sub
//
// 三个下游应用面向完全不同的人群 (geass 是媒体消费者, atlhyper 是运维)。
// public 模式下它们看到同一个 sub, 一比对就知道"这是同一个人";
// pairwise 让每个应用拿到不同的值, 彼此无法关联 —— 即使某个应用的库泄漏,
// 也推不出该用户在其他应用的身份。
//
// # 能力边界 (别误解)
//
// 它隔离的是【下游之间】。akasha 运维者仍然能算出任意 (user, client) 的 sub ——
// 这是逻辑必然: 算不出 sub 的 OP 无法签发 token。
// 它也【挡不住越权访问】: geass 用户能不能进 atlhyper, 取决于 atlhyper 自己的
// 准入策略, 换个 sub 该进还是进得去。认证不等于授权。
//
// # 为什么用 HMAC 而非 SHA256(salt ‖ 数据)
//
// salt 在这里的角色是密钥而非数据 —— 没有它就不能伪造出合法 sub。HMAC 是密钥
// 场景的标准构造 (顺带免疫长度扩展攻击)。\x00 作分隔符: sector (即某个 client_id)
// 与 internal_id 都不含它, 避免拼接歧义。
//
// ⚠️ salt 一旦更换或丢失, 全体下游的用户关联立即永久失效且无法重算。
func PairwiseSub(sector, internalID, salt string) string {
	mac := hmac.New(sha256.New, []byte(salt))
	mac.Write([]byte(sector + "\x00" + internalID))
	return hex.EncodeToString(mac.Sum(nil))
}
