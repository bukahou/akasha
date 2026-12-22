package keys

import (
	"context"
	"errors"
)

// KeyRegistry 公钥登记簿: 用过的签名公钥都登记在这里, 留作历史 (例如数据库里的一张表)。
// 在用公钥集以数据库为准 (SourceDatabase) 与比对 (SourceCompare) 时从这里读在用的公钥。
// 实现方可另实现 Label() string: 日志里用它称呼登记簿 (例如表名); 不实现时用通称。
//
// 登记簿里**只有公钥** —— 私钥入库等于把保险箱钥匙锁进保险箱里, 一次拖库全线失守。
// 实现方只管存取, 不解析也不校验 PEM: 用不了的登记由本包在读取时跳过 (ReadActivePublicKeys)。
type KeyRegistry interface {
	// ListActiveKeys 全部未停用的登记, 按登记先后排列。
	ListActiveKeys(ctx context.Context) ([]KeyRecord, error)
	// RegisterKey 登记一把公钥; 已有同一 kid 的登记时什么都不动 (已停用的保持停用)。
	// 多个实例同时登记同一把都必须成功, 最后只有一条。
	RegisterKey(ctx context.Context, rec KeyRecord) error
}

// KeyRecord 登记簿里的一条, 原样 (读出来的可能是坏的, 由读的一方校验)。
type KeyRecord struct {
	Kid string
	// PublicPEM 公钥的 PKIX PEM (PublicKey.PEM 的形式)
	PublicPEM string
}

// errNoKeyStore 没有配置公钥登记簿。
var errNoKeyStore = errors.New("未配置公钥登记簿 (Settings.Registry), 无法读写登记的公钥")

// registryLabel 日志里怎么称呼登记簿: 实现方另实现了 Label() string (例如返回它的表名) 时用它,
// 否则用通称。
func registryLabel(r KeyRegistry) string {
	if l, ok := r.(interface{ Label() string }); ok && l.Label() != "" {
		return l.Label()
	}
	return "公钥登记簿 (KeyRegistry)"
}

// errKidMismatch 登记的 kid 不是它那把公钥算出来的。
// 正常登记的两者一定一致; 不一致只可能是手工改过, 这样的登记不能拿出去公布。
var errKidMismatch = errors.New("kid 与公钥内容不符")

// InvalidKeyRow 登记簿里一条在用、但用不了的登记。Reason 只说原因, 不带公钥内容。
type InvalidKeyRow struct {
	Kid    string
	Reason error
}

// ReadActivePublicKeys 读登记簿里全部未停用的公钥, 按登记先后排列。
//
// 这是登记簿唯一的读取与容错之处: /jwks 与验签用的都是它的结果。一条用不了
// (PEM 坏了、不是 RSA、模长太短、kid 与公钥对不上) 就跳过, 放进 invalid 由调用方留痕 ——
// 一条坏数据不能让所有下游都拿不到公钥。读取本身失败才返回 err。
func ReadActivePublicKeys(ctx context.Context, registry KeyRegistry) (valid []PublicKey, invalid []InvalidKeyRow, err error) {
	if registry == nil {
		return nil, nil, errNoKeyStore
	}
	records, err := registry.ListActiveKeys(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, rec := range records {
		k, err := publicKeyFromRecord(rec)
		if err != nil {
			invalid = append(invalid, InvalidKeyRow{Kid: rec.Kid, Reason: err})
			continue
		}
		valid = append(valid, k)
	}
	return valid, invalid, nil
}

func publicKeyFromRecord(rec KeyRecord) (PublicKey, error) {
	pub, err := parsePublicPEM(rec.PublicPEM)
	if err != nil {
		return PublicKey{}, err
	}
	if err := checkPublicKeyBits(pub); err != nil {
		return PublicKey{}, err
	}
	k, err := NewPublicKey(pub)
	if err != nil {
		return PublicKey{}, err
	}
	if k.Kid != rec.Kid {
		return PublicKey{}, errKidMismatch
	}
	return k, nil
}

// RegisterPublicKey 把公钥登记进登记簿; 已有同一 kid 的登记时什么都不动 (见 KeyRegistry.RegisterKey)。
//
// kid 由公钥内容决定, 同一把密钥反复重启只有一条; 换了密钥就多一条 (留作历史)。
func RegisterPublicKey(ctx context.Context, registry KeyRegistry, k PublicKey) error {
	if registry == nil {
		return errNoKeyStore
	}
	return registry.RegisterKey(ctx, KeyRecord{Kid: k.Kid, PublicPEM: k.PEM()})
}
