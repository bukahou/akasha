package keys

import (
	"context"
	"errors"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// signingKeyRow 对应 signing_keys 表。
// 表里**只有公钥** —— 私钥入库等于把保险箱钥匙锁进保险箱里, 一次拖库全线失守。
type signingKeyRow struct {
	ID        int64  `gorm:"column:id;primaryKey"`
	Kid       string `gorm:"column:kid"`
	PublicPEM string `gorm:"column:public_pem"`
}

func (signingKeyRow) TableName() string { return "signing_keys" }

// errNoKeyStore 没有配置数据库。
var errNoKeyStore = errors.New("未配置数据库, 无法读写 signing_keys")

// errKidMismatch 行里的 kid 不是它那把公钥算出来的。
// 正常登记的行两者一定一致; 不一致只可能是手工改过, 这样的行不能拿出去公布。
var errKidMismatch = errors.New("kid 与公钥内容不符")

// InvalidKeyRow signing_keys 里一行在用、但用不了的记录。Reason 只说原因, 不带公钥内容。
type InvalidKeyRow struct {
	Kid    string
	Reason error
}

// ReadActivePublicKeys 读 signing_keys 里全部未停用的行, 按 id (登记先后) 排列。
//
// 这是这张表唯一的读取与容错之处: /jwks 与验签用的都是它的结果。一行用不了
// (PEM 坏了、不是 RSA、kid 与公钥对不上) 就跳过, 放进 invalid 由调用方留痕 ——
// 一行坏数据不能让所有下游都拿不到公钥。查询本身失败才返回 err。
func ReadActivePublicKeys(ctx context.Context, db *gorm.DB) (valid []PublicKey, invalid []InvalidKeyRow, err error) {
	if db == nil {
		return nil, nil, errNoKeyStore
	}
	var rows []signingKeyRow
	if err := db.WithContext(ctx).Where("retired_at IS NULL").Order("id").Find(&rows).Error; err != nil {
		return nil, nil, err
	}
	for _, row := range rows {
		k, err := publicKeyFromRow(row)
		if err != nil {
			invalid = append(invalid, InvalidKeyRow{Kid: row.Kid, Reason: err})
			continue
		}
		valid = append(valid, k)
	}
	return valid, invalid, nil
}

func publicKeyFromRow(row signingKeyRow) (PublicKey, error) {
	pub, err := parsePublicPEM(row.PublicPEM)
	if err != nil {
		return PublicKey{}, err
	}
	k, err := NewPublicKey(pub)
	if err != nil {
		return PublicKey{}, err
	}
	if k.Kid != row.Kid {
		return PublicKey{}, errKidMismatch
	}
	return k, nil
}

// RegisterPublicKey 把公钥登记进 signing_keys; 已有同一 kid 的行时什么都不动。
//
// 用数据库自己的"已存在就不动"(INSERT … ON DUPLICATE KEY UPDATE id = id), 不先查后插:
// 两个实例同时用同一把新密钥启动时, 先查后插会让后到的那个撞唯一索引起不来。
// kid 由公钥内容决定, 同一把密钥反复重启只有一行; 换了密钥就多一行 (留作历史)。
// 已停用的行保持停用。
func RegisterPublicKey(ctx context.Context, db *gorm.DB, k PublicKey) error {
	if db == nil {
		return errNoKeyStore
	}
	return db.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).
		Create(&signingKeyRow{Kid: k.Kid, PublicPEM: k.PEM()}).Error
}
