package attempts

import (
	"context"
	"time"
)

// Dimension 一个计数属于哪一维。各维互相独立: 同一个键字符串在两维里是两个计数
// (账号维度的键是提交的登录名, 来源维度的键是来源地址, 一个人完全可以把登录名填成一个地址)。
type Dimension string

const (
	// DimAccount 登录失败, 按提交的登录名原文计。
	DimAccount Dimension = "account"
	// DimSource 登录失败, 按来源计。
	DimSource Dimension = "source"
	// DimSendAddress 发码, 按 (用途, 地址) 计。
	DimSendAddress Dimension = "send_address"
	// DimSendSource 发码, 按来源计。
	DimSendSource Dimension = "send_source"
	// DimSendGlobal 发码, 全站合计。
	DimSendGlobal Dimension = "send_global"
	// DimCodeFailures 码校验失败, 按 (用途, 主体) 跨重发累计。
	DimCodeFailures Dimension = "code_failures"
)

// AllDimensions 全部维度 (存储实现按它穷举映射到表或前缀)。
func AllDimensions() []Dimension {
	return []Dimension{DimAccount, DimSource, DimSendAddress, DimSendSource, DimSendGlobal, DimCodeFailures}
}

// Store 计数的存储。BumpCounter 必须原子自增并返回【本次】自增之后的状态: 读-改-写会在多副本下丢计数,
// 「自增之后再查一次」会读到别人的自增。自增前按 decay 减掉该衰减的 (见 Decay.Bump), 同一个原子操作里做。
type Store interface {
	// PeekCounter 只读; 没有这个键时返回零值。
	PeekCounter(ctx context.Context, dim Dimension, key string) (State, error)
	BumpCounter(ctx context.Context, dim Dimension, key string, now time.Time, decay Decay) (State, error)
	// ResetCounter 清掉这个键; 不存在时返回 nil。
	ResetCounter(ctx context.Context, dim Dimension, key string) error
}
