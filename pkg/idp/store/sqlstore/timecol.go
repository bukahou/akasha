package sqlstore

import (
	"database/sql"
	"time"
)

// 时刻存成 UTC 的 Unix 秒 (整数)。
//
// 列里的值都是整秒 E。与任意时刻 t 比较时:
//   - E > t  ⇔  E > floor(t)   (写入、"未过期" 的比较用 unixFloor)
//   - E < t  ⇔  E < ceil(t)    (清理的 "早于截止时刻" 用 unixCeil)
//
// 这样比较的结果与拿完整的 t 比相同, 不会因为舍去小数而多放行或多删一秒。

// unixFloor t 的 Unix 秒, 舍去不足一秒的部分 (time.Time.Unix 本身就是向下取整)。
func unixFloor(t time.Time) int64 { return t.Unix() }

// unixCeil t 的 Unix 秒, 不足一秒的部分进一。
func unixCeil(t time.Time) int64 {
	s := t.Unix()
	if t.Nanosecond() > 0 {
		s++
	}
	return s
}

// timeOf 列里的 Unix 秒 → UTC 时刻。
func timeOf(sec int64) time.Time { return time.Unix(sec, 0).UTC() }

// nullableUnix 可空的时刻: nil → NULL。
func nullableUnix(t *time.Time) sql.NullInt64 {
	if t == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: unixFloor(*t), Valid: true}
}

// timePtrOf NULL → nil。
func timePtrOf(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := timeOf(v.Int64)
	return &t
}

// boolInt 布尔存成 0 / 1。
func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}
