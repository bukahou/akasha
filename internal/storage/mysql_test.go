package storage

import (
	"errors"
	"testing"

	gormlogger "gorm.io/gorm/logger"
)

// TestParseLogLevel 写错的级别必须拒绝启动, 而不是退回某个默认值 ——
// 退回的话, "配了 info 却看不到 SQL" 只能靠人去猜。
func TestParseLogLevel(t *testing.T) {
	accepted := map[string]gormlogger.LogLevel{
		"silent": gormlogger.Silent,
		"error":  gormlogger.Error,
		"warn":   gormlogger.Warn,
		"info":   gormlogger.Info,
		"INFO":   gormlogger.Info,
		" warn ": gormlogger.Warn,
	}
	for v, want := range accepted {
		got, err := ParseLogLevel(v)
		if err != nil {
			t.Errorf("%q 被拒: %v", v, err)
			continue
		}
		if gormlogger.LogLevel(got) != want {
			t.Errorf("%q 解析成 %v, 期望 %v", v, got, want)
		}
	}

	for _, v := range []string{"", "verbose", "warning", "debug", "3"} {
		if _, err := ParseLogLevel(v); !errors.Is(err, errUnknownLogLevel) {
			t.Errorf("%q 应被拒, 实际: %v", v, err)
		}
	}
}
