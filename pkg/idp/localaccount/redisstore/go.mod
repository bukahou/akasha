module github.com/bukahou/akasha/pkg/idp/localaccount/redisstore

go 1.26.6

require (
	github.com/bukahou/akasha/pkg/idp v0.0.0-00010101000000-000000000000
	github.com/redis/go-redis/v9 v9.19.0
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	go.uber.org/atomic v1.11.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

// 仓里开发时用同一个仓里的库; 发布时 require 写与本模块同一个提交上打的 pkg/idp 的版本 (见包说明)。
// replace 只对本模块自己生效, 不影响引用本模块的应用。
replace github.com/bukahou/akasha/pkg/idp => ../..
