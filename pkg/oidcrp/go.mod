// Deprecated: 已并入 github.com/bukahou/akasha/pkg/idp/rp (对外接口相同, 改 import 路径即可)。
module github.com/bukahou/akasha/pkg/oidcrp

go 1.26.6

require (
	github.com/coreos/go-oidc/v3 v3.20.0
	golang.org/x/crypto v0.58.0
	golang.org/x/oauth2 v0.36.0
)

require github.com/go-jose/go-jose/v4 v4.1.6 // indirect
