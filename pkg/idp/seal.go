package idp

import "github.com/bukahou/akasha/pkg/idp/internal/sealed"

// refreshReuseInfo 续期重用宽限: 由交来的 refresh 算下一张的密钥 (由 Secret 派生)。
const refreshReuseInfo = "idp-refresh-reuse-v1"

func deriveKey(secret, info string) []byte { return sealed.DeriveKey(secret, info) }
