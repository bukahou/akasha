package keys

import (
	"context"
	"crypto/rsa"
	"fmt"
	"log/slog"
)

// Settings 签名私钥与在用公钥集的部署设置。
type Settings struct {
	// PrivateKeyPath 当前签名私钥 (PEM)
	PrivateKeyPath string
	// AdditionalPublicKeysPath 附加公钥文件 (见 LoadPublicKeysFile); 空 = 没有。
	// 配了就读并校验, 不论哪种模式 —— 文件坏了在哪种模式下都是配置错误
	AdditionalPublicKeysPath string
	// Source 在用公钥集以哪里为准; 零值是数据库
	Source KeySetSource
	// Registry 公钥登记簿 (例如数据库里的一张表): 当前公钥登记进去; 以数据库为准与比对时
	// 从这里读在用的公钥
	Registry KeyRegistry
	// Logger nil 时用 slog.Default()
	Logger *slog.Logger
}

// Open 装配签名与验签: 加载私钥 → OpenPublicKeys → 签名与验签。
// ctx 约束登记与第一次载入。返回的 ActiveKeySet 要由调用方跑 RunRefresh。
func Open(ctx context.Context, s Settings) (*Signer, *Verifier, *ActiveKeySet, error) {
	private, err := LoadPrivateKey(s.PrivateKeyPath)
	if err != nil {
		return nil, nil, nil, err
	}
	keySet, err := OpenPublicKeys(ctx, private, s)
	if err != nil {
		return nil, nil, nil, err
	}
	signer, err := NewSigner(private)
	if err != nil {
		return nil, nil, nil, err
	}
	verifier, err := NewVerifier(&private.PublicKey, keySet)
	if err != nil {
		return nil, nil, nil, err
	}
	return signer, verifier, keySet, nil
}

// OpenPublicKeys 在用公钥集: 加载挂载的附加公钥 → 把 private 的公钥登记进登记簿 →
// 按 Source 建在用公钥集并载入第一份。s.PrivateKeyPath 不用 (私钥由调用方给)。
//
// 当前公钥登记不进去时: 以数据库为准 (含比对模式) 返回错误 —— 否则 /jwks 里没有
// 正在用来签名的那把; 登记上了却不在在用的里面 (已停用) 同样返回错误 (ErrSigningKeyNotPublished)。只认挂载的时只留痕, 数据库只是历史, 不影响签发与验签。
// ctx 约束登记与第一次载入。返回的 ActiveKeySet 要由调用方跑 RunRefresh。
func OpenPublicKeys(ctx context.Context, private *rsa.PrivateKey, s Settings) (*ActiveKeySet, error) {
	logger := s.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if private == nil {
		return nil, errNoPrivateKey
	}
	current, err := NewPublicKey(&private.PublicKey)
	if err != nil {
		return nil, err
	}
	var additional []*rsa.PublicKey
	if s.AdditionalPublicKeysPath != "" {
		if additional, err = LoadPublicKeysFile(s.AdditionalPublicKeysPath); err != nil {
			return nil, err
		}
	}
	mounted, err := MountedKeySet(&private.PublicKey, additional)
	if err != nil {
		return nil, err
	}

	registerCtx, cancel := context.WithTimeout(ctx, keySetLoadTimeout)
	err = RegisterPublicKey(registerCtx, s.Registry, current)
	cancel()
	if err != nil {
		if s.Source.trustsDatabase() {
			return nil, fmt.Errorf("登记签名公钥失败: %w", err)
		}
		logger.ErrorContext(ctx, "当前公钥登记进 "+registryLabel(s.Registry)+" 失败; 在用公钥集以挂载的为准, 签发与验签不受影响",
			"event", eventKeySetRegisterFailed, "kid", current.Kid, "err", err)
	}
	keySet, err := OpenActiveKeySet(ctx, NewPublicKeySource(s.Source, s.Registry, mounted, logger), logger)
	if err != nil {
		return nil, err
	}
	if err := keySet.RequirePublished(current.Kid); err != nil {
		// 只认挂载的时, 当前这把总在里面; 走到这里一定是以登记簿为准
		return nil, fmt.Errorf("%w。在用的公钥以%s为准: 多半是换回了一把已停用的旧私钥 —— 换用没停用的那一把, 或者把这个 kid 的停用标记去掉; "+
			"也可能是它的登记内容被改坏了 (日志里有 %s)", err, registryLabel(s.Registry), eventKeySetInvalidRow)
	}
	return keySet, nil
}

// OpenSigningKeyOnly 只有 private 的公钥的在用公钥集 (不登记、不读任何存储, 不做 I/O)。
// 不需要轮换的应用用它。
func OpenSigningKeyOnly(private *rsa.PrivateKey, logger *slog.Logger) (*ActiveKeySet, error) {
	return OpenStaticKeySet(private, nil, logger)
}
