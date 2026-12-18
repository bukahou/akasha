package keys

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

// 公钥登记簿连不上时的行为。登记簿对着真实数据库的读写 (坏行、并发登记、写不进去)
// 在 akasha 的存储实现那边测 (internal/storage)。

func signedWith(t *testing.T, priv any, kid string) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, validClaims())
	tok.Header["kid"] = kid
	s, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}
	return s
}

// TestOpen_数据库不通 只认挂载的时, 数据库不通不影响 /jwks 与验签 (登记失败只留痕);
// 以数据库为准时起不来 (对照)。登记簿是一个连不上的库: 每次读写都报错。
func TestOpen_数据库不通(t *testing.T) {
	broken := unreachableRegistry{}
	cur, old := newRSAKey(t), newRSAKey(t)
	path := writePrivateKeyFile(t, cur)
	previous := writePublicKeysFile(t, &old.PublicKey)

	logs := &logRecorder{}
	signer, verifier, keySet, err := Open(t.Context(), Settings{
		PrivateKeyPath: path, AdditionalPublicKeysPath: previous, Source: SourceMounted, Registry: broken, Logger: logs.logger(),
	})
	m := &testKeys{Signer: signer, Verifier: verifier}
	if err != nil {
		t.Fatalf("只认挂载的时数据库不通却起不来: %v", err)
	}
	if n := len(logs.withEvent(eventKeySetRegisterFailed)); n != 1 {
		t.Errorf("登记失败的留痕 %d 条, 期望 1", n)
	}
	oldKid := mustPublicKey(t, &old.PublicKey).Kid
	if got := keySet.PublishedKids(); !slices.Equal(got, []string{oldKid, m.Kid()}) {
		t.Errorf("在用公钥集 = %v", got)
	}
	if _, err := m.VerifyToken(t.Context(), signedWith(t, old, oldKid)); err != nil {
		t.Errorf("数据库不通时上一把公钥签的票验不过: %v", err)
	}
	// 没见过的 kid: 重新载入的是挂载的来源, 不碰数据库, 也就不会因为数据库报错
	keySet.unknownKidMinAge = 0
	if _, err := m.VerifyToken(t.Context(), signedWith(t, newRSAKey(t), "never-seen")); !errors.Is(err, ErrUnknownKid) {
		t.Errorf("没见过的 kid 应判未知, 得到: %v", err)
	}

	// 对照: 以数据库为准与比对模式, 登记不进去就不启动
	for _, source := range []KeySetSource{SourceDatabase, SourceCompare} {
		if _, _, _, err := Open(t.Context(), Settings{PrivateKeyPath: path, Source: source, Registry: broken, Logger: logs.logger()}); err == nil {
			t.Errorf("%v: 数据库不通却启动了", source)
		}
	}
}

// unreachableRegistry 一个连不上的登记簿 (如数据库不通): 每次读写都报错。
type unreachableRegistry struct{}

var errUnreachable = errors.New("测试: 登记簿连不上")

func (unreachableRegistry) ListActiveKeys(context.Context) ([]KeyRecord, error) {
	return nil, errUnreachable
}

func (unreachableRegistry) RegisterKey(context.Context, KeyRecord) error { return errUnreachable }
