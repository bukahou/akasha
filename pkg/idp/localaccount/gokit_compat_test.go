package localaccount_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/memstore"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 从 gokit localauth 换过来不让任何人重新登录: testdata/gokit-v0.2.0.json 是用 gokit localauth v0.2.0 的代码生成的一组
// 合成数据 (口令哈希、refresh 令牌与它的哈希、验证码与它的 HMAC、计数与限发的键、改口令时写的纪元与重签的 iat),
// 内核读它们要得到同样的结论。

type gokitFixture struct {
	Password struct {
		Plain      string `json:"plain"`
		BcryptHash string `json:"bcrypt_hash"`
	} `json:"password"`
	Refresh struct {
		Token     string `json:"token"`
		SHA256Hex string `json:"sha256_hex"`
	} `json:"refresh"`
	Code struct {
		PepperHex string `json:"pepper_hex"`
		Purpose   string `json:"purpose"`
		Subject   string `json:"subject"`
		Code      string `json:"code"`
		HMACHex   string `json:"hmac_hex"`
	} `json:"code"`
	Purposes      []string `json:"purposes"`
	LoginCounters struct {
		Submitted   string   `json:"submitted"`
		Source      string   `json:"source"`
		AccountKeys []string `json:"account_keys"`
		SourceKeys  []string `json:"source_keys"`
	} `json:"login_counters"`
	SendCounters struct {
		Purpose     string   `json:"purpose"`
		Address     string   `json:"address"`
		Source      string   `json:"source"`
		AddressKeys []string `json:"address_keys"`
		SourceKeys  []string `json:"source_keys"`
	} `json:"send_counters"`
	PasswordChange struct {
		ChangedAt       time.Time `json:"changed_at"`
		Epoch           time.Time `json:"epoch"`
		ReissueIssuedAt time.Time `json:"reissue_issued_at"`
	} `json:"password_change"`
}

func loadGokitFixture(t *testing.T) gokitFixture {
	t.Helper()
	b, err := os.ReadFile("testdata/gokit-v0.2.0.json")
	if err != nil {
		t.Fatal(err)
	}
	var f gokitFixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// 口令哈希: gokit 存的 bcrypt 串照样能登录, 登录成功时就地升级成 argon2id。
func TestGokitCompat_口令哈希(t *testing.T) {
	f := loadGokitFixture(t)
	h := newHarness(t)
	id := h.dir.add("alice", "", false, f.Password.BcryptHash)
	if _, err := h.signIn("alice", "not the password"); err == nil {
		t.Fatal("错的口令登录成功了")
	}
	step, err := h.signIn("alice", f.Password.Plain)
	if err != nil || step.Done == nil {
		t.Fatalf("gokit 的 bcrypt 哈希登录不了: %+v (%v)", step, err)
	}
	if got := h.dir.password(id).Hash; !strings.HasPrefix(got, "$argon2id$") {
		t.Errorf("登录成功之后应升级成 argon2id, 存的是 %q", got)
	}
}

// refresh 令牌: gokit 签出、存了 SHA-256 的会话, 拿原来的令牌照样能续期。
func TestGokitCompat_refresh令牌(t *testing.T) {
	f := loadGokitFixture(t)
	var store *memstore.Sessions
	h, _ := newSessionHarness(t, func(c *localaccount.Config) {
		store = memstore.NewSessions(memstore.WithClock(c.Clock))
		c.Sessions = store
	})
	id := h.user("alice", "alice@example.com", strongPassword)
	now := h.clk.now()
	if _, err := store.CreateSession(context.Background(), localaccount.SessionRecord{UserID: id, CreatedAt: now, LastActiveAt: now,
		ExpiresAt: now.Add(time.Hour), Methods: []localaccount.MethodKind{localaccount.MethodPassword}, Level: localaccount.AssuranceAAL1,
		AuthenticatedAt: now}, localaccount.RefreshHashes{Token: unhex(t, f.Refresh.SHA256Hex)}); err != nil {
		t.Fatal(err)
	}
	tok, err := h.refresh(f.Refresh.Token)
	if err != nil || tok.RefreshToken == "" || tok.RefreshToken == f.Refresh.Token {
		t.Fatalf("gokit 签的 refresh 续不了期: %+v (%v)", tok, err)
	}
}

// 验证码: gokit 用同一个 pepper 签出的码 (HMAC 存在码存储里) 在内核里照样能用 (pepper 放进 KeyRing 的 Current)。
func TestGokitCompat_验证码(t *testing.T) {
	f := loadGokitFixture(t)
	if f.Code.Purpose != string(messages.PurposeRecoverPassword) {
		t.Fatalf("用途 %q", f.Code.Purpose)
	}
	for i, p := range []messages.Purpose{messages.PurposeRegister, messages.PurposeRecoverPassword, messages.PurposeChangeEmail} {
		if f.Purposes[i] != string(p) {
			t.Errorf("用途的字符串 %q, gokit 是 %q", p, f.Purposes[i])
		}
	}
	h := newHarness(t, func(c *localaccount.Config) {
		c.Keys = localaccount.KeyRing{Codes: localaccount.KeySet{Current: unhex(t, f.Code.PepperHex)}}
	})
	id := h.user("alice", "alice@example.com", strongPassword)
	if string(id) != f.Code.Subject {
		t.Fatalf("测试替身的第一个编号 %q, 夹具的主体是 %q", id, f.Code.Subject)
	}
	if _, err := h.codes.IssueCode(context.Background(), localaccount.CodeRecord{Purpose: f.Code.Purpose, Subject: f.Code.Subject,
		Payload: "alice@example.com", ExpiresAt: h.clk.now().Add(10 * time.Minute)}, unhex(t, f.Code.HMACHex)); err != nil {
		t.Fatal(err)
	}
	step, err := h.a.Recovery.Complete(context.Background(), localaccount.RecoveryCompletion{Address: "alice@example.com", Code: f.Code.Code,
		NewPassword: "a brand new passphrase"})
	if err != nil || step.Done == nil {
		t.Fatalf("gokit 签的找回码用不了: %+v (%v)", step, err)
	}
}

// gokit 签的码里没有口令的指纹, 但账号此刻要有口令: 口令已被去掉之后, 在途的找回码不能再设一个。
func TestGokitCompat_口令已被去掉时在途的找回码无效(t *testing.T) {
	f := loadGokitFixture(t)
	ctx := context.Background()
	h := newHarness(t, func(c *localaccount.Config) {
		c.Keys = localaccount.KeyRing{Codes: localaccount.KeySet{Current: unhex(t, f.Code.PepperHex)}}
	})
	id := h.user("alice", "alice@example.com", strongPassword)
	if _, err := h.codes.IssueCode(ctx, localaccount.CodeRecord{Purpose: f.Code.Purpose, Subject: f.Code.Subject,
		Payload: "alice@example.com", ExpiresAt: h.clk.now().Add(10 * time.Minute)}, unhex(t, f.Code.HMACHex)); err != nil {
		t.Fatal(err)
	}
	if err := h.dir.RemovePassword(ctx, id); err != nil {
		t.Fatal(err)
	}
	_, err := h.recover("alice@example.com", f.Code.Code, "a brand new passphrase")
	wantCode(t, err, localaccount.CodeInvalidCode)
	h.ev.wantStaleRejected(t, id, "recover_password")
	if rec := h.dir.password(id); rec.Hash != "" {
		t.Fatalf("在途的找回码给没有口令的账号设上了口令: %+v", rec)
	}
}

// 计数与限发的键: 与 gokit 写的键逐字相同 (应用沿用原来的表, 正在退避的计数照样生效)。
func TestGokitCompat_计数与限发的键(t *testing.T) {
	f := loadGokitFixture(t)
	ctx := context.Background()
	h := newHarness(t)
	h.source = f.LoginCounters.Source
	h.user("alice", "alice@example.com", strongPassword)
	if _, err := h.signIn(f.LoginCounters.Submitted, "wrong password"); err == nil {
		t.Fatal("错的口令登录成功了")
	}
	for _, k := range f.LoginCounters.AccountKeys {
		if st, _ := h.counters.PeekCounter(ctx, localaccount.CounterLoginAccount, k); st.Count != 1 {
			t.Errorf("账号维度的键 %q 计数 %d, 期望 1", k, st.Count)
		}
	}
	for _, k := range f.LoginCounters.SourceKeys {
		if st, _ := h.counters.PeekCounter(ctx, localaccount.CounterLoginSource, k); st.Count != 1 {
			t.Errorf("来源维度的键 %q 计数 %d, 期望 1", k, st.Count)
		}
	}
	h.source = f.SendCounters.Source
	if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: f.SendCounters.Address}); err != nil {
		t.Fatal(err)
	}
	h.wait()
	for _, k := range f.SendCounters.AddressKeys {
		if st, _ := h.counters.PeekCounter(ctx, localaccount.CounterSendAddress, k); st.Count != 1 {
			t.Errorf("发码的地址键 %q 计数 %d, 期望 1", k, st.Count)
		}
	}
	for _, k := range f.SendCounters.SourceKeys {
		if st, _ := h.counters.PeekCounter(ctx, localaccount.CounterSendSource, k); st.Count != 1 {
			t.Errorf("发码的来源键 %q 计数 %d, 期望 1", k, st.Count)
		}
	}
}

// 改口令之后的纪元与为当前设备重签的 iat: 与 gokit 在同一时刻改口令写下的值相同 (下一秒的起点)。
func TestGokitCompat_改口令的纪元与重签时刻(t *testing.T) {
	f := loadGokitFixture(t)
	h := newHarness(t)
	h.clk.t = f.PasswordChange.ChangedAt
	id := h.user("alice", "alice@example.com", strongPassword)
	out, err := h.change(id, strongPassword, "a brand new passphrase", "")
	if err != nil {
		t.Fatal(err)
	}
	epoch, ok, _ := h.epochs.LoadEpoch(context.Background(), string(id))
	if !ok || !epoch.Equal(f.PasswordChange.Epoch) || !out.ReissueAt.Equal(f.PasswordChange.ReissueIssuedAt) {
		t.Errorf("纪元 %v、重签时刻 %v; gokit 是 %v、%v", epoch, out.ReissueAt, f.PasswordChange.Epoch, f.PasswordChange.ReissueIssuedAt)
	}
}
