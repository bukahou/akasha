// Package accounttest 账号存储 (account.Store) 的契约测试, 只给测试用。
//
// account.Service 靠这几条约定裁决身份 (见 account.Store): 建号写回编号; 同一上游身份第二次建号
// 报错且什么都不留 (并发首登靠它); 内部稳定标识 (InternalID) 与已有用户相同时建号报错 (两个人共用一个 sub); 查不到返回 nil 与 nil; 改资料不动用户名与能否使用;
// 编号原样存取。开注销时存储另实现 account.Eraser, 它的契约是 RunEraser。任何实现都跑同一组断言: 库里跑内存实现, akasha 外壳用它的数据库实现对着
// 真实数据库跑。
//
// 按上游身份找人要逐字节比较 (不分大小写的排序规则会让一个人登进另一个人的账号); 列放得下到上限的资料 (account.Max*Length)。
//
// 用例写入的用户, 用户名与上游编号都以 Env.Tag 开头 (库可能是共用的, 靠它隔离与清理; Env.NoUsernames 的存储没有
// 用户名, 按上游编号清理); 上游名固定是 Provider。
package accounttest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// Provider 用例写入的上游身份的上游名。
const Provider = "accounttest"

// Env 一个用例拿到的存储与它独有的标记。
type Env struct {
	Store account.Store
	// Tag 本用例独有; 用例写入的用户名与上游编号都以它开头。
	Tag string
	// NoUsernames 这个存储的账号没有用户名 (应用的 Policy.Username 用 account.NoUsername): 用例建的账号用户名都为空,
	// 另核对多个空用户名不相撞、收到用户名时不悄悄丢掉 (报错, 或原样存下)。false = 用例建的账号带用户名
	NoUsernames bool
}

// NewEnv 为一个子测试造一套环境。
type NewEnv func(t *testing.T) Env

// concurrency 并发建号用例的调用者数。
const concurrency = 8

// Run 对 newEnv 造出的存储跑全部契约用例; 每个子测试调一次 newEnv。
func Run(t *testing.T, newEnv NewEnv) {
	ctx := context.Background()

	t.Run("建号: 写回编号; 按编号与上游身份取回的与写入的相同", func(t *testing.T) {
		e := newEnv(t)
		u, fi := e.newUser("a")
		if err := e.Store.CreateUserWithIdentity(ctx, u, fi); err != nil {
			t.Fatalf("建号失败: %v", err)
		}
		if u.ID == "" || fi.UserID != u.ID {
			t.Fatalf("建号后用户编号 %q、关联里的编号 %q: 两者都要写回且相同", u.ID, fi.UserID)
		}
		got, err := e.Store.GetUserByID(ctx, u.ID)
		if err != nil || got == nil {
			t.Fatalf("按编号 %q 取用户: (%v, %v)", u.ID, got, err)
		}
		if *got != *u {
			t.Errorf("取回的用户与写入的不同\n  得到: %+v\n  期望: %+v", *got, *u)
		}
		gotFI, err := e.Store.GetIdentity(ctx, Provider, fi.Subject)
		if err != nil || gotFI == nil {
			t.Fatalf("按上游身份取关联: (%v, %v)", gotFI, err)
		}
		if gotFI.UserID != u.ID || gotFI.Provider != Provider || gotFI.Subject != fi.Subject || gotFI.Email != fi.Email {
			t.Errorf("取回的关联 %+v, 期望指向用户 %q 的 %+v", *gotFI, u.ID, *fi)
		}
		if ok, err := e.Store.ExistsUsername(ctx, u.Username); !e.NoUsernames && (err != nil || !ok) {
			t.Errorf("建号后用户名 %q 是否占用: (%v, %v), 期望 true", u.Username, ok, err)
		}

		// 第二个账号: 编号不同, 各取各的
		u2, fi2 := e.newUser("b")
		u2.Email, fi2.Email, u2.EmailVerified, u2.AvatarURL = "", "", false, ""
		if err := e.Store.CreateUserWithIdentity(ctx, u2, fi2); err != nil {
			t.Fatalf("建第二个账号失败: %v", err)
		}
		if u2.ID == u.ID || u2.ID == "" {
			t.Fatalf("第二个账号的编号 %q, 第一个是 %q", u2.ID, u.ID)
		}
		if got, err := e.Store.GetUserByID(ctx, u2.ID); err != nil || got == nil || *got != *u2 {
			t.Errorf("第二个账号取回 (%+v, %v), 期望 %+v (没有邮箱与头像的取回空串)", got, err, *u2)
		}
		if e.NoUsernames {
			e.wantUsernameNotDropped(ctx, t)
		}
	})

	t.Run("查不到: 返回 nil 与 nil", func(t *testing.T) {
		e := newEnv(t)
		// 不是本存储发出的编号 (形状也可能不对): 当作没有, 不报错
		for _, id := range []account.UserID{account.UserID(e.Tag + "-missing"), "00000000-0000-0000-0000-000000000000", "0"} {
			if u, err := e.Store.GetUserByID(ctx, id); u != nil || err != nil {
				t.Errorf("取编号 %q: (%+v, %v), 期望 (nil, nil)", id, u, err)
			}
		}
		if fi, err := e.Store.GetIdentity(ctx, Provider, e.Tag+"-never"); fi != nil || err != nil {
			t.Errorf("取没有的上游身份: (%+v, %v), 期望 (nil, nil)", fi, err)
		}
		if ok, err := e.Store.ExistsUsername(ctx, e.Tag+"-never"); ok || err != nil {
			t.Errorf("没有的用户名: (%v, %v), 期望 (false, nil)", ok, err)
		}
	})

	t.Run("上游身份按逐字节比较: 形近的编号是另一个人", func(t *testing.T) {
		e := newEnv(t)
		for _, problem := range lookalikeProblems(ctx, e) {
			t.Error(problem)
		}
	})

	t.Run("同一上游身份建第二次: 报错, 什么都不留", func(t *testing.T) {
		e := newEnv(t)
		u, fi := e.newUser("a")
		if err := e.Store.CreateUserWithIdentity(ctx, u, fi); err != nil {
			t.Fatal(err)
		}
		dup, dupFI := e.newUser("dup")
		dupFI.Subject = fi.Subject
		if err := e.Store.CreateUserWithIdentity(ctx, dup, dupFI); err == nil {
			t.Fatal("同一上游身份建了第二个账号 —— 一个上游身份只能对一个账号")
		}
		e.wantNothingLeft(ctx, t, dup)
		if got, err := e.Store.GetIdentity(ctx, Provider, fi.Subject); err != nil || got == nil || got.UserID != u.ID {
			t.Errorf("上游身份现在指向 (%+v, %v), 期望仍是用户 %q", got, err, u.ID)
		}
	})

	t.Run("内部稳定标识与已有用户相同: 建号报错, 什么都不留", func(t *testing.T) {
		e := newEnv(t)
		u, fi := e.newUser("a")
		if err := e.Store.CreateUserWithIdentity(ctx, u, fi); err != nil {
			t.Fatal(err)
		}
		dup, dupFI := e.newUser("same-internal")
		dup.InternalID = u.InternalID
		err := e.Store.CreateUserWithIdentity(ctx, dup, dupFI)
		if err == nil {
			t.Fatal("两个用户建成了同一个内部稳定标识 —— 他们在每个客户端看到的 sub 相同, 会被当成一个人")
		}
		// 可以包一层。上游身份从原账号解绑、或注销之后又来登录时, 库据此改用随机值建号; 认不出就登录不了
		if !errors.Is(err, account.ErrInternalIDTaken) {
			t.Errorf("撞稳定键返回 %v, 期望 account.ErrInternalIDTaken", err)
		}
		// 撞上游身份 (稳定键不同) 不是 ErrInternalIDTaken: 两种冲突的处理不同 (前者复用已有的账号, 后者改用随机值)
		other, _ := e.newUser("other-key")
		if err := e.Store.CreateUserWithIdentity(ctx, other, &account.FederatedIdentity{Provider: Provider, Subject: fi.Subject}); err == nil {
			t.Error("同一个上游身份建了第二个账号")
		} else if errors.Is(err, account.ErrInternalIDTaken) {
			t.Errorf("撞上游身份返回了 ErrInternalIDTaken (%v): 两种冲突要分开", err)
		}
		if ok, err := e.Store.ExistsUsername(ctx, dup.Username); !e.NoUsernames && (err != nil || ok) {
			t.Errorf("失败的建号留下了用户 %q (%v)", dup.Username, err)
		}
		if got, err := e.Store.GetIdentity(ctx, Provider, dupFI.Subject); err != nil || got != nil {
			t.Errorf("失败的建号留下了上游身份关联 (%+v, %v)", got, err)
		}
	})

	t.Run("并发建同一上游身份: 恰好一个成功, 只留一个账号", func(t *testing.T) {
		e := newEnv(t)
		var (
			wg    sync.WaitGroup
			start = make(chan struct{})
			errs  = make([]error, concurrency)
			users = make([]*account.User, concurrency)
		)
		_, base := e.newUser("race")
		for i := range concurrency {
			u, fi := e.newUser("race-" + string(rune('a'+i)))
			fi.Subject = base.Subject
			users[i] = u
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				errs[i] = e.Store.CreateUserWithIdentity(ctx, u, fi)
			}()
		}
		close(start)
		wg.Wait()
		var won []int
		for i, err := range errs {
			if err == nil {
				won = append(won, i)
			}
		}
		if len(won) != 1 {
			t.Fatalf("%d 个建号成功, 期望恰好 1 个: %v", len(won), errs)
		}
		for i, u := range users {
			if i != won[0] {
				e.wantNothingLeft(ctx, t, u)
				continue
			}
			if ok, err := e.Store.ExistsUsername(ctx, u.Username); !e.NoUsernames && (err != nil || !ok) {
				t.Errorf("赢家的用户名 %q 是否占用: (%v, %v), 期望 true", u.Username, ok, err)
			}
		}
		if got, err := e.Store.GetIdentity(ctx, Provider, base.Subject); err != nil || got == nil || got.UserID != users[won[0]].ID {
			t.Errorf("上游身份指向 (%+v, %v), 期望赢家 %q", got, err, users[won[0]].ID)
		}
	})

	t.Run("资料到长度上限: 存得下, 原样取回", func(t *testing.T) {
		e := newEnv(t)
		u, fi := e.newUser("wide")
		fill := func(prefix, unit string, limit int) string {
			return prefix + strings.Repeat(unit, limit-utf8.RuneCountInString(prefix))
		}
		u.Email = fill(e.Tag+"@example.test.", "a", account.MaxEmailLength)
		u.Name = fill("", "名", account.MaxNameLength)
		u.AvatarURL = fill("https://img.example.test/"+e.Tag, "a", account.MaxAvatarURLLength)
		if !e.NoUsernames {
			u.Username = fill(u.Username, "a", account.MaxUsernameLength)
		}
		fi.Email = u.Email
		if err := e.Store.CreateUserWithIdentity(ctx, u, fi); err != nil {
			t.Fatalf("资料到上限的账号建不成 (列不够宽, 见 account.Store): %v", err)
		}
		if got, err := e.Store.GetUserByID(ctx, u.ID); err != nil || got == nil || *got != *u {
			t.Errorf("取回 (%+v, %v)\n期望 %+v", got, err, *u)
		}
		p := account.Profile{Email: "b" + u.Email[1:], Name: fill("", "字", account.MaxNameLength), AvatarURL: u.AvatarURL[:len(u.AvatarURL)-1] + "b"}
		if err := e.Store.UpdateProfile(ctx, u.ID, p); err != nil {
			t.Fatalf("改成到上限的资料: %v", err)
		}
		if got, err := e.Store.GetUserByID(ctx, u.ID); err != nil || got == nil || got.Email != p.Email || got.Name != p.Name || got.AvatarURL != p.AvatarURL {
			t.Errorf("改过之后取回 (%+v, %v), 期望 %+v", got, err, p)
		}
	})

	t.Run("UpdateProfile: 覆盖资料, 用户名与能否使用不动", func(t *testing.T) {
		e := newEnv(t)
		u, fi := e.newUser("a")
		if err := e.Store.CreateUserWithIdentity(ctx, u, fi); err != nil {
			t.Fatal(err)
		}
		p := account.Profile{Email: "", EmailVerified: false, Name: "Renamed " + e.Tag, AvatarURL: ""}
		if err := e.Store.UpdateProfile(ctx, u.ID, p); err != nil {
			t.Fatalf("改资料失败: %v", err)
		}
		want := *u
		want.Email, want.EmailVerified, want.Name, want.AvatarURL = p.Email, p.EmailVerified, p.Name, p.AvatarURL
		if got, err := e.Store.GetUserByID(ctx, u.ID); err != nil || got == nil || *got != want {
			t.Errorf("改资料后取回 (%+v, %v), 期望 %+v", got, err, want)
		}
		p2 := account.Profile{Email: e.Tag + "@example.test", EmailVerified: true, Name: "Again", AvatarURL: "https://img.example.test/" + e.Tag}
		if err := e.Store.UpdateProfile(ctx, u.ID, p2); err != nil {
			t.Fatal(err)
		}
		want.Email, want.EmailVerified, want.Name, want.AvatarURL = p2.Email, p2.EmailVerified, p2.Name, p2.AvatarURL
		if got, err := e.Store.GetUserByID(ctx, u.ID); err != nil || got == nil || *got != want {
			t.Errorf("再改一次后取回 (%+v, %v), 期望 %+v", got, err, want)
		}
	})
}

// wantUsernameNotDropped 没有用户名的存储收到带用户名的建号: 报错 (什么都不留), 或者原样存下; 不悄悄丢掉。
func (e Env) wantUsernameNotDropped(ctx context.Context, t *testing.T) {
	t.Helper()
	u, fi := e.newUser("named")
	u.Username = fi.Subject
	if err := e.Store.CreateUserWithIdentity(ctx, u, fi); err != nil {
		e.wantNothingLeft(ctx, t, u)
		return
	}
	if got, err := e.Store.GetUserByID(ctx, u.ID); err != nil || got == nil || got.Username != u.Username {
		t.Errorf("收到用户名 %q, 建号成功却取回 (%+v, %v): 要么报错, 要么原样存下", u.Username, got, err)
	}
}

// wantNothingLeft 建号失败之后, 那个账号 (u 是当时交给存储的) 没有留下来: 用户名没有被占。没有用户名的存储改用稳定键
// 核对 —— 换一个上游身份、用同一个稳定键再建一次应当成功 (留下的孤儿会占着稳定键)。
func (e Env) wantNothingLeft(ctx context.Context, t *testing.T, u *account.User) {
	t.Helper()
	if !e.NoUsernames {
		if ok, err := e.Store.ExistsUsername(ctx, u.Username); err != nil || ok {
			t.Errorf("失败的建号留下了用户 %q (%v) —— 孤儿账号会占着用户名", u.Username, err)
		}
		return
	}
	again, fi := e.newUser("again-" + u.InternalID[:8])
	again.InternalID = u.InternalID
	if err := e.Store.CreateUserWithIdentity(ctx, again, fi); err != nil {
		t.Errorf("失败的建号留下了账号: 换一个上游身份、同一个稳定键再建一次应当成功, 得到 %v", err)
	}
}

// newUser 一个本用例独有的新账号与它的上游身份 (还没写进存储)。
func (e Env) newUser(label string) (*account.User, *account.FederatedIdentity) {
	subject := e.Tag + "-" + label
	email := subject + "@example.test"
	u := &account.User{
		InternalID:    account.DeriveInternalID(Provider, subject),
		Username:      subject,
		Email:         email,
		EmailVerified: true,
		Name:          "Account Test " + label,
		AvatarURL:     "https://img.example.test/" + subject + ".png",
		Enabled:       true,
	}
	if e.NoUsernames {
		u.Username = ""
	}
	fi := &account.FederatedIdentity{
		Provider: Provider,
		Subject:  subject,
		Email:    email,
	}
	return u, fi
}

// lookalikeProblems 建一个上游编号以 x 结尾的账号, 再问只差大小写、重音、全半角的编号: 都要查不到, 并且能各自建号。
// 返回不合约定之处; 问 x 本身要查得到 (否则「查不到」说明不了什么)。
func lookalikeProblems(ctx context.Context, e Env) []string {
	var problems []string
	report := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	create := func(suffix, label string) (*account.FederatedIdentity, error) {
		u, fi := e.newUser("lookalike-" + label) // 用户名与稳定键各不相同: 只看上游编号这一列怎么比较
		fi.Subject = e.Tag + "-lookalike-" + suffix
		return fi, e.Store.CreateUserWithIdentity(ctx, u, fi)
	}
	original, err := create("x", "original")
	if err != nil {
		return []string{fmt.Sprintf("建号: %v", err)}
	}
	if got, err := e.Store.GetIdentity(ctx, Provider, original.Subject); err != nil || got == nil || got.UserID != original.UserID {
		return []string{fmt.Sprintf("用原来的编号 %q 查到 (%+v, %v), 期望刚建的账号", original.Subject, got, err)}
	}
	for label, suffix := range map[string]string{"upper": "X", "accent": "\u1e8d", "fullwidth": "\uff58"} {
		subject := e.Tag + "-lookalike-" + suffix
		if got, err := e.Store.GetIdentity(ctx, Provider, subject); err != nil || got != nil {
			report("只建了 %q, 问 %q 却得到 (%+v, %v), 期望 (nil, nil): provider 与 subject 要按字节比较的排序规则, 否则一个人会登进另一个人的账号",
				original.Subject, subject, got, err)
			continue
		}
		fi, err := create(suffix, label)
		if err != nil {
			report("上游编号 %q 建不成号 (%v): 它与 %q 是两个人", subject, err, original.Subject)
			continue
		}
		if got, err := e.Store.GetIdentity(ctx, Provider, subject); err != nil || got == nil || got.UserID != fi.UserID || got.Subject != subject {
			report("%q 查到 (%+v, %v), 期望它自己的账号 %q", subject, got, err, fi.UserID)
		}
	}
	return problems
}
