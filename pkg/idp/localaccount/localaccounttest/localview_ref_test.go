package localaccounttest

import (
	"context"
	"strconv"
	"sync"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// refUserTable 一张放着两种账号的用户表 (kind 一列); 本地账号模块的两样读取只看 local 那一种。
type refUserTable struct {
	mu   sync.Mutex
	rows []refUserRow
	// unfiltered 两样读取不看 kind (故意做错: 直接拿第三方登录入口那一侧的读取交给本模块)
	unfiltered bool
}

type refUserRow struct {
	id              account.UserID
	social          bool
	username, email string
	verified        bool
}

func (r *refUserTable) seed(social bool) func(context.Context, string, string, bool) (account.UserID, error) {
	return func(_ context.Context, username, email string, verified bool) (account.UserID, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		id := account.UserID("u" + strconv.Itoa(len(r.rows)+1))
		r.rows = append(r.rows, refUserRow{id: id, social: social, username: username, email: email, verified: verified})
		return id, nil
	}
}

// visible 这一行交不交给本模块。调用方持锁。
func (r *refUserTable) visible(row refUserRow) bool { return r.unfiltered || !row.social }

func (r *refUserTable) GetLocalUser(_ context.Context, id account.UserID) (*account.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, row := range r.rows {
		if row.id == id && r.visible(row) {
			return &account.User{ID: row.id, Username: row.username, Email: row.email, EmailVerified: row.verified, Enabled: true}, nil
		}
	}
	return nil, nil
}

// FindByIdentifier 用户名唯一; 邮箱只认已验证、且只属于一个 (看得见的) 账号的。
func (r *refUserTable) FindByIdentifier(_ context.Context, id localaccount.Identifier) (account.UserID, localaccount.IdentifierInfo, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var hits []account.UserID
	for _, row := range r.rows {
		if !r.visible(row) {
			continue
		}
		switch {
		case id.Kind == localaccount.IdentifierUsername && row.username != "" && row.username == id.Value,
			id.Kind == localaccount.IdentifierEmail && row.verified && row.email == id.Value:
			hits = append(hits, row.id)
		}
	}
	if len(hits) != 1 {
		return "", localaccount.IdentifierInfo{}, false, nil
	}
	return hits[0], localaccount.IdentifierInfo{Kind: id.Kind, Value: id.Value, Verified: true}, true, nil
}

func (r *refUserTable) ListIdentifiers(_ context.Context, id account.UserID) ([]localaccount.IdentifierInfo, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []localaccount.IdentifierInfo
	for _, row := range r.rows {
		if row.id != id || !r.visible(row) {
			continue
		}
		if row.username != "" {
			out = append(out, localaccount.IdentifierInfo{Kind: localaccount.IdentifierUsername, Value: row.username, Verified: true})
		}
		if row.email != "" {
			out = append(out, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: row.email, Verified: row.verified})
		}
	}
	return out, nil
}

func (r *refUserTable) SaveIdentifier(context.Context, account.UserID, localaccount.IdentifierInfo) error {
	return nil
}

func localViewOf(r *refUserTable) LocalViewFixture {
	return LocalViewFixture{Users: r, Identifiers: r, SeedLocal: r.seed(false), SeedThirdParty: r.seed(true)}
}

func TestLocalView_参照实现过契约(t *testing.T) {
	RunLocalView(t, func(*testing.T) LocalViewFixture { return localViewOf(&refUserTable{}) })
}

// 适配层没过滤 (直接把第三方登录那一侧的读取交给本模块): 除了对照那一条, 每一条都判红。
func TestLocalView_阳性对照(t *testing.T) {
	for _, c := range localViewCases[1:] {
		expectRed(t, localViewCases, c.name,
			func(*Clock) LocalViewFixture { return localViewOf(&refUserTable{unfiltered: true}) },
			func(*Clock) LocalViewFixture { return localViewOf(&refUserTable{}) })
	}
	// 对照那一条在两种实现上都过 (它证明夹具建出的本地账号确实看得见)
	c := find(localViewCases, "本地账号读得到、按邮箱与用户名找得到 (对照)")
	if err := c.run(context.Background(), localViewOf(&refUserTable{unfiltered: true}), NewClock()); err != nil {
		t.Errorf("对照在没过滤的实现上也该过: %v", err)
	}
}
