package localaccounttest

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// refIdentifiers 一张最小的用户表 (阳性对照的「对」的一侧)。
type refIdentifiers struct {
	mu   sync.Mutex
	rows map[account.UserID][]localaccount.IdentifierInfo
	seq  int
	// leaky 把没验证过的邮箱也拿来找人 (故意做错)
	leaky bool
	// strictList 没有这个账号时 ListIdentifiers 报错 (故意做错)
	strictList bool
}

func newRefIdentifiers() *refIdentifiers {
	return &refIdentifiers{rows: map[account.UserID][]localaccount.IdentifierInfo{}}
}

func (r *refIdentifiers) seed(_ context.Context, username, email string, verified bool) (account.UserID, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	id := account.UserID("u" + strconv.Itoa(r.seq))
	var ids []localaccount.IdentifierInfo
	if username != "" {
		ids = append(ids, localaccount.IdentifierInfo{Kind: localaccount.IdentifierUsername, Value: username, Verified: true})
	}
	if email != "" {
		ids = append(ids, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: email, Verified: verified})
	}
	r.rows[id] = ids
	return id, nil
}

func (r *refIdentifiers) FindByIdentifier(_ context.Context, id localaccount.Identifier) (localaccount.IdentifierOwner, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for uid, ids := range r.rows {
		for _, x := range ids {
			if x.Kind == id.Kind && x.Value == id.Value && (r.leaky || x.Kind != localaccount.IdentifierEmail || x.Verified) {
				return localaccount.IdentifierOwner{UserID: uid, Verified: x.Verified}, true, nil
			}
		}
	}
	return localaccount.IdentifierOwner{}, false, nil
}

func (r *refIdentifiers) ListIdentifiers(_ context.Context, id account.UserID) ([]localaccount.IdentifierInfo, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rows, ok := r.rows[id]
	if !ok && r.strictList {
		return nil, errors.New("没有这个账号")
	}
	return append([]localaccount.IdentifierInfo(nil), rows...), nil
}

func (r *refIdentifiers) SaveIdentifier(_ context.Context, id account.UserID, info localaccount.IdentifierInfo) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for uid, ids := range r.rows {
		for _, x := range ids {
			if uid != id && x.Kind == localaccount.IdentifierUsername && info.Kind == localaccount.IdentifierUsername && x.Value == info.Value {
				return localaccount.NewError(localaccount.CodeUsernameTaken, "撞唯一约束")
			}
		}
	}
	ids := r.rows[id][:0:0]
	for _, x := range r.rows[id] {
		if x.Kind != info.Kind {
			ids = append(ids, x)
		}
	}
	r.rows[id] = append(ids, info)
	return nil
}

func (r *refIdentifiers) FindUsersByUnverifiedEmail(_ context.Context, email string) ([]account.UserID, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []account.UserID
	for uid, ids := range r.rows {
		for _, x := range ids {
			if x.Kind == localaccount.IdentifierEmail && x.Value == email {
				out = append(out, uid)
			}
		}
	}
	return out, nil
}

func identifierFixtureOf(r *refIdentifiers) IdentifierFixture {
	return IdentifierFixture{Store: r, Seed: r.seed}
}

func TestIdentifiers_参照实现过契约(t *testing.T) {
	RunIdentifierStore(t, func(*testing.T) IdentifierFixture { return identifierFixtureOf(newRefIdentifiers()) })
}

func TestIdentifiers_阳性对照(t *testing.T) {
	expectRed(t, identifierCases, "没验证过的邮箱不拿来找人",
		func(*Clock) IdentifierFixture {
			r := newRefIdentifiers()
			r.leaky = true
			return identifierFixtureOf(r)
		},
		func(*Clock) IdentifierFixture { return identifierFixtureOf(newRefIdentifiers()) })
}

func TestIdentifiers_阳性对照_没有的账号报错(t *testing.T) {
	expectRed(t, identifierCases, "ListIdentifiers 对空编号与不存在的账号返回空、无错",
		func(*Clock) IdentifierFixture {
			r := newRefIdentifiers()
			r.strictList = true
			return identifierFixtureOf(r)
		},
		func(*Clock) IdentifierFixture { return identifierFixtureOf(newRefIdentifiers()) })
}
