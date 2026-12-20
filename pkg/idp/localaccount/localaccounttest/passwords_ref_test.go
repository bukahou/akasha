package localaccounttest

import (
	"context"
	"strconv"
	"sync"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// refPasswords 一张最小的口令表 (阳性对照的「对」的一侧)。
type refPasswords struct {
	mu   sync.Mutex
	rows map[account.UserID]*localaccount.PasswordRecord
	seq  int
	// blind 升级时不看旧哈希 (故意做错: 无条件写回)
	blind bool
}

func newRefPasswords() *refPasswords {
	return &refPasswords{rows: map[account.UserID]*localaccount.PasswordRecord{}}
}

func (r *refPasswords) seed(context.Context) (account.UserID, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	id := account.UserID("u" + strconv.Itoa(r.seq))
	r.rows[id] = &localaccount.PasswordRecord{}
	return id, nil
}

func (r *refPasswords) LoadPassword(_ context.Context, id account.UserID) (localaccount.PasswordRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rec, ok := r.rows[id]; ok {
		return *rec, nil
	}
	return localaccount.PasswordRecord{}, nil
}

func (r *refPasswords) SavePassword(_ context.Context, id account.UserID, rec localaccount.PasswordRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rows[id] = &rec
	return nil
}

func (r *refPasswords) UpgradePasswordHash(_ context.Context, id account.UserID, oldHash, newHash string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.rows[id]
	if !ok || (!r.blind && rec.Hash != oldHash) {
		return false, nil
	}
	rec.Hash = newHash
	return true, nil
}

func (r *refPasswords) RemovePassword(_ context.Context, id account.UserID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rec, ok := r.rows[id]; ok {
		*rec = localaccount.PasswordRecord{}
	}
	return nil
}

func TestPasswords_参照实现过契约(t *testing.T) {
	RunPasswordStore(t, func(*testing.T) PasswordFixture {
		r := newRefPasswords()
		return PasswordFixture{Store: r, Seed: r.seed}
	})
}

func TestPasswords_阳性对照(t *testing.T) {
	expectRed(t, passwordCases, "UpgradePasswordHash 只在存的仍是旧哈希时换, 不动 MustChange 与修改时刻",
		func(*Clock) PasswordFixture {
			r := newRefPasswords()
			r.blind = true
			return PasswordFixture{Store: r, Seed: r.seed}
		},
		func(*Clock) PasswordFixture { r := newRefPasswords(); return PasswordFixture{Store: r, Seed: r.seed} })
}
