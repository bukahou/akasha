// sqlstore 在 SQLite 上的契约测试: 库带的三组契约 (storetest、optest、accounttest, 含并发) 原样跑一遍,
// 另测契约之外、这个实现自己的边界 (列宽按字节、撤销不删行、时刻的存法、空用户名、编号的形状)。
// 每个顶层测试一个临时文件库, 用与示例应用相同的连接设置 (sqlitedb.Open)。
package sqlitestore_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/account/accounttest"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
	"github.com/bukahou/akasha/pkg/idp/store/sqlstore"
	"github.com/bukahou/akasha/pkg/idp/store/storetest"

	"github.com/bukahou/akasha/pkg/idp/examples/sqlitedb"
)

// users 契约用例用的用户编号: 大写与小写的 UUID、带非 ASCII 字符与空格的串 —— 存储要逐字节原样存取。
var users = [3]account.UserID{
	"0F8FAD5B-D9CB-469F-A165-70867728950E",
	"7c9e6679-7425-40de-944b-e07fc1f90ae7",
	"成员 Ab_09",
}

// openDB 一个建好两组表的临时文件库: 按旧的整段建表语句建表, 补登版本, 再执行之后的步骤 (早先这样建表的应用升级的路子)。
func openDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sqlitedb.Open(t.Context(), filepath.Join(t.TempDir(), "idp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	scripts := []string{sqlstore.SQLite.RecordsSchema(), sqlstore.SQLite.AccountsSchema()}
	if err := sqlitedb.Migrate(t.Context(), db, scripts); err != nil {
		t.Fatalf("按旧的建表语句建表: %v", err)
	}
	adopt, err := sqlstore.SQLite.AdoptExistingSchema(t.Context(), db, sqlstore.ComponentRecords)
	if err != nil {
		t.Fatal(err)
	}
	scripts = append(scripts, strings.Join(adopt, ";\n"))
	for _, step := range sqlstore.SQLite.Migrations(sqlstore.ComponentRecords)[1:] {
		scripts = append(scripts, step.Script())
	}
	if err := sqlitedb.Migrate(t.Context(), db, scripts); err != nil {
		t.Fatalf("建表: %v", err)
	}
	if err := sqlstore.CheckSchema(t.Context(), db, sqlstore.SQLite, sqlstore.ComponentRecords); err != nil {
		t.Fatalf("补登版本并执行之后的步骤之后: %v", err)
	}
	return db
}

func newRecords(t *testing.T, db *sql.DB) *sqlstore.Records {
	t.Helper()
	r, err := sqlstore.NewRecords(db, sqlstore.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func newAccounts(t *testing.T, db *sql.DB) *sqlstore.Accounts {
	t.Helper()
	a, err := sqlstore.NewAccounts(db, sqlstore.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestRecordsContract_SQLite(t *testing.T) {
	db := openDB(t)
	records := newRecords(t, db)
	newEnv := func(*testing.T) storetest.Env {
		return storetest.Env{Records: records, Tag: fmt.Sprintf("sql-%d", time.Now().UnixNano()), Users: users,
			ConsentByID: consentByID(db)}
	}
	storetest.Run(t, newEnv)
	storetest.RunUserGrantEraser(t, newEnv)
	storetest.RunTombstones(t, newEnv)
}

// consentByID 按行号读一条同意记录 (含已撤销的), 给契约测试看撤销之后的行。
func consentByID(db *sql.DB) func(ctx context.Context, id int64) (*consent.Record, error) {
	return func(ctx context.Context, id int64) (*consent.Record, error) {
		var (
			rec     consent.Record
			userID  string
			created int64
			revoked sql.NullInt64
		)
		err := db.QueryRowContext(ctx, `SELECT id, user_id, client_id, resource, scope, created_at, revoked_at FROM idp_consents WHERE id = ?`, id).
			Scan(&rec.ID, &userID, &rec.ClientID, &rec.Resource, &rec.Scope, &created, &revoked)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		rec.UserID, rec.CreatedAt = account.UserID(userID), time.Unix(created, 0).UTC()
		if revoked.Valid {
			at := time.Unix(revoked.Int64, 0).UTC()
			rec.RevokedAt = &at
		}
		return &rec, nil
	}
}

func TestGrantContract_SQLite(t *testing.T) {
	records := newRecords(t, openDB(t))
	optest.Run(t, func(*testing.T) optest.Env {
		return optest.Env{Store: optest.NewStore(records), Tag: optest.UniqueTag("sql"), Users: [2]account.UserID{users[0], users[2]}}
	})
}

func TestAccountsContract_SQLite(t *testing.T) {
	accounts := newAccounts(t, openDB(t))
	newEnv := func(*testing.T) accounttest.Env {
		return accounttest.Env{Store: accounts, Tag: fmt.Sprintf("acct-%d", time.Now().UnixNano())}
	}
	accounttest.Run(t, newEnv)
	accounttest.RunEraser(t, newEnv)
}

// 外键没打开 (foreign_keys 只是建议, SQLite 默认关着) 时照样删得干净: 上游身份由 DeleteUser 自己删, 不靠外键的级联。
func TestAccounts_没开外键时停用与删除契约(t *testing.T) {
	path := filepath.Join(t.TempDir(), "idp.db")
	db, err := sql.Open("sqlite", fmt.Sprintf("file:%s?_pragma=busy_timeout(%d)&_pragma=foreign_keys(0)", path, sqlitedb.BusyTimeoutMillis))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := sqlitedb.Migrate(t.Context(), db, []string{sqlstore.SQLite.AccountsSchema()}); err != nil {
		t.Fatalf("建表: %v", err)
	}
	var on int
	if err := db.QueryRowContext(t.Context(), "PRAGMA foreign_keys").Scan(&on); err != nil || on != 0 {
		t.Fatalf("foreign_keys = %d (%v), 期望关着: 这个用例没在测它要测的情况", on, err)
	}
	accounts := newAccounts(t, db)
	accounttest.RunEraser(t, func(*testing.T) accounttest.Env {
		return accounttest.Env{Store: accounts, Tag: fmt.Sprintf("acct-%d", time.Now().UnixNano())}
	})
}

// 注销的删用户那一步: 上游身份与用户行在一个事务里删 —— 删用户行失败时上游身份也还在 (只删掉上游身份的话, 这个人再登录
// 会另建一个账号, 原来那一行谁也进不去)。
func TestAccounts_删用户失败时什么都没删(t *testing.T) {
	ctx := t.Context()
	db := openDB(t)
	accounts := newAccounts(t, db)
	u := &account.User{InternalID: account.DeriveInternalID("https://upstream.example.test", "atomic"), Enabled: true}
	fi := &account.FederatedIdentity{Provider: "https://upstream.example.test", Subject: "atomic"}
	if err := accounts.CreateUserWithIdentity(ctx, u, fi); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER refuse_user_delete BEFORE DELETE ON idp_users BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
		t.Fatal(err)
	}
	if err := accounts.DeleteUser(ctx, u.ID); err == nil {
		t.Fatal("删用户行被拒绝, DeleteUser 却返回了 nil")
	}
	if got, err := accounts.GetIdentity(ctx, fi.Provider, fi.Subject); err != nil || got == nil {
		t.Fatalf("删用户失败之后上游身份 (%+v, %v), 期望还在", got, err)
	}
}

// TestRecords_列宽按字节 client_id 512、scope 255、用户编号 128 字节, 按 UTF-8 字节数算 (不是字符数)。
func TestRecords_列宽按字节(t *testing.T) {
	ctx := t.Context()
	r := newRecords(t, openDB(t))
	later := time.Now().Add(time.Hour)
	code := func(name, clientID, scope string, user account.UserID) error {
		return r.InsertCode(ctx, &op.AuthCode{CodeHash: op.HashOpaque(name), ClientID: clientID, UserID: user,
			RedirectURI: "https://app.example.test/cb", Scope: scope, PKCEChallenge: "c", ExpiresAt: later})
	}
	for name, c := range map[string]struct {
		clientID, scope string
		user            account.UserID
		ok              bool
	}{
		"client_id 512 字节":           {strings.Repeat("a", 512), "openid", users[0], true},
		"client_id 513 字节":           {strings.Repeat("a", 513), "openid", users[0], false},
		"client_id 170 个三字节字符 (510)": {strings.Repeat("あ", 170), "openid", users[0], true},
		"client_id 171 个三字节字符 (513)": {strings.Repeat("あ", 171), "openid", users[0], false},
		"scope 255 字节":               {"c", strings.Repeat("s", 255), users[0], true},
		"scope 256 字节":               {"c", strings.Repeat("s", 256), users[0], false},
		"用户编号 128 字节":                {"c", "openid", account.UserID(strings.Repeat("u", 128)), true},
		"用户编号 129 字节":                {"c", "openid", account.UserID(strings.Repeat("u", 129)), false},
		"用户编号为空":                     {"c", "openid", "", false},
	} {
		err := code(name, c.clientID, c.scope, c.user)
		if (err == nil) != c.ok {
			t.Errorf("%s: 登记的结果 %v, 期望成功 = %v", name, err, c.ok)
		}
	}
	long := strings.Repeat("a", 513)
	if err := r.RecordPairwiseSub(ctx, long, "sub", users[0]); err == nil {
		t.Error("pairwise 映射: 513 字节的 client_id 登记成功了")
	}
	if err := r.Insert(ctx, &consent.Record{UserID: users[0], ClientID: "c", Scope: strings.Repeat("s", 256)}); err == nil {
		t.Error("同意记录: 256 字节的 scope 登记成功了")
	}
}

// TestRecords_撤销同意不删行 撤销之后行还在, 只是写了撤销时刻 (同意记录是完整的历史)。
func TestRecords_撤销同意不删行(t *testing.T) {
	ctx := t.Context()
	db := openDB(t)
	r := newRecords(t, db)
	at := time.Unix(1700000000, 0)
	rec := &consent.Record{UserID: users[0], ClientID: "keep", Scope: "openid", CreatedAt: at}
	if err := r.Insert(ctx, rec); err != nil {
		t.Fatal(err)
	}
	revokedAt := at.Add(time.Hour)
	if ids, err := r.RevokeActive(ctx, users[0], "keep", "", revokedAt); err != nil || len(ids) != 1 || ids[0] != rec.ID {
		t.Fatalf("撤销: %v (%v), 期望行 %d", ids, err, rec.ID)
	}
	var (
		n       int
		revoked sql.NullInt64
	)
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*), MAX(revoked_at) FROM idp_consents WHERE id = ?`, rec.ID).Scan(&n, &revoked); err != nil {
		t.Fatal(err)
	}
	if n != 1 || !revoked.Valid || revoked.Int64 != revokedAt.Unix() {
		t.Errorf("撤销之后: 行数 %d, revoked_at %v; 期望行还在、revoked_at = %d", n, revoked, revokedAt.Unix())
	}
}

// TestRecords_时刻存成整数秒 列里是 Unix 秒 (整数), 不足一秒的部分舍去; 读回是 UTC。
func TestRecords_时刻存成整数秒(t *testing.T) {
	ctx := t.Context()
	db := openDB(t)
	r := newRecords(t, db)
	expires := time.Date(2030, 5, 6, 7, 8, 9, 900_000_000, time.FixedZone("UTC+9", 9*3600))
	if err := r.InsertCode(ctx, &op.AuthCode{CodeHash: op.HashOpaque("t"), ClientID: "c", UserID: users[0],
		RedirectURI: "https://app.example.test/cb", Scope: "openid", PKCEChallenge: "c", ExpiresAt: expires}); err != nil {
		t.Fatal(err)
	}
	var (
		kind string
		sec  int64
	)
	if err := db.QueryRowContext(ctx, `SELECT typeof(expires_at), expires_at FROM idp_auth_codes WHERE code_hash = ?`, op.HashOpaque("t")).
		Scan(&kind, &sec); err != nil {
		t.Fatal(err)
	}
	if kind != "integer" || sec != expires.Unix() {
		t.Errorf("列里是 %s %d, 期望 integer %d", kind, sec, expires.Unix())
	}
	ac, err := r.FindCode(ctx, op.HashOpaque("t"))
	if err != nil || ac == nil {
		t.Fatal(err)
	}
	if ac.ExpiresAt.Location() != time.UTC || !ac.ExpiresAt.Equal(expires.Truncate(time.Second)) {
		t.Errorf("读回 %v, 期望 UTC 的 %v", ac.ExpiresAt, expires.Truncate(time.Second).UTC())
	}
	// 不足一秒的 now: 过期时刻 E 与 now 比较的结果与拿完整时刻比相同
	if ok, err := r.ExchangeCode(ctx, op.HashOpaque("t"), expires.Truncate(time.Second).Add(-time.Nanosecond), nil); err != nil || !ok {
		t.Errorf("过期前 1 纳秒: (%v, %v), 期望标上", ok, err)
	}
}

// TestRecords_清理按截止时刻 (不足一秒): 只删早于截止时刻的; 截止时刻带小数时, 等于它整秒部分的行也算早于。
func TestRecords_清理按截止时刻(t *testing.T) {
	ctx := t.Context()
	r := newRecords(t, openDB(t))
	base := time.Date(2000, 1, 1, 0, 0, 10, 0, time.UTC)
	for name, at := range map[string]time.Time{"早一秒": base.Add(-time.Second), "同一秒": base, "晚一秒": base.Add(time.Second)} {
		if err := r.InsertCode(ctx, &op.AuthCode{CodeHash: op.HashOpaque("purge-" + name), ClientID: "c", UserID: users[0],
			RedirectURI: "https://app.example.test/cb", Scope: "openid", PKCEChallenge: "c", ExpiresAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	// 截止时刻 = base + 0.5 秒: "同一秒" (base) 早于它, 要删; "晚一秒" 不删
	codes, _, err := r.PurgeExpired(ctx, op.PurgeCutoffs{CodesExpired: base.Add(500 * time.Millisecond)})
	if err != nil || codes != 2 {
		t.Fatalf("删了 %d 条 (%v), 期望 2", codes, err)
	}
	if ac, err := r.FindCode(ctx, op.HashOpaque("purge-晚一秒")); err != nil || ac == nil {
		t.Errorf("晚于截止时刻的被删了 (%v)", err)
	}
}

// uuidV4 随机 UUID v4 的字符串形状。
var uuidV4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// TestAccounts_没有用户名与编号的形状 用户名为空的账号存 NULL: 多个都能建, 空串不算占用; 非空的用户名照样唯一。
// 编号是随机 UUID v4。
func TestAccounts_没有用户名与编号的形状(t *testing.T) {
	ctx := t.Context()
	db := openDB(t)
	a := newAccounts(t, db)
	create := func(subject, username string) (*account.User, error) {
		u := &account.User{InternalID: account.DeriveInternalID("p", subject), Username: username, Enabled: true}
		return u, a.CreateUserWithIdentity(ctx, u, &account.FederatedIdentity{Provider: "p", Subject: subject})
	}
	for _, s := range []string{"s1", "s2", "s3"} {
		u, err := create(s, "")
		if err != nil {
			t.Fatalf("没有用户名的账号 %s: %v", s, err)
		}
		if !uuidV4.MatchString(string(u.ID)) {
			t.Errorf("用户编号 %q 不是 UUID v4 的形状", u.ID)
		}
		if got, err := a.GetUserByID(ctx, u.ID); err != nil || got == nil || got.Username != "" {
			t.Errorf("取回 (%+v, %v), 期望用户名为空", got, err)
		}
	}
	var nulls int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM idp_users WHERE username IS NULL`).Scan(&nulls); err != nil || nulls != 3 {
		t.Errorf("用户名为 NULL 的行 %d (%v), 期望 3", nulls, err)
	}
	if taken, err := a.ExistsUsername(ctx, ""); err != nil || taken {
		t.Errorf("空用户名算占用: (%v, %v)", taken, err)
	}
	if _, err := create("n1", "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := create("n2", "alice"); err == nil {
		t.Error("同一个非空用户名建了两次")
	}
}

// TestAccounts_停用 SetEnabled 之后读到的账号不可用; 再启用就可用; 没有的编号返回 ErrNoSuchUser。
func TestAccounts_停用(t *testing.T) {
	ctx := t.Context()
	a := newAccounts(t, openDB(t))
	u := &account.User{InternalID: account.DeriveInternalID("p", "x"), Enabled: true}
	if err := a.CreateUserWithIdentity(ctx, u, &account.FederatedIdentity{Provider: "p", Subject: "x"}); err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		if err := a.SetEnabled(ctx, u.ID, enabled); err != nil {
			t.Fatal(err)
		}
		if got, err := a.GetUserByID(ctx, u.ID); err != nil || got.Usable() != enabled {
			t.Errorf("SetEnabled(%v) 之后读到可用 = %v (%v)", enabled, got.Usable(), err)
		}
	}
	if err := a.SetEnabled(ctx, "no-such-user", false); err != sqlstore.ErrNoSuchUser {
		t.Errorf("没有的编号: %v, 期望 ErrNoSuchUser", err)
	}
}

// TestNew_参数 连接为 nil、方言为零值时构造失败。
func TestNew_参数(t *testing.T) {
	db := openDB(t)
	if _, err := sqlstore.NewRecords(nil, sqlstore.SQLite); err == nil {
		t.Error("连接为 nil 时 NewRecords 成功了")
	}
	if _, err := sqlstore.NewRecords(db, sqlstore.Dialect{}); err == nil {
		t.Error("方言为零值时 NewRecords 成功了")
	}
	if _, err := sqlstore.NewAccounts(db, sqlstore.Dialect{}); err == nil {
		t.Error("方言为零值时 NewAccounts 成功了")
	}
	if sqlstore.SQLite.Name() != "sqlite" {
		t.Errorf("方言名 %q", sqlstore.SQLite.Name())
	}
}

// TestConnection_写锁被占时排队 sqlitedb.Open 的连接设置 (busy_timeout): 另一个连接正占着写锁时,
// 一次性消费等它释放后照常完成, 而不是立即得到 "database is locked"。契约里的并发用例每条语句都很短,
// 很少真的撞上写锁, 所以这里把写锁按住一会儿。
func TestConnection_写锁被占时排队(t *testing.T) {
	ctx := t.Context()
	db := openDB(t)
	r := newRecords(t, db)
	if err := r.InsertCode(ctx, &op.AuthCode{CodeHash: op.HashOpaque("busy"), ClientID: "c", UserID: users[0],
		RedirectURI: "https://app.example.test/cb", Scope: "openid", PKCEChallenge: "c", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	holder, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if _, err := holder.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	released := make(chan error, 1)
	go func() {
		time.Sleep(200 * time.Millisecond)
		_, err := holder.ExecContext(ctx, "COMMIT")
		released <- err
	}()
	ok, err := r.ExchangeCode(ctx, op.HashOpaque("busy"), time.Now(), nil)
	if err := <-released; err != nil {
		t.Fatal(err)
	}
	if err != nil || !ok {
		t.Errorf("写锁被占时消费: (%v, %v), 期望排队后标上", ok, err)
	}
}

// TestAccounts_资料按字符计 名字的上限按字符 (128 个) 而不是字节: 43 个以上的汉字 (129 字节以上) 也能建号、改资料;
// 129 个字符的不行。
func TestAccounts_资料按字符计(t *testing.T) {
	ctx := t.Context()
	a := newAccounts(t, openDB(t))
	create := func(subject, name string) error {
		u := &account.User{InternalID: account.DeriveInternalID("p", subject), Name: name, Enabled: true}
		return a.CreateUserWithIdentity(ctx, u, &account.FederatedIdentity{Provider: "p", Subject: subject})
	}
	if err := create("han-43", strings.Repeat("汉", 43)); err != nil {
		t.Errorf("43 个汉字 (129 字节) 的名字建号失败: %v", err)
	}
	if err := create("han-128", strings.Repeat("汉", 128)); err != nil {
		t.Errorf("128 个汉字的名字建号失败: %v", err)
	}
	if err := create("han-129", strings.Repeat("汉", 129)); err == nil {
		t.Error("129 个字符的名字建号成功了")
	}
	u := &account.User{InternalID: account.DeriveInternalID("p", "rename"), Enabled: true}
	if err := a.CreateUserWithIdentity(ctx, u, &account.FederatedIdentity{Provider: "p", Subject: "rename"}); err != nil {
		t.Fatal(err)
	}
	if err := a.UpdateProfile(ctx, u.ID, account.Profile{Name: strings.Repeat("名", 100), Email: strings.Repeat("é", 60) + "@example.test"}); err != nil {
		t.Errorf("100 个汉字的名字、带非 ASCII 的邮箱改资料失败: %v", err)
	}
}
