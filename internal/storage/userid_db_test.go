package storage_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
)

// TestUserID_库传来不是本服务格式的编号 编号只以整数参数进入查询: 查询按查不到处理,
// 写入与修改返回 ErrInvalidUserID 且什么都不写; 不 panic, 也不会被拼进语句。
// 用真实数据库 (本包共用的临时库, 行带测试标记)。
func TestUserID_库传来不是本服务格式的编号(t *testing.T) {
	db := storagetest.Open(t)
	ctx := t.Context()
	tag := fmt.Sprintf("bad-uid-%d", time.Now().UnixNano())
	t.Cleanup(func() { deleteRowsTaggedPrefix(t, db, tag) })
	accounts, grants, consents := storage.NewAccountStore(db), storage.NewGrantStore(db), storage.NewConsentStore(db)
	later := time.Now().Add(time.Hour)
	// 换令牌时登记的 refresh 带着坏编号: 用一张好的授权码与一张好的 refresh 去换, 换不成, 旧的也没动
	seeds := "seed-" + tag
	t.Cleanup(func() { deleteRowsTaggedPrefix(t, db, seeds) })
	code, refresh := op.HashOpaque(seeds+"-code"), op.HashOpaque(seeds+"-refresh")
	if err := grants.InsertCode(ctx, &op.AuthCode{CodeHash: code, ClientID: seeds, UserID: "7", RedirectURI: "https://app.example.test/cb", PKCEChallenge: "c", ExpiresAt: later}); err != nil {
		t.Fatal(err)
	}
	if err := optest.SeedRefresh(ctx, grants, &op.RefreshToken{TokenHash: refresh, ClientID: seeds, UserID: "7", ExpiresAt: later}); err != nil {
		t.Fatal(err)
	}
	settleWith := func(settle func(context.Context, string, time.Time, *op.RefreshToken) (bool, error), old string, bad account.UserID) error {
		won, err := settle(ctx, old, time.Now(), &op.RefreshToken{TokenHash: op.HashOpaque(tag + string(bad)), ClientID: tag, UserID: bad, ExpiresAt: later})
		if won {
			return errors.New("换成了")
		}
		return err
	}

	for _, bad := range []account.UserID{"", "0", "abc", "01", "1 OR 1=1", "1; DROP TABLE users", "9223372036854775808"} {
		t.Run(fmt.Sprintf("%q", bad), func(t *testing.T) {
			if u, err := accounts.GetUserByID(ctx, bad); u != nil || err != nil {
				t.Errorf("GetUserByID: (%+v, %v), 期望查不到", u, err)
			}
			if recs, err := consents.ActiveFor(ctx, bad, tag, ""); len(recs) != 0 || err != nil {
				t.Errorf("ActiveFor: (%v, %v), 期望查不到", recs, err)
			}
			if recs, err := consents.ListActive(ctx, bad); len(recs) != 0 || err != nil {
				t.Errorf("ListActive: (%v, %v), 期望查不到", recs, err)
			}
			for name, err := range map[string]error{
				"UpdateProfile":     accounts.UpdateProfile(ctx, bad, account.Profile{Name: "x"}),
				"InsertCode":        grants.InsertCode(ctx, &op.AuthCode{CodeHash: op.HashOpaque(tag + string(bad)), ClientID: tag, UserID: bad, RedirectURI: "https://app.example.test/cb", PKCEChallenge: "c", ExpiresAt: later}),
				"ExchangeCode":      settleWith(grants.ExchangeCode, code, bad),
				"RotateRefresh":     settleWith(grants.RotateRefresh, refresh, bad),
				"RecordPairwiseSub": grants.RecordPairwiseSub(ctx, tag, op.HashOpaque(tag+string(bad)), bad),
				"同意 Insert":         consents.Insert(ctx, &consent.Record{UserID: bad, ClientID: tag, Scope: "openid", CreatedAt: time.Now()}),
			} {
				if !errors.Is(err, storage.ErrInvalidUserID) {
					t.Errorf("%s: %v, 期望 ErrInvalidUserID", name, err)
				}
			}
			if n, err := grants.ExpireGrant(ctx, bad, tag, "", time.Now()); n != 0 || !errors.Is(err, storage.ErrInvalidUserID) {
				t.Errorf("ExpireGrant: (%d, %v), 期望 ErrInvalidUserID", n, err)
			}
			if ids, err := consents.RevokeActive(ctx, bad, tag, "", time.Now()); len(ids) != 0 || !errors.Is(err, storage.ErrInvalidUserID) {
				t.Errorf("RevokeActive: (%v, %v), 期望 ErrInvalidUserID", ids, err)
			}
		})
	}
	// 什么都没写进去
	for _, table := range []string{"auth_codes", "refresh_tokens", "pairwise_subs", "consents"} {
		var n int64
		if err := db.Table(table).Where("client_id LIKE ?", tag+"%").Count(&n).Error; err != nil || n != 0 {
			t.Errorf("%s 里有 %d 行本测试写入的 (%v)", table, n, err)
		}
	}
	// 对照: 本服务给出的编号照常可用; 坏编号没有烧掉拿去换的那两张
	for name, settle := range map[string]func() (bool, error){
		"ExchangeCode":  func() (bool, error) { return grants.ExchangeCode(ctx, code, time.Now(), nil) },
		"RotateRefresh": func() (bool, error) { return grants.RotateRefresh(ctx, refresh, time.Now(), nil) },
	} {
		if won, err := settle(); err != nil || !won {
			t.Errorf("对照: %s (%v, %v), 期望换成", name, won, err)
		}
	}
	if err := grants.RecordPairwiseSub(ctx, tag, op.HashOpaque(tag+"ok"), "7"); err != nil {
		t.Fatalf("对照: 合法编号登记失败: %v", err)
	}
	if got, err := grants.LookupPairwiseSub(ctx, tag, op.HashOpaque(tag+"ok")); err != nil || got != "7" {
		t.Errorf("对照: 反查得到 (%q, %v), 期望 \"7\"", got, err)
	}
}
