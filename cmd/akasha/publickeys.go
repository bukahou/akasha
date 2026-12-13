package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/bukahou/akasha/internal/config"
	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/pkg/idp/keys"
)

// publicKeysTimeout 一次对比的时限 (一条只读查询)。
const publicKeysTimeout = 30 * time.Second

const publicKeysUsage = `用法: akasha public-keys diff
  对比挂载的公钥集 (当前私钥推出的公钥 + 附加公钥文件) 与 signing_keys 里在用的公钥。
  只读: 不登记当前公钥, 不改库。
  读取 AKASHA_DB_DSN、AKASHA_SIGNING_KEY_PATH、AKASHA_ADDITIONAL_PUBLIC_KEYS_FILE
  (与可选的 AKASHA_DB_LOG_LEVEL), 不要求其余配置。
  退出码: 0 两边是同一组公钥; 1 不一致或出错; 2 用法不对。`

// runPublicKeys akasha public-keys diff。返回进程退出码。
//
// 给从"数据库为准"切到"挂载为准"用: 切换前看两边差在哪, 附加公钥文件该放什么。
// 判据与比对模式的告警是同一个函数 (keys.DiffKeySets)。
func runPublicKeys(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || args[0] != "diff" {
		fmt.Fprintln(stderr, publicKeysUsage)
		return 2
	}
	signingCfg, err := config.LoadSigningConfig()
	if err != nil {
		fmt.Fprintf(stderr, "✗ %v\n", err)
		return 1
	}
	dbCfg, err := config.LoadDatabaseConfig()
	if err != nil {
		fmt.Fprintf(stderr, "✗ %v\n", err)
		return 1
	}
	level, err := storage.ParseLogLevel(dbCfg.DBLogLevel)
	if err != nil {
		fmt.Fprintf(stderr, "✗ AKASHA_DB_LOG_LEVEL: %v\n", err)
		return 1
	}

	private, err := keys.LoadPrivateKey(signingCfg.SigningKeyPath)
	if err != nil {
		fmt.Fprintf(stderr, "✗ %v\n", err)
		return 1
	}
	var additionalCount int
	mounted, err := func() ([]keys.PublicKey, error) {
		if signingCfg.AdditionalPublicKeysFile == "" {
			return keys.MountedKeySet(&private.PublicKey, nil)
		}
		additional, err := keys.LoadPublicKeysFile(signingCfg.AdditionalPublicKeysFile)
		if err != nil {
			return nil, err
		}
		additionalCount = len(additional)
		return keys.MountedKeySet(&private.PublicKey, additional)
	}()
	if err != nil {
		fmt.Fprintf(stderr, "✗ %v\n", err)
		return 1
	}

	db, err := storage.OpenMySQL(dbCfg.DBDSN, level)
	if err != nil {
		fmt.Fprintf(stderr, "✗ %v\n", err)
		return 1
	}
	defer func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), publicKeysTimeout)
	defer cancel()
	database, invalid, err := keys.ReadActivePublicKeys(ctx, storage.NewSigningKeyStore(db))
	if err != nil {
		fmt.Fprintf(stderr, "✗ 读取 signing_keys 失败: %v\n", err)
		return 1
	}

	diff := keys.DiffKeySets(mounted, database)
	writeKeySetDiff(stdout, diff, additionalCount, invalid)
	if !diff.Consistent() {
		return 1
	}
	return 0
}

// writeKeySetDiff 打印对比结果。只有 kid 与说明, 没有公钥或私钥的内容。
// additionalCount 是附加公钥文件里的公钥数 (挂载的公钥集前面这几把来自文件, 最后一把是当前私钥的)。
func writeKeySetDiff(w io.Writer, d keys.KeySetDiff, additionalCount int, invalid []keys.InvalidKeyRow) {
	fmt.Fprintln(w, "挂载的公钥集 (/jwks 的顺序):")
	for i, kid := range d.MountedKids {
		origin := "当前私钥"
		if i < additionalCount {
			origin = fmt.Sprintf("附加公钥文件第 %d 把", i+1)
		}
		fmt.Fprintf(w, "  %s  %s\n", kid, origin)
	}
	fmt.Fprintln(w, "数据库里在用的 (按登记先后):")
	for _, kid := range d.DatabaseKids {
		fmt.Fprintf(w, "  %s\n", kid)
	}
	if len(invalid) > 0 {
		fmt.Fprintln(w, "数据库里在用但用不了的行 (以数据库为准时也已跳过, 不公布):")
		for _, row := range invalid {
			fmt.Fprintf(w, "  %s  %v\n", row.Kid, row.Reason)
		}
	}
	fmt.Fprintf(w, "只在数据库里: %s\n", kidList(d.OnlyInDatabase))
	fmt.Fprintf(w, "只在挂载的里: %s\n", kidList(d.OnlyInMounted))

	switch {
	case d.Consistent() && d.SameOrder:
		fmt.Fprintln(w, "✓ 一致, 顺序也相同: 切到 mounted 前后 /jwks 逐字节相同")
	case d.Consistent():
		fmt.Fprintln(w, "✓ 一致, 但顺序不同: 切到 mounted 后 /jwks 里公钥的先后会变 (公钥相同, 下游验签不受影响);")
		fmt.Fprintln(w, "  要逐字节相同, 把附加公钥文件里的公钥按登记先后 (从旧到新) 排列")
	default:
		fmt.Fprintln(w, "✗ 不一致")
		if len(d.OnlyInDatabase) > 0 {
			fmt.Fprintln(w, "  只在数据库里的: 切到 mounted 后 /jwks 不再公布, 它们签的令牌验不过。")
			fmt.Fprintln(w, "  是自己的旧密钥、且它签的令牌还没过期时, 把它的公钥放进附加公钥文件")
			fmt.Fprintln(w, "  (由旧私钥导出: openssl pkey -in <旧私钥> -pubout); 不认得的不要放。")
		}
		if len(d.OnlyInMounted) > 0 {
			fmt.Fprintln(w, "  只在挂载的里的: 以数据库为准时 /jwks 不公布它们 (当前私钥的公钥不在库里时, 先启动一次让它登记)。")
		}
	}
}

func kidList(kids []string) string {
	if len(kids) == 0 {
		return "(无)"
	}
	return strings.Join(kids, ", ")
}
