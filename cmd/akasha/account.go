package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/bukahou/akasha/internal/account"
	"github.com/bukahou/akasha/internal/config"
	"github.com/bukahou/akasha/internal/storage"
)

// accountTimeout 一次账号子命令的总时限 (几条查询, 或一个删除事务)。
const accountTimeout = time.Minute

const accountUsage = `用法:
  akasha account find --email <邮箱>
      按邮箱列出账号 (只读): 表内编号、状态、建号时间、关联的上游。
      邮箱不是身份键, 可能列出多个; 删除前用它核对编号。
  akasha account delete [--confirm] <表内编号>
      删除一个账号的全部数据 (users 与所有带 user_id 的表), 在一个事务里完成。
      不带 --confirm 只列出各表将删除的行数, 不删; --confirm 要写在编号之前。
只读取 AKASHA_DB_DSN (与可选的 AKASHA_DB_LOG_LEVEL), 不要求其余配置。
退出码: 0 成功 (或预览); 1 出错 / 账号不存在; 2 用法不对。`

// eventAccountDeleted 删除账号的留痕事件名。字段只有各表删掉的行数, 不带任何用户标识。
const eventAccountDeleted = "account.deleted"

// runAccount akasha account <find|delete>。返回进程退出码。
// 结构化日志写到 stderr (JSON), 给人看的结果写到 stdout。
func runAccount(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, accountUsage)
		return 2
	}
	switch args[0] {
	case "find":
		fs := flag.NewFlagSet("account find", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		email := fs.String("email", "", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || strings.TrimSpace(*email) == "" {
			fmt.Fprintln(stderr, accountUsage)
			return 2
		}
		return withAccountAdmin(stderr, func(ctx context.Context, admin *account.Admin) int {
			return findAccounts(ctx, admin, *email, stdout, stderr)
		})
	case "delete":
		fs := flag.NewFlagSet("account delete", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		confirm := fs.Bool("confirm", false, "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 1 {
			// 编号之后的 --confirm 不会被当成参数解析: 宁可报用法错, 也不让人以为删了而其实只是预览
			fmt.Fprintln(stderr, accountUsage)
			return 2
		}
		userID, err := strconv.ParseInt(fs.Arg(0), 10, 64)
		if err != nil || userID <= 0 {
			fmt.Fprintln(stderr, accountUsage)
			return 2
		}
		logger := slog.New(slog.NewJSONHandler(stderr, nil))
		return withAccountAdmin(stderr, func(ctx context.Context, admin *account.Admin) int {
			return deleteAccount(ctx, admin, userID, *confirm, stdout, stderr, logger)
		})
	default:
		fmt.Fprintln(stderr, accountUsage)
		return 2
	}
}

// withAccountAdmin 连库并交给 run; 只读 AKASHA_DB_DSN 与日志级别。
func withAccountAdmin(stderr io.Writer, run func(ctx context.Context, admin *account.Admin) int) int {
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
	ctx, cancel := context.WithTimeout(context.Background(), accountTimeout)
	defer cancel()
	return run(ctx, account.NewAdmin(db))
}

func findAccounts(ctx context.Context, admin *account.Admin, email string, stdout, stderr io.Writer) int {
	found, err := admin.FindByEmail(ctx, email)
	if err != nil {
		fmt.Fprintf(stderr, "✗ 查询失败: %v\n", err)
		return 1
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "没有这个邮箱的账号")
		return 0
	}
	fmt.Fprintln(stdout, "编号      状态      建号时间 (UTC)        上游")
	for _, a := range found {
		fmt.Fprintf(stdout, "%-9d %-9s %s  %s\n", a.ID, a.Status,
			a.CreatedAt.UTC().Format("2006-01-02 15:04:05"), strings.Join(a.Providers, ","))
	}
	return 0
}

func deleteAccount(ctx context.Context, admin *account.Admin, userID int64, confirm bool, stdout, stderr io.Writer, logger *slog.Logger) int {
	if !confirm {
		rows, err := admin.CountUserData(ctx, userID)
		if err != nil {
			return reportAccountError(stderr, userID, err)
		}
		fmt.Fprintf(stdout, "账号 %d 的数据 (预览, 没有删除):\n", userID)
		writeTableRows(stdout, rows)
		fmt.Fprintln(stdout, "确认要删除, 加 --confirm 重新执行 (写在编号之前)。")
		return 0
	}
	rows, err := admin.DeleteUser(ctx, userID)
	if err != nil {
		return reportAccountError(stderr, userID, err)
	}
	fmt.Fprintf(stdout, "已删除账号 %d:\n", userID)
	writeTableRows(stdout, rows)
	fmt.Fprintln(stdout, "同一个上游账号之后再登录会重新建号, 得到的内部标识与各应用里的 sub 与删除前相同。")
	attrs := []any{"event", eventAccountDeleted}
	for _, r := range rows {
		attrs = append(attrs, r.Table, r.Rows)
	}
	logger.Info("账号已删除", attrs...)
	return 0
}

func writeTableRows(w io.Writer, rows []account.TableRows) {
	for _, r := range rows {
		fmt.Fprintf(w, "  %-22s %d\n", r.Table, r.Rows)
	}
}

func reportAccountError(stderr io.Writer, userID int64, err error) int {
	if errors.Is(err, account.ErrUserNotFound) {
		fmt.Fprintf(stderr, "✗ 账号 %d 不存在\n", userID)
		return 1
	}
	fmt.Fprintf(stderr, "✗ %v\n", err)
	return 1
}
