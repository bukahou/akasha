// Command mcpapp 把示例应用 mcpapp 在本机跑起来, 用来拿真的程序 (例如 Claude Code) 连一次。只监听本机。
//
// 什么都不配就能跑; 配置全部来自环境变量:
//
//	MCPAPP_PORT                  监听 localhost 的哪个端口, 默认 8765
//	MCPAPP_DB                    SQLite 文件路径, 默认是临时目录下的 mcpapp.db
//	MCPAPP_TRUSTED_PROGRAMS      信任哪些程序 (它们说明文件网址的前缀, 逗号分隔), 默认 https://claude.ai/oauth/
//	MCPAPP_GOOGLE_CLIENT_ID / MCPAPP_GOOGLE_CLIENT_SECRET  两个都配了才有「用 Google 登录」;
//	                             在 Google 登记的回调地址是 http://localhost:<端口>/auth/federation/google/callback
//
// 发信 (注册与找回的验证码) 打印到终端。密钥每次启动随机生成: 重启之后要重新登录, 已连接的程序不受影响。
package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"

	"github.com/bukahou/akasha/pkg/idp/examples/mcpapp"
	"github.com/bukahou/akasha/pkg/idp/examples/signinapp"
	"github.com/bukahou/akasha/pkg/idp/examples/sqlitedb"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(logger); err != nil {
		logger.Error("示例应用退出", "err", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	address := net.JoinHostPort("localhost", cmp.Or(os.Getenv("MCPAPP_PORT"), "8765"))
	baseURL := "http://" + address
	dbPath := cmp.Or(os.Getenv("MCPAPP_DB"), filepath.Join(os.TempDir(), "mcpapp.db"))
	trusted, err := clientmeta.ParseTrustedPrefixes(strings.Split(cmp.Or(os.Getenv("MCPAPP_TRUSTED_PROGRAMS"), "https://claude.ai/oauth/"), ","))
	if err != nil {
		return fmt.Errorf("MCPAPP_TRUSTED_PROGRAMS: %w", err)
	}
	upstreams, err := googleUpstream(os.Getenv("MCPAPP_GOOGLE_CLIENT_ID"), os.Getenv("MCPAPP_GOOGLE_CLIENT_SECRET"))
	if err != nil {
		return err
	}
	db, err := sqlitedb.Open(ctx, dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := sqlitedb.Migrate(ctx, db, mcpapp.Migrations()); err != nil {
		return err
	}
	app, err := mcpapp.NewApp(ctx, mcpapp.Config{
		SignIn:          signinapp.Config{BaseURL: baseURL, DB: db, Secret: []byte(randomSecret()), Upstreams: upstreams, Mail: terminalMail{}, Logger: logger},
		ConnectSecret:   randomSecret(),
		TrustedPrograms: trusted,
	})
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: app.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	background, cancel := context.WithCancel(ctx)
	defer cancel()
	go app.Run(background)

	fmt.Printf(`
示例应用跑起来了 (按 Ctrl+C 停)

  网页       %[1]s          先在这里注册一个账号, 验证码会打印在这个终端里
  MCP 地址   %[1]s%[2]s
  数据库     %[3]s

用 Claude Code 连它:

  claude mcp add --transport http example-notes %[1]s%[2]s
  claude          然后输入 /mcp, 选 example-notes, 选 Authenticate; 浏览器会打开这个应用的允许页

用完之后去掉:

  claude mcp remove example-notes
`, baseURL, mcpapp.MCPPath, dbPath)
	if len(upstreams) == 0 {
		fmt.Print("\n没有配 Google 的客户端: 登录页只有本地注册。\n")
	}
	fmt.Println()

	return serveUntilDone(ctx, server, listener, logger)
}

// drainTimeout 停的时候最多等正在处理的请求多久: 平时都在一秒之内做完, 数据库卡住时「断开」自己的时限是 10 秒。
const drainTimeout = 15 * time.Second

// serveUntilDone 接请求, 直到 ctx 取消; 正在处理的 (例如用户刚点的「断开」) 做完才返回, 之后主函数才能关库。
//
// Shutdown 一开始, Serve 就立刻返回了: 等的是 Shutdown, 不是 Serve。
func serveUntilDone(ctx context.Context, server *http.Server, listener net.Listener, logger *slog.Logger) error {
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	select {
	case err := <-served:
		return err // 没人叫停, 自己停了
	case <-ctx.Done():
	}
	draining, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainTimeout)
	defer cancel()
	if err := server.Shutdown(draining); err != nil {
		logger.Warn("有请求没在时限内做完", "err", err)
	}
	return nil
}

// randomSecret 每次启动随机的一段 (52 个字符, 260 位)。
func randomSecret() string { return rand.Text() + rand.Text() }

var errHalfGoogle = errors.New("MCPAPP_GOOGLE_CLIENT_ID 与 MCPAPP_GOOGLE_CLIENT_SECRET 要么都配, 要么都不配")

func googleUpstream(clientID, clientSecret string) ([]federation.OIDCUpstream, error) {
	switch {
	case clientID == "" && clientSecret == "":
		return nil, nil
	case clientID == "" || clientSecret == "":
		return nil, errHalfGoogle
	}
	return []federation.OIDCUpstream{federation.Google(clientID, clientSecret)}, nil
}

// terminalMail 把信打印到终端: 只给在本机试用。
type terminalMail struct{}

func (terminalMail) SendMessage(_ context.Context, m messages.Message) error {
	_, err := fmt.Printf("\n---- 一封信: 发给 %s ----\n%s\n\n%s\n----------------\n", m.To, m.Subject, m.Text)
	return err
}
