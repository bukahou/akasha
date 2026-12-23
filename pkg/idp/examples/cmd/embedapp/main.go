// Command embedapp 把内置签发形 (已弃用) 的测试宿主 embedapp 跑起来。不是给应用照抄的示例: 新应用见 signinapp。
//
// 配置全部来自环境变量 (示例不引入配置库):
//
//	EMBEDAPP_ADDR                       监听地址, 默认 127.0.0.1:8080
//	EMBEDAPP_ISSUER                     对外地址 (https, 不带路径), 如 https://app.example.com   必填
//	EMBEDAPP_DB                         SQLite 文件路径                                         必填
//	EMBEDAPP_SECRET                     至少 32 字节的随机串 (算 sub 与 cookie 密钥的来源; 丢了各客户端看到的 sub 全变)  必填
//	EMBEDAPP_CLIENTS_FILE               客户端名单 (与 akasha 的 clients.yaml 同格式)          必填
//	EMBEDAPP_RESOURCES_FILE             资源登记 (与 akasha 的 resources.yaml 同格式)          可选
//	EMBEDAPP_TRUSTED_CLIENT_URL_PREFIXES 按网址认客户端时信的前缀, 逗号分隔                     可选 (不配 = 关)
//	EMBEDAPP_UPSTREAM_ISSUER            上游 (任意 OIDC 提供方) 的 issuer                       必填
//	EMBEDAPP_UPSTREAM_CLIENT_ID / _CLIENT_SECRET  在上游登记的客户端                            必填
//
// 上游那边登记的回调地址是 <EMBEDAPP_ISSUER>/oauth/federation/upstream/callback。
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/resource"

	"github.com/bukahou/akasha/pkg/idp/examples/embedapp"
	"github.com/bukahou/akasha/pkg/idp/examples/sqlitedb"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(logger); err != nil {
		logger.Error("示例应用退出", "err", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	env, err := readEnv()
	if err != nil {
		return err
	}
	db, err := sqlitedb.Open(ctx, env["EMBEDAPP_DB"])
	if err != nil {
		return err
	}
	defer db.Close()
	if err := sqlitedb.Migrate(ctx, db, embedapp.Migrations()); err != nil {
		return err
	}
	clients, err := client.NewRegistryFromFile(env["EMBEDAPP_CLIENTS_FILE"])
	if err != nil {
		return err
	}
	var resources *resource.Registry
	if path := env["EMBEDAPP_RESOURCES_FILE"]; path != "" {
		resources, err = resource.NewRegistryFromFile(path, resource.LoadOptions{
			IsClient:  func(id string) bool { _, err := clients.FindByClientID(ctx, id); return err == nil },
			Languages: []string{"en"},
		})
		if err != nil {
			return err
		}
	}
	var prefixes clientmeta.TrustedPrefixes
	if raw := env["EMBEDAPP_TRUSTED_CLIENT_URL_PREFIXES"]; raw != "" {
		if prefixes, err = clientmeta.ParseTrustedPrefixes(strings.Split(raw, ",")); err != nil {
			return err
		}
	}
	app, err := embedapp.New(ctx, embedapp.Config{
		Issuer: env["EMBEDAPP_ISSUER"],
		DB:     db,
		Secret: env["EMBEDAPP_SECRET"],
		Upstream: federation.OIDCUpstream{
			Name:         "upstream",
			IdentityKey:  env["EMBEDAPP_UPSTREAM_ISSUER"],
			IssuerURL:    env["EMBEDAPP_UPSTREAM_ISSUER"],
			ClientID:     env["EMBEDAPP_UPSTREAM_CLIENT_ID"],
			ClientSecret: env["EMBEDAPP_UPSTREAM_CLIENT_SECRET"],
		},
		Clients:                  clients,
		Resources:                resources,
		TrustedClientURLPrefixes: prefixes,
		Logger:                   logger,
	})
	if err != nil {
		return err
	}

	srv := &http.Server{Addr: env["EMBEDAPP_ADDR"], Handler: app.Handler(), ReadHeaderTimeout: 10 * time.Second}
	background, cancel := context.WithCancel(ctx)
	defer cancel()
	go app.Run(background)
	go func() {
		<-ctx.Done()
		shutdown, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		if err := srv.Shutdown(shutdown); err != nil {
			logger.Warn("关闭服务没有在时限内完成", "err", err)
		}
	}()
	logger.Info("示例应用已启动", "addr", srv.Addr, "issuer", env["EMBEDAPP_ISSUER"])
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// readEnv 读配置; 缺必填项时一次报全。
func readEnv() (map[string]string, error) {
	required := []string{"EMBEDAPP_ISSUER", "EMBEDAPP_DB", "EMBEDAPP_SECRET", "EMBEDAPP_CLIENTS_FILE",
		"EMBEDAPP_UPSTREAM_ISSUER", "EMBEDAPP_UPSTREAM_CLIENT_ID", "EMBEDAPP_UPSTREAM_CLIENT_SECRET"}
	optional := []string{"EMBEDAPP_ADDR", "EMBEDAPP_RESOURCES_FILE", "EMBEDAPP_TRUSTED_CLIENT_URL_PREFIXES"}
	env := map[string]string{}
	var missing []string
	for _, k := range required {
		if env[k] = os.Getenv(k); env[k] == "" {
			missing = append(missing, k)
		}
	}
	for _, k := range optional {
		env[k] = os.Getenv(k)
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("缺少环境变量: %s", strings.Join(missing, ", "))
	}
	if env["EMBEDAPP_ADDR"] == "" {
		env["EMBEDAPP_ADDR"] = "127.0.0.1:8080"
	}
	return env, nil
}
