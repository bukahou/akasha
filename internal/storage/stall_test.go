package storage_test

import (
	"bytes"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	gormmysql "gorm.io/driver/mysql"
	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
)

// relay 站在测试库前面转发; stalled 之后从客户端来的包一个都不再转发, 也不断开。
type relay struct {
	addr    string
	stalled atomic.Bool
}

func startRelay(t *testing.T, target string) *relay {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	r := &relay{addr: listener.Addr().String()}
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go r.serve(client, target)
		}
	}()
	return r
}

func (r *relay) serve(client net.Conn, target string) {
	defer client.Close()
	server, err := net.Dial("tcp", target)
	if err != nil {
		return
	}
	defer server.Close()
	go io.Copy(client, server)
	packet := make([]byte, 64<<10)
	for {
		n, err := client.Read(packet)
		if err != nil {
			return
		}
		if bytes.Contains(packet[:n], []byte("COMMIT")) {
			r.stalled.Store(true)
		}
		if r.stalled.Load() {
			continue
		}
		if _, err := server.Write(packet[:n]); err != nil {
			return
		}
	}
}

// 连接正好卡在提交事务那一步 (对方不断开、也不回话): 到读时限就返回错误, 不一直占着这条连接。
func TestOpenServiceMySQL_卡在提交(t *testing.T) {
	storagetest.Open(t) // 没配测试库时按同一套规矩跳过或失败
	target := gormmysql.Open(os.Getenv(storagetest.DSNEnv)).(*gormmysql.Dialector).DSNConfig
	r := startRelay(t, target.Addr)
	target.Addr = r.addr
	target.ReadTimeout = time.Second // 连接串里自己写的照它的
	level, err := storage.ParseLogLevel("silent")
	if err != nil {
		t.Fatal(err)
	}
	db, err := storage.OpenServiceMySQL(target.FormatDSN(), level)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if pool, err := db.DB(); err == nil {
			pool.Close()
		}
	})
	done := make(chan error, 1)
	go func() {
		done <- db.WithContext(t.Context()).Transaction(func(tx *gorm.DB) error { return tx.Exec("SELECT 1").Error })
	}()
	select {
	case err := <-done:
		if err == nil || !r.stalled.Load() {
			t.Errorf("返回 %v, 卡在提交上 %v, 期望是提交没做成的错误", err, r.stalled.Load())
		}
	case <-time.After(10 * time.Second):
		t.Error("读时限 1 秒, 10 秒后还没返回")
	}
}

// 连接串里没写时服务自己加上; 别的连接 (迁移、命令行) 不加。
func TestOpenServiceMySQL_读时限(t *testing.T) {
	storagetest.Open(t)
	dsn := os.Getenv(storagetest.DSNEnv)
	level, err := storage.ParseLogLevel("silent")
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		open func(string, storage.LogLevel) (*gorm.DB, error)
		want time.Duration
	}{
		"服务": {storage.OpenServiceMySQL, storage.ServiceReadTimeout},
		"其余": {storage.OpenMySQL, 0},
	} {
		db, err := c.open(dsn, level)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		used := gormmysql.Open(db.Dialector.(*gormmysql.Dialector).DSN).(*gormmysql.Dialector).DSNConfig
		if used.ReadTimeout != c.want {
			t.Errorf("%s: 读时限 %v, 期望 %v", name, used.ReadTimeout, c.want)
		}
		if given := gormmysql.Open(dsn).(*gormmysql.Dialector).DSNConfig; used.DBName != given.DBName || used.User != given.User ||
			used.Passwd != given.Passwd || used.Loc.String() != given.Loc.String() || used.TLSConfig != given.TLSConfig || !used.ParseTime {
			t.Errorf("%s: 连接串里别的设置变了", name)
		}
		if pool, err := db.DB(); err == nil {
			pool.Close()
		}
	}
}
