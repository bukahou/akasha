// Package clientmetatest 本地的假说明文档服务, 只给测试用: 测试不连真实的外部网站。
//
// 服务是一个本机的 TLS 服务, 证书由测试现场生成, 对 *.example.test 有效。Directory 经
// 注入的拨号连到它 (不管要连的是哪个主机), 根证书也换成这一张 —— 除了「连到哪里」,
// 取文档的其余防护 (只收 200、不跟随跳转、大小、类型、时限) 都是生产的那一套。
// 「只连公网地址」那一道由 clientmeta 自己的测试用真实的拨号检查函数测。
package clientmetatest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Server 假的说明文档服务。Handler 可以随时换 (并发安全)。
type Server struct {
	srv   *httptest.Server
	roots *x509.CertPool
	hits  atomic.Int64

	mu      sync.Mutex
	handler http.HandlerFunc
	last    http.Header
}

// NewServer 起一个服务, 测试结束时关掉。证书对 client.example.test 与 *.example.test 有效。
func NewServer(t testing.TB) *Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "client-metadata-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		DNSNames:              []string{"client.example.test", "*.example.test"},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{roots: x509.NewCertPool()}
	s.roots.AddCert(cert)
	s.srv = httptest.NewUnstartedServer(http.HandlerFunc(s.serve))
	s.srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	s.srv.StartTLS()
	t.Cleanup(s.srv.Close)
	return s
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.hits.Add(1)
	s.mu.Lock()
	s.last = r.Header.Clone()
	h := s.handler
	s.mu.Unlock()
	if h == nil {
		http.NotFound(w, r)
		return
	}
	h(w, r)
}

// Handle 换处理函数。
func (s *Server) Handle(h http.HandlerFunc) {
	s.mu.Lock()
	s.handler = h
	s.mu.Unlock()
}

// ServeJSON 对任何路径都回这份 JSON (200, application/json), cacheControl 非空时带上。
func (s *Server) ServeJSON(body, cacheControl string) {
	s.Handle(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if cacheControl != "" {
			w.Header().Set("Cache-Control", cacheControl)
		}
		_, _ = w.Write([]byte(body))
	})
}

// Hits 收到过多少个请求。
func (s *Server) Hits() int64 { return s.hits.Load() }

// LastHeader 最近一个请求的请求头。
func (s *Server) LastHeader() http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

// RootCAs 验证这个服务证书用的根证书。
func (s *Server) RootCAs() *x509.CertPool { return s.roots }

// Dial 不管要连哪个主机, 都连到这个服务。
func (s *Server) Dial(ctx context.Context, _, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", s.srv.Listener.Addr().String())
}
