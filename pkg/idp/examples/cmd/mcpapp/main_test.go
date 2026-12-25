package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

// 收到停止信号时正在处理的请求 (用户刚点的「断开」) 做完、回应发出去之后才返回: 返回之后主函数就关库。
func TestServeUntilDone_等正在处理的请求(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clientSide, serverSide := net.Pipe()
		listener := &oneConnection{conn: make(chan net.Conn, 1), closed: make(chan struct{})}
		listener.conn <- serverSide
		started, finished := make(chan struct{}), false
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			close(started)
			time.Sleep(8 * time.Second)
			finished = true
			w.WriteHeader(http.StatusNoContent)
		})}
		ctx, stop := context.WithCancel(t.Context())
		returned := make(chan error, 1)
		go func() {
			returned <- serveUntilDone(ctx, server, listener, slog.New(slog.DiscardHandler))
		}()
		go func() {
			_, _ = io.WriteString(clientSide, "POST /disconnect HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			_, _ = io.Copy(io.Discard, clientSide)
		}()
		<-started
		stop()
		if err := <-returned; err != nil || !finished {
			t.Errorf("返回 %v 时请求做完了没有: %v", err, finished)
		}
	})
}

// oneConnection 只来一个连接的监听。
type oneConnection struct {
	conn   chan net.Conn
	closed chan struct{}
}

func (l *oneConnection) Accept() (net.Conn, error) {
	select {
	case c := <-l.conn:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *oneConnection) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}

func (l *oneConnection) Addr() net.Addr { return &net.TCPAddr{} }
