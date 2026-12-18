package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 请求编号与来源地址由日志 handler 从 ctx 取 (server.NewContextLogHandler)。不带 ctx 的
// 写法 (slog.Info、logger.Warn …) 拿不到它们 —— 这条日志就对不上是哪个请求、从哪来。
// 所以 internal 下的包与身份内核库 pkg/idp 里的包一律用带 ctx 的写法 (slog.InfoContext、
// logger.WarnContext、slog.Log), 后台任务也传它自己的 ctx。
//
// 认法: 方法名是 Debug / Info / Warn / Error, 且接收者是 slog 包、或名字是 logger / log 的
// 变量、字段或取 logger 的方法 (库里注入的 logger 经 h.log() 取)。只认名字, 是一个近似;
// 漏掉的形态 (换了名字的 logger) 不会报。

// logWithoutCtxExempt 不检查的包及原因。
var logWithoutCtxExempt = map[string]string{
	// 页面渲染与取文案时手里没有请求的 ctx; 它们记的是模板与文案本身的错误
	// (启动时解析模板已经拦下绝大多数), 与哪个请求无关
	"i18n": "渲染与取文案不在请求的 ctx 里",
	// 与 pkg/oidcrp 逐字节相同的副本, 原本就不在这条检查的范围里; 日志写进调用方给的 Logger
	"rp": "原样复制自 pkg/oidcrp",
}

// logScanRoots 日志检查扫的源码根目录: 外壳的 internal/ 与身份内核库 pkg/idp (它的包是从 internal/
// 搬过去的, 跑在同一个进程里, 日志经同一个 handler)。各取根目录本身的包 (pkg/idp 的入口) 与其下一层的包目录。
var logScanRoots = []string{filepath.Join("..", "..", "internal"), filepath.Join("..", "..", "pkg", "idp")}

var logMethodsWithoutCtx = map[string]bool{"Debug": true, "Info": true, "Warn": true, "Error": true}

func TestInternalLogsCarryContext(t *testing.T) {
	fset := token.NewFileSet()
	checked := 0
	for _, root := range logScanRoots {
		entries, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		dirs := []string{root}
		for _, e := range entries {
			if e.IsDir() && logWithoutCtxExempt[e.Name()] == "" {
				dirs = append(dirs, filepath.Join(root, e.Name()))
			}
		}
		for _, dir := range dirs {
			pkgs, err := parser.ParseDir(fset, dir, func(fi os.FileInfo) bool {
				return !strings.HasSuffix(fi.Name(), "_test.go")
			}, 0)
			if err != nil {
				t.Fatalf("解析 %s 失败: %v", dir, err)
			}
			for _, p := range pkgs {
				for _, f := range p.Files {
					checked++
					ast.Inspect(f, func(n ast.Node) bool {
						call, ok := n.(*ast.CallExpr)
						if !ok {
							return true
						}
						sel, ok := call.Fun.(*ast.SelectorExpr)
						if !ok || !logMethodsWithoutCtx[sel.Sel.Name] || !isLoggerExpr(sel.X) {
							return true
						}
						t.Errorf("%s: %s.%s 不带 ctx —— 改用 %sContext(ctx, …), 日志才带得上请求编号与来源地址",
							fset.Position(call.Pos()), exprName(sel.X), sel.Sel.Name, sel.Sel.Name)
						return true
					})
				}
			}
		}
	}
	// 阳性对照: 确实读到了源文件
	if checked < 20 {
		t.Fatalf("只检查了 %d 个文件, 装置可能没读到源码", checked)
	}
}

// TestInternalLogsCarryContext_认得出 检查本身的阳性对照: 几种不带 ctx 的写法都认得出,
// 带 ctx 的写法不误报。
func TestInternalLogsCarryContext_认得出(t *testing.T) {
	src := `package x
func f() {
	slog.Info("a")
	s.logger.Warn("b")
	p.log.Error("c")
	logger.Debug("d")
	h.log().Warn("e")
	slog.InfoContext(ctx, "ok")
	s.logger.WarnContext(ctx, "ok")
	h.log().InfoContext(ctx, "ok")
	slog.Log(ctx, level, "ok")
	other.Info("not a logger")
}`
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	ast.Inspect(f, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && logMethodsWithoutCtx[sel.Sel.Name] && isLoggerExpr(sel.X) {
				found = append(found, exprName(sel.X)+"."+sel.Sel.Name)
			}
		}
		return true
	})
	want := "slog.Info s.logger.Warn p.log.Error logger.Debug h.log().Warn"
	if strings.Join(found, " ") != want {
		t.Errorf("认出 %v, 应为 %s", found, want)
	}
}

// isLoggerExpr 接收者是 slog 包, 或名字是 logger / log 的变量或字段, 或调用名字是 logger / log
// 的函数、方法取到的 logger。
func isLoggerExpr(x ast.Expr) bool {
	switch v := x.(type) {
	case *ast.Ident:
		return v.Name == "slog" || v.Name == "logger" || v.Name == "log"
	case *ast.SelectorExpr:
		return v.Sel.Name == "logger" || v.Sel.Name == "log"
	case *ast.CallExpr:
		if len(v.Args) != 0 {
			return false
		}
		switch fn := v.Fun.(type) {
		case *ast.Ident:
			return fn.Name == "logger" || fn.Name == "log"
		case *ast.SelectorExpr:
			return fn.Sel.Name == "logger" || fn.Sel.Name == "log"
		}
	}
	return false
}

func exprName(x ast.Expr) string {
	switch v := x.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return exprName(v.X) + "." + v.Sel.Name
	case *ast.CallExpr:
		return exprName(v.Fun) + "()"
	}
	return "?"
}
