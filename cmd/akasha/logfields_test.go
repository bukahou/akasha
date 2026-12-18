package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// forbiddenLogKeys 日志里不许出现的字段名。
//
// users.id 是表内主键: 不对下游暴露, 也不进日志 —— 日志会被转存、检索、交给别的系统,
// 主键在那里能把各处的记录串成同一个人。要定位一次请求用请求编号, 要定位一个应用用 client_id。
var forbiddenLogKeys = map[string]bool{"user_id": true}

// logMethods 视为写日志的调用 (slog 的包级函数与 Logger 方法, 以及往日志记录上加属性的方法)。
// 只看方法名、不看接收者: 库里经注入的 logger 写日志 (h.log().InfoContext …) 同样在检查之内。
var logMethods = map[string]bool{
	"Debug": true, "Info": true, "Warn": true, "Error": true,
	"DebugContext": true, "InfoContext": true, "WarnContext": true, "ErrorContext": true,
	"Log": true, "LogAttrs": true, "With": true, "WithGroup": true, "AddAttrs": true,
}

// TestLogCalls_不带表内主键 internal 下与 pkg/idp 里的日志调用里不许出现 forbiddenLogKeys 里的字段名
// (直接作为键, 或包在 slog.Int64 / slog.Group 之类里)。
func TestLogCalls_不带表内主键(t *testing.T) {
	// 阳性对照: 两种写法各一处, 扫描必须都找到
	sample := `package p

import "log/slog"

func f(l *slog.Logger) {
	slog.Info("建号", "user_id", 1)
	l.WarnContext(nil, "重放", slog.Group("g", slog.Int64("user_id", 2)))
	h.log().InfoContext(nil, "注入的 logger", "user_id", 3)
	slog.Info("正常", "client_id", "x")
}`
	if hits := forbiddenLogKeysIn(t, "sample.go", sample); len(hits) != 3 {
		t.Fatalf("阳性对照: 期望找到 3 处, 实际 %v —— 扫描失效", hits)
	}

	scanned := 0
	for _, root := range logScanRoots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			scanned++
			for _, hit := range forbiddenLogKeysIn(t, path, nil) {
				t.Errorf("%s: 日志带了表内主键字段", hit)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if scanned == 0 {
		t.Fatal("一个源文件都没扫到 —— 路径不对")
	}
}

// forbiddenLogKeysIn 返回 src (nil 时读 path) 里日志调用带禁用字段名的位置。
func forbiddenLogKeysIn(t *testing.T, path string, src any) []string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		t.Fatalf("解析 %s 失败: %v", path, err)
	}
	var hits []string
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !logMethods[sel.Sel.Name] {
			return true
		}
		for _, arg := range call.Args {
			ast.Inspect(arg, func(m ast.Node) bool {
				lit, ok := m.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				if v, err := strconv.Unquote(lit.Value); err == nil && forbiddenLogKeys[v] {
					hits = append(hits, fset.Position(lit.Pos()).String())
				}
				return true
			})
		}
		// 外层调用已经检查过参数里的全部字面量; 不再下探, 免得同一处报两次
		return false
	})
	return hits
}
