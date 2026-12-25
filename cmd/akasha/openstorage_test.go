package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"strings"
	"testing"
)

// 哪个文件用哪一种连接: 服务的有读时限, 迁移与命令行的没有 (理由见 storage.OpenServiceMySQL 与 storage.OpenMySQL)。
// 两个函数的签名相同, 用反了照样能编译。
func TestOpenStorage_各用各的连接(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "storage" && strings.HasPrefix(sel.Sel.Name, "Open") {
				got[name] += sel.Sel.Name
			}
			return true
		})
	}
	want := map[string]string{
		"main.go":       "OpenServiceMySQL",
		"migrate.go":    "OpenMySQL",
		"account.go":    "OpenMySQL",
		"publickeys.go": "OpenMySQL",
	}
	if !maps.Equal(got, want) {
		t.Errorf("各文件用的连接是 %v, 期望 %v", got, want)
	}
}
