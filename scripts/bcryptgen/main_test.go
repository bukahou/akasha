package main

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestRun(t *testing.T) {
	const secret = "a-human-made-secret"
	var out, errOut bytes.Buffer
	if code := run(nil, strings.NewReader(secret+"\n"), &out, &errOut); code != 0 {
		t.Fatalf("退出码 %d: %s", code, errOut.String())
	}
	if err := bcrypt.CompareHashAndPassword(bytes.TrimSpace(out.Bytes()), []byte(secret)); err != nil {
		t.Errorf("输出的不是这个 secret 的哈希: %v", err)
	}
	for name, c := range map[string]struct {
		args  []string
		input string
		code  int
	}{
		"写在命令行上": {[]string{secret}, secret, 1},
		"没有输入":   {nil, "", 1},
		"两行":     {nil, secret + "\n" + secret, 1},
		"带空格":    {nil, " " + secret, 1},
		"太长":     {nil, strings.Repeat("a", 73), 1},
	} {
		out.Reset()
		errOut.Reset()
		if code := run(c.args, strings.NewReader(c.input), &out, &errOut); code != c.code || out.Len() != 0 || strings.Contains(errOut.String(), secret) {
			t.Errorf("%s: 退出码 %d (期望 %d), 输出 %q, 说明 %q", name, code, c.code, out.String(), errOut.String())
		}
	}
}
