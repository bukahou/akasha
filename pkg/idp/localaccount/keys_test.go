package localaccount

import (
	"bytes"
	"testing"
)

func TestDeriveKey(t *testing.T) {
	root := bytes.Repeat([]byte{7}, 32)
	a1, err := DeriveKey(root, "codes")
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := DeriveKey(root, "codes")
	b, _ := DeriveKey(root, "totp")
	if len(a1) != 32 || !bytes.Equal(a1, a2) {
		t.Fatal("同一个根与标签应得到同一把 32 字节的密钥")
	}
	if bytes.Equal(a1, b) {
		t.Fatal("不同标签应得到不同的密钥")
	}
	if bytes.Equal(a1, root) {
		t.Fatal("派生的密钥不能就是根秘密")
	}
	if _, err := DeriveKey(root[:31], "codes"); err == nil {
		t.Fatal("太短的根秘密应拒绝")
	}
	if _, err := DeriveKey(root, ""); err == nil {
		t.Fatal("空标签应拒绝")
	}
}
