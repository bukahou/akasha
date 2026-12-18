package client

import "testing"

// TestLoadFile_skip_consent 不写就是要问: 没标明的客户端一律显示同意页。
func TestLoadFile_skip_consent(t *testing.T) {
	r, err := NewRegistryFromFile(writeYAML(t, validYAML+`
  - client_id: own-app
    client_type: confidential
    name: "自己的应用"
    secret_hash: "`+devBcrypt+`"
    skip_consent: true
    redirect_uris:
      - https://own.example/cb
`))
	if err != nil {
		t.Fatalf("合法文件被拒: %v", err)
	}
	own, err := r.FindByClientID(t.Context(), "own-app")
	if err != nil || !own.SkipConsent {
		t.Errorf("标明 skip_consent: true 的客户端没被认出来: %v %+v", err, own)
	}
	unmarked, err := r.FindByClientID(t.Context(), "app1")
	if err != nil || unmarked.SkipConsent {
		t.Errorf("没写 skip_consent 的客户端被当成不用问: %v %+v", err, unmarked)
	}
}

// TestRegistry_Has 资源登记的 sector 要指向一个已登记的 client_id。
func TestRegistry_Has(t *testing.T) {
	r, err := NewRegistryFromFile(writeYAML(t, validYAML))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Has("app1") {
		t.Error("已登记的 client_id 被说成没有")
	}
	if r.Has("ghost") || r.Has("") {
		t.Error("没登记的 client_id 被说成有")
	}
}

// TestIsLocalRedirect 回调到本机的授权证明不了接收方是谁 (RFC 8252 §8.6)。
func TestIsLocalRedirect(t *testing.T) {
	for _, uri := range []string{
		"http://127.0.0.1:53682/callback",
		"http://localhost:8080/callback",
		"http://[::1]:9000/cb",
		"http://localhost/callback",
	} {
		if !IsLocalRedirect(uri) {
			t.Errorf("本机回调没被认出来: %s", uri)
		}
	}
	for _, uri := range []string{
		"https://app.example.test/cb",
		"https://localhost.example.test/cb",
		"https://127.0.0.1.example.test/cb",
		"http://a b/cb",
		"",
	} {
		if IsLocalRedirect(uri) {
			t.Errorf("非本机回调被当成本机: %q", uri)
		}
	}
}
