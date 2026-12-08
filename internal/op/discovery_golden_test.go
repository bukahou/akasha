package op

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// TestDiscovery_默认逐字节不变 ⭐ 没开按网址认客户端时, 发现文档与加这项能力之前逐字节相同
// (testdata/discovery-default.json 是加之前的代码输出的); 开了时只多一项声明。
func TestDiscovery_默认逐字节不变(t *testing.T) {
	want, err := os.ReadFile("testdata/discovery-default.json")
	if err != nil {
		t.Fatal(err)
	}
	get := func(d HandlerDeps) []byte {
		mux := http.NewServeMux()
		newTestHandler(t, d).Register(mux)
		var out []byte
		for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if out != nil && !bytes.Equal(out, w.Body.Bytes()) {
				t.Fatalf("两个地址的文档不同")
			}
			out = w.Body.Bytes()
		}
		return out
	}
	base := HandlerDeps{Issuer: "https://akasha.example.test", UILocales: []string{"zh-CN", "ja", "en"}}
	if got := get(base); !bytes.Equal(got, want) {
		t.Errorf("功能关着时发现文档变了:\n得到 %s\n期望 %s", got, want)
	}

	on := base
	on.ClientMetadataDocuments = true
	var withFeature, without map[string]any
	if err := json.Unmarshal(get(on), &withFeature); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(want, &without); err != nil {
		t.Fatal(err)
	}
	if withFeature["client_id_metadata_document_supported"] != true {
		t.Errorf("开着时没声明: %v", withFeature["client_id_metadata_document_supported"])
	}
	delete(withFeature, "client_id_metadata_document_supported")
	a, _ := json.Marshal(withFeature)
	b, _ := json.Marshal(without)
	if !bytes.Equal(a, b) {
		t.Errorf("开着时除了这一项还有别的不同:\n%s\n%s", a, b)
	}
}
