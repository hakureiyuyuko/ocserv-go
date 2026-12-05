package acme

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestRequestDomains(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
		want []string
	}{
		{"单域名兼容", Config{Domain: "vpn.example.com"}, []string{"vpn.example.com"}},
		{"多域名", Config{Domains: []string{"A.com", "b.com"}}, []string{"a.com", "b.com"}},
		{"主域名排第一并去重", Config{Domain: "b.com", Domains: []string{"a.com", "B.com", ""}},
			[]string{"b.com", "a.com"}},
		{"全空", Config{}, nil},
	}
	for _, c := range cases {
		if got := requestDomains(c.cfg); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestStateNormalize(t *testing.T) {
	// 只有 Domain 的旧文件 → Domains 自动补齐
	dir := t.TempDir()
	p := filepath.Join(dir, "acme.json")
	b, _ := json.Marshal(State{Domain: "vpn.example.com", Provider: "cloudflare"})
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := LoadState(p)
	if err != nil || st == nil {
		t.Fatalf("LoadState: %v", err)
	}
	if !reflect.DeepEqual(st.Domains, []string{"vpn.example.com"}) {
		t.Fatalf("旧状态应补出 Domains: %+v", st)
	}

	// 写多域名 → Domain 取第一个
	st2 := State{Domains: []string{"a.com", "b.com"}, Provider: "dnspod"}
	if err := SaveState(p, st2); err != nil {
		t.Fatal(err)
	}
	got, err := LoadState(p)
	if err != nil || got == nil {
		t.Fatalf("LoadState: %v", err)
	}
	if got.Domain != "a.com" || len(got.Domains) != 2 {
		t.Fatalf("多域名状态不规范: %+v", got)
	}
}
