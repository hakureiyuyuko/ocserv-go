package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClientInfo(t *testing.T) {
	cases := []struct {
		ua, platform, want string
	}{
		{"Cisco AnyConnect VPN Agent for Android 5.1.19.1915", "", "AnyConnect 5.1.19.1915 (Android)"},
		{"Open AnyConnect VPN Agent v9.12", "", "openconnect 9.12"},
		{"AnyConnect", "android", "AnyConnect (android)"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"},
		{"", "", "未知"},
	}
	for _, c := range cases {
		req := httptest.NewRequest("GET", "/", nil)
		if c.ua != "" {
			req.Header.Set("User-Agent", c.ua)
		}
		if c.platform != "" {
			req.Header.Set("X-CSTP-Device-Platform", c.platform)
		}
		got, _, _ := clientInfo(req)
		if got != c.want {
			t.Errorf("ua=%q platform=%q: got %q want %q", c.ua, c.platform, got, c.want)
		}
	}
}

func TestOnlineSnapshot(t *testing.T) {
	s := &server{sessions: map[string]*sessionInfo{}}
	si := &sessionInfo{User: "alice", PeerIP: "1.2.3.4", VPNIP: "10.66.66.2", Start: time.Now().Add(-90 * time.Second)}
	si.rx.Store(1234)
	si.tx.Store(5678)
	si.dtls.Store(true)
	s.addSession(si)

	doc := s.snapshot()
	if len(doc.Sessions) != 1 {
		t.Fatalf("快照数量不对: %+v", doc)
	}
	got := doc.Sessions[0]
	if got.User != "alice" || got.RX != 1234 || got.TX != 5678 || !got.DTLS || got.Seconds < 80 {
		t.Fatalf("快照字段不对: %+v", got)
	}

	dir := t.TempDir()
	s.onlineFile = filepath.Join(dir, "online.json")
	s.writeOnlineSnapshot()
	b, err := os.ReadFile(s.onlineFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"user": "alice"`) {
		t.Fatalf("文件内容不对: %s", b)
	}
}
