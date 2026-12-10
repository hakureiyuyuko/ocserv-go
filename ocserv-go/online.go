package main

// 在线用户跟踪：VPN 进程维护每条隧道的会话信息，周期性写到 online.json，
// 面板（另一个进程）读这个文件来展示「当前在线用户」。

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// sessionInfo 是一条在线隧道（只在 VPN 进程内存里）。
type sessionInfo struct {
	User     string
	PeerIP   string
	VPNIP    string
	Start    time.Time
	Client   string
	Platform string
	UA       string

	rx       atomic.Int64 // 客户端 → 服务端的数据字节
	tx       atomic.Int64 // 服务端 → 客户端的数据字节
	dtls     atomic.Bool
	lastSeen atomic.Int64 // UnixNano
}

func (s *sessionInfo) touch() { s.lastSeen.Store(time.Now().UnixNano()) }

// onlineSession 是写进 online.json 的一条记录。
type onlineSession struct {
	User     string `json:"user"`
	PeerIP   string `json:"peerIp"`
	VPNIP    string `json:"vpnIp"`
	Start    string `json:"start"`
	Seconds  int64  `json:"seconds"`
	RX       int64  `json:"rx"`
	TX       int64  `json:"tx"`
	Client   string `json:"client,omitempty"`
	Platform string `json:"platform,omitempty"`
	UA       string `json:"ua,omitempty"`
	DTLS     bool   `json:"dtls"`
}

type onlineDoc struct {
	Updated  string          `json:"updated"`
	Sessions []onlineSession `json:"sessions"`
}

var versionRe = regexp.MustCompile(`\d+(?:\.\d+){1,3}`)

// clientInfo 从 CONNECT 请求里提取客户端类型（短标签 + 平台 + 原始 UA）。
func clientInfo(r *http.Request) (label, platform, ua string) {
	ua = strings.TrimSpace(r.UserAgent())
	platform = strings.TrimSpace(r.Header.Get("X-CSTP-Device-Platform"))
	low := strings.ToLower(ua)

	osName := ""
	switch {
	case strings.Contains(low, "android"):
		osName = "Android"
	case strings.Contains(low, "iphone"), strings.Contains(low, "ipad"), strings.Contains(low, "ios"):
		osName = "iOS"
	case strings.Contains(low, "windows"):
		osName = "Windows"
	case strings.Contains(low, "mac os"), strings.Contains(low, "macintosh"):
		osName = "macOS"
	case strings.Contains(low, "linux"):
		osName = "Linux"
	}
	if platform != "" && osName == "" {
		osName = platform
	}

	ver := ""
	if m := versionRe.FindString(ua); m != "" {
		ver = m
	}

	switch {
	case strings.Contains(low, "openconnect"), strings.Contains(low, "open anyconnect"):
		label = "openconnect"
		if ver != "" {
			label += " " + ver
		}
		if osName != "" {
			label += " (" + osName + ")"
		}
	case strings.Contains(low, "anyconnect"), strings.Contains(low, "secure client"):
		label = "AnyConnect"
		if ver != "" {
			label += " " + ver
		}
		if osName != "" {
			label += " (" + osName + ")"
		}
	case ua != "":
		label = ua
		if len(label) > 60 {
			label = label[:60] + "…"
		}
	default:
		label = "未知"
	}
	return label, platform, ua
}

// addSession / delSession 维护在线表。
func (s *server) addSession(si *sessionInfo) {
	s.sessMu.Lock()
	if s.sessions == nil {
		s.sessions = map[string]*sessionInfo{}
	}
	s.sessions[si.VPNIP] = si
	s.sessMu.Unlock()
}

func (s *server) delSession(si *sessionInfo) {
	s.sessMu.Lock()
	// 地址池可能很快复用同一个 VPN IP：只删自己这条
	if s.sessions[si.VPNIP] == si {
		delete(s.sessions, si.VPNIP)
	}
	s.sessMu.Unlock()
}

// snapshot 生成当前在线快照（按开始时间排序）。
func (s *server) snapshot() onlineDoc {
	now := time.Now()
	doc := onlineDoc{Updated: now.Format(time.RFC3339), Sessions: []onlineSession{}}
	s.sessMu.Lock()
	list := make([]*sessionInfo, 0, len(s.sessions))
	for _, si := range s.sessions {
		list = append(list, si)
	}
	s.sessMu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].Start.Before(list[j].Start) })
	for _, si := range list {
		doc.Sessions = append(doc.Sessions, onlineSession{
			User: si.User, PeerIP: si.PeerIP, VPNIP: si.VPNIP,
			Start:   si.Start.Format(time.RFC3339),
			Seconds: int64(now.Sub(si.Start).Seconds()),
			RX:      si.rx.Load(), TX: si.tx.Load(),
			Client: si.Client, Platform: si.Platform, UA: si.UA,
			DTLS: si.dtls.Load(),
		})
	}
	return doc
}

// runOnlineWriter 每 2 秒把在线快照写到 path（0600，原子替换）。
func (s *server) runOnlineWriter(ctx context.Context) {
	path := s.onlineFile
	if path == "" {
		return
	}
	write := s.writeOnlineSnapshot
	write()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			write()
			return
		case <-t.C:
			write()
		}
	}
}

// writeOnlineSnapshot 把当前快照原子写到 s.onlineFile（0600）。
func (s *server) writeOnlineSnapshot() {
	path := s.onlineFile
	if path == "" {
		return
	}
	b, err := json.MarshalIndent(s.snapshot(), "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		log.Printf("! 写在线用户快照失败: %v", err)
	}
}

// peerIPOf 取连接对端 IP（TCP）。
func peerIPOf(conn net.Conn) string {
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return a.IP.String()
	}
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return conn.RemoteAddr().String()
	}
	return host
}
