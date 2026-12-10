package panel

// 「当前在线用户」：VPN 进程把在线会话快照写到 online.json（默认 /etc/ocserv-go/online.json），
// 面板读文件并补充 IP 归属地（异步查询、24 小时缓存）。

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"time"

	"github.com/hakureiyuyuko/ocserv-go/internal/geoip"
)

type onlineGeo struct {
	Country string `json:"country,omitempty"`
	Region  string `json:"region,omitempty"`
	City    string `json:"city,omitempty"`
	ISP     string `json:"isp,omitempty"`
	ASN     string `json:"asn,omitempty"`
	Text    string `json:"text,omitempty"`
}

type onlineSessionView struct {
	User     string     `json:"user"`
	PeerIP   string     `json:"peerIp"`
	VPNIP    string     `json:"vpnIp"`
	Start    string     `json:"start"`
	Seconds  int64      `json:"seconds"`
	RX       int64      `json:"rx"`
	TX       int64      `json:"tx"`
	Client   string     `json:"client,omitempty"`
	Platform string     `json:"platform,omitempty"`
	UA       string     `json:"ua,omitempty"`
	DTLS     bool       `json:"dtls"`
	Geo      *onlineGeo `json:"geo,omitempty"`
	GeoError string     `json:"geoError,omitempty"`
}

type onlineDocFile struct {
	Updated  string              `json:"updated"`
	Sessions []onlineSessionView `json:"sessions"`
}

// onlineGeoClient 带缓存/限流，进程内复用。
var onlineGeoClient = geoip.New()

// readOnlineFile 读取 VPN 进程写的快照；文件不存在视为没有在线用户。
func readOnlineFile(path string) (onlineDocFile, error) {
	var doc onlineDocFile
	if path == "" {
		return doc, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return doc, nil
		}
		return doc, err
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return doc, err
	}
	if doc.Sessions == nil {
		doc.Sessions = []onlineSessionView{}
	}
	return doc, nil
}

// isStaleOnline 判断快照是否过期（VPN 没在跑时文件会停在最后一次写入）。
func isStaleOnline(updated string, now time.Time, maxAge time.Duration) bool {
	if updated == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, updated)
	if err != nil {
		return true
	}
	return now.Sub(t) > maxAge
}

func (p *Panel) handleOnline(w http.ResponseWriter, r *http.Request, _ string) {
	doc, err := readOnlineFile(p.cfg.OnlineFile)
	if err != nil {
		fail(w, http.StatusInternalServerError, "读取在线用户快照失败: "+err.Error())
		return
	}
	// VPN 进程每 2 秒写一次；超过 15 秒没更新说明它已经停了，不能把旧会话当在线
	stale := isStaleOnline(doc.Updated, time.Now(), 15*time.Second)
	if stale {
		doc.Sessions = []onlineSessionView{}
	}

	// 并发补归属地（私有地址直接跳过，geoip 客户端自带 24h 缓存）
	type result struct {
		idx int
		geo *onlineGeo
		err string
	}
	ch := make(chan result, len(doc.Sessions))
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	for i := range doc.Sessions {
		ip := doc.Sessions[i].PeerIP
		go func(i int, ip string) {
			info, err := onlineGeoClient.Lookup(ctx, ip)
			if err != nil {
				ch <- result{idx: i, err: err.Error()}
				return
			}
			if info.Country == "" && info.Region == "" && info.City == "" && info.ISP == "" && info.ASN == "" {
				ch <- result{idx: i}
				return
			}
			ch <- result{idx: i, geo: &onlineGeo{
				Country: info.Country, Region: info.Region, City: info.City,
				ISP: info.ISP, ASN: info.ASN, Text: info.String(),
			}}
		}(i, ip)
	}
	for range doc.Sessions {
		res := <-ch
		if res.geo != nil {
			doc.Sessions[res.idx].Geo = res.geo
		}
		if res.err != "" {
			doc.Sessions[res.idx].GeoError = res.err
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"updated":  doc.Updated,
		"stale":    stale,
		"count":    len(doc.Sessions),
		"file":     p.cfg.OnlineFile,
		"sessions": doc.Sessions,
	})
}
