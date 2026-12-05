// Package acme 用 lego 在进程内完成 Let's Encrypt DNS-01 签发。
//
// 支持 Cloudflare / 阿里云 / 腾讯云（Tencent Cloud DNS）/ DNSPod。
// 各家凭据走环境变量（与 lego 的约定一致），由调用方从 env 文件注入：
//
//	cloudflare   CF_DNS_API_TOKEN（或 CLOUDFLARE_DNS_API_TOKEN / CLOUDFLARE_EMAIL+CLOUDFLARE_API_KEY）
//	alidns       ALICLOUD_ACCESS_KEY, ALICLOUD_SECRET_KEY
//	tencentcloud TENCENTCLOUD_SECRET_ID, TENCENTCLOUD_SECRET_KEY
//	dnspod       DNSPOD_API_KEY   （ID,Token 形式）
package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"

	"github.com/go-acme/lego/v4/providers/dns/alidns"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/dns/dnspod"
	"github.com/go-acme/lego/v4/providers/dns/tencentcloud"

	"github.com/go-acme/lego/v4/challenge"
)

// Supported 返回支持的 DNS 服务商名字。
func Supported() []string { return []string{"cloudflare", "alidns", "tencentcloud", "dnspod"} }

// Config 是一次签发所需参数。
type Config struct {
	Domain   string   // 主域名（兼容旧调用）
	Domains  []string // 证书要覆盖的全部域名；为空时用 Domain
	Email    string
	Provider string
	CacheDir string
	Staging  bool
	// KeyType: "rsa2048"（默认，Cisco DTLS 需要）或 "ec256"
	KeyType string
}

type user struct {
	Email        string                 `json:"email"`
	KeyPEM       []byte                 `json:"key_pem"`
	Registration *registration.Resource `json:"registration,omitempty"`

	key crypto.PrivateKey
}

func (u *user) GetEmail() string                        { return u.Email }
func (u *user) GetRegistration() *registration.Resource { return u.Registration }
func (u *user) GetPrivateKey() crypto.PrivateKey        { return u.key }

func loadOrCreateUser(cacheDir, email string) (*user, error) {
	path := filepath.Join(cacheDir, "user.json")
	if b, err := os.ReadFile(path); err == nil {
		var u user
		if err := json.Unmarshal(b, &u); err == nil {
			if k, err := parseKey(u.KeyPEM); err == nil {
				u.key = k
				if u.Email == "" {
					u.Email = email
				}
				return &u, nil
			}
		}
	}
	return newUser(email)
}

// newUser 生成一个新的 ACME 账号（新密钥、无注册信息）。
func newUser(email string) (*user, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return &user{Email: email, KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), key: key}, nil
}

func (u *user) save(cacheDir string) error {
	b, err := json.MarshalIndent(u, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(cacheDir, "user.json"), b, 0600)
}

func parseKey(pemBytes []byte) (crypto.PrivateKey, error) {
	b, _ := pem.Decode(pemBytes)
	if b == nil {
		return nil, fmt.Errorf("私钥 PEM 解析失败")
	}
	if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	return x509.ParseECPrivateKey(b.Bytes)
}

func provider(name string) (challenge.Provider, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "cloudflare", "cf":
		return cloudflare.NewDNSProvider()
	case "alidns", "aliyun", "ali":
		return alidns.NewDNSProvider()
	case "tencentcloud", "tencent", "dnspod-cloud":
		return tencentcloud.NewDNSProvider()
	case "dnspod", "dp":
		return dnspod.NewDNSProvider()
	default:
		return nil, fmt.Errorf("不支持的 DNS 服务商 %q（支持: %s）", name, strings.Join(Supported(), ", "))
	}
}

// Obtain 申请（或续期）证书，返回证书链与私钥的 PEM。
func Obtain(ctx context.Context, cfg Config, logf func(string, ...interface{})) (certPEM, keyPEM []byte, err error) {
	if logf == nil {
		logf = func(string, ...interface{}) {}
	}
	domains := requestDomains(cfg)
	if len(domains) == 0 {
		return nil, nil, fmt.Errorf("缺少域名")
	}
	prov, err := provider(cfg.Provider)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(cfg.CacheDir, 0700); err != nil {
		return nil, nil, err
	}
	u, err := loadOrCreateUser(cfg.CacheDir, cfg.Email)
	if err != nil {
		return nil, nil, err
	}

	client, err := buildClient(cfg, u)
	if err != nil {
		return nil, nil, err
	}
	if err := client.Challenge.SetDNS01Provider(prov); err != nil {
		return nil, nil, fmt.Errorf("设置 DNS-01 提供商失败: %w", err)
	}
	logf("DNS-01 提供商: %s，域名: %s", cfg.Provider, strings.Join(domains, ", "))

	// 已有账号就不要再调 new-acct（LE 会报 "No embedded JWK in JWS header"），
	// 先 QueryRegistration 验证账号可用；不可用/没有账号才注册。
	reg, err := registerOrReuse(client, u)
	if err != nil {
		logf("ACME 账号不可用（%v），换一把账号密钥重新注册", err)
		if u, err = newUser(cfg.Email); err != nil {
			return nil, nil, fmt.Errorf("生成 ACME 账号密钥失败: %w", err)
		}
		if client, err = buildClient(cfg, u); err != nil {
			return nil, nil, err
		}
		if prov, err = provider(cfg.Provider); err != nil {
			return nil, nil, err
		}
		if err := client.Challenge.SetDNS01Provider(prov); err != nil {
			return nil, nil, fmt.Errorf("设置 DNS-01 提供商失败: %w", err)
		}
		reg, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, nil, fmt.Errorf("注册 ACME 账号失败: %w", err)
		}
	}
	u.Registration = reg
	_ = u.save(cfg.CacheDir)

	req := certificate.ObtainRequest{Domains: domains, Bundle: true}
	res, err := client.Certificate.Obtain(req)
	if err != nil {
		return nil, nil, fmt.Errorf("签发失败: %w", err)
	}
	_ = u.save(cfg.CacheDir)
	logf("签发成功%s", certExpiryText(res.Certificate))
	return res.Certificate, res.PrivateKey, nil
}

// certExpiryText 只从证书里取到期日用于日志，避免把整段 PEM 打进日志。
func certExpiryText(certPEM []byte) string {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return ""
	}
	crt, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	return "，到期: " + crt.NotAfter.Format("2006-01-02")
}

// buildClient 根据用户（账号密钥 + 注册信息）构造 lego 客户端。
func buildClient(cfg Config, u *user) (*lego.Client, error) {
	conf := lego.NewConfig(u)
	if cfg.Staging {
		conf.CADirURL = lego.LEDirectoryStaging
	}
	switch strings.ToLower(cfg.KeyType) {
	case "ec256", "ecdsa":
		conf.Certificate.KeyType = certcrypto.EC256
	default:
		conf.Certificate.KeyType = certcrypto.RSA2048 // Cisco 风格 DTLS 需要 RSA
	}
	client, err := lego.NewClient(conf)
	if err != nil {
		return nil, fmt.Errorf("初始化 ACME 客户端失败: %w", err)
	}
	return client, nil
}

// registerOrReuse 复用已注册账号；没有账号才真正注册。
// 账号信息失效（换过 CA、密钥与注册不匹配、账号被删）时返回 error，调用方换新密钥重试。
func registerOrReuse(client *lego.Client, u *user) (*registration.Resource, error) {
	if u.GetRegistration() != nil {
		if _, err := client.Registration.QueryRegistration(); err == nil {
			return u.GetRegistration(), nil
		} else {
			return nil, fmt.Errorf("缓存的 ACME 账号校验失败: %w", err)
		}
	}
	return client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
}

// requestDomains 返回本次签发的域名列表（兼容只填 Domain 的老调用）。
func requestDomains(cfg Config) []string {
	var out []string
	seen := map[string]bool{}
	for _, d := range append([]string{cfg.Domain}, cfg.Domains...) {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}

// NewTestKey 生成一个 ECDSA 账号密钥（仅测试用）。
func NewTestKey() (crypto.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// State 是「自动续期」需要的持久化参数（面板签发成功后写入，守护进程按它续期）。
type State struct {
	Domain   string   `json:"domain"`
	Domains  []string `json:"domains,omitempty"` // 多域名证书覆盖的全部域名
	Provider string   `json:"provider"`
	Email    string   `json:"email,omitempty"`
	Staging  bool     `json:"staging,omitempty"`
	EnvFile  string   `json:"envFile,omitempty"`
	CacheDir string   `json:"cacheDir,omitempty"`
}

// SaveState 把续期参数写到 path（0600）。
func SaveState(path string, st State) error {
	st.normalize()
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadState 读取续期参数；文件不存在返回 (nil, nil)。
func LoadState(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("acme 续期配置不是合法 JSON: %v", err)
	}
	if st.EnvFile == "" {
		st.EnvFile = "/etc/ocserv-go/acme.env"
	}
	if st.CacheDir == "" {
		st.CacheDir = "/etc/ocserv-go/acme"
	}
	st.normalize()
	return &st, nil
}

// normalize 保证 Domain 与 Domains 一致：Domains 为空时用 Domain 填充，反之取第一个。
func (st *State) normalize() {
	if len(st.Domains) == 0 {
		if st.Domain != "" {
			st.Domains = []string{st.Domain}
		}
		return
	}
	if st.Domain == "" {
		st.Domain = st.Domains[0]
	}
}

// LoadEnvFile 把 KEY=VALUE 文件注入环境变量（供 lego 服务商读取）。
func LoadEnvFile(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" {
			continue
		}
		_ = os.Setenv(k, v)
	}
	return nil
}
