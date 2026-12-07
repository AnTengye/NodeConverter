package handler

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AnTengye/NodeConverter/lib/network"
	"github.com/kataras/iris/v12"
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"
)

func TestSubPreservesHysteriaAuthenticationThroughAuto(t *testing.T) {
	template := filepath.Join(t.TempDir(), "clash-tpl.yaml")
	if err := os.WriteFile(template, []byte("proxy-groups: []\nrules: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousTemplate := viper.Get("Advanced.TemplateFilePath")
	previousCacheGet := network.CacheGET
	viper.Set("Advanced.TemplateFilePath", template)
	t.Cleanup(func() {
		viper.Set("Advanced.TemplateFilePath", previousTemplate)
		network.CacheGET = previousCacheGet
	})
	app := iris.New()
	app.Get("/sub", Sub)
	if err := app.Build(); err != nil {
		t.Fatal(err)
	}
	const password = "test-user:test-password:tail%literal@/?#"
	const pin = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	const legacyShare = "hysteria2://test-user:test-password:tail@192.0.2.20:443?sni=example.com&pinSHA256=" + pin + "#hy2"
	escapedShare := strings.Replace(legacyShare, "test-user:test-password:tail", url.User(password).String(), 1)
	clash := "proxies:\n- name: hy2\n  type: hysteria2\n  server: 192.0.2.20\n  port: 443\n  password: '" + password + "'\n  fingerprint: " + pin + "\n"
	for _, tc := range []struct {
		name, content, want string
	}{
		{name: "legacy-base64", content: base64.StdEncoding.EncodeToString([]byte(legacyShare)), want: "test-user:test-password:tail"},
		{name: "escaped-base64", content: base64.StdEncoding.EncodeToString([]byte(escapedShare)), want: password},
		{name: "clash", content: clash, want: password},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := tc.content
			network.CacheGET = func(string) ([]byte, error) { return []byte(content), nil }
			for _, target := range []string{"auto", "clashmeta"} {
				query := url.Values{"target": {target}, "url": {"https://example.com/" + target}}
				response := httptest.NewRecorder()
				app.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/sub?"+query.Encode(), nil))
				if response.Code != http.StatusOK {
					t.Fatalf("%s HTTP %d: %s", target, response.Code, response.Body.String())
				}
				content = response.Body.String()
			}
			var document struct {
				Proxies []map[string]any `yaml:"proxies"`
			}
			if err := yaml.Unmarshal([]byte(content), &document); err != nil {
				t.Fatal(err)
			}
			if len(document.Proxies) != 1 || document.Proxies[0]["password"] != tc.want || document.Proxies[0]["fingerprint"] != pin {
				t.Fatalf("authentication or certificate pin lost through auto subscription: %+v", document.Proxies)
			}
		})
	}
}

func TestSubPreservesRealityOptionsAndCertificatePin(t *testing.T) {
	template := filepath.Join(t.TempDir(), "clash-tpl.yaml")
	if err := os.WriteFile(template, []byte("proxy-groups: []\nrules: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousTemplate := viper.Get("Advanced.TemplateFilePath")
	viper.Set("Advanced.TemplateFilePath", template)
	t.Cleanup(func() { viper.Set("Advanced.TemplateFilePath", previousTemplate) })

	app := iris.New()
	app.Get("/sub", Sub)
	if err := app.Build(); err != nil {
		t.Fatal(err)
	}

	const pin = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	const reality = "vless://00000000-0000-4000-8000-000000000001@[2001:db8::1]:443?security=reality&type=tcp&sni=example.com&fp=chrome&pbk=test-public-key&sid=0123456789abcdef&ip-version=ipv6&support-x25519mlkem768=true#ipv6-reality"
	const hy2 = "hysteria2://test-password@192.0.2.20:443?sni=example.com&pinSHA256=" + pin + "&insecure=0#hy2"
	clash := "proxies:\n- name: ipv6-reality\n  type: vless\n  server: 2001:db8::1\n  port: 443\n  uuid: 00000000-0000-4000-8000-000000000001\n  tls: true\n  ip-version: ipv6\n  reality-opts:\n    public-key: test-public-key\n    short-id: 0123456789abcdef\n    support-x25519mlkem768: true\n- name: hy2\n  type: hysteria2\n  server: 192.0.2.20\n  port: 443\n  password: test-password\n  fingerprint: " + pin + "\n  skip-cert-verify: false\n"
	previousCacheGet := network.CacheGET
	t.Cleanup(func() { network.CacheGET = previousCacheGet })

	for _, tc := range []struct {
		name    string
		source  string
		content []byte
	}{
		{name: "share-links", source: reality + "|" + hy2},
		{name: "base64-subscription", source: "https://example.com/base64", content: []byte(base64.StdEncoding.EncodeToString([]byte(reality + "\n" + hy2)))},
		{name: "clash-subscription", source: "https://example.com/clash", content: []byte(clash)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			network.CacheGET = func(string) ([]byte, error) { return tc.content, nil }
			query := url.Values{"target": {"clashmeta"}, "url": {tc.source}}
			response := httptest.NewRecorder()
			app.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/sub?"+query.Encode(), nil))
			if response.Code != http.StatusOK {
				t.Fatalf("HTTP %d: %s", response.Code, response.Body.String())
			}
			var document struct {
				Proxies []map[string]any `yaml:"proxies"`
			}
			if err := yaml.Unmarshal(response.Body.Bytes(), &document); err != nil {
				t.Fatal(err)
			}
			if len(document.Proxies) != 2 {
				t.Fatalf("proxy count = %d, want 2", len(document.Proxies))
			}
			vless := document.Proxies[0]
			realityOpts, _ := vless["reality-opts"].(map[string]any)
			if vless["server"] != "2001:db8::1" || vless["ip-version"] != "ipv6" || realityOpts["support-x25519mlkem768"] != true {
				t.Errorf("IPv6 REALITY options lost in /sub: %+v", vless)
			}
			hysteria := document.Proxies[1]
			if hysteria["fingerprint"] != pin || hysteria["skip-cert-verify"] == true {
				t.Errorf("certificate settings lost in /sub: %+v", hysteria)
			}
		})
	}
}

func TestSubSupportsMultiClientTargets(t *testing.T) {
	app := iris.New()
	app.Get("/sub", Sub)
	if err := app.Build(); err != nil {
		t.Fatal(err)
	}

	previousCacheGet := network.CacheGET
	t.Cleanup(func() { network.CacheGET = previousCacheGet })

	raw := strings.Join([]string{
		"vless://00000000-0000-4000-8000-000000000001@[2001:db8::1]:443?security=reality&type=tcp&sni=www.microsoft.com&fp=chrome&pbk=pub-key&sid=0123456789abcdef&flow=xtls-rprx-vision#DMIT-JP-VLR6",
		"hysteria2://hy2-pass@198.51.100.10:443?sni=example.com&insecure=1#RN-US-XHY24",
		"trojan://trojan-pass@198.51.100.20:443?sni=hk.example.com#HK-01",
	}, "\n")
	network.CacheGET = func(string) ([]byte, error) {
		return []byte(base64.StdEncoding.EncodeToString([]byte(raw))), nil
	}

	cases := []struct {
		name     string
		query    url.Values
		contains string
	}{
		{name: "singbox", query: url.Values{"target": {"singbox"}, "url": {"https://example.com/sub"}}, contains: `"default_domain_resolver": "direct-dns"`},
		{name: "surge-managed", query: url.Values{"target": {"surge"}, "url": {"https://example.com/sub"}, "managed_url": {"https://qqq.bigorange.work/sub/demo"}}, contains: "#!MANAGED-CONFIG https://qqq.bigorange.work/sub/demo"},
		{name: "surge-list", query: url.Values{"target": {"surge"}, "url": {"https://example.com/sub"}, "list": {"true"}}, contains: "RN-US-XHY24 = hysteria2,"},
		{name: "loon", query: url.Values{"target": {"loon"}, "url": {"https://example.com/sub"}}, contains: "DMIT-JP-VLR6 = VLESS,"},
		{name: "quanx", query: url.Values{"target": {"quanx"}, "url": {"https://example.com/sub"}}, contains: "trojan=198.51.100.20:443"},
		{name: "base64", query: url.Values{"target": {"base64"}, "url": {"https://example.com/sub"}}, contains: "dmxlc3M6Ly8"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			app.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sub?"+tc.query.Encode(), nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), tc.contains) {
				t.Fatalf("%s response missing %q:\n%s", tc.name, tc.contains, rec.Body.String())
			}
		})
	}
}
