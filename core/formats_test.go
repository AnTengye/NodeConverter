package core

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func sampleMultiRegionNodes(t *testing.T) []Node {
	t.Helper()
	links := []string{
		"ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNzQHFxcS5iaWdvcmFuZ2Uud29yazo1NDMyMQ==#%E6%9B%B4%EF%BC%9A12%2F07%7C%E7%BB%88%EF%BC%9A2027%2F02%2F04",
		"vless://00000000-0000-4000-8000-000000000001@[2001:db8::1]:443?security=reality&type=tcp&sni=www.microsoft.com&fp=chrome&pbk=test-pubkey&sid=0123456789abcdef&flow=xtls-rprx-vision&ip-version=ipv6#DMIT-JP-VLR6",
		"hysteria2://hy2-secret@198.51.100.10:443?sni=example.com&pinSHA256=ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789&insecure=1#DMIT-TOK-XHY24",
		"trojan://trojan-pass@198.51.100.20:443?sni=us.example.com#RN-US-Trojan",
		"ss://YWVzLTI1Ni1nY206c3MtcGFzcw==@198.51.100.30:8388#HK_01",
		"tuic://00000000-0000-4000-8000-000000000002:tuic-pass@198.51.100.40:443?sni=sg.example.com&congestion_control=bbr&alpn=h3#ORC-SGP-TUIC",
	}
	nodes := make([]Node, 0, len(links))
	for _, link := range links {
		scheme, _, _ := strings.Cut(link, "://")
		var n Node
		switch NodeType(scheme) {
		case NodeTypeVLESS, NodeTypeVMess:
			n = NewVLESSNode()
		case NodeTypeShadowSocks:
			n = NewShadowsocksNode()
		case NodeTypeTrojan:
			n = NewTrojanNode()
		case NodeTypeTUIC:
			n = NewTUICNode()
		case NodeTypeHysteria, NodeTypeHysteria2:
			n = NewHYSTERIANode()
		default:
			t.Fatalf("unexpected scheme %q", scheme)
		}
		if err := n.FromShare(link); err != nil {
			t.Fatalf("parse %s: %v", link, err)
		}
		nodes = append(nodes, n)
	}
	return nodes
}

func TestClashMetaTemplatePrunesEmptyRegionsAndProtectsAI(t *testing.T) {
	tplPath := filepath.Join("..", "clash-tpl.yaml")
	all := sampleMultiRegionNodes(t)

	// Single-region JP-only + announcement node (e.g. jp-pilot)
	jpOnly := []Node{all[0], all[1], all[2]}
	clash := NewClash(ClashKernelClashMeta)
	if err := clash.WithTemplate(tplPath); err != nil {
		t.Fatal(err)
	}
	clash.AddProxy(jpOnly...)
	out, err := clash.ToYaml()
	if err != nil {
		t.Fatal(err)
	}

	var doc struct {
		ProxyGroups   []ProxyGroup              `yaml:"proxy-groups"`
		RuleProviders map[string]map[string]any `yaml:"rule-providers"`
		Rules         []string                  `yaml:"rules"`
		Sniffer       map[string]any            `yaml:"sniffer"`
		DNS           map[string]any            `yaml:"dns"`
	}
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("unmarshal generated yaml: %v", err)
	}
	if len(doc.Sniffer) == 0 || len(doc.DNS) == 0 {
		t.Fatalf("expected sniffer and dns blocks in clashmeta output")
	}

	groupMap := map[string]ProxyGroup{}
	for _, g := range doc.ProxyGroups {
		if len(g.Proxies) == 0 {
			t.Fatalf("group %q has empty proxies list", g.Name)
		}
		if _, hasFilter := g.OtherFields["filter"]; hasFilter {
			t.Fatalf("group %q still has unexpanded filter", g.Name)
		}
		groupMap[g.Name] = g
	}
	if _, exists := groupMap[GroupHK]; exists {
		t.Fatalf("empty region %q should be pruned", GroupHK)
	}
	if _, exists := groupMap[GroupUS]; exists {
		t.Fatalf("empty region %q should be pruned", GroupUS)
	}
	jpGroup, ok := groupMap[GroupJP]
	if !ok || len(jpGroup.Proxies) != 2 {
		t.Fatalf("expected %q with 2 JP nodes, got %+v", GroupJP, jpGroup.Proxies)
	}
	aiGroup := groupMap[GroupAI]
	if len(aiGroup.Proxies) == 0 || aiGroup.Proxies[0] != GroupJP {
		t.Fatalf("JP-only AI group should default to %q, got %+v", GroupJP, aiGroup.Proxies)
	}
	for _, ref := range groupMap[GroupProxy].Proxies {
		if ref == GroupHK || ref == GroupUS {
			t.Fatalf("parent group still references pruned region %q", ref)
		}
	}
	// Auto url-test must exclude announcement node when real nodes exist
	for _, p := range groupMap[GroupAuto].Proxies {
		if IsAnnouncementNodeName(p) {
			t.Fatalf("auto url-test should exclude announcement node %q", p)
		}
	}
	// Verify .mrs providers and no-resolve on all IP rules
	if len(doc.RuleProviders) < 18 {
		t.Fatalf("expected >=18 rule-providers, got %d", len(doc.RuleProviders))
	}
	for name, rp := range doc.RuleProviders {
		if rp["format"] != "mrs" {
			t.Fatalf("rule-provider %s format = %v, want mrs", name, rp["format"])
		}
	}
	hasGeoIPNoResolve := false
	for _, r := range doc.Rules {
		if strings.HasPrefix(r, "GEOIP,CN,") {
			if !strings.HasSuffix(r, ",no-resolve") {
				t.Fatalf("GEOIP,CN rule missing no-resolve: %s", r)
			}
			hasGeoIPNoResolve = true
		}
	}
	if !hasGeoIPNoResolve {
		t.Fatalf("missing GEOIP,CN,no-resolve rule")
	}
}

func TestClashMetaMultiRegionAIExcludesHK(t *testing.T) {
	tplPath := filepath.Join("..", "clash-tpl.yaml")
	clash := NewClash(ClashKernelClashMeta)
	if err := clash.WithTemplate(tplPath); err != nil {
		t.Fatal(err)
	}
	clash.AddProxy(sampleMultiRegionNodes(t)...)
	out, err := clash.ToYaml()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		ProxyGroups []ProxyGroup `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	for _, g := range doc.ProxyGroups {
		if g.Name == GroupAI {
			if len(g.Proxies) == 0 || g.Proxies[0] != GroupUS {
				t.Fatalf("AI group should prioritize %q, got %+v", GroupUS, g.Proxies)
			}
			for _, p := range g.Proxies {
				if p == GroupHK {
					t.Fatalf("AI group must not include %q: %+v", GroupHK, g.Proxies)
				}
			}
			return
		}
	}
	t.Fatalf("AI group not found")
}

func TestLegacyClashDowngradesMrsAndSniffer(t *testing.T) {
	tplPath := filepath.Join("..", "clash-tpl.yaml")
	clash := NewClash(ClashKernelClash)
	if err := clash.WithTemplate(tplPath); err != nil {
		t.Fatal(err)
	}
	all := sampleMultiRegionNodes(t)
	clash.AddProxy(all[3], all[4])
	out, err := clash.ToYaml()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "format: mrs") || strings.Contains(out, "sniffer:") {
		t.Fatalf("legacy clash output should not contain mrs or sniffer")
	}
	if !strings.Contains(out, "AWAvenue-Ads-Rule-Clash-Classical.yaml") {
		t.Fatalf("legacy clash output should downgrade ad rule to classical yaml")
	}
}

func TestRenderSingBox112Schema(t *testing.T) {
	out, err := RenderSingBox(sampleMultiRegionNodes(t))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid sing-box json: %v", err)
	}
	dns := doc["dns"].(map[string]any)
	for _, raw := range dns["servers"].([]any) {
		srv := raw.(map[string]any)
		if srv["tag"] == "direct-dns" {
			if _, hasDetour := srv["detour"]; hasDetour {
				t.Fatalf("sing-box 1.12 direct-dns must not set detour: %+v", srv)
			}
		}
	}
	for _, raw := range dns["rules"].([]any) {
		rule := raw.(map[string]any)
		if _, hasOutbound := rule["outbound"]; hasOutbound {
			t.Fatalf("sing-box 1.12 dns.rules must not use removed outbound field: %+v", rule)
		}
	}
	route := doc["route"].(map[string]any)
	if route["default_domain_resolver"] != "direct-dns" {
		t.Fatalf("expected route.default_domain_resolver=direct-dns, got %v", route["default_domain_resolver"])
	}
	outbounds := doc["outbounds"].([]any)
	foundVless, foundHy2, foundAI := false, false, false
	for _, raw := range outbounds {
		ob := raw.(map[string]any)
		switch ob["type"] {
		case "vless":
			foundVless = true
			tlsCfg := ob["tls"].(map[string]any)
			if tlsCfg["reality"] == nil {
				t.Fatalf("vless outbound missing reality config")
			}
		case "hysteria2":
			foundHy2 = true
		case "selector", "urltest":
			members := ob["outbounds"].([]any)
			if len(members) == 0 {
				t.Fatalf("sing-box group %v has empty outbounds", ob["tag"])
			}
			if ob["tag"] == GroupAI {
				foundAI = true
				if members[0] != GroupUS {
					t.Fatalf("sing-box AI default = %v, want %s", members[0], GroupUS)
				}
			}
		}
	}
	if !foundVless || !foundHy2 || !foundAI {
		t.Fatalf("missing expected sing-box outbounds: vless=%v hy2=%v ai=%v", foundVless, foundHy2, foundAI)
	}
}

func TestRenderSurgeLoonQuanX(t *testing.T) {
	nodes := sampleMultiRegionNodes(t)

	surgeFull, err := RenderSurge(nodes, false, "https://qqq.bigorange.work/sub/demo?type=surge")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(surgeFull, "#!MANAGED-CONFIG https://qqq.bigorange.work/sub/demo?type=surge interval=21600 strict=false") {
		t.Fatalf("surge missing MANAGED-CONFIG header")
	}
	if !strings.Contains(surgeFull, "server-cert-fingerprint-sha256=ABCDEF0123456789") {
		t.Fatalf("surge missing hy2 cert pin")
	}
	if !strings.Contains(surgeFull, "GEOIP,CN,🎯 全球直连,no-resolve") {
		t.Fatalf("surge missing GEOIP no-resolve")
	}
	surgeList, err := RenderSurge(nodes, true, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(surgeList, "[General]") || !strings.Contains(surgeList, "DMIT-TOK-XHY24 = hysteria2,") {
		t.Fatalf("unexpected surge list output: %s", surgeList)
	}

	loonFull, err := RenderLoon(nodes, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(loonFull, `DMIT-JP-VLR6 = VLESS,`) || !strings.Contains(loonFull, `public-key="test-pubkey"`) || !strings.Contains(loonFull, `DMIT-TOK-XHY24 = Hysteria2,`) {
		t.Fatalf("loon missing VLESS-Reality or Hysteria2: %s", loonFull)
	}
	loonList, err := RenderLoon(nodes, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(loonList, "[General]") || !strings.Contains(loonList, "DMIT-JP-VLR6 = VLESS,") {
		t.Fatalf("unexpected loon list output: %s", loonList)
	}

	qx, err := RenderQuanX(nodes)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(qx, "trojan=198.51.100.20:443") || !strings.Contains(qx, "shadowsocks=198.51.100.30:8388") {
		t.Fatalf("unexpected quanx output: %s", qx)
	}
}
