package core

import (
	"fmt"
	"strconv"
	"strings"
)

// RenderSurge renders a Surge 5 managed configuration (or proxy-only list when listOnly is true).
func RenderSurge(nodes []Node, listOnly bool, managedURL string) (string, error) {
	uniqueNames := UniqueNodeNames(nodes)
	proxyLines := make([]string, 0, len(nodes))
	usableNames := make([]string, 0, len(nodes))

	for i, node := range nodes {
		line, ok := nodeToSurgeLine(node, uniqueNames[i])
		if !ok {
			continue
		}
		proxyLines = append(proxyLines, line)
		usableNames = append(usableNames, uniqueNames[i])
	}

	if listOnly {
		if len(proxyLines) == 0 {
			return "", nil
		}
		return strings.Join(proxyLines, "\n") + "\n", nil
	}

	layout := BuildPolicyLayout(usableNames)
	regionNames := layout.RegionNames()

	var b strings.Builder
	if strings.TrimSpace(managedURL) != "" {
		fmt.Fprintf(&b, "#!MANAGED-CONFIG %s interval=21600 strict=false\n\n", strings.TrimSpace(managedURL))
	}

	b.WriteString(`[General]
loglevel = notify
ipv6 = true
dns-server = 223.5.5.5, 119.29.29.29, system
encrypted-dns-server = https://dns.alidns.com/dns-query, https://doh.pub/dns-query
skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, localhost, *.local, *.crashlytics.com
exclude-simple-hostnames = true
internet-test-url = http://www.gstatic.com/generate_204
proxy-test-url = https://www.gstatic.com/generate_204
test-timeout = 5

[Proxy]
DIRECT = direct
REJECT = reject
`)
	for _, line := range proxyLines {
		b.WriteString(line)
		b.WriteByte('\n')
	}

	b.WriteString("\n[Proxy Group]\n")
	proxyChoices := []string{GroupAuto, GroupFallback}
	proxyChoices = append(proxyChoices, regionNames...)
	proxyChoices = append(proxyChoices, GroupManual, "DIRECT")
	fmt.Fprintf(&b, "%s = select, %s\n", GroupProxy, strings.Join(proxyChoices, ", "))

	manualChoices := nonEmptyOrFallback(layout.AllNodes, "DIRECT")
	fmt.Fprintf(&b, "%s = select, %s\n", GroupManual, strings.Join(manualChoices, ", "))

	realChoices := nonEmptyOrFallback(layout.RealNodes, "DIRECT")
	fmt.Fprintf(&b, "%s = url-test, %s, url=%s, interval=300, tolerance=50\n", GroupAuto, strings.Join(realChoices, ", "), HealthCheckURL)
	fmt.Fprintf(&b, "%s = fallback, %s, url=%s, interval=300\n", GroupFallback, strings.Join(realChoices, ", "), HealthCheckURL)

	aiChoices := append([]string(nil), layout.AIOrder...)
	aiChoices = append(aiChoices, GroupProxy, GroupManual, "DIRECT")
	fmt.Fprintf(&b, "%s = select, %s\n", GroupAI, strings.Join(aiChoices, ", "))

	fmt.Fprintf(&b, "%s = select, %s\n", GroupTelegram, strings.Join(append([]string{GroupProxy, GroupAuto}, append(append([]string(nil), regionNames...), GroupManual, "DIRECT")...), ", "))
	fmt.Fprintf(&b, "%s = select, %s\n", GroupYouTube, strings.Join(append([]string{GroupProxy, GroupAuto}, append(append([]string(nil), regionNames...), GroupManual, "DIRECT")...), ", "))
	fmt.Fprintf(&b, "%s = select, %s\n", GroupStreaming, strings.Join(append([]string{GroupProxy, GroupAuto}, append(append([]string(nil), regionNames...), GroupManual, "DIRECT")...), ", "))
	fmt.Fprintf(&b, "%s = select, %s\n", GroupApple, strings.Join(append([]string{GroupDirect, GroupProxy}, append(append([]string(nil), regionNames...), GroupManual)...), ", "))
	fmt.Fprintf(&b, "%s = select, %s\n", GroupMicrosoft, strings.Join(append([]string{GroupDirect, GroupProxy}, append(append([]string(nil), regionNames...), GroupManual)...), ", "))
	fmt.Fprintf(&b, "%s = select, %s\n", GroupGaming, strings.Join(append([]string{GroupDirect, GroupProxy}, append(append([]string(nil), regionNames...), GroupManual)...), ", "))
	fmt.Fprintf(&b, "%s = select, DIRECT, %s\n", GroupDirect, GroupProxy)
	fmt.Fprintf(&b, "%s = select, REJECT, DIRECT\n", GroupAdBlock)
	fmt.Fprintf(&b, "%s = select, %s\n", GroupFinal, strings.Join(append([]string{GroupProxy, GroupAuto, GroupDirect}, append(append([]string(nil), regionNames...), GroupManual)...), ", "))

	for _, rg := range layout.Regions {
		fmt.Fprintf(&b, "%s = url-test, %s, url=%s, interval=300, tolerance=50\n", rg.Name, strings.Join(rg.Nodes, ", "), HealthCheckURL)
	}

	b.WriteString("\n[Rule]\n")
	fmt.Fprintf(&b, "DOMAIN-SUFFIX,bigorange.work,%s\n", GroupDirect)
	fmt.Fprintf(&b, "RULE-SET,%s/geosite/classical/private.list,%s\n", RuleBaseMetaURL, GroupDirect)
	fmt.Fprintf(&b, "RULE-SET,%s,%s\n", RuleAWAvenueLst, GroupAdBlock)
	fmt.Fprintf(&b, "RULE-SET,%s/geosite/classical/category-game-platforms-download.list,%s\n", RuleBaseMetaURL, GroupDirect)
	fmt.Fprintf(&b, "RULE-SET,%s/geosite/classical/steam@cn.list,%s\n", RuleBaseMetaURL, GroupDirect)
	fmt.Fprintf(&b, "RULE-SET,%s/geosite/classical/category-games@cn.list,%s\n", RuleBaseMetaURL, GroupDirect)
	fmt.Fprintf(&b, "RULE-SET,%s/geosite/classical/category-ai-!cn.list,%s\n", RuleBaseMetaURL, GroupAI)
	fmt.Fprintf(&b, "RULE-SET,%s/geosite/classical/github.list,%s\n", RuleBaseMetaURL, GroupProxy)
	fmt.Fprintf(&b, "RULE-SET,%s/geosite/classical/youtube.list,%s\n", RuleBaseMetaURL, GroupYouTube)
	fmt.Fprintf(&b, "RULE-SET,%s/geosite/classical/googlefcm.list,%s\n", RuleBaseMetaURL, GroupDirect)
	fmt.Fprintf(&b, "RULE-SET,%s/geosite/classical/google.list,%s\n", RuleBaseMetaURL, GroupProxy)
	fmt.Fprintf(&b, "RULE-SET,%s/geosite/classical/telegram.list,%s\n", RuleBaseMetaURL, GroupTelegram)
	fmt.Fprintf(&b, "RULE-SET,%s/geosite/classical/netflix.list,%s\n", RuleBaseMetaURL, GroupStreaming)
	fmt.Fprintf(&b, "RULE-SET,%s/geosite/classical/bilibili.list,%s\n", RuleBaseMetaURL, GroupDirect)
	fmt.Fprintf(&b, "RULE-SET,%s/geosite/classical/apple.list,%s\n", RuleBaseMetaURL, GroupApple)
	fmt.Fprintf(&b, "RULE-SET,%s/geosite/classical/microsoft.list,%s\n", RuleBaseMetaURL, GroupMicrosoft)
	fmt.Fprintf(&b, "RULE-SET,%s/geosite/classical/cn.list,%s\n", RuleBaseMetaURL, GroupDirect)
	fmt.Fprintf(&b, "RULE-SET,%s/geosite/classical/geolocation-!cn.list,%s\n", RuleBaseMetaURL, GroupProxy)
	fmt.Fprintf(&b, "RULE-SET,%s/geoip/classical/private.list,%s,no-resolve\n", RuleBaseMetaURL, GroupDirect)
	fmt.Fprintf(&b, "RULE-SET,%s/geoip/classical/telegram.list,%s,no-resolve\n", RuleBaseMetaURL, GroupTelegram)
	fmt.Fprintf(&b, "RULE-SET,%s/geoip/classical/netflix.list,%s,no-resolve\n", RuleBaseMetaURL, GroupStreaming)
	fmt.Fprintf(&b, "RULE-SET,%s/geoip/classical/cn.list,%s,no-resolve\n", RuleBaseMetaURL, GroupDirect)
	fmt.Fprintf(&b, "GEOIP,CN,%s,no-resolve\n", GroupDirect)
	fmt.Fprintf(&b, "FINAL,%s,dns-failed\n", GroupFinal)

	return b.String(), nil
}

func sanitizeININame(name string) string {
	r := strings.NewReplacer(",", " ", "=", " ", "\r", "", "\n", "")
	return strings.TrimSpace(r.Replace(name))
}

func nodeToSurgeLine(n Node, name string) (string, bool) {
	safeName := sanitizeININame(name)
	switch v := n.(type) {
	case *HysteriaNode:
		if v.Type() != NodeTypeHysteria2 {
			return "", false
		}
		parts := []string{
			"hysteria2",
			v.Server,
			strconv.Itoa(v.Port),
			"password=" + v.Password,
		}
		sni := v.SNI
		if sni == "" {
			sni = v.ServerName
		}
		if sni != "" {
			parts = append(parts, "sni="+sni)
		}
		if v.Fingerprint != "" {
			parts = append(parts, "server-cert-fingerprint-sha256="+v.Fingerprint)
		}
		if v.SkipCertVerify {
			parts = append(parts, "skip-cert-verify=true")
		} else {
			parts = append(parts, "skip-cert-verify=false")
		}
		if v.Ports != "" {
			parts = append(parts, fmt.Sprintf("port-hopping=%q", v.Ports))
		}
		if v.Down > 0 {
			parts = append(parts, "download-bandwidth="+strconv.Itoa(v.Down))
		}
		return safeName + " = " + strings.Join(parts, ", "), true

	case *TuicNode:
		parts := []string{
			"tuic-v5",
			v.Server,
			strconv.Itoa(v.Port),
			"uuid=" + v.Uuid,
			"password=" + v.Password,
		}
		sni := v.SNI
		if sni == "" {
			sni = v.ServerName
		}
		if sni != "" {
			parts = append(parts, "sni="+sni)
		}
		if v.SkipCertVerify {
			parts = append(parts, "skip-cert-verify=true")
		}
		if len(v.ALPN) > 0 {
			parts = append(parts, "alpn="+strings.Join(v.ALPN, ","))
		}
		return safeName + " = " + strings.Join(parts, ", "), true

	case *TrojanNode:
		parts := []string{
			"trojan",
			v.Server,
			strconv.Itoa(v.Port),
			"password=" + v.Password,
		}
		sni := v.SNI
		if sni == "" {
			sni = v.ServerName
		}
		if sni != "" {
			parts = append(parts, "sni="+sni)
		}
		if v.SkipCertVerify {
			parts = append(parts, "skip-cert-verify=true")
		}
		if strings.EqualFold(v.Network, "ws") {
			parts = append(parts, "ws=true")
			if v.WSOpts != nil && v.WSOpts.Path != "" {
				parts = append(parts, "ws-path="+v.WSOpts.Path)
			}
		}
		if v.UDP {
			parts = append(parts, "udp-relay=true")
		}
		return safeName + " = " + strings.Join(parts, ", "), true

	case *ShadowsocksNode:
		parts := []string{
			"ss",
			v.Server,
			strconv.Itoa(v.Port),
			"encrypt-method=" + v.Cipher,
			"password=" + v.Password,
		}
		if v.UDP {
			parts = append(parts, "udp-relay=true")
		}
		return safeName + " = " + strings.Join(parts, ", "), true

	case *VlessNode:
		if v.Type() != NodeTypeVMess {
			// Surge 5 does not natively implement VLESS.
			return "", false
		}
		parts := []string{
			"vmess",
			v.Server,
			strconv.Itoa(v.Port),
			"username=" + v.Uuid,
			"vmess-aead=true",
		}
		if v.TLS {
			parts = append(parts, "tls=true")
			sni := v.SNI
			if sni == "" {
				sni = v.ServerName
			}
			if sni != "" {
				parts = append(parts, "sni="+sni)
			}
			if v.SkipCertVerify {
				parts = append(parts, "skip-cert-verify=true")
			}
		}
		if strings.EqualFold(v.Network, "ws") {
			parts = append(parts, "ws=true")
			if v.WSOpts != nil {
				if v.WSOpts.Path != "" {
					parts = append(parts, "ws-path="+v.WSOpts.Path)
				}
				if host, ok := v.WSOpts.Headers["Host"].(string); ok && host != "" {
					parts = append(parts, "ws-headers=Host:"+host)
				}
			}
		}
		if v.UDP {
			parts = append(parts, "udp-relay=true")
		}
		return safeName + " = " + strings.Join(parts, ", "), true

	default:
		return "", false
	}
}
