package core

import (
	"fmt"
	"strconv"
	"strings"
)

// RenderLoon renders a Loon full configuration (or proxy-only list when listOnly is true).
func RenderLoon(nodes []Node, listOnly bool) (string, error) {
	uniqueNames := UniqueNodeNames(nodes)
	proxyLines := make([]string, 0, len(nodes))
	usableNames := make([]string, 0, len(nodes))

	for i, node := range nodes {
		line, ok := nodeToLoonLine(node, uniqueNames[i])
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
	b.WriteString(`[General]
ipv6 = true
dns-server = 223.5.5.5, 119.29.29.29, system
doh-server = https://dns.alidns.com/dns-query, https://doh.pub/dns-query
proxy-test-url = https://www.gstatic.com/generate_204
skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local

[Proxy]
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

	b.WriteString("\n[Remote Rule]\n")
	fmt.Fprintf(&b, "%s/geosite/classical/private.list, policy=%s, tag=PrivateDomain, enabled=true\n", RuleBaseMetaURL, GroupDirect)
	fmt.Fprintf(&b, "%s, policy=%s, tag=AdBlock, enabled=true\n", RuleAWAvenueLst, GroupAdBlock)
	fmt.Fprintf(&b, "%s/geosite/classical/category-game-platforms-download.list, policy=%s, tag=GameDownload, enabled=true\n", RuleBaseMetaURL, GroupDirect)
	fmt.Fprintf(&b, "%s/geosite/classical/steam@cn.list, policy=%s, tag=SteamCN, enabled=true\n", RuleBaseMetaURL, GroupDirect)
	fmt.Fprintf(&b, "%s/geosite/classical/category-games@cn.list, policy=%s, tag=GamesCN, enabled=true\n", RuleBaseMetaURL, GroupDirect)
	fmt.Fprintf(&b, "%s/geosite/classical/category-ai-!cn.list, policy=%s, tag=AI, enabled=true\n", RuleBaseMetaURL, GroupAI)
	fmt.Fprintf(&b, "%s/geosite/classical/github.list, policy=%s, tag=GitHub, enabled=true\n", RuleBaseMetaURL, GroupProxy)
	fmt.Fprintf(&b, "%s/geosite/classical/youtube.list, policy=%s, tag=YouTube, enabled=true\n", RuleBaseMetaURL, GroupYouTube)
	fmt.Fprintf(&b, "%s/geosite/classical/googlefcm.list, policy=%s, tag=GoogleFCM, enabled=true\n", RuleBaseMetaURL, GroupDirect)
	fmt.Fprintf(&b, "%s/geosite/classical/google.list, policy=%s, tag=Google, enabled=true\n", RuleBaseMetaURL, GroupProxy)
	fmt.Fprintf(&b, "%s/geosite/classical/telegram.list, policy=%s, tag=Telegram, enabled=true\n", RuleBaseMetaURL, GroupTelegram)
	fmt.Fprintf(&b, "%s/geosite/classical/netflix.list, policy=%s, tag=Netflix, enabled=true\n", RuleBaseMetaURL, GroupStreaming)
	fmt.Fprintf(&b, "%s/geosite/classical/bilibili.list, policy=%s, tag=Bilibili, enabled=true\n", RuleBaseMetaURL, GroupDirect)
	fmt.Fprintf(&b, "%s/geosite/classical/apple.list, policy=%s, tag=Apple, enabled=true\n", RuleBaseMetaURL, GroupApple)
	fmt.Fprintf(&b, "%s/geosite/classical/microsoft.list, policy=%s, tag=Microsoft, enabled=true\n", RuleBaseMetaURL, GroupMicrosoft)
	fmt.Fprintf(&b, "%s/geosite/classical/cn.list, policy=%s, tag=ChinaDomain, enabled=true\n", RuleBaseMetaURL, GroupDirect)
	fmt.Fprintf(&b, "%s/geosite/classical/geolocation-!cn.list, policy=%s, tag=GlobalProxy, enabled=true\n", RuleBaseMetaURL, GroupProxy)
	fmt.Fprintf(&b, "%s/geoip/classical/private.list, policy=%s, tag=PrivateIP, enabled=true\n", RuleBaseMetaURL, GroupDirect)
	fmt.Fprintf(&b, "%s/geoip/classical/telegram.list, policy=%s, tag=TelegramIP, enabled=true\n", RuleBaseMetaURL, GroupTelegram)
	fmt.Fprintf(&b, "%s/geoip/classical/netflix.list, policy=%s, tag=NetflixIP, enabled=true\n", RuleBaseMetaURL, GroupStreaming)
	fmt.Fprintf(&b, "%s/geoip/classical/cn.list, policy=%s, tag=ChinaIP, enabled=true\n", RuleBaseMetaURL, GroupDirect)

	b.WriteString("\n[Rule]\n")
	fmt.Fprintf(&b, "DOMAIN-SUFFIX,bigorange.work,%s\n", GroupDirect)
	fmt.Fprintf(&b, "GEOIP,CN,%s,no-resolve\n", GroupDirect)
	fmt.Fprintf(&b, "FINAL,%s\n", GroupFinal)

	return b.String(), nil
}

func nodeToLoonLine(n Node, name string) (string, bool) {
	safeName := sanitizeININame(name)
	switch v := n.(type) {
	case *VlessNode:
		if v.Type() == NodeTypeVMess {
			cipher := v.Cipher
			if cipher == "" {
				cipher = "auto"
			}
			parts := []string{
				"vmess",
				v.Server,
				strconv.Itoa(v.Port),
				cipher,
				fmt.Sprintf("%q", v.Uuid),
			}
			if strings.EqualFold(v.Network, "ws") {
				parts = append(parts, "transport=ws")
				if v.WSOpts != nil {
					if v.WSOpts.Path != "" {
						parts = append(parts, fmt.Sprintf("path=%q", v.WSOpts.Path))
					}
					if host, ok := v.WSOpts.Headers["Host"].(string); ok && host != "" {
						parts = append(parts, fmt.Sprintf("host=%q", host))
					}
				}
			} else {
				parts = append(parts, "transport=tcp")
			}
			if v.TLS {
				parts = append(parts, "over-tls=true")
				sni := v.SNI
				if sni == "" {
					sni = v.ServerName
				}
				if sni != "" {
					parts = append(parts, fmt.Sprintf("tls-name=%q", sni))
				}
				if v.SkipCertVerify {
					parts = append(parts, "skip-cert-verify=true")
				}
			}
			if v.UDP {
				parts = append(parts, "udp=true")
			}
			return safeName + " = " + strings.Join(parts, ", "), true
		}

		transport := strings.ToLower(strings.TrimSpace(v.Network))
		if transport == "" {
			transport = "tcp"
		}
		parts := []string{
			"VLESS",
			v.Server,
			strconv.Itoa(v.Port),
			fmt.Sprintf("%q", v.Uuid),
			"transport=" + transport,
		}
		if v.Flow != "" {
			parts = append(parts, "flow="+v.Flow)
		}
		if v.TLS || v.RealityOpts != nil {
			parts = append(parts, "over-tls=true")
			sni := v.SNI
			if sni == "" {
				sni = v.ServerName
			}
			if sni != "" {
				parts = append(parts, fmt.Sprintf("sni=%q", sni))
			}
			if v.RealityOpts != nil {
				parts = append(parts, fmt.Sprintf("public-key=%q", v.RealityOpts.PublicKey))
				if v.RealityOpts.ShortID != "" {
					parts = append(parts, fmt.Sprintf("short-id=%q", v.RealityOpts.ShortID))
				}
			}
			if v.SkipCertVerify {
				parts = append(parts, "skip-cert-verify=true")
			}
		}
		if transport == "ws" && v.WSOpts != nil {
			if v.WSOpts.Path != "" {
				parts = append(parts, fmt.Sprintf("path=%q", v.WSOpts.Path))
			}
			if host, ok := v.WSOpts.Headers["Host"].(string); ok && host != "" {
				parts = append(parts, fmt.Sprintf("host=%q", host))
			}
		}
		if v.UDP {
			parts = append(parts, "udp=true")
		}
		return safeName + " = " + strings.Join(parts, ", "), true

	case *HysteriaNode:
		if v.Type() != NodeTypeHysteria2 {
			return "", false
		}
		parts := []string{
			"Hysteria2",
			v.Server,
			strconv.Itoa(v.Port),
			fmt.Sprintf("%q", v.Password),
		}
		sni := v.SNI
		if sni == "" {
			sni = v.ServerName
		}
		if sni != "" {
			parts = append(parts, fmt.Sprintf("sni=%q", sni))
		}
		if v.ObfsPassword != "" {
			parts = append(parts, fmt.Sprintf("salamander=%q", v.ObfsPassword))
		}
		if v.SkipCertVerify {
			parts = append(parts, "skip-cert-verify=true")
		} else {
			parts = append(parts, "skip-cert-verify=false")
		}
		parts = append(parts, "udp=true")
		return safeName + " = " + strings.Join(parts, ", "), true

	case *TrojanNode:
		parts := []string{
			"Trojan",
			v.Server,
			strconv.Itoa(v.Port),
			fmt.Sprintf("%q", v.Password),
		}
		sni := v.SNI
		if sni == "" {
			sni = v.ServerName
		}
		if sni != "" {
			parts = append(parts, fmt.Sprintf("sni=%q", sni))
		}
		if v.SkipCertVerify {
			parts = append(parts, "skip-cert-verify=true")
		} else {
			parts = append(parts, "skip-cert-verify=false")
		}
		if v.UDP {
			parts = append(parts, "udp=true")
		}
		return safeName + " = " + strings.Join(parts, ", "), true

	case *ShadowsocksNode:
		parts := []string{
			"Shadowsocks",
			v.Server,
			strconv.Itoa(v.Port),
			v.Cipher,
			fmt.Sprintf("%q", v.Password),
		}
		if v.UDP {
			parts = append(parts, "udp=true")
		}
		return safeName + " = " + strings.Join(parts, ", "), true

	default:
		return "", false
	}
}
