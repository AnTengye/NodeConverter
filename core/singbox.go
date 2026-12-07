package core

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
)

// RenderSingBox renders a sing-box 1.12+ compatible JSON configuration using
// MetaCubeX .srs binary rule sets, typed DNS servers, and dynamically pruned groups.
func RenderSingBox(nodes []Node) (string, error) {
	uniqueNames := UniqueNodeNames(nodes)
	nodeOutbounds := make([]map[string]any, 0, len(nodes))
	usableNames := make([]string, 0, len(nodes))

	for i, node := range nodes {
		out, ok := nodeToSingBoxOutbound(node, uniqueNames[i])
		if !ok {
			continue
		}
		nodeOutbounds = append(nodeOutbounds, out)
		usableNames = append(usableNames, uniqueNames[i])
	}

	layout := BuildPolicyLayout(usableNames)
	regionNames := layout.RegionNames()

	outbounds := make([]map[string]any, 0, 16+len(layout.Regions)+len(nodeOutbounds))

	// Primary selector
	proxyChoices := []string{GroupAuto}
	proxyChoices = append(proxyChoices, regionNames...)
	proxyChoices = append(proxyChoices, GroupManual, "direct")
	outbounds = append(outbounds, map[string]any{
		"type":      "selector",
		"tag":       GroupProxy,
		"outbounds": proxyChoices,
		"default":   GroupAuto,
	})

	// Manual selector
	manualChoices := nonEmptyOrFallback(layout.AllNodes, "direct")
	outbounds = append(outbounds, map[string]any{
		"type":      "selector",
		"tag":       GroupManual,
		"outbounds": manualChoices,
	})

	// Auto urltest
	autoChoices := nonEmptyOrFallback(layout.RealNodes, "direct")
	outbounds = append(outbounds, map[string]any{
		"type":      "urltest",
		"tag":       GroupAuto,
		"outbounds": autoChoices,
		"url":       HealthCheckURL,
		"interval":  "5m",
		"tolerance": 50,
	})

	// AI selector (prioritizes non-HK regions)
	aiChoices := append([]string(nil), layout.AIOrder...)
	aiChoices = append(aiChoices, GroupProxy, GroupManual, "direct")
	outbounds = append(outbounds, map[string]any{
		"type":      "selector",
		"tag":       GroupAI,
		"outbounds": aiChoices,
		"default":   aiChoices[0],
	})

	// Functional selectors
	outbounds = append(outbounds,
		singBoxSelector(GroupTelegram, GroupProxy, append([]string{GroupProxy, GroupAuto}, append(append([]string(nil), regionNames...), GroupManual, "direct")...)),
		singBoxSelector(GroupYouTube, GroupProxy, append([]string{GroupProxy, GroupAuto}, append(append([]string(nil), regionNames...), GroupManual, "direct")...)),
		singBoxSelector(GroupStreaming, GroupProxy, append([]string{GroupProxy, GroupAuto}, append(append([]string(nil), regionNames...), GroupManual, "direct")...)),
		singBoxSelector(GroupApple, GroupDirect, append([]string{GroupDirect, GroupProxy}, append(append([]string(nil), regionNames...), GroupManual)...)),
		singBoxSelector(GroupMicrosoft, GroupDirect, append([]string{GroupDirect, GroupProxy}, append(append([]string(nil), regionNames...), GroupManual)...)),
		singBoxSelector(GroupGaming, GroupDirect, append([]string{GroupDirect, GroupProxy}, append(append([]string(nil), regionNames...), GroupManual)...)),
		singBoxSelector(GroupDirect, "direct", []string{"direct", GroupProxy}),
		singBoxSelector(GroupFinal, GroupProxy, append([]string{GroupProxy, GroupAuto, GroupDirect}, append(append([]string(nil), regionNames...), GroupManual)...)),
	)

	// Non-empty regional urltest groups
	for _, rg := range layout.Regions {
		outbounds = append(outbounds, map[string]any{
			"type":      "urltest",
			"tag":       rg.Name,
			"outbounds": rg.Nodes,
			"url":       HealthCheckURL,
			"interval":  "5m",
			"tolerance": 50,
		})
	}

	outbounds = append(outbounds, nodeOutbounds...)
	outbounds = append(outbounds, map[string]any{
		"type": "direct",
		"tag":  "direct",
	})

	ruleSets := []map[string]any{
		singBoxRuleSet("private_domain", RuleBaseSingURL+"/geosite/private.srs"),
		singBoxRuleSet("ads_domain", RuleBaseSingURL+"/geosite/category-ads-all.srs"),
		singBoxRuleSet("ai_domain", RuleBaseSingURL+"/geosite/category-ai-!cn.srs"),
		singBoxRuleSet("github_domain", RuleBaseSingURL+"/geosite/github.srs"),
		singBoxRuleSet("youtube_domain", RuleBaseSingURL+"/geosite/youtube.srs"),
		singBoxRuleSet("google_fcm_domain", RuleBaseSingURL+"/geosite/googlefcm.srs"),
		singBoxRuleSet("google_domain", RuleBaseSingURL+"/geosite/google.srs"),
		singBoxRuleSet("telegram_domain", RuleBaseSingURL+"/geosite/telegram.srs"),
		singBoxRuleSet("netflix_domain", RuleBaseSingURL+"/geosite/netflix.srs"),
		singBoxRuleSet("apple_domain", RuleBaseSingURL+"/geosite/apple.srs"),
		singBoxRuleSet("microsoft_domain", RuleBaseSingURL+"/geosite/microsoft.srs"),
		singBoxRuleSet("game_download_domain", RuleBaseSingURL+"/geosite/category-game-platforms-download.srs"),
		singBoxRuleSet("steam_cn_domain", RuleBaseSingURL+"/geosite/steam@cn.srs"),
		singBoxRuleSet("games_cn_domain", RuleBaseSingURL+"/geosite/category-games@cn.srs"),
		singBoxRuleSet("bilibili_domain", RuleBaseSingURL+"/geosite/bilibili.srs"),
		singBoxRuleSet("geolocation-!cn", RuleBaseSingURL+"/geosite/geolocation-!cn.srs"),
		singBoxRuleSet("cn_domain", RuleBaseSingURL+"/geosite/cn.srs"),
		singBoxRuleSet("private_ip", RuleBaseSingURL+"/geoip/private.srs"),
		singBoxRuleSet("telegram_ip", RuleBaseSingURL+"/geoip/telegram.srs"),
		singBoxRuleSet("netflix_ip", RuleBaseSingURL+"/geoip/netflix.srs"),
		singBoxRuleSet("cn_ip", RuleBaseSingURL+"/geoip/cn.srs"),
	}

	doc := map[string]any{
		"log": map[string]any{
			"level":     "info",
			"timestamp": true,
		},
		"dns": map[string]any{
			"servers": []map[string]any{
				{
					"type":   "https",
					"tag":    "remote-dns",
					"server": "1.1.1.1",
					"detour": GroupProxy,
				},
				{
					"type":   "https",
					"tag":    "direct-dns",
					"server": "223.5.5.5",
				},
				{
					"type":        "fakeip",
					"tag":         "fakeip",
					"inet4_range": "198.18.0.0/15",
					"inet6_range": "fc00::/18",
				},
			},
			"rules": []map[string]any{
				{
					"domain_suffix": []string{"bigorange.work"},
					"server":        "direct-dns",
				},
				{
					"rule_set": []string{
						"private_domain",
						"cn_domain",
						"game_download_domain",
						"steam_cn_domain",
						"games_cn_domain",
						"bilibili_domain",
					},
					"server": "direct-dns",
				},
				{
					"query_type":  []string{"A", "AAAA"},
					"server":      "fakeip",
					"rewrite_ttl": 1,
				},
			},
			"final":             "remote-dns",
			"independent_cache": true,
		},
		"inbounds": []map[string]any{
			{
				"type":         "tun",
				"tag":          "tun-in",
				"address":      []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
				"auto_route":   true,
				"strict_route": true,
				"stack":        "mixed",
			},
			{
				"type":        "mixed",
				"tag":         "mixed-in",
				"listen":      "127.0.0.1",
				"listen_port": 7890,
			},
		},
		"outbounds": outbounds,
		"route": map[string]any{
			"default_domain_resolver": "direct-dns",
			"auto_detect_interface":   true,
			"final":                   GroupFinal,
			"rule_set":                ruleSets,
			"rules": []map[string]any{
				{"action": "sniff"},
				{"protocol": "dns", "action": "hijack-dns"},
				{"ip_is_private": true, "action": "route", "outbound": GroupDirect},
				{"domain_suffix": []string{"bigorange.work"}, "action": "route", "outbound": GroupDirect},
				{"rule_set": []string{"private_domain"}, "action": "route", "outbound": GroupDirect},
				{"rule_set": []string{"ads_domain"}, "action": "reject"},
				{"rule_set": []string{"game_download_domain", "steam_cn_domain", "games_cn_domain"}, "action": "route", "outbound": GroupDirect},
				{"rule_set": []string{"ai_domain"}, "action": "route", "outbound": GroupAI},
				{"rule_set": []string{"github_domain"}, "action": "route", "outbound": GroupProxy},
				{"rule_set": []string{"youtube_domain"}, "action": "route", "outbound": GroupYouTube},
				{"rule_set": []string{"google_fcm_domain"}, "action": "route", "outbound": GroupDirect},
				{"rule_set": []string{"google_domain"}, "action": "route", "outbound": GroupProxy},
				{"rule_set": []string{"telegram_domain"}, "action": "route", "outbound": GroupTelegram},
				{"rule_set": []string{"netflix_domain"}, "action": "route", "outbound": GroupStreaming},
				{"rule_set": []string{"bilibili_domain"}, "action": "route", "outbound": GroupDirect},
				{"rule_set": []string{"apple_domain"}, "action": "route", "outbound": GroupApple},
				{"rule_set": []string{"microsoft_domain"}, "action": "route", "outbound": GroupMicrosoft},
				{"rule_set": []string{"cn_domain"}, "action": "route", "outbound": GroupDirect},
				{"rule_set": []string{"geolocation-!cn"}, "action": "route", "outbound": GroupProxy},
				{"rule_set": []string{"private_ip", "cn_ip"}, "action": "route", "outbound": GroupDirect},
				{"rule_set": []string{"telegram_ip"}, "action": "route", "outbound": GroupTelegram},
				{"rule_set": []string{"netflix_ip"}, "action": "route", "outbound": GroupStreaming},
			},
		},
		"experimental": map[string]any{
			"cache_file": map[string]any{
				"enabled":      true,
				"store_fakeip": true,
			},
		},
	}

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal sing-box config: %w", err)
	}
	return string(raw) + "\n", nil
}

func singBoxSelector(tag, defaultTag string, outbounds []string) map[string]any {
	return map[string]any{
		"type":      "selector",
		"tag":       tag,
		"outbounds": outbounds,
		"default":   defaultTag,
	}
}

func singBoxRuleSet(tag, url string) map[string]any {
	return map[string]any{
		"tag":             tag,
		"type":            "remote",
		"format":          "binary",
		"url":             url,
		"download_detour": GroupProxy,
		"update_interval": "1d",
	}
}

func singBoxDomainResolver(server, ipVersion string) map[string]any {
	if net.ParseIP(strings.TrimSpace(server)) != nil {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(ipVersion)) {
	case "ipv4":
		return map[string]any{"server": "direct-dns", "strategy": "ipv4_only"}
	case "ipv6":
		return map[string]any{"server": "direct-dns", "strategy": "ipv6_only"}
	default:
		return nil
	}
}

func singBoxTLS(cfg TLSConfig, defaultEnabled bool) map[string]any {
	if !defaultEnabled && !cfg.TLS && cfg.RealityOpts == nil {
		return nil
	}
	tlsObj := map[string]any{"enabled": true}
	sni := cfg.SNI
	if sni == "" {
		sni = cfg.ServerName
	}
	if sni != "" {
		tlsObj["server_name"] = sni
	}
	if cfg.SkipCertVerify {
		tlsObj["insecure"] = true
	}
	if len(cfg.ALPN) > 0 {
		tlsObj["alpn"] = cfg.ALPN
	}
	fp := cfg.ClientFingerprint
	if fp == "" && cfg.RealityOpts != nil {
		fp = "chrome"
	}
	if fp != "" {
		tlsObj["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": fp,
		}
	}
	if cfg.RealityOpts != nil {
		reality := map[string]any{
			"enabled":    true,
			"public_key": cfg.RealityOpts.PublicKey,
		}
		if cfg.RealityOpts.ShortID != "" {
			reality["short_id"] = cfg.RealityOpts.ShortID
		}
		tlsObj["reality"] = reality
	}
	return tlsObj
}

func singBoxTransport(cfg NetworkConfig) map[string]any {
	switch strings.ToLower(strings.TrimSpace(cfg.Network)) {
	case "ws":
		tr := map[string]any{"type": "ws"}
		if cfg.WSOpts != nil {
			if cfg.WSOpts.Path != "" {
				tr["path"] = cfg.WSOpts.Path
			}
			if len(cfg.WSOpts.Headers) > 0 {
				tr["headers"] = cfg.WSOpts.Headers
			}
			if cfg.WSOpts.MaxEarlyData > 0 {
				tr["max_early_data"] = cfg.WSOpts.MaxEarlyData
			}
			if cfg.WSOpts.EarlyDataHeaderName != "" {
				tr["early_data_header_name"] = cfg.WSOpts.EarlyDataHeaderName
			}
		}
		return tr
	case "grpc":
		tr := map[string]any{"type": "grpc"}
		if cfg.GRPCOpts != nil && cfg.GRPCOpts.GRPCServiceName != "" {
			tr["service_name"] = cfg.GRPCOpts.GRPCServiceName
		}
		return tr
	case "h2", "http":
		tr := map[string]any{"type": "http"}
		if cfg.H2Opts != nil {
			if len(cfg.H2Opts.Host) > 0 {
				tr["host"] = cfg.H2Opts.Host
			}
			if cfg.H2Opts.Path != "" {
				tr["path"] = cfg.H2Opts.Path
			}
		} else if cfg.HTTPOpts != nil {
			if cfg.HTTPOpts.Method != "" {
				tr["method"] = cfg.HTTPOpts.Method
			}
			if len(cfg.HTTPOpts.Path) > 0 {
				tr["path"] = cfg.HTTPOpts.Path[0]
			}
			if len(cfg.HTTPOpts.Headers) > 0 {
				tr["headers"] = cfg.HTTPOpts.Headers
			}
		}
		return tr
	default:
		return nil
	}
}

func nodeToSingBoxOutbound(n Node, tag string) (map[string]any, bool) {
	switch v := n.(type) {
	case *VlessNode:
		if v.Type() == NodeTypeVMess {
			cipher := v.Cipher
			if cipher == "" {
				cipher = "auto"
			}
			out := map[string]any{
				"type":        "vmess",
				"tag":         tag,
				"server":      v.Server,
				"server_port": v.Port,
				"uuid":        v.Uuid,
				"security":    cipher,
				"alter_id":    v.AlterID,
			}
			if tlsObj := singBoxTLS(v.TLSConfig, false); tlsObj != nil {
				out["tls"] = tlsObj
			}
			if tr := singBoxTransport(v.NetworkConfig); tr != nil {
				out["transport"] = tr
			}
			if dr := singBoxDomainResolver(v.Server, v.IPVersion); dr != nil {
				out["domain_resolver"] = dr
			}
			return out, true
		}
		out := map[string]any{
			"type":        "vless",
			"tag":         tag,
			"server":      v.Server,
			"server_port": v.Port,
			"uuid":        v.Uuid,
		}
		if v.Flow != "" {
			out["flow"] = v.Flow
		}
		if v.PacketEncoding != "" {
			out["packet_encoding"] = v.PacketEncoding
		} else {
			out["packet_encoding"] = "xudp"
		}
		if tlsObj := singBoxTLS(v.TLSConfig, false); tlsObj != nil {
			out["tls"] = tlsObj
		}
		if tr := singBoxTransport(v.NetworkConfig); tr != nil {
			out["transport"] = tr
		}
		if dr := singBoxDomainResolver(v.Server, v.IPVersion); dr != nil {
			out["domain_resolver"] = dr
		}
		return out, true

	case *HysteriaNode:
		if v.Type() == NodeTypeHysteria2 {
			out := map[string]any{
				"type":     "hysteria2",
				"tag":      tag,
				"server":   v.Server,
				"password": v.Password,
			}
			if v.Ports != "" {
				ports := make([]string, 0)
				for _, part := range strings.Split(v.Ports, ",") {
					part = strings.TrimSpace(part)
					if part != "" {
						ports = append(ports, strings.ReplaceAll(part, "-", ":"))
					}
				}
				if len(ports) > 0 {
					out["server_ports"] = ports
				}
			}
			if v.Port > 0 {
				out["server_port"] = v.Port
			}
			if v.Up > 0 {
				out["up_mbps"] = v.Up
			}
			if v.Down > 0 {
				out["down_mbps"] = v.Down
			}
			if v.Obfs != "" && v.ObfsPassword != "" {
				out["obfs"] = map[string]any{
					"type":     v.Obfs,
					"password": v.ObfsPassword,
				}
			}
			out["tls"] = singBoxTLS(v.TLSConfig, true)
			if dr := singBoxDomainResolver(v.Server, v.IPVersion); dr != nil {
				out["domain_resolver"] = dr
			}
			return out, true
		}
		out := map[string]any{
			"type":        "hysteria",
			"tag":         tag,
			"server":      v.Server,
			"server_port": v.Port,
			"auth_str":    v.AuthStr,
			"tls":         singBoxTLS(v.TLSConfig, true),
		}
		if v.Up > 0 {
			out["up_mbps"] = v.Up
		}
		if v.Down > 0 {
			out["down_mbps"] = v.Down
		}
		return out, true

	case *TrojanNode:
		out := map[string]any{
			"type":        "trojan",
			"tag":         tag,
			"server":      v.Server,
			"server_port": v.Port,
			"password":    v.Password,
			"tls":         singBoxTLS(v.TLSConfig, true),
		}
		if tr := singBoxTransport(v.NetworkConfig); tr != nil {
			out["transport"] = tr
		}
		if dr := singBoxDomainResolver(v.Server, v.IPVersion); dr != nil {
			out["domain_resolver"] = dr
		}
		return out, true

	case *ShadowsocksNode:
		out := map[string]any{
			"type":        "shadowsocks",
			"tag":         tag,
			"server":      v.Server,
			"server_port": v.Port,
			"method":      v.Cipher,
			"password":    v.Password,
		}
		if v.UdpOverTcp {
			out["udp_over_tcp"] = true
		}
		if v.Plugin != "" {
			out["plugin"] = v.Plugin
		}
		if dr := singBoxDomainResolver(v.Server, v.IPVersion); dr != nil {
			out["domain_resolver"] = dr
		}
		return out, true

	case *TuicNode:
		cc := v.CongestionController
		if cc == "" {
			cc = "bbr"
		}
		udpMode := v.UdpRelayMode
		if udpMode == "" {
			udpMode = "native"
		}
		tlsCfg := v.TLSConfig
		if len(tlsCfg.ALPN) == 0 {
			tlsCfg.ALPN = []string{"h3"}
		}
		out := map[string]any{
			"type":               "tuic",
			"tag":                tag,
			"server":             v.Server,
			"server_port":        v.Port,
			"uuid":               v.Uuid,
			"password":           v.Password,
			"congestion_control": cc,
			"udp_relay_mode":     udpMode,
			"zero_rtt_handshake": v.ReduceRtt,
			"tls":                singBoxTLS(tlsCfg, true),
		}
		if dr := singBoxDomainResolver(v.Server, v.IPVersion); dr != nil {
			out["domain_resolver"] = dr
		}
		return out, true

	default:
		return nil, false
	}
}
