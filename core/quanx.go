package core

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// RenderQuanX renders Quantumult X [server_remote] proxy lines.
func RenderQuanX(nodes []Node) (string, error) {
	uniqueNames := UniqueNodeNames(nodes)
	lines := make([]string, 0, len(nodes))

	for i, node := range nodes {
		if line, ok := nodeToQuanXLine(node, uniqueNames[i]); ok {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return "; no Quantumult X compatible nodes in subscription\n", nil
	}
	return strings.Join(lines, "\n") + "\n", nil
}

func nodeToQuanXLine(n Node, name string) (string, bool) {
	tag := sanitizeININame(name)
	switch v := n.(type) {
	case *ShadowsocksNode:
		parts := []string{
			"shadowsocks=" + net.JoinHostPort(v.Server, strconv.Itoa(v.Port)),
			"method=" + v.Cipher,
			"password=" + v.Password,
			"fast-open=false",
			fmt.Sprintf("udp-relay=%t", v.UDP),
			"tag=" + tag,
		}
		return strings.Join(parts, ", "), true

	case *TrojanNode:
		parts := []string{
			"trojan=" + net.JoinHostPort(v.Server, strconv.Itoa(v.Port)),
			"password=" + v.Password,
			"over-tls=true",
		}
		sni := v.SNI
		if sni == "" {
			sni = v.ServerName
		}
		if sni != "" {
			parts = append(parts, "tls-host="+sni)
		}
		parts = append(parts, fmt.Sprintf("tls-verification=%t", !v.SkipCertVerify))
		parts = append(parts, fmt.Sprintf("udp-relay=%t", v.UDP), "tag="+tag)
		return strings.Join(parts, ", "), true

	case *VlessNode:
		if v.Type() == NodeTypeVMess {
			cipher := v.Cipher
			if cipher == "" {
				cipher = "auto"
			}
			parts := []string{
				"vmess=" + net.JoinHostPort(v.Server, strconv.Itoa(v.Port)),
				"method=" + cipher,
				"password=" + v.Uuid,
				"aead=true",
			}
			if strings.EqualFold(v.Network, "ws") {
				if v.TLS {
					parts = append(parts, "obfs=wss")
				} else {
					parts = append(parts, "obfs=ws")
				}
				if v.WSOpts != nil {
					if v.WSOpts.Path != "" {
						parts = append(parts, "obfs-uri="+v.WSOpts.Path)
					}
					if host, ok := v.WSOpts.Headers["Host"].(string); ok && host != "" {
						parts = append(parts, "obfs-host="+host)
					}
				}
			} else if v.TLS {
				parts = append(parts, "obfs=over-tls")
			}
			if v.TLS {
				parts = append(parts, fmt.Sprintf("tls-verification=%t", !v.SkipCertVerify))
			}
			parts = append(parts, fmt.Sprintf("udp-relay=%t", v.UDP), "tag="+tag)
			return strings.Join(parts, ", "), true
		}

		// Quantumult X does not support VLESS Reality.
		if v.RealityOpts != nil {
			return "", false
		}
		parts := []string{
			"vless=" + net.JoinHostPort(v.Server, strconv.Itoa(v.Port)),
			"method=none",
			"password=" + v.Uuid,
		}
		if strings.EqualFold(v.Network, "ws") {
			if v.TLS {
				parts = append(parts, "obfs=wss")
			} else {
				parts = append(parts, "obfs=ws")
			}
			if v.WSOpts != nil {
				if v.WSOpts.Path != "" {
					parts = append(parts, "obfs-uri="+v.WSOpts.Path)
				}
				if host, ok := v.WSOpts.Headers["Host"].(string); ok && host != "" {
					parts = append(parts, "obfs-host="+host)
				}
			}
		} else if v.TLS {
			parts = append(parts, "obfs=over-tls")
		}
		if v.TLS {
			sni := v.SNI
			if sni == "" {
				sni = v.ServerName
			}
			if sni != "" {
				parts = append(parts, "obfs-host="+sni)
			}
			parts = append(parts, fmt.Sprintf("tls-verification=%t", !v.SkipCertVerify))
		}
		parts = append(parts, fmt.Sprintf("udp-relay=%t", v.UDP), "tag="+tag)
		return strings.Join(parts, ", "), true

	default:
		return "", false
	}
}
