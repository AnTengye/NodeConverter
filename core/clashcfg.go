package core

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/AnTengye/NodeConverter/lib/yemoji"
	"go.uber.org/zap"
	"gopkg.in/yaml.v3"
)

const (
	ClashProxies      = "proxies"
	ClashProxiesGroup = "proxy-groups"
	ClashRules        = "rules"
)
const (
	ClashKernelClash     = "clash"
	ClashKernelClashMeta = "clashmeta"
)

type baseClash struct {
	ProxyGroups []ProxyGroup `yaml:"proxy-groups"`
	Rules       []string     `yaml:"rules"`
}
type ProxyGroup struct {
	Name string `yaml:"name"`
	Type string `yaml:"type"`
	// 其他字段
	OtherFields map[string]interface{} `yaml:",inline"`
	Proxies     []string               `yaml:"proxies,omitempty"`
}

type Clash struct {
	kernel  string
	data    map[string]any
	Proxies []Node
	base    *baseClash
}

func NewClash(kernel string) *Clash {
	return &Clash{
		kernel:  kernel,
		Proxies: make([]Node, 0),
		data:    make(map[string]any),
		base:    &baseClash{},
	}
}

func (c *Clash) WithTemplate(filePath string) error {
	var data map[string]any
	yamlData, err := yamlFromFile(filePath)
	if err != nil {
		return err
	}
	if err = yaml.Unmarshal(yamlData, &data); err != nil {
		return err
	}
	var base baseClash
	if err = yaml.Unmarshal(yamlData, &base); err != nil {
		return err
	}
	c.data = data
	c.base = &base
	return nil
}

func (c *Clash) AddProxy(n ...Node) {
	c.Proxies = append(c.Proxies, n...)
}

func (c *Clash) SetACLSSR(acl *ClashACLSSR) {
	c.base.Rules = acl.RuleSet
	c.base.ProxyGroups = acl.ProxyGroups
}

func (c *Clash) ToYaml() (string, error) {
	c.data[ClashProxies] = c.Proxies
	c.withProxyGroup()
	c.data[ClashRules] = c.base.Rules
	if c.kernel == ClashKernelClash {
		c.downgradeForLegacyClash()
	}
	d, err := yaml.Marshal(c.data)
	if err != nil {
		zap.S().Errorw("ToYaml error", "err", err)
		return "", err
	}
	unicodePoints, err := yemoji.ParseUnicodePoints(d)
	if err != nil {
		return "", fmt.Errorf("generate clash with unicode error: %v", err)
	}
	return string(unicodePoints), nil
}

func (c *Clash) withProxyGroup() {
	allProxies := make([]string, len(c.Proxies))
	for i, v := range c.Proxies {
		allProxies[i] = v.Name()
	}
	realProxies := RealNodeNames(allProxies)

	kept := make([]ProxyGroup, 0, len(c.base.ProxyGroups))
	omitted := make(map[string]struct{})

	for _, group := range c.base.ProxyGroups {
		if group.OtherFields == nil {
			group.OtherFields = make(map[string]interface{})
		}
		filterVal, hasFilter := group.OtherFields["filter"]
		filterStr, _ := filterVal.(string)
		filterStr = strings.TrimSpace(filterStr)
		includeAll, _ := group.OtherFields["include-all-proxies"].(bool)

		if hasFilter && filterStr != "" {
			compile, err := regexp.Compile(filterStr)
			if err != nil {
				zap.S().Errorw("regexp compile error", "group", group.Name, "filter", filterStr, "err", err)
				omitted[group.Name] = struct{}{}
				continue
			}
			matched := make([]string, 0, len(realProxies))
			for _, proxy := range realProxies {
				if IsAnnouncementNodeName(proxy) {
					continue
				}
				if compile.MatchString(proxy) {
					matched = append(matched, proxy)
				}
			}
			delete(group.OtherFields, "filter")
			delete(group.OtherFields, "include-all-proxies")
			if len(matched) == 0 && len(group.Proxies) == 0 {
				omitted[group.Name] = struct{}{}
				continue
			}
			group.Proxies = append(group.Proxies, matched...)
		} else if includeAll || len(group.Proxies) == 0 {
			delete(group.OtherFields, "filter")
			delete(group.OtherFields, "include-all-proxies")
			pool := allProxies
			if group.Type == "url-test" || group.Type == "fallback" || group.Type == "load-balance" {
				pool = realProxies
			}
			if len(pool) > 0 {
				group.Proxies = append(group.Proxies, pool...)
			} else if len(group.Proxies) == 0 {
				group.Proxies = []string{"DIRECT"}
			}
		}

		kept = append(kept, group)
	}

	if len(omitted) > 0 {
		for i := range kept {
			filtered := make([]string, 0, len(kept[i].Proxies))
			for _, item := range kept[i].Proxies {
				if _, dropped := omitted[item]; dropped {
					continue
				}
				filtered = append(filtered, item)
			}
			if len(filtered) == 0 {
				filtered = []string{"DIRECT"}
			}
			kept[i].Proxies = filtered
		}
	}

	c.base.ProxyGroups = kept
	c.data[ClashProxiesGroup] = c.base.ProxyGroups
}

func (c *Clash) downgradeForLegacyClash() {
	for _, key := range []string{"sniffer", "unified-delay", "tcp-concurrent", "find-process-mode", "global-client-fingerprint"} {
		delete(c.data, key)
	}
	providers, ok := c.data["rule-providers"].(map[string]any)
	if !ok {
		return
	}
	for name, raw := range providers {
		cfg, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if fmtStr, _ := cfg["format"].(string); !strings.EqualFold(fmtStr, "mrs") {
			continue
		}
		delete(cfg, "format")
		urlStr, _ := cfg["url"].(string)
		switch {
		case urlStr == RuleAWAvenueMrs:
			cfg["url"] = RuleAWAvenueCls
			cfg["behavior"] = "classical"
			cfg["path"] = "./ruleset/" + name + ".yaml"
		case strings.Contains(urlStr, "/geo/geosite/") && strings.HasSuffix(urlStr, ".mrs"):
			cfg["url"] = strings.Replace(strings.TrimSuffix(urlStr, ".mrs")+".list", "/geo/geosite/", "/geo/geosite/classical/", 1)
			cfg["behavior"] = "classical"
			cfg["path"] = "./ruleset/" + name + ".list"
		case strings.Contains(urlStr, "/geo/geoip/") && strings.HasSuffix(urlStr, ".mrs"):
			cfg["url"] = strings.Replace(strings.TrimSuffix(urlStr, ".mrs")+".list", "/geo/geoip/", "/geo/geoip/classical/", 1)
			cfg["behavior"] = "classical"
			cfg["path"] = "./ruleset/" + name + ".list"
		}
	}
}
