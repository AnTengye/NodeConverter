package core

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	GroupProxy      = "🚀 节点选择"
	GroupManual     = "🚀 手动切换"
	GroupAuto       = "♻️ 自动选择"
	GroupFallback   = "🔯 故障转移"
	GroupAI         = "🤖 AI 服务"
	GroupTelegram   = "📲 电报消息"
	GroupYouTube    = "📹 油管视频"
	GroupStreaming  = "🎥 流媒体"
	GroupApple      = "🍎 苹果服务"
	GroupMicrosoft  = "Ⓜ️ 微软服务"
	GroupGaming     = "🎮 游戏平台"
	GroupDirect     = "🎯 全球直连"
	GroupAdBlock    = "🛑 广告拦截"
	GroupFinal      = "🐟 漏网之鱼"
	GroupHK         = "🇭🇰 香港节点"
	GroupJP         = "🇯🇵 日本节点"
	GroupUS         = "🇺🇸 美国节点"
	GroupSG         = "🇸🇬 新加坡节点"
	GroupTW         = "🇨🇳 台湾节点"
	GroupKR         = "🇰🇷 韩国节点"
	HealthCheckURL  = "https://www.gstatic.com/generate_204"
	RuleBaseMetaURL = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo"
	RuleBaseSingURL = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo"
	RuleAWAvenueMrs = "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-Clash.mrs"
	RuleAWAvenueCls = "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-Clash-Classical.yaml"
	RuleAWAvenueLst = "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-Surge-RULE-SET.list"
)

var announcementNamePattern = regexp.MustCompile(`^(更：|订阅已过期)`)

type RegionSpec struct {
	Name    string
	Pattern *regexp.Regexp
	ForAI   bool
}

// RegionSpecs defines canonical regional groups using Go RE2 patterns.
var RegionSpecs = []RegionSpec{
	{
		Name:    GroupHK,
		Pattern: regexp.MustCompile(`(?i)(🇭🇰|港|Hong\s*Kong|(?:^|[^A-Za-z])(?:HK|HKG)(?:[^A-Za-z]|$))`),
		ForAI:   false,
	},
	{
		Name:    GroupJP,
		Pattern: regexp.MustCompile(`(?i)(🇯🇵|日本|东京|大阪|埼玉|川日|泉日|沪日|深日|关西|Japan|(?:^|[^A-Za-z])(?:JP|JPN|TOK|TYO|NRT|HND|KIX|OSA)(?:[^A-Za-z]|$))`),
		ForAI:   true,
	},
	{
		Name:    GroupUS,
		Pattern: regexp.MustCompile(`(?i)(🇺🇸|🇺🇲|美国|硅谷|洛杉矶|圣何塞|西雅图|芝加哥|达拉斯|纽约|凤凰城|波特兰|俄勒冈|费利蒙|拉斯维加斯|圣克拉拉|亚特兰大|迈阿密|华盛顿|United\s*States|America|(?:^|[^A-Za-z])(?:US|USA|LAX|SJC|SFO|SEA|JFK|EWR|IAD|ORD|DFW|MIA|ATL)(?:[^A-Za-z]|$))`),
		ForAI:   true,
	},
	{
		Name:    GroupSG,
		Pattern: regexp.MustCompile(`(?i)(🇸🇬|新加坡|狮城|Singapore|(?:^|[^A-Za-z])(?:SG|SGP|SIN)(?:[^A-Za-z]|$))`),
		ForAI:   true,
	},
	{
		Name:    GroupTW,
		Pattern: regexp.MustCompile(`(?i)(🇹🇼|🇼🇸|台湾|台北|新北|彰化|台中|高雄|Taiwan|(?:^|[^A-Za-z])(?:TW|TWN|TPE)(?:[^A-Za-z]|$))`),
		ForAI:   true,
	},
	{
		Name:    GroupKR,
		Pattern: regexp.MustCompile(`(?i)(🇰🇷|韩国|韓國|首尔|春川|仁川|Korea|(?:^|[^A-Za-z])(?:KR|KOR|ICN|SEL)(?:[^A-Za-z]|$))`),
		ForAI:   true,
	},
}

var reservedGroupNames = map[string]struct{}{
	GroupProxy: {}, GroupManual: {}, GroupAuto: {}, GroupFallback: {},
	GroupAI: {}, GroupTelegram: {}, GroupYouTube: {}, GroupStreaming: {},
	GroupApple: {}, GroupMicrosoft: {}, GroupGaming: {}, GroupDirect: {},
	GroupAdBlock: {}, GroupFinal: {}, GroupHK: {}, GroupJP: {},
	GroupUS: {}, GroupSG: {}, GroupTW: {}, GroupKR: {},
	"DIRECT": {}, "REJECT": {}, "direct": {}, "block": {},
}

func IsAnnouncementNodeName(name string) bool {
	return announcementNamePattern.MatchString(strings.TrimSpace(name))
}

// UniqueNodeNames ensures every node has a unique non-empty name that does not collide
// with built-in policy group names.
func UniqueNodeNames(nodes []Node) []string {
	used := make(map[string]int, len(nodes)+len(reservedGroupNames))
	for name := range reservedGroupNames {
		used[name] = 1
	}
	names := make([]string, len(nodes))
	for i, n := range nodes {
		base := strings.TrimSpace(n.Name())
		if base == "" {
			base = fmt.Sprintf("node-%d", i+1)
		}
		candidate := base
		if _, exists := used[candidate]; exists {
			for seq := 2; ; seq++ {
				next := fmt.Sprintf("%s (%d)", base, seq)
				if _, taken := used[next]; !taken {
					candidate = next
					break
				}
			}
		}
		used[candidate] = 1
		names[i] = candidate
	}
	return names
}

// RealNodeNames returns non-announcement node names when any exist, falling back to
// all names so groups are never empty (e.g. expired announcement-only subscriptions).
func RealNodeNames(allNames []string) []string {
	real := make([]string, 0, len(allNames))
	for _, name := range allNames {
		if !IsAnnouncementNodeName(name) {
			real = append(real, name)
		}
	}
	if len(real) > 0 {
		return real
	}
	out := make([]string, len(allNames))
	copy(out, allNames)
	return out
}

type RegionGroup struct {
	Name  string
	Nodes []string
}

type PolicyLayout struct {
	AllNodes   []string
	RealNodes  []string
	Regions    []RegionGroup
	RegionMap  map[string][]string
	AIOrder    []string
	HasRegions bool
}

func BuildPolicyLayout(allNames []string) PolicyLayout {
	real := RealNodeNames(allNames)
	layout := PolicyLayout{
		AllNodes:  append([]string(nil), allNames...),
		RealNodes: real,
		RegionMap: make(map[string][]string),
	}
	for _, spec := range RegionSpecs {
		matched := make([]string, 0)
		for _, name := range real {
			if IsAnnouncementNodeName(name) {
				continue
			}
			if spec.Pattern.MatchString(name) {
				matched = append(matched, name)
			}
		}
		if len(matched) > 0 {
			layout.Regions = append(layout.Regions, RegionGroup{
				Name:  spec.Name,
				Nodes: matched,
			})
			layout.RegionMap[spec.Name] = matched
		}
	}
	layout.HasRegions = len(layout.Regions) > 0

	// AI priority order: US -> JP -> SG -> TW -> KR (explicitly excludes HK).
	for _, name := range []string{GroupUS, GroupJP, GroupSG, GroupTW, GroupKR} {
		if len(layout.RegionMap[name]) > 0 {
			layout.AIOrder = append(layout.AIOrder, name)
		}
	}
	return layout
}

func (l PolicyLayout) RegionNames() []string {
	out := make([]string, 0, len(l.Regions))
	for _, r := range l.Regions {
		out = append(out, r.Name)
	}
	return out
}

func nonEmptyOrFallback(items []string, fallback string) []string {
	if len(items) > 0 {
		return items
	}
	return []string{fallback}
}
