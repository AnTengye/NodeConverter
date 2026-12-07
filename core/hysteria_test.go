package core

import (
	"net/url"
	"strings"
	"testing"
)

func TestHysteriaNodePreservesAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name     string
		userinfo string
		want     string
	}{
		{name: "simple", userinfo: "test-password", want: "test-password"},
		{name: "legacy-colons", userinfo: "test-user:test-password:tail", want: "test-user:test-password:tail"},
		{name: "escaped-colons", userinfo: "test-user%3Atest-password%3Atail", want: "test-user:test-password:tail"},
		{name: "escaped-password", userinfo: "test-user:p%40ss%3Aword%25", want: "test-user:p@ss:word%"},
		{name: "empty-suffix", userinfo: "test-user:", want: "test-user:"},
		{name: "reserved-characters", userinfo: url.User("user:p@ss/?#%25+中文").String(), want: "user:p@ss/?#%25+中文"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := NewHYSTERIANode().(*HysteriaNode)
			if err := node.FromShare("hysteria2://" + tc.userinfo + "@[2001:db8::1]:443?sni=example.com#hy2"); err != nil {
				t.Fatal(err)
			}
			if node.Password != tc.want {
				t.Fatalf("authentication = %q, want %q", node.Password, tc.want)
			}
			share := node.ToShare()
			parsed, err := url.Parse(share)
			if err != nil {
				t.Fatal(err)
			}
			if parsed.User == nil || parsed.User.Username() != tc.want {
				t.Fatalf("exported userinfo lost authentication: %s", share)
			}
			restored := NewHYSTERIANode().(*HysteriaNode)
			if err := restored.FromShare(share); err != nil {
				t.Fatal(err)
			}
			if restored.Password != tc.want {
				t.Fatalf("round-trip authentication = %q, want %q", restored.Password, tc.want)
			}
		})
	}
}

func TestHysteriaNode_FromShare(t *testing.T) {
	type fields struct {
		Normal       Normal
		TLSConfig    TLSConfig
		version      int
		Ports        string
		Password     string
		Up           string
		Down         string
		Obfs         string
		ObfsPassword string
		AuthStr      string
		Protocol     string
	}
	type args struct {
		s string
	}
	tests := []struct {
		name    string
		fields  fields
		args    args
		wantErr bool
	}{
		{
			name:   "test1",
			fields: fields{},
			args: args{
				s: "hysteria://51.159.226.1:14241?alpn=h3&auth=dongtaiwang.com&auth_str=dongtaiwang.com&delay=1004&downmbps=100&protocol=udp&insecure=1&peer=apple.com&udp=true&upmbps=100#%F0%9F%87%AB%F0%9F%87%B7%E6%B3%95%E5%9B%BD1-%20%E2%AC%87%EF%B8%8F%209.4MB%2Fs",
			},
			wantErr: false,
		},
		{
			name:   "test2",
			fields: fields{},
			args: args{
				s: "hysteria2://b8bd42a9-551f-419d-b70d-4aefdd2cb074@108.181.23.255:443?insecure=1&sni=www.bing.com#%F0%9F%87%BA%F0%9F%87%B8%E7%BE%8E%E5%9B%BD33-%20%E2%AC%87%EF%B8%8F%202.3MB%2Fs",
			},
			wantErr: false,
		},
		{
			name:   "test3",
			fields: fields{},
			args: args{
				s: "hysteria://195.154.200.40:15010?alpn=h3&auth=dongtaiwang.com&auth_str=dongtaiwang.com&delay=1086&downmbps=100&obfsParam=&insecure=1&peer=apple.com&upmbps=100#%F0%9F%87%AB%F0%9F%87%B7%E6%B3%95%E5%9B%BD4-%20%E2%AC%87%EF%B8%8F%205.9MB%2Fs\", \"error\": \"share_url[hysteria://195.154.200.40:15010?alpn=h3&auth=dongtaiwang.com&auth_str=dongtaiwang.com&delay=1086&downmbps=100&obfsParam=&insecure=1&peer=apple.com&upmbps=100#%F0%9F%87%AB%F0%9F%87%B7%E6%B3%95%E5%9B%BD4-%20%E2%AC%87%EF%B8%8F%205.9MB%2Fs",
			},
			wantErr: false,
		},
		{
			name:   "test-obs-password",
			fields: fields{},
			args: args{
				s: "hysteria2://dongtaiwang.com@108.181.5.130:57773?insecure=1&sni=apple.com#%F0%9F%87%BA%F0%9F%87%B8%E7%BE%8E%E5%9B%BD1-%20%E2%AC%87%EF%B8%8F%201.4MB%2Fs",
			},
			wantErr: false,
		},
		{
			name:   "test-updown",
			fields: fields{},
			args: args{
				s: "hysteria://108.181.24.77:11512?alpn=h3&auth_str=dongtaiwang.com&downmbps=1000 Mbps&insecure=1&peer=apple.com&udp=true&upmbps=1000 Mbps#%F0%9F%87%BA%F0%9F%87%B8%E7%BE%8E%E5%9B%BD3-%20%E2%AC%87%EF%B8%8F%203.8MB%2Fs",
			},
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node := NewHYSTERIANode()
			if err := node.FromShare(tt.args.s); (err != nil) != tt.wantErr {
				t.Errorf("FromShare() error = %v, wantErr %v", err, tt.wantErr)
			}
			toShare := node.ToShare()
			node2 := NewHYSTERIANode()
			if err := node2.FromShare(toShare); (err != nil) != tt.wantErr {
				t.Errorf("ToShare() error = %v, wantErr %v", err, tt.wantErr)
			}
			if len(strings.Split(node.ToClash(), "\n")) != len(strings.Split(node2.ToClash(), "\n")) {
				t.Errorf("node1(%s)\n---------\n%s\nnode2(%s)\n---------\n%s", tt.args.s, node.ToClash(), toShare, node2.ToClash())
			}
		})
	}
}
