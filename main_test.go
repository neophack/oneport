// main_test.go
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// =============================================================================
// 辅助构造
// =============================================================================

// newTestMultiplexer 构造一个带最小配置的 PortMultiplexer，用于转发/并发测试。
func newTestMultiplexer(t *testing.T, maxConns, idle int) *PortMultiplexer {
	t.Helper()
	return &PortMultiplexer{
		config: &Config{
			ListenPort:     0, // 测试中不真正 listen，仅用 sem
			Timeout:        2,
			IdleTimeout:    idle,
			MaxConnections: maxConns,
			LogLevel:       "INFO",
			Rules: []Rule{
				{Name: "echo", Protocol: "http", TargetHost: "127.0.0.1", TargetPort: 0},
			},
		},
		sem: make(chan struct{}, maxConns),
	}
}

// writeFile 写临时文件，返回路径。
func writeFile(t *testing.T, dir, name string, content []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, content, 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

// =============================================================================
// 一、协议识别表驱动测试
// =============================================================================

func TestDetectProtocol(t *testing.T) {
	mysql := makeMySQLHandshake()
	postgres := makePostgresStartup()
	mongo := makeMongoMsg(2004)
	socks5 := append([]byte{0x05, 0x01, 0x00}, make([]byte, 1)...) // ver,nMethods=1,methods...
	socks4 := []byte{0x04, 0x01, 0x00, 0x50, 127, 0, 0, 1}         // ver,cmd=connect,port,ip

	cases := []struct {
		name     string
		data     []byte
		expected string
	}{
		// --- 空数据/未知 ---
		{"empty", []byte{}, "unknown"},
		{"garbage", []byte{0xAA, 0xBB, 0xCC}, "unknown"},

		// --- HTTP 各方法 ---
		{"http_get", []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"), "http"},
		{"http_post", []byte("POST /api HTTP/1.1\r\n"), "http"},
		{"http_put", []byte("PUT /r HTTP/1.1\r\n"), "http"},
		{"http_delete", []byte("DELETE /r HTTP/1.1\r\n"), "http"},
		{"http_head", []byte("HEAD / HTTP/1.1\r\n"), "http"},
		{"http_options", []byte("OPTIONS * HTTP/1.1\r\n"), "http"},
		{"http_patch", []byte("PATCH /r HTTP/1.1\r\n"), "http"},
		{"http_connect", []byte("CONNECT host:443 HTTP/1.1\r\n"), "http"},
		{"http_trace", []byte("TRACE / HTTP/1.1\r\n"), "http"},

		// --- HTTPS/TLS ---
		{"https_tls", []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01}, "https"},

		// --- SSH ---
		{"ssh", []byte("SSH-2.0-OpenSSH_8.9\r\n"), "ssh"},

		// --- RDP ---
		{"rdp_mstshash", []byte("\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00Cookie: mstshash=user\r\n"), "rdp"},
		// RDP TPKT：0x03 0x00 开头，data[4]==0xe0 (X.224 Connection Request)，长度>=11
		{"rdp_tpkt", []byte{0x03, 0x00, 0x00, 0x13, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, "rdp"},

		// --- VNC ---
		{"vnc", []byte("RFB 003.008\n"), "vnc"},

		// --- MySQL ---
		{"mysql", mysql, "mysql"},

		// --- PostgreSQL ---
		{"postgresql", postgres, "postgresql"},

		// --- Redis ---
		// RESP array："*" 后必须紧跟数字，避免与 IMAP "* OK" 冲突。
		{"redis_resp", []byte("*3\r\n$3\r\nSET\r\n"), "redis"},
		{"redis_resp_array", []byte("*1\r\n$4\r\nPING\r\n"), "redis"},
		{"redis_ping", []byte("PING\r\n"), "redis"},
		{"redis_auth", []byte("AUTH secret\r\n"), "redis"},
		{"redis_select", []byte("SELECT 0\r\n"), "redis"},
		{"redis_set", []byte("SET key val\r\n"), "redis"},
		// 注意：Redis inline "GET key" 与 HTTP "GET /path" 首包不可区分，会被判为 http。
		// 这是固有限制，用例见 TestDetectProtocol_KnownLimitations。

		// --- POP3 (修复后 USER/PASS 命中 POP3) ---
		{"pop3_user", []byte("USER alice\r\n"), "pop3"},
		{"pop3_pass", []byte("PASS secret\r\n"), "pop3"},
		{"pop3_apop", []byte("APOP alice digest\r\n"), "pop3"},
		{"pop3_stat", []byte("STAT\r\n"), "pop3"},

		// --- FTP (USER 现在被 POP3 抢先，用 FTP 单独特征命中) ---
		{"ftp_quit", []byte("QUIT\r\n"), "ftp"},
		{"ftp_pasv", []byte("PASV\r\n"), "ftp"},
		{"ftp_pwd", []byte("PWD\r\n"), "ftp"},
		{"ftp_syst", []byte("SYST\r\n"), "ftp"},
		{"ftp_type", []byte("TYPE I\r\n"), "ftp"},

		// --- SMTP ---
		{"smtp_helo", []byte("HELO client.local\r\n"), "smtp"},
		{"smtp_ehlo", []byte("EHLO client.local\r\n"), "smtp"},
		{"smtp_mail", []byte("MAIL FROM:<a@b>\r\n"), "smtp"},

		// --- IMAP (精确匹配，修复 Contains 误判) ---
		{"imap_server_untagged", []byte("* OK IMAP4rev1 ready\r\n"), "imap"},
		{"imap_capability_resp", []byte("* CAPABILITY IMAP4rev1\r\n"), "imap"},
		{"imap_client_login", []byte("a1 LOGIN alice secret\r\n"), "imap"},
		{"imap_client_capability", []byte("A0001 CAPABILITY\r\n"), "imap"},
		{"imap_client_select", []byte("t1 SELECT INBOX\r\n"), "imap"},

		// --- SOCKS5/4 (收紧后) ---
		{"socks5_valid", socks5, "socks5"},
		{"socks4_valid_connect", socks4, "socks4"},

		// --- MongoDB ---
		{"mongodb_opquery", mongo, "mongodb"},

		// --- Telnet ---
		{"telnet", []byte{0xFF, 0xFB, 0x01}, "telnet"},
	}

	pm := &PortMultiplexer{}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			got := pm.detectProtocol(c.data)
			if got != c.expected {
				t.Errorf("detectProtocol(%q) = %q, want %q", trunc(c.data), got, c.expected)
			}
		})
	}
}

// TestDetectProtocol_NoFalsePositives 验证收紧后的反例：不应误判为对应协议。
func TestDetectProtocol_NoFalsePositives(t *testing.T) {
	pm := &PortMultiplexer{}

	cases := []struct {
		name     string
		data     []byte
		notWant  string
		descWant string // 期望的实际值（若明确）
	}{
		// HTTP body 包含 LOGIN 字样，旧实现会误判为 IMAP（Contains("LOGIN")）。
		// 修复后应保持 http。
		{"http_body_with_login", []byte("POST /login HTTP/1.1\r\n\r\nuser=LOGIN"), "imap", "http"},
		// 普通文本含 CAPABILITY 不应以 IMAP 响应/命令形态出现 -> 非 imap。
		{"plain_capability_not_imap", []byte("capability notes here\r\n"), "imap", ""},
		// SOCKS5 非法 nMethods(0) 不应判为 socks5。
		{"socks5_zero_nmethods", []byte{0x05, 0x00}, "socks5", ""},
		// SOCKS5 长度不足（声明 nMethods=3 但只给了 1）。
		{"socks5_short", []byte{0x05, 0x03, 0x00}, "socks5", ""},
		// SOCKS4 非法 command(9)。
		{"socks4_bad_cmd", []byte{0x04, 0x09, 0x00, 0x50, 127, 0, 0, 1}, "socks4", ""},
		// 单字节 0x04 开头但不满足 SOCKS4 长度。
		{"byte04_too_short", []byte{0x04, 0x01}, "socks4", ""},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			got := pm.detectProtocol(c.data)
			if got == c.notWant {
				t.Errorf("detectProtocol(%q) = %q, 但不应误判为 %q", trunc(c.data), got, c.notWant)
			}
			if c.descWant != "" && got != c.descWant {
				t.Errorf("detectProtocol(%q) = %q, want %q", trunc(c.data), got, c.descWant)
			}
		})
	}
}

// TestDetectProtocol_KnownLimitations 记录协议识别的固有歧义（非 bug）：
// Redis inline 命令 "GET key" 与 HTTP "GET /path" 首包完全同形，无法在首包区分。
// 当前实现优先判为 http（HTTP 分支在前）。本测试锁定该已知行为。
func TestDetectProtocol_KnownLimitations(t *testing.T) {
	pm := &PortMultiplexer{}
	cases := []struct {
		name     string
		data     []byte
		expected string // 锁定当前行为
		reason   string
	}{
		{"redis_inline_GET_collides_http", []byte("GET key\r\n"), "http",
			"Redis inline GET 与 HTTP GET 首包同形，优先判 http"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			got := pm.detectProtocol(c.data)
			if got != c.expected {
				t.Errorf("detectProtocol(%q) = %q, 锁定行为期望 %q（%s）", trunc(c.data), got, c.expected, c.reason)
			}
		})
	}
}

// makeMySQLHandshake 构造一个 MySQL 服务端握手包：
// 前3字节为 payload 长度，第4字节为序号0，第5字节为协议版本0x0a，后续含 "mysql"。
func makeMySQLHandshake() []byte {
	body := []byte{0x0a}
	body = append(body, []byte("5.7.30\x00")...)                 // 版本串 + null
	body = append(body, []byte{0x01, 0x00, 0x00, 0x00}...)        // connection id
	body = append(body, []byte("mysql_native_password\x00")...)   // auth plugin 含 "mysql"
	header := []byte{byte(len(body) & 0xff), byte(len(body) >> 8 & 0xff), 0x00, 0x00}
	return append(header, body...)
}

// makePostgresStartup 构造 PostgreSQL 启动消息：长度(4) + 协议版本 3.0 (0x00030000)。
func makePostgresStartup() []byte {
	payload := []byte{0x00, 0x03, 0x00, 0x00} // protocol 3.0
	totalLen := uint32(len(payload) + 4)
	msg := []byte{
		byte(totalLen >> 24), byte(totalLen >> 16), byte(totalLen >> 8), byte(totalLen),
	}
	return append(msg, payload...)
}

// makeMongoMsg 构造一个 MongoDB Wire Protocol 消息，opCode 放在偏移 12。
func makeMongoMsg(opCode int32) []byte {
	bodyLen := 16 // 仅 header
	msg := make([]byte, bodyLen)
	// length (offset 0) little-endian
	msg[0] = byte(bodyLen)
	msg[1] = byte(bodyLen >> 8)
	msg[2] = byte(bodyLen >> 16)
	msg[3] = byte(bodyLen >> 24)
	// requestID (4-7) = 1
	msg[4] = 0x01
	// responseTo (8-11) = 0
	// opCode (12-15)
	msg[12] = byte(opCode)
	msg[13] = byte(opCode >> 8)
	msg[14] = byte(opCode >> 16)
	msg[15] = byte(opCode >> 24)
	return msg
}

func trunc(b []byte) string {
	s := string(b)
	if len(s) > 32 {
		return s[:32] + "..."
	}
	return s
}

// =============================================================================
// 二、配置加载/校验测试
// =============================================================================

func TestLoadConfig_Valid(t *testing.T) {
	dir := t.TempDir()
	cfg := `{"listen_port":9090,"rules":[{"name":"h","protocol":"http","target_host":"127.0.0.1","target_port":80}],"timeout":5,"idle_timeout":60,"max_connections":50,"log_level":"DEBUG"}`
	p := writeFile(t, dir, "c.json", []byte(cfg))

	c, err := loadConfig(p)
	if err != nil {
		t.Fatalf("loadConfig error: %v", err)
	}
	if c.ListenPort != 9090 {
		t.Errorf("ListenPort=%d want 9090", c.ListenPort)
	}
	if c.Timeout != 5 || c.IdleTimeout != 60 || c.MaxConnections != 50 {
		t.Errorf("timeouts/conn mismatch: %+v", c)
	}
	if c.LogLevel != "DEBUG" {
		t.Errorf("LogLevel=%q want DEBUG", c.LogLevel)
	}
	if len(c.Rules) != 1 || c.Rules[0].Protocol != "http" {
		t.Errorf("rules mismatch: %+v", c.Rules)
	}
}

func TestLoadConfig_Defaults(t *testing.T) {
	dir := t.TempDir()
	// 省略 timeout/idle/max/log_level，应走默认值。
	cfg := `{"listen_port":8080,"rules":[{"name":"h","protocol":"http","target_host":"127.0.0.1","target_port":80}]}`
	p := writeFile(t, dir, "c.json", []byte(cfg))

	c, err := loadConfig(p)
	if err != nil {
		t.Fatalf("loadConfig error: %v", err)
	}
	if c.Timeout != 30 {
		t.Errorf("default Timeout=%d want 30", c.Timeout)
	}
	if c.IdleTimeout != 300 {
		t.Errorf("default IdleTimeout=%d want 300", c.IdleTimeout)
	}
	if c.MaxConnections != 1000 {
		t.Errorf("default MaxConnections=%d want 1000", c.MaxConnections)
	}
	if c.LogLevel != "INFO" {
		t.Errorf("default LogLevel=%q want INFO", c.LogLevel)
	}
}

func TestLoadConfig_NotExist_CreatesDefault(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "absent.json")

	c, err := loadConfig(p)
	if err != nil {
		t.Fatalf("expected auto-create default config, got error: %v", err)
	}
	// 默认配置应为 8080 + 多条规则
	if c.ListenPort != 8080 {
		t.Errorf("default ListenPort=%d want 8080", c.ListenPort)
	}
	if len(c.Rules) == 0 {
		t.Errorf("default config should contain rules")
	}
	// 文件应已落盘
	if _, err := os.Stat(p); err != nil {
		t.Errorf("default config file not created: %v", err)
	}
}

func TestLoadConfig_BOM(t *testing.T) {
	dir := t.TempDir()
	base := `{"listen_port":8080,"rules":[{"name":"h","protocol":"http","target_host":"127.0.0.1","target_port":80}]}`

	boms := []struct {
		name string
		bom  []byte
	}{
		{"utf8", []byte{0xEF, 0xBB, 0xBF}},
		{"utf16be", []byte{0xFE, 0xFF}},
		{"utf16le", []byte{0xFF, 0xFE}},
	}
	for _, b := range boms {
		b := b
		t.Run(b.name, func(t *testing.T) {
			content := append(append([]byte{}, b.bom...), []byte(base)...)
			p := writeFile(t, dir, b.name+".json", content)
			c, err := loadConfig(p)
			if err != nil {
				t.Fatalf("BOM %s load error: %v", b.name, err)
			}
			if c.ListenPort != 8080 {
				t.Errorf("BOM %s ListenPort=%d want 8080", b.name, c.ListenPort)
			}
		})
	}
}

func TestLoadConfig_Invalid(t *testing.T) {
	dir := t.TempDir()

	cases := []struct {
		name    string
		content string
	}{
		{"not_json", `{this is not json}`},
		{"empty", ``},
		{"bad_port_zero", `{"listen_port":0,"rules":[{"name":"h","protocol":"http","target_host":"127.0.0.1","target_port":80}]}`},
		{"bad_port_over", `{"listen_port":70000,"rules":[{"name":"h","protocol":"http","target_host":"127.0.0.1","target_port":80}]}`},
		{"no_rules", `{"listen_port":8080,"rules":[]}`},
		{"rule_no_protocol", `{"listen_port":8080,"rules":[{"name":"h","target_host":"127.0.0.1","target_port":80}]}`},
		{"rule_no_host", `{"listen_port":8080,"rules":[{"name":"h","protocol":"http","target_port":80}]}`},
		{"rule_bad_port", `{"listen_port":8080,"rules":[{"name":"h","protocol":"http","target_host":"127.0.0.1","target_port":99999}]}`},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			p := writeFile(t, dir, c.name+".json", []byte(c.content))
			_, err := loadConfig(p)
			if err == nil {
				t.Errorf("expected error for %s, got nil", c.name)
			}
		})
	}
}

func TestLoadConfig_UnreadableFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root, permission test unreliable")
	}
	dir := t.TempDir()
	p := writeFile(t, dir, "noperm.json", []byte(`{"listen_port":8080,"rules":[]}`))
	// 移除读权限
	if err := os.Chmod(p, 0o000); err != nil {
		t.Skipf("chmod failed: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(p, 0o644) })

	_, err := loadConfig(p)
	if err == nil {
		t.Errorf("expected read error for no-permission file, got nil")
	}
}

func TestValidateConfig(t *testing.T) {
	cases := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{"valid", Config{ListenPort: 8080, Rules: []Rule{{Protocol: "http", TargetHost: "h", TargetPort: 80}}}, false},
		{"port_zero", Config{ListenPort: 0, Rules: []Rule{{Protocol: "http", TargetHost: "h", TargetPort: 80}}}, true},
		{"port_over", Config{ListenPort: 65536, Rules: []Rule{{Protocol: "http", TargetHost: "h", TargetPort: 80}}}, true},
		{"port_neg", Config{ListenPort: -1, Rules: []Rule{{Protocol: "http", TargetHost: "h", TargetPort: 80}}}, true},
		{"no_rules", Config{ListenPort: 8080, Rules: nil}, true},
		{"empty_rules", Config{ListenPort: 8080, Rules: []Rule{}}, true},
		{"rule_no_proto", Config{ListenPort: 8080, Rules: []Rule{{TargetHost: "h", TargetPort: 80}}}, true},
		{"rule_no_host", Config{ListenPort: 8080, Rules: []Rule{{Protocol: "http", TargetPort: 80}}}, true},
		{"rule_bad_port", Config{ListenPort: 8080, Rules: []Rule{{Protocol: "http", TargetHost: "h", TargetPort: 0}}}, true},
		{"rule_port_over", Config{ListenPort: 8080, Rules: []Rule{{Protocol: "http", TargetHost: "h", TargetPort: 70000}}}, true},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			err := validateConfig(&c.cfg)
			if c.wantErr && err == nil {
				t.Errorf("validateConfig expected error, got nil")
			}
			if !c.wantErr && err != nil {
				t.Errorf("validateConfig unexpected error: %v", err)
			}
		})
	}
}

func TestCreateDefaultConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "default.json")
	if err := createDefaultConfig(p); err != nil {
		t.Fatalf("createDefaultConfig: %v", err)
	}
	// 校验生成的文件是合法 JSON 且可被加载
	c, err := loadConfig(p)
	if err != nil {
		t.Fatalf("loadConfig on created default: %v", err)
	}
	if c.ListenPort != 8080 {
		t.Errorf("default ListenPort=%d want 8080", c.ListenPort)
	}
	// 默认配置应包含 http/https/ssh 等基础协议
	protos := map[string]bool{}
	for _, r := range c.Rules {
		protos[r.Protocol] = true
	}
	for _, want := range []string{"http", "https", "ssh"} {
		if !protos[want] {
			t.Errorf("default config missing protocol %q", want)
		}
	}
}

func TestRemoveBOM(t *testing.T) {
	cases := []struct {
		name  string
		input []byte
		want  []byte
	}{
		{"none", []byte("hello"), []byte("hello")},
		{"utf8", append([]byte{0xEF, 0xBB, 0xBF}, []byte("hi")...), []byte("hi")},
		{"utf16be", append([]byte{0xFE, 0xFF}, []byte("hi")...), []byte("hi")},
		{"utf16le", append([]byte{0xFF, 0xFE}, []byte("hi")...), []byte("hi")},
		{"short_utf16be", []byte{0xFE}, []byte{0xFE}},
		{"short_utf16le", []byte{0xFF}, []byte{0xFF}},
		{"empty", []byte{}, []byte{}},
		{"only_utf8_bom", []byte{0xEF, 0xBB, 0xBF}, []byte{}},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			got := removeBOM(c.input)
			if !bytes.Equal(got, c.want) {
				t.Errorf("removeBOM(%v) = %v, want %v", c.input, got, c.want)
			}
		})
	}
}

// =============================================================================
// 三、转发与连接生命周期集成测试
// =============================================================================

// dialPair 通过本地 TCP listener 建立一对互连的 *net.TCPConn（支持 CloseWrite/SetReadDeadline）。
// 返回 (a, b)：a 与 b 互连。返回 listener 供调用方关闭。
func dialPair(t *testing.T) (a, b *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	type result struct {
		c   *net.TCPConn
		err error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- result{nil, err}
			return
		}
		ch <- result{c.(*net.TCPConn), nil}
	}()

	b, err = net.DialTCP("tcp", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatalf("accept: %v", r.err)
	}
	a = r.c
	return a, b
}

// TestForwardData_Bidirectional 验证 forwardData 的双向数据转发与正确关闭。
// forwardData(client, target)：relay(target, client) 转发 client->target，
// relay(client, target) 转发 target->client。即：写到 clientA 端的数据会出现在 targetA 端，
// 写到 targetA 端的数据会出现在 clientA 端。本测试用 B 端作为对端驱动。
func TestForwardData_Bidirectional(t *testing.T) {
	pm := newTestMultiplexer(t, 10, 5)

	clientA, clientB := dialPair(t)
	targetA, targetB := dialPair(t)
	defer clientA.Close()
	defer clientB.Close()
	defer targetA.Close()
	defer targetB.Close()

	// forwardData 阻塞直到两个方向都结束；先启动它。
	fdDone := make(chan struct{})
	go func() {
		pm.forwardData(clientA, targetA, 3*time.Second)
		close(fdDone)
	}()

	// targetB 收到的应是 clientB 写入经转发的 "from-client"
	targetGot := make(chan string, 1)
	go func() {
		buf := make([]byte, 64)
		n, _ := targetB.Read(buf)
		targetGot <- string(buf[:n])
	}()

	// clientB 收到的应是 targetB 写入经转发的 "from-target"
	clientGot := make(chan string, 1)
	go func() {
		buf := make([]byte, 64)
		n, _ := clientB.Read(buf)
		clientGot <- string(buf[:n])
	}()

	// 驱动写入
	if _, err := clientB.Write([]byte("from-client")); err != nil {
		t.Fatalf("clientB write: %v", err)
	}
	if _, err := targetB.Write([]byte("from-target")); err != nil {
		t.Fatalf("targetB write: %v", err)
	}

	select {
	case g := <-targetGot:
		if g != "from-client" {
			t.Errorf("targetB got %q want from-client", g)
		}
	case <-time.After(2 * time.Second):
		t.Errorf("timeout waiting for targetB to receive from-client")
	}

	select {
	case g := <-clientGot:
		if g != "from-target" {
			t.Errorf("clientB got %q want from-target", g)
		}
	case <-time.After(2 * time.Second):
		t.Errorf("timeout waiting for clientB to receive from-target")
	}

	// 主动半关闭让 forwardData 结束，回收资源
	_ = clientB.CloseWrite()
	_ = targetB.CloseWrite()
	select {
	case <-fdDone:
	case <-time.After(2 * time.Second):
		t.Errorf("forwardData did not return after half-close")
	}
}

// TestForwardData_HalfClose 验证一端 EOF 后半关闭对端，最终两端都关闭。
func TestForwardData_HalfClose(t *testing.T) {
	pm := newTestMultiplexer(t, 10, 5)

	clientA, clientB := dialPair(t)
	targetA, targetB := dialPair(t)
	defer clientA.Close()
	defer clientB.Close()
	defer targetA.Close()
	defer targetB.Close()

	done := make(chan struct{})
	go func() {
		pm.forwardData(clientA, targetA, 5*time.Second)
		close(done)
	}()

	// clientB 关闭写方向 -> clientA 收到 EOF -> relay 结束 -> 半关闭 targetA
	// targetB 应能读到已转发的数据，随后收到 EOF。
	if _, err := clientB.Write([]byte("payload")); err != nil {
		t.Fatalf("clientB write: %v", err)
	}
	_ = clientB.CloseWrite()

	// targetB 读完所有数据应得到 EOF（由 targetA 半关闭触发）
	all, err := io.ReadAll(targetB)
	if err != nil {
		t.Errorf("targetB ReadAll: %v", err)
	}
	if !bytes.Contains(all, []byte("payload")) {
		t.Errorf("targetB got %q, want payload", all)
	}
	// targetB 也半关闭，使反方向 relay 结束，forwardData 得以返回
	_ = targetB.CloseWrite()

	// forwardData 应能返回
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Errorf("forwardData did not return after half-close (possible goroutine/conn leak)")
	}
}

// TestForwardData_IdleTimeout 验证空闲超时触发连接回收。
func TestForwardData_IdleTimeout(t *testing.T) {
	pm := newTestMultiplexer(t, 10, 0) // idle 此处直接传参，不用 config

	clientA, _ := dialPair(t)
	targetA, targetB := dialPair(t)
	defer clientA.Close()
	defer targetB.Close()

	start := time.Now()
	done := make(chan struct{})
	go func() {
		// 极短的空闲超时（200ms），无数据流动应很快因超时返回。
		pm.forwardData(clientA, targetA, 200*time.Millisecond)
		close(done)
	}()

	select {
	case <-done:
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Errorf("idle timeout took too long: %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Errorf("forwardData did not return on idle timeout (goroutine leak)")
	}
}

// TestRelay_ForwardsAndCounts 验证 relay 的字节计数与错误返回。
func TestRelay_ForwardsAndCounts(t *testing.T) {
	srcA, srcB := dialPair(t)
	dstA, dstB := dialPair(t)
	defer srcA.Close()
	defer srcB.Close()
	defer dstA.Close()
	defer dstB.Close()

	// relay(dst, src): 从 src 读写到 dst
	done := make(chan struct{})
	var written int64
	go func() {
		written, _ = relay(dstA, srcA, 2*time.Second)
		close(done)
	}()

	payload := []byte("count-bytes-please")
	go func() {
		_, _ = srcB.Write(payload)
		_ = srcB.CloseWrite()
	}()

	// dstB 读取已知长度的 payload（不用 io.ReadAll，它需要 EOF 才返回，
	// 而 relay 结束后不会自动半关闭 dstA，会导致死锁）。
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(dstB, got); err != nil {
		t.Fatalf("dstB read: %v", err)
	}

	<-done
	if int(written) != len(payload) {
		t.Errorf("written=%d want %d", written, len(payload))
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("relayed data %q want %q", got, payload)
	}
}

// TestRelay_NoIdleDisabled 验证 idle<=0 时不设置读超时（不 panic、能正常转发）。
func TestRelay_NoIdleDisabled(t *testing.T) {
	srcA, srcB := dialPair(t)
	dstA, dstB := dialPair(t)
	defer srcA.Close()
	defer srcB.Close()
	defer dstA.Close()
	defer dstB.Close()

	done := make(chan struct{})
	go func() {
		_, _ = relay(dstA, srcA, 0) // idle 禁用
		close(done)
	}()

	go func() {
		_, _ = srcB.Write([]byte("x"))
		_ = srcB.CloseWrite()
	}()

	got := make([]byte, 8)
	n, _ := dstB.Read(got)
	if n != 1 || got[0] != 'x' {
		t.Errorf("got %q want x", got[:n])
	}
	<-done
}

// closeWriter 接口用于验证 closeWrite 工具函数对支持半关闭的连接生效。
type closeWriter interface {
	CloseWrite() error
}

// =============================================================================
// 四、并发上限 sem 测试
// =============================================================================

// TestSemaphore_Limit 验证 sem 容量等于 MaxConnections，超出会阻塞（未被 Start 消费场景）。
func TestSemaphore_Limit(t *testing.T) {
	maxConns := 3
	pm := newTestMultiplexer(t, maxConns, 5)

	// 填满信号量
	for i := 0; i < maxConns; i++ {
		select {
		case pm.sem <- struct{}{}:
		default:
			t.Fatalf("should be able to acquire token %d", i)
		}
	}
	// 再取应阻塞
	select {
	case pm.sem <- struct{}{}:
		t.Errorf("semaphore should be full, but acquired extra token")
	case <-time.After(50 * time.Millisecond):
		// 预期阻塞
	}
	// 释放一个后可再次获取
	<-pm.sem
	select {
	case pm.sem <- struct{}{}:
	case <-time.After(50 * time.Millisecond):
		t.Errorf("should acquire token after release")
	}
}

// =============================================================================
// 五、工具函数测试
// =============================================================================

func TestIsConnectionClosed(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"eof", io.EOF, true},
		{"closed_net", errors.New("read tcp: use of closed network connection"), true},
		{"reset", errors.New("read: connection reset by peer"), true},
		{"broken_pipe", errors.New("write: broken pipe"), true},
		{"other", errors.New("some other error"), false},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			if got := isConnectionClosed(c.err); got != c.want {
				t.Errorf("isConnectionClosed(%v) = %v want %v", c.err, got, c.want)
			}
		})
	}
}

// =============================================================================
// findRule / NewPortMultiplexer / Start / Stop / handleConnection 边界
// =============================================================================

func TestFindRule(t *testing.T) {
	pm := &PortMultiplexer{config: &Config{Rules: []Rule{
		{Protocol: "http", TargetHost: "127.0.0.1", TargetPort: 80},
		{Protocol: "ssh", TargetHost: "127.0.0.1", TargetPort: 22},
	}}}
	if r := pm.findRule("ssh"); r == nil || r.TargetPort != 22 {
		t.Errorf("findRule(ssh) = %+v, want port 22", r)
	}
	// 命中第一条
	if r := pm.findRule("http"); r == nil || r.TargetPort != 80 {
		t.Errorf("findRule(http) = %+v, want port 80", r)
	}
	// 未命中
	if r := pm.findRule("nonexistent"); r != nil {
		t.Errorf("findRule(nonexistent) = %+v, want nil", r)
	}
}

func TestNewPortMultiplexer_FromFile(t *testing.T) {
	dir := t.TempDir()
	cfg := `{"listen_port":8181,"rules":[{"name":"h","protocol":"http","target_host":"127.0.0.1","target_port":80}],"timeout":3,"idle_timeout":10,"max_connections":5}`
	p := writeFile(t, dir, "c.json", []byte(cfg))

	pm, err := NewPortMultiplexer(p)
	if err != nil {
		t.Fatalf("NewPortMultiplexer: %v", err)
	}
	if pm.config.ListenPort != 8181 {
		t.Errorf("ListenPort=%d want 8181", pm.config.ListenPort)
	}
	if pm.config.Timeout != 3 || pm.config.IdleTimeout != 10 || pm.config.MaxConnections != 5 {
		t.Errorf("config mismatch: %+v", pm.config)
	}
}

func TestNewPortMultiplexer_InvalidConfig(t *testing.T) {
	dir := t.TempDir()
	// 缺少 rules -> 校验失败
	p := writeFile(t, dir, "bad.json", []byte(`{"listen_port":8080,"rules":[]}`))
	_, err := NewPortMultiplexer(p)
	if err == nil {
		t.Errorf("expected error for invalid config, got nil")
	}
}

// TestStartStop 真实启动复用器并优雅停止，验证 Start/Stop 不阻塞、不泄漏。
func TestStartStop(t *testing.T) {
	dir := t.TempDir()
	cfg := `{"listen_port":0,"rules":[{"name":"h","protocol":"http","target_host":"127.0.0.1","target_port":80}]}`
	p := writeFile(t, dir, "c.json", []byte(cfg))

	// listen_port=0 在校验时合法（>0），但实际监听 0 端口会由 OS 分配。为避免与 Start 内部
	// 的 fmt.Sprintf(":%d") 冲突，改用一个空闲端口。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	cfg = fmt.Sprintf(`{"listen_port":%d,"rules":[{"name":"h","protocol":"http","target_host":"127.0.0.1","target_port":80}]}`, port)
	p = writeFile(t, dir, "c.json", []byte(cfg))

	pm, err := NewPortMultiplexer(p)
	if err != nil {
		t.Fatalf("NewPortMultiplexer: %v", err)
	}

	startErr := make(chan error, 1)
	go func() { startErr <- pm.Start() }()

	// 给 Start 一点时间监听
	time.Sleep(100 * time.Millisecond)

	// 停止：Stop 关闭 listener，Accept 返回 "use of closed" 触发 break，Start 返回 nil。
	pm.Stop()

	select {
	case err := <-startErr:
		if err != nil {
			t.Errorf("Start returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Errorf("Start did not return after Stop (possible hang)")
	}
}

// TestHandleConnection_NoMatchingRule 验证未匹配规则的连接被安全关闭（走 unknown 路径）。
func TestHandleConnection_NoMatchingRule(t *testing.T) {
	pm := newTestMultiplexer(t, 5, 3)
	// 配置中只有 http 规则；发送一个会识别为 ssh 的数据，应无匹配规则。
	clientA, clientB := dialPair(t)
	defer clientA.Close()
	defer clientB.Close()

	pm.wg.Add(1)
	go pm.handleConnection(clientA) // handleConnection 阻塞，必须在 goroutine 中运行

	// 发送 SSH 标识，无匹配规则 -> handleConnection 返回，连接关闭
	if _, err := clientB.Write([]byte("SSH-2.0-test\r\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	// 对端应被关闭（读返回 EOF/错误）
	buf := make([]byte, 16)
	_, err := clientB.Read(buf)
	if err == nil {
		t.Errorf("expected connection closed after no matching rule, but read succeeded")
	}
	// 等待 handleConnection 结束，验证 wg.Done 执行
	done := make(chan struct{})
	go func() { pm.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Errorf("handleConnection did not complete after no matching rule")
	}
}

// TestHandleConnection_PanicRecovery 验证 handleConnection 完整流程不崩溃进程。
// 发送 http 请求（命中规则），但目标端口不可达 -> dial 快速失败 -> handleConnection 返回。
// 关键：进程不 panic、wg.Done 正常执行（recover 防护存在且不干扰正常流程）。
func TestHandleConnection_PanicRecovery(t *testing.T) {
	// TargetPort 指向一个几乎必定不可达的端口，使 dial 快速失败返回。
	pm := &PortMultiplexer{
		config: &Config{Timeout: 1, IdleTimeout: 3, MaxConnections: 5, LogLevel: "INFO",
			Rules: []Rule{{Protocol: "http", TargetHost: "127.0.0.1", TargetPort: 1}}},
		sem: make(chan struct{}, 5),
	}
	clientA, clientB := dialPair(t)
	defer clientB.Close()

	pm.wg.Add(1)
	go pm.handleConnection(clientA)

	// 发送 http 数据 -> 命中规则 -> dial 127.0.0.1:1 失败 -> 返回
	if _, err := clientB.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatalf("write: %v", err)
	}

	done := make(chan struct{})
	go func() { pm.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Errorf("handleConnection did not return (possible panic/hang)")
	}
}


func TestCloseWrite_TCP(t *testing.T) {
	a, b := dialPair(t)
	defer a.Close()
	defer b.Close()

	// *net.TCPConn 支持 CloseWrite
	closeWrite(a)

	// b 端应读到 EOF
	buf := make([]byte, 4)
	n, err := b.Read(buf)
	if err != io.EOF || n != 0 {
		t.Errorf("after CloseWrite, b.Read got n=%d err=%v, want EOF", n, err)
	}
}

// =============================================================================
// 六、端到端集成测试（真实 Listener）
// =============================================================================

// TestEndToEnd_Forwarding 通过真实 TCP Listener 验证：客户端 -> 复用器 -> mock 后端。
func TestEndToEnd_Forwarding(t *testing.T) {
	// 1) mock 后端（http 协议目标）
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("backend listen: %v", err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 1024)
				n, _ := c.Read(buf)
				// 回显前缀
				_, _ = c.Write([]byte("ECHO:" + string(buf[:n])))
			}(c)
		}
	}()

	// 2) 复用器监听
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mux listen: %v", err)
	}
	defer ln.Close()

	pm := &PortMultiplexer{
		config: &Config{
			ListenPort:     0,
			Timeout:        2,
			IdleTimeout:    5,
			MaxConnections: 10,
			LogLevel:       "INFO",
			Rules: []Rule{
				{Name: "http", Protocol: "http", TargetHost: "127.0.0.1", TargetPort: backend.Addr().(*net.TCPAddr).Port},
			},
		},
		sem: make(chan struct{}, 10),
	}
	// 手动跑 accept 循环（复用 Start 逻辑但用我们的 listener）
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case pm.sem <- struct{}{}:
			default:
				conn.Close()
				continue
			}
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetKeepAlive(true)
				_ = tc.SetKeepAlivePeriod(60 * time.Second)
			}
			pm.wg.Add(1)
			go pm.handleConnection(conn)
		}
	}()

	// 3) 客户端连接并发 HTTP 请求
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	req := []byte("GET /hello HTTP/1.1\r\nHost: x\r\n\r\n")
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.(closeWriter).CloseWrite()

	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read resp: %v", err)
	}
	expected := "ECHO:" + string(req)
	if !bytes.HasPrefix(resp, []byte(expected)) {
		t.Errorf("resp=%q want prefix %q", resp, expected)
	}
}

// =============================================================================
// 七、基准测试
// =============================================================================

func BenchmarkDetectProtocol(b *testing.B) {
	pm := &PortMultiplexer{}
	samples := [][]byte{
		[]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
		[]byte("SSH-2.0-OpenSSH_8.9\r\n"),
		{0x16, 0x03, 0x01, 0x00, 0x05, 0x01},
		[]byte("USER alice\r\n"),
		makeMySQLHandshake(),
		makePostgresStartup(),
		append([]byte{0x05, 0x01, 0x00}, make([]byte, 1)...),
		[]byte{0xFF, 0xFB, 0x01},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s := samples[i%len(samples)]
		_ = pm.detectProtocol(s)
	}
}

func BenchmarkRemoveBOM(b *testing.B) {
	input := append([]byte{0xEF, 0xBB, 0xBF}, make([]byte, 1024)...)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = removeBOM(input)
	}
}

func BenchmarkRelay(b *testing.B) {
	payload := bytes.Repeat([]byte("ABCDEFGH"), 1024) // 8KB
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		srcA, srcB := dialBenchPair(b)
		dstA, dstB := dialBenchPair(b)

		done := make(chan struct{})
		go func() {
			_, _ = relay(dstA, srcA, 5*time.Second)
			close(done)
		}()

		go func() {
			_, _ = srcB.Write(payload)
			_ = srcB.CloseWrite()
		}()

		// 读固定长度（payload 大小），避免依赖 EOF 的 io.Copy 死锁。
		_, _ = io.CopyN(io.Discard, dstB, int64(len(payload)))
		<-done
		_ = srcB.CloseWrite() // 触发 dstA 侧 relay 退出（dstB 关闭后 dstA 读到 EOF）
		srcA.Close()
		srcB.Close()
		dstA.Close()
		dstB.Close()
	}
}

// dialBenchPair 同 dialPair，但用于 benchmark（无 *testing.T）。
func dialBenchPair(b *testing.B) (a, c *net.TCPConn) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	type result struct {
		conn *net.TCPConn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			ch <- result{nil, err}
			return
		}
		ch <- result{conn.(*net.TCPConn), nil}
	}()
	c, err = net.DialTCP("tcp", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		b.Fatalf("dial: %v", err)
	}
	r := <-ch
	if r.err != nil {
		b.Fatalf("accept: %v", r.err)
	}
	a = r.conn
	return a, c
}

func BenchmarkLoadConfig(b *testing.B) {
	dir := b.TempDir()
	p := filepath.Join(dir, "bench.json")
	cfg := Config{
		ListenPort: 8080, Timeout: 30, IdleTimeout: 300, MaxConnections: 1000, LogLevel: "INFO",
		Rules: []Rule{{Name: "h", Protocol: "http", TargetHost: "127.0.0.1", TargetPort: 80}},
	}
	data, _ := json.Marshal(cfg)
	_ = os.WriteFile(p, data, 0o644)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = loadConfig(p)
	}
}

// 防止未使用导入（部分平台/编译器严格）
var _ = fmt.Sprintf
var _ = strings.Contains
