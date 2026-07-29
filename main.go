// main.go
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// Config 配置结构
type Config struct {
	ListenPort     int    `json:"listen_port"`
	Rules          []Rule `json:"rules"`
	Timeout        int    `json:"timeout"`         // 拨号超时（秒）
	IdleTimeout    int    `json:"idle_timeout"`    // 转发空闲超时（秒），0=默认300，<0=禁用
	MaxConnections int    `json:"max_connections"` // 最大并发连接数，0=默认1000
	LogLevel       string `json:"log_level"`
}

// Rule 转发规则
type Rule struct {
	Name        string `json:"name"`
	Protocol    string `json:"protocol"`    // http, https, ssh, ftp 等
	TargetHost  string `json:"target_host"` // 目标主机
	TargetPort  int    `json:"target_port"` // 目标端口
	Pattern     string `json:"pattern"`     // 协议识别模式
	Description string `json:"description"`
}

// PortMultiplexer 端口复用器
type PortMultiplexer struct {
	config   *Config
	listener net.Listener
	wg       sync.WaitGroup
	sem      chan struct{} // 并发连接上限信号量
}

// NewPortMultiplexer 创建新的端口复用器
func NewPortMultiplexer(configFile string) (*PortMultiplexer, error) {
	config, err := loadConfig(configFile)
	if err != nil {
		return nil, err
	}

	return &PortMultiplexer{
		config: config,
	}, nil
}

// removeBOM 移除BOM标记
func removeBOM(data []byte) []byte {
	// UTF-8 BOM: EF BB BF
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		return data[3:]
	}
	// UTF-16 BE BOM: FE FF
	if len(data) >= 2 && data[0] == 0xFE && data[1] == 0xFF {
		return data[2:]
	}
	// UTF-16 LE BOM: FF FE
	if len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE {
		return data[2:]
	}
	return data
}

// loadConfig 加载配置文件
func loadConfig(filename string) (*Config, error) {
	// 检查文件是否存在
	if _, err := os.Stat(filename); os.IsNotExist(err) {
		log.Printf("配置文件 %s 不存在，创建默认配置文件", filename)
		if err := createDefaultConfig(filename); err != nil {
			return nil, fmt.Errorf("创建默认配置文件失败: %v", err)
		}
	}

	// 读取文件内容
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("无法读取配置文件: %v", err)
	}

	// 移除BOM标记
	data = removeBOM(data)

	// 验证JSON格式
	if !json.Valid(data) {
		return nil, fmt.Errorf("配置文件不是有效的JSON格式")
	}

	var config Config
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("解析配置文件失败: %v", err)
	}

	// 设置默认值
	if config.Timeout == 0 {
		config.Timeout = 30
	}
	if config.IdleTimeout == 0 {
		config.IdleTimeout = 300
	}
	if config.MaxConnections == 0 {
		config.MaxConnections = 1000
	}
	if config.LogLevel == "" {
		config.LogLevel = "INFO"
	}

	// 验证配置
	if err := validateConfig(&config); err != nil {
		return nil, fmt.Errorf("配置验证失败: %v", err)
	}

	return &config, nil
}

// validateConfig 验证配置
func validateConfig(config *Config) error {
	if config.ListenPort <= 0 || config.ListenPort > 65535 {
		return fmt.Errorf("监听端口必须在1-65535之间")
	}

	if len(config.Rules) == 0 {
		return fmt.Errorf("至少需要配置一个转发规则")
	}

	for i, rule := range config.Rules {
		if rule.Protocol == "" {
			return fmt.Errorf("规则 %d: 协议不能为空", i)
		}
		if rule.TargetHost == "" {
			return fmt.Errorf("规则 %d: 目标主机不能为空", i)
		}
		if rule.TargetPort <= 0 || rule.TargetPort > 65535 {
			return fmt.Errorf("规则 %d: 目标端口必须在1-65535之间", i)
		}
	}

	return nil
}

// createDefaultConfig 创建默认配置文件
func createDefaultConfig(filename string) error {
	defaultConfig := Config{
		ListenPort: 8080,
		Timeout:    30,
		LogLevel:   "INFO",
		Rules: []Rule{
			{
				Name:        "HTTP服务",
				Protocol:    "http",
				TargetHost:  "127.0.0.1",
				TargetPort:  8090,
				Pattern:     "GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH",
				Description: "HTTP协议转发到8090端口",
			},
			{
				Name:        "HTTPS服务",
				Protocol:    "https",
				TargetHost:  "127.0.0.1",
				TargetPort:  8443,
				Pattern:     "TLS",
				Description: "HTTPS协议转发到8443端口",
			},
			{
				Name:        "SSH服务",
				Protocol:    "ssh",
				TargetHost:  "127.0.0.1",
				TargetPort:  22,
				Pattern:     "SSH-",
				Description: "SSH协议转发到22端口",
			},
			{
				Name:        "RDP服务",
				Protocol:    "rdp",
				TargetHost:  "127.0.0.1",
				TargetPort:  3389,
				Pattern:     "RDP",
				Description: "远程桌面协议转发到3389端口",
			},
			{
				Name:        "VNC服务",
				Protocol:    "vnc",
				TargetHost:  "127.0.0.1",
				TargetPort:  5900,
				Pattern:     "RFB",
				Description: "VNC协议转发到5900端口",
			},
			{
				Name:        "MySQL服务",
				Protocol:    "mysql",
				TargetHost:  "127.0.0.1",
				TargetPort:  3306,
				Pattern:     "MySQL",
				Description: "MySQL数据库转发到3306端口",
			},
			{
				Name:        "PostgreSQL服务",
				Protocol:    "postgresql",
				TargetHost:  "127.0.0.1",
				TargetPort:  5432,
				Pattern:     "PostgreSQL",
				Description: "PostgreSQL数据库转发到5432端口",
			},
			{
				Name:        "Redis服务",
				Protocol:    "redis",
				TargetHost:  "127.0.0.1",
				TargetPort:  6379,
				Pattern:     "Redis",
				Description: "Redis缓存服务转发到6379端口",
			},
		},
	}

	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	return encoder.Encode(defaultConfig)
}

// Start 启动端口复用服务
func (pm *PortMultiplexer) Start() error {
	addr := fmt.Sprintf(":%d", pm.config.ListenPort)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("监听端口失败: %v", err)
	}

	pm.listener = listener

	// 初始化并发连接上限信号量
	maxConns := pm.config.MaxConnections
	if maxConns <= 0 {
		maxConns = 1000
	}
	pm.sem = make(chan struct{}, maxConns)

	log.Printf("端口复用服务启动成功")
	log.Printf("监听端口: %d", pm.config.ListenPort)
	log.Printf("最大并发连接: %d, 转发空闲超时: %ds", maxConns, pm.config.IdleTimeout)
	log.Printf("配置的转发规则:")
	for _, rule := range pm.config.Rules {
		log.Printf("  - %s (%s) -> %s:%d", rule.Name, rule.Protocol, rule.TargetHost, rule.TargetPort)
	}

	for {
		conn, err := listener.Accept()
		if err != nil {
			if strings.Contains(err.Error(), "use of closed network connection") {
				break
			}
			log.Printf("接受连接失败: %v", err)
			continue
		}

		// 并发上限：令牌获取失败则直接拒绝，防止 goroutine 无限膨胀
		select {
		case pm.sem <- struct{}{}:
		default:
			log.Printf("并发连接已达上限(%d)，拒绝连接: %s", maxConns, conn.RemoteAddr())
			conn.Close()
			continue
		}

		// 对客户端连接启用 TCP keepalive，及时回收半死连接
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(60 * time.Second)
		}

		pm.wg.Add(1)
		go pm.handleConnection(conn)
	}

	return nil
}

// Stop 停止服务
func (pm *PortMultiplexer) Stop() {
	if pm.listener != nil {
		pm.listener.Close()
	}
	pm.wg.Wait()
}

// handleConnection 处理连接
func (pm *PortMultiplexer) handleConnection(clientConn net.Conn) {
	// 注意 defer 顺序：释放令牌必须最先注册（最后执行），确保连接关闭后再让出令牌
	defer func() {
		clientConn.Close()
		<-pm.sem
	}()
	defer pm.wg.Done()

	// 设置读取超时（仅用于协议识别阶段）
	clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))

	// 读取初始数据以识别协议
	buffer := make([]byte, 4096)
	n, err := clientConn.Read(buffer)
	if err != nil {
		log.Printf("读取客户端数据失败 [%s]: %v", clientConn.RemoteAddr(), err)
		return
	}

	data := buffer[:n]
	protocol := pm.detectProtocol(data)

	log.Printf("新连接 [%s] -> 检测协议: %s", clientConn.RemoteAddr(), protocol)

	// 查找匹配的规则
	rule := pm.findRule(protocol)
	if rule == nil {
		log.Printf("未找到协议 %s 的转发规则", protocol)
		return
	}

	// 连接到目标服务器（使用 Dialer 以启用 keepalive）
	targetAddr := net.JoinHostPort(rule.TargetHost, fmt.Sprintf("%d", rule.TargetPort))
	dialer := net.Dialer{
		Timeout:   time.Duration(pm.config.Timeout) * time.Second,
		KeepAlive: 60 * time.Second,
	}
	targetConn, err := dialer.Dial("tcp", targetAddr)
	if err != nil {
		log.Printf("连接目标服务器失败 [%s]: %v", targetAddr, err)
		return
	}
	defer targetConn.Close()

	log.Printf("建立转发通道: %s -> %s (%s)", clientConn.RemoteAddr(), targetAddr, rule.Name)

	// 重置协议识别阶段的读超时（转发阶段改用空闲超时控制）
	clientConn.SetReadDeadline(time.Time{})

	// 先发送已读取的数据到目标服务器
	if _, err := targetConn.Write(data); err != nil {
		log.Printf("发送初始数据到目标服务器失败: %v", err)
		return
	}

	// 双向转发数据（带空闲超时，空闲超过阈值即回收连接）
	idle := time.Duration(pm.config.IdleTimeout) * time.Second
	pm.forwardData(clientConn, targetConn, idle)
}

// detectProtocol 检测协议类型
func (pm *PortMultiplexer) detectProtocol(data []byte) string {
	if len(data) == 0 {
		return "unknown"
	}

	dataStr := string(data)

	// HTTP 协议检测
	httpMethods := []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "}
	for _, method := range httpMethods {
		if strings.HasPrefix(dataStr, method) {
			return "http"
		}
	}

	// HTTPS/TLS 协议检测 (TLS握手)
	if len(data) >= 6 && data[0] == 0x16 && data[1] == 0x03 {
		return "https"
	}

	// SSH 协议检测
	if strings.HasPrefix(dataStr, "SSH-") {
		return "ssh"
	}

	// RDP 协议检测 (Remote Desktop Protocol)
	// RDP连接请求通常以 0x03 开始
	if len(data) >= 11 && data[0] == 0x03 && data[1] == 0x00 {
		// 检查是否包含 Cookie: mstshash=
		if strings.Contains(dataStr, "Cookie: mstshash=") {
			return "rdp"
		}
		// 或者检查TPKT header
		if data[4] == 0xe0 { // X.224 Connection Request
			return "rdp"
		}
	}

	// VNC 协议检测 (Remote Frame Buffer)
	// VNC服务器首先发送 "RFB xxx.xxx\n"
	// 但客户端连接时，服务器会先发送版本，所以我们检测RFB字符串
	if strings.HasPrefix(dataStr, "RFB ") {
		return "vnc"
	}

	// MySQL 协议检测
	// MySQL握手包的特征：第4字节通常是协议版本(10)
	if len(data) >= 5 && data[4] == 0x0a {
		// 进一步检查是否包含mysql字符串
		if strings.Contains(strings.ToLower(dataStr[5:]), "mysql") {
			return "mysql"
		}
	}

	// PostgreSQL 协议检测
	// PostgreSQL启动消息格式：长度(4字节) + 协议版本号(4字节)
	if len(data) >= 8 {
		// 协议版本 3.0 的标识: 0x00030000
		if data[4] == 0x00 && data[5] == 0x03 && data[6] == 0x00 && data[7] == 0x00 {
			return "postgresql"
		}
	}

	// Redis 协议检测
	// Redis使用RESP协议，命令以*开头或直接是命令字符串
	upperData := strings.ToUpper(dataStr)
	if strings.HasPrefix(dataStr, "*") || // RESP array
		strings.HasPrefix(upperData, "PING") ||
		strings.HasPrefix(upperData, "AUTH ") ||
		strings.HasPrefix(upperData, "SELECT ") ||
		strings.HasPrefix(upperData, "GET ") ||
		strings.HasPrefix(upperData, "SET ") {
		return "redis"
	}

	// FTP 协议检测
	if strings.HasPrefix(upperData, "USER ") ||
		strings.HasPrefix(upperData, "PASS ") ||
		strings.HasPrefix(upperData, "QUIT") {
		return "ftp"
	}

	// SMTP 协议检测
	if strings.HasPrefix(upperData, "HELO ") ||
		strings.HasPrefix(upperData, "EHLO ") ||
		strings.HasPrefix(upperData, "MAIL FROM:") {
		return "smtp"
	}

	// POP3 协议检测
	if strings.HasPrefix(upperData, "USER ") ||
		strings.HasPrefix(upperData, "PASS ") ||
		strings.HasPrefix(upperData, "APOP ") {
		// 需要更精确的检测以区分FTP
		if strings.Contains(upperData, "POP") {
			return "pop3"
		}
	}

	// IMAP 协议检测
	if strings.Contains(upperData, "LOGIN") ||
		strings.Contains(upperData, "CAPABILITY") ||
		strings.Contains(upperData, "AUTHENTICATE") {
		return "imap"
	}

	// SOCKS5 代理协议检测
	// SOCKS5握手：0x05 (版本) + 方法数量 + 方法列表
	if len(data) >= 3 && data[0] == 0x05 {
		return "socks5"
	}

	// SOCKS4 代理协议检测
	if len(data) >= 8 && data[0] == 0x04 {
		return "socks4"
	}

	// MongoDB 协议检测
	// MongoDB Wire Protocol消息结构
	if len(data) >= 16 {
		// 检查消息长度和请求ID的合理性
		msgLen := int(data[0]) | int(data[1])<<8 | int(data[2])<<16 | int(data[3])<<24
		if msgLen > 0 && msgLen <= 48000000 { // MongoDB最大消息大小
			// OpCode位置在字节12-15
			opCode := int(data[12]) | int(data[13])<<8 | int(data[14])<<16 | int(data[15])<<24
			// 常见的MongoDB OpCodes
			if opCode == 2004 || opCode == 2013 || opCode == 1 || opCode == 2001 {
				return "mongodb"
			}
		}
	}

	// Telnet 协议检测
	// Telnet命令以IAC (0xFF) 开始
	if len(data) >= 3 && data[0] == 0xFF {
		return "telnet"
	}

	// 默认返回unknown
	return "unknown"
}

// findRule 查找匹配的转发规则
func (pm *PortMultiplexer) findRule(protocol string) *Rule {
	for _, rule := range pm.config.Rules {
		if rule.Protocol == protocol {
			return &rule
		}
	}
	return nil
}

// forwardData 双向转发数据，idle 为空闲超时（<=0 表示禁用）。
// 任一方向读结束/出错/空闲超时，都会半关闭对端，最终两端关闭，避免 goroutine 与连接挂起。
func (pm *PortMultiplexer) forwardData(client, target net.Conn, idle time.Duration) {
	var wg sync.WaitGroup
	wg.Add(2)

	// 客户端 -> 目标服务器
	go func() {
		defer wg.Done()
		written, err := relay(target, client, idle)
		if err != nil && !isConnectionClosed(err) {
			log.Printf("客户端->目标服务器转发错误: %v", err)
		}
		if written > 0 {
			log.Printf("客户端->目标服务器: %d 字节", written)
		}
		// 半关闭目标端的写方向，通知对端我们已发完
		closeWrite(target)
	}()

	// 目标服务器 -> 客户端
	go func() {
		defer wg.Done()
		written, err := relay(client, target, idle)
		if err != nil && !isConnectionClosed(err) {
			log.Printf("目标服务器->客户端转发错误: %v", err)
		}
		if written > 0 {
			log.Printf("目标服务器->客户端: %d 字节", written)
		}
		closeWrite(client)
	}()

	wg.Wait()
	// 确保两端最终被关闭，释放 FD
	client.Close()
	target.Close()
}

// relay 从 src 读取并写入 dst，每次读取前刷新空闲读超时。
// 若 idle <= 0，则不做超时控制（兼容禁用场景）。
func relay(dst, src net.Conn, idle time.Duration) (int64, error) {
	buf := make([]byte, 32*1024)
	var written int64
	for {
		if idle > 0 {
			if err := src.SetReadDeadline(time.Now().Add(idle)); err != nil {
				return written, err
			}
		}
		nr, err := src.Read(buf)
		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			written += int64(nw)
			if werr != nil {
				return written, werr
			}
			if nw != nr {
				return written, io.ErrShortWrite
			}
		}
		if err != nil {
			// 读到 EOF 或空闲超时都视为本方向正常结束
			return written, err
		}
	}
}

// closeWrite 尽力做半关闭；非支持类型则忽略
func closeWrite(c net.Conn) {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

// isConnectionClosed 检查是否是连接关闭错误
func isConnectionClosed(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "use of closed network connection") ||
		strings.Contains(err.Error(), "connection reset by peer") ||
		strings.Contains(err.Error(), "broken pipe") ||
		err == io.EOF
}

func main() {
	configFile := "config.json"
	if len(os.Args) >= 2 {
		configFile = os.Args[1]
	}

	log.Printf("使用配置文件: %s", configFile)

	multiplexer, err := NewPortMultiplexer(configFile)
	if err != nil {
		log.Fatalf("创建端口复用器失败: %v", err)
	}

	// 处理Ctrl+C信号
	go func() {
		var input string
		fmt.Println("按 Enter 键停止服务...")
		fmt.Scanln(&input)
		multiplexer.Stop()
		os.Exit(0)
	}()

	// 启动服务
	if err := multiplexer.Start(); err != nil {
		log.Fatalf("启动服务失败: %v", err)
	}
}
