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
	ListenPort int    `json:"listen_port"`
	Rules      []Rule `json:"rules"`
	Timeout    int    `json:"timeout"` // 秒
	LogLevel   string `json:"log_level"`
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
	log.Printf("端口复用服务启动成功")
	log.Printf("监听端口: %d", pm.config.ListenPort)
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
	defer pm.wg.Done()
	defer clientConn.Close()

	// 设置读取超时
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

	// 连接到目标服务器
	targetAddr := fmt.Sprintf("%s:%d", rule.TargetHost, rule.TargetPort)
	targetConn, err := net.DialTimeout("tcp", targetAddr, time.Duration(pm.config.Timeout)*time.Second)
	if err != nil {
		log.Printf("连接目标服务器失败 [%s]: %v", targetAddr, err)
		return
	}
	defer targetConn.Close()

	log.Printf("建立转发通道: %s -> %s (%s)", clientConn.RemoteAddr(), targetAddr, rule.Name)

	// 重置读取超时
	clientConn.SetReadDeadline(time.Time{})

	// 先发送已读取的数据到目标服务器
	if _, err := targetConn.Write(data); err != nil {
		log.Printf("发送初始数据到目标服务器失败: %v", err)
		return
	}

	// 双向转发数据
	pm.forwardData(clientConn, targetConn)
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

	// FTP 协议检测
	upperData := strings.ToUpper(dataStr)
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

// forwardData 双向转发数据
func (pm *PortMultiplexer) forwardData(client, target net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	// 客户端到目标服务器
	go func() {
		defer wg.Done()
		written, err := io.Copy(target, client)
		if err != nil && !isConnectionClosed(err) {
			log.Printf("客户端->目标服务器转发错误: %v", err)
		}
		if written > 0 {
			log.Printf("客户端->目标服务器: %d 字节", written)
		}
		target.Close()
	}()

	// 目标服务器到客户端
	go func() {
		defer wg.Done()
		written, err := io.Copy(client, target)
		if err != nil && !isConnectionClosed(err) {
			log.Printf("目标服务器->客户端转发错误: %v", err)
		}
		if written > 0 {
			log.Printf("目标服务器->客户端: %d 字节", written)
		}
		client.Close()
	}()

	wg.Wait()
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
