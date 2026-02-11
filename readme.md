# 端口复用器使用文档

## 项目简介

端口复用器是一个基于 Go 语言开发的智能网络流量分发工具，可以在单一端口上监听多种协议的连接请求，并根据协议类型自动转发到不同的后端服务。

## 核心功能

- 🔍 **智能协议识别** - 自动检测 15+ 种常用网络协议
- 🚀 **高性能转发** - 基于 Go 协程的并发处理
- ⚙️ **灵活配置** - JSON 格式配置文件，易于管理
- 📝 **详细日志** - 实时记录连接和转发信息
- 🔄 **双向通信** - 完整的双向数据转发支持

## 支持的协议

### Web 协议
- **HTTP** - 超文本传输协议
- **HTTPS/TLS** - 加密的 HTTP 协议

### 远程访问协议
- **SSH** - 安全外壳协议
- **RDP** - Windows 远程桌面协议
- **VNC** - 跨平台远程桌面协议
- **Telnet** - 远程终端协议

### 数据库协议
- **MySQL** - 流行的关系型数据库
- **PostgreSQL** - 高级关系型数据库
- **MongoDB** - NoSQL 文档数据库
- **Redis** - 内存数据存储

### 邮件协议
- **SMTP** - 邮件发送协议
- **POP3** - 邮件接收协议
- **IMAP** - 邮件访问协议

### 文件传输协议
- **FTP** - 文件传输协议

### 代理协议
- **SOCKS4** - 代理协议版本 4
- **SOCKS5** - 代理协议版本 5

## 快速开始

### 1. 编译程序

```bash
# 编译为可执行文件
go build -o port-multiplexer main.go

# 或直接运行
go run main.go
```

### 2. 配置文件

首次运行时会自动生成 `config.json` 配置文件：

```json
{
  "listen_port": 8080,
  "timeout": 30,
  "log_level": "INFO",
  "rules": [
    {
      "name": "HTTP服务",
      "protocol": "http",
      "target_host": "127.0.0.1",
      "target_port": 8090,
      "pattern": "GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH",
      "description": "HTTP协议转发到8090端口"
    },
    {
      "name": "HTTPS服务",
      "protocol": "https",
      "target_host": "127.0.0.1",
      "target_port": 8443,
      "pattern": "TLS",
      "description": "HTTPS协议转发到8443端口"
    }
  ]
}
```

### 3. 启动服务

```bash
# 使用默认配置文件 config.json
./port-multiplexer

# 使用自定义配置文件
./port-multiplexer /path/to/custom-config.json
```

### 4. 停止服务

按 `Enter` 键即可优雅停止服务。

## 配置说明

### 全局配置参数

| 参数 | 类型 | 说明 | 默认值 |
|------|------|------|--------|
| `listen_port` | int | 监听端口 | 8080 |
| `timeout` | int | 连接超时时间(秒) | 30 |
| `log_level` | string | 日志级别 | INFO |
| `rules` | array | 转发规则列表 | - |

### 转发规则参数

| 参数 | 类型 | 必填 | 说明 |
|------|------|------|------|
| `name` | string | 是 | 规则名称 |
| `protocol` | string | 是 | 协议类型 |
| `target_host` | string | 是 | 目标主机地址 |
| `target_port` | int | 是 | 目标端口 |
| `pattern` | string | 否 | 协议识别模式(说明用) |
| `description` | string | 否 | 规则描述 |

## 使用场景

### 场景 1: 统一入口网关

在单一端口上提供多种服务访问：

```json
{
  "listen_port": 8080,
  "rules": [
    {
      "name": "Web应用",
      "protocol": "http",
      "target_host": "127.0.0.1",
      "target_port": 3000
    },
    {
      "name": "API服务",
      "protocol": "https",
      "target_host": "127.0.0.1",
      "target_port": 4000
    },
    {
      "name": "SSH管理",
      "protocol": "ssh",
      "target_host": "127.0.0.1",
      "target_port": 22
    }
  ]
}
```

### 场景 2: 数据库访问代理

统一数据库访问端口：

```json
{
  "listen_port": 9000,
  "rules": [
    {
      "name": "MySQL主库",
      "protocol": "mysql",
      "target_host": "mysql-master.local",
      "target_port": 3306
    },
    {
      "name": "PostgreSQL",
      "protocol": "postgresql",
      "target_host": "postgres.local",
      "target_port": 5432
    },
    {
      "name": "Redis缓存",
      "protocol": "redis",
      "target_host": "redis.local",
      "target_port": 6379
    }
  ]
}
```

### 场景 3: 远程桌面网关

集中管理远程桌面连接：

```json
{
  "listen_port": 3300,
  "rules": [
    {
      "name": "Windows服务器",
      "protocol": "rdp",
      "target_host": "windows-srv.local",
      "target_port": 3389
    },
    {
      "name": "Linux桌面",
      "protocol": "vnc",
      "target_host": "linux-desktop.local",
      "target_port": 5900
    }
  ]
}
```

## 协议检测机制

### HTTP 协议
检测 HTTP 方法关键字：`GET`, `POST`, `PUT`, `DELETE`, `HEAD`, `OPTIONS`, `PATCH`, `CONNECT`, `TRACE`

### HTTPS/TLS 协议
检测 TLS 握手包：
- 字节 0: `0x16` (Handshake)
- 字节 1: `0x03` (SSL/TLS 版本)

### SSH 协议
检测协议标识字符串：`SSH-`

### RDP 协议
检测特征：
- TPKT header: `0x03 0x00`
- X.224 连接请求: `0xe0`
- Cookie 字符串: `mstshash=`

### VNC 协议
检测 RFB 协议标识：`RFB `

### MySQL 协议
检测特征：
- 协议版本号：`0x0a`
- 包含 `mysql` 字符串

### PostgreSQL 协议
检测启动消息中的协议版本号：`0x00030000` (版本 3.0)

### Redis 协议
检测 RESP 协议格式和命令：
- 以 `*` 开头的数组
- 命令：`PING`, `AUTH`, `SELECT`, `GET`, `SET`

### MongoDB 协议
检测 Wire Protocol 消息结构和 OpCode

### SOCKS 协议
- SOCKS5: 版本号 `0x05`
- SOCKS4: 版本号 `0x04`

### Telnet 协议
检测 IAC 命令：`0xFF`

## 日志示例

```
2024/10/17 10:30:00 使用配置文件: config.json
2024/10/17 10:30:00 端口复用服务启动成功
2024/10/17 10:30:00 监听端口: 8080
2024/10/17 10:30:00 配置的转发规则:
2024/10/17 10:30:00   - HTTP服务 (http) -> 127.0.0.1:8090
2024/10/17 10:30:00   - HTTPS服务 (https) -> 127.0.0.1:8443
2024/10/17 10:30:00   - SSH服务 (ssh) -> 127.0.0.1:22
2024/10/17 10:30:05 新连接 [192.168.1.100:54321] -> 检测协议: http
2024/10/17 10:30:05 建立转发通道: 192.168.1.100:54321 -> 127.0.0.1:8090 (HTTP服务)
2024/10/17 10:30:05 客户端->目标服务器: 512 字节
2024/10/17 10:30:05 目标服务器->客户端: 2048 字节
```

## 性能优化建议

### 1. 调整超时时间
根据实际网络情况调整 `timeout` 参数：
- 内网环境：10-30 秒
- 公网环境：30-60 秒

### 2. 系统资源限制
调整操作系统的文件描述符限制：

```bash
# Linux
ulimit -n 65535

# 永久修改 /etc/security/limits.conf
* soft nofile 65535
* hard nofile 65535
```

### 3. 并发连接数
程序使用 Go 协程处理每个连接，理论上可以处理数万并发连接。

## 常见问题

### Q1: 为什么某些协议无法正确识别？

**A:** 可能原因：
- 协议的初始握手数据不足（调整读取缓冲区大小）
- 协议变种或自定义实现
- 需要等待服务器先发送数据的协议（如 FTP、SMTP）

**解决方案：**
- 增加初始数据读取的超时时间
- 根据实际协议特征修改检测逻辑

### Q2: 连接建立后立即断开？

**A:** 检查：
- 目标服务是否正常运行
- 目标主机和端口是否正确
- 防火墙规则是否允许连接
- 查看日志中的错误信息

### Q3: 如何添加自定义协议支持？

**A:** 修改 `detectProtocol` 函数，添加协议检测逻辑：

```go
// 自定义协议检测
if strings.HasPrefix(dataStr, "CUSTOM_PROTOCOL_") {
    return "custom"
}
```

同时在配置文件中添加对应规则：

```json
{
  "name": "自定义协议",
  "protocol": "custom",
  "target_host": "127.0.0.1",
  "target_port": 9999
}
```

### Q4: 支持加密传输吗？

**A:** 程序本身是透明代理，不解密流量。支持：
- 转发加密协议（HTTPS、SSH 等）
- 保持端到端加密

### Q5: 能否用于生产环境？

**A:** 建议：
- 小规模环境可直接使用
- 大规模环境建议添加监控和限流功能
- 考虑使用负载均衡器配合使用

## 安全建议

1. **限制监听地址**：不要绑定到公网 IP，使用 `127.0.0.1` 或内网 IP
2. **配置防火墙**：只允许可信来源访问
3. **定期更新**：及时修复已知漏洞
4. **监控日志**：关注异常连接和流量
5. **访问控制**：配合 iptables 或应用层认证

## 系统要求

- **操作系统**: Linux / macOS / Windows
- **Go 版本**: 1.16 或更高
- **内存**: 最小 64MB，推荐 256MB+
- **网络**: 支持 TCP/IP 协议栈

## 许可证

本项目采用 MIT 许可证。

## 贡献指南

欢迎提交 Issue 和 Pull Request！

## 更新日志

### v1.1.0 (2024-10-17)
- ✨ 新增 RDP、VNC 远程桌面协议支持
- ✨ 新增 MySQL、PostgreSQL、MongoDB、Redis 数据库协议支持
- ✨ 新增 SOCKS4/5、Telnet、POP3、IMAP 协议支持
- 🐛 修复协议检测的边界条件问题
- 📝 完善文档和示例配置

### v1.0.0 (2024-09-15)
- 🎉 初始版本发布
- ✨ 支持 HTTP、HTTPS、SSH、FTP、SMTP 协议
- ✨ 基础转发功能实现

## 联系方式

如有问题或建议，欢迎反馈！