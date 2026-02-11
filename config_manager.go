// config_manager.go
package main

import (
	"encoding/json"
	"fmt"
	"os"
)

// ConfigManager 配置管理器
type ConfigManager struct {
	filename string
}

// NewConfigManager 创建配置管理器
func NewConfigManager(filename string) *ConfigManager {
	return &ConfigManager{filename: filename}
}

// CreateDefaultConfig 创建默认配置文件
func (cm *ConfigManager) CreateDefaultConfig() error {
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
				Name:        "SSH服务",
				Protocol:    "ssh",
				TargetHost:  "127.0.0.1",
				TargetPort:  22,
				Pattern:     "SSH-",
				Description: "SSH协议转发到22端口",
			},
		},
	}

	return cm.SaveConfig(&defaultConfig)
}

// SaveConfig 保存配置
func (cm *ConfigManager) SaveConfig(config *Config) error {
	file, err := os.Create(cm.filename)
	if err != nil {
		return fmt.Errorf("创建配置文件失败: %v", err)
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	return encoder.Encode(config)
}

// LoadConfig 加载配置
func (cm *ConfigManager) LoadConfig() (*Config, error) {
	return loadConfig(cm.filename)
}

// AddRule 添加规则
func (cm *ConfigManager) AddRule(rule Rule) error {
	config, err := cm.LoadConfig()
	if err != nil {
		return err
	}

	config.Rules = append(config.Rules, rule)
	return cm.SaveConfig(config)
}

// RemoveRule 删除规则
func (cm *ConfigManager) RemoveRule(protocol string) error {
	config, err := cm.LoadConfig()
	if err != nil {
		return err
	}

	newRules := make([]Rule, 0)
	for _, rule := range config.Rules {
		if rule.Protocol != protocol {
			newRules = append(newRules, rule)
		}
	}

	config.Rules = newRules
	return cm.SaveConfig(config)
}
