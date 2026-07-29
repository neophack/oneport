// config_manager_test.go
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// newConfigManagerFile 创建一个空文件路径供 ConfigManager 使用。
func newConfigManagerFile(t *testing.T) (cm *ConfigManager, path string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "cm.json")
	return NewConfigManager(path), path
}

func TestConfigManager_CreateDefaultConfig(t *testing.T) {
	cm, path := newConfigManagerFile(t)
	if err := cm.CreateDefaultConfig(); err != nil {
		t.Fatalf("CreateDefaultConfig: %v", err)
	}
	// 文件应存在且可加载
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("default file not created: %v", err)
	}
	cfg, err := cm.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.ListenPort != 8080 {
		t.Errorf("ListenPort=%d want 8080", cfg.ListenPort)
	}
	// 默认含 http/ssh
	protos := map[string]bool{}
	for _, r := range cfg.Rules {
		protos[r.Protocol] = true
	}
	if !protos["http"] || !protos["ssh"] {
		t.Errorf("default config should contain http & ssh rules, got %v", protos)
	}
}

func TestConfigManager_SaveAndLoadConfig(t *testing.T) {
	cm, _ := newConfigManagerFile(t)
	in := &Config{
		ListenPort:     9999,
		Timeout:        7,
		IdleTimeout:    42,
		MaxConnections: 33,
		LogLevel:       "WARN",
		Rules: []Rule{
			{Name: "r1", Protocol: "ssh", TargetHost: "10.0.0.1", TargetPort: 2222},
		},
	}
	if err := cm.SaveConfig(in); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	out, err := cm.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if out.ListenPort != 9999 || out.Timeout != 7 || out.IdleTimeout != 42 ||
		out.MaxConnections != 33 || out.LogLevel != "WARN" {
		t.Errorf("roundtrip mismatch: %+v", out)
	}
	if len(out.Rules) != 1 || out.Rules[0].Protocol != "ssh" || out.Rules[0].TargetPort != 2222 {
		t.Errorf("rules roundtrip mismatch: %+v", out.Rules)
	}
}

func TestConfigManager_AddRule(t *testing.T) {
	cm, _ := newConfigManagerFile(t)
	// 先建一个基础配置
	if err := cm.SaveConfig(&Config{ListenPort: 8080, Rules: []Rule{
		{Name: "http", Protocol: "http", TargetHost: "127.0.0.1", TargetPort: 80},
	}}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	added := Rule{Name: "ssh", Protocol: "ssh", TargetHost: "127.0.0.1", TargetPort: 22}
	if err := cm.AddRule(added); err != nil {
		t.Fatalf("AddRule: %v", err)
	}

	cfg, err := cm.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.Rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(cfg.Rules))
	}
	last := cfg.Rules[len(cfg.Rules)-1]
	if last.Protocol != "ssh" || last.TargetPort != 22 {
		t.Errorf("added rule mismatch: %+v", last)
	}
}

func TestConfigManager_RemoveRule(t *testing.T) {
	cm, _ := newConfigManagerFile(t)
	if err := cm.SaveConfig(&Config{ListenPort: 8080, Rules: []Rule{
		{Name: "http", Protocol: "http", TargetHost: "127.0.0.1", TargetPort: 80},
		{Name: "ssh", Protocol: "ssh", TargetHost: "127.0.0.1", TargetPort: 22},
		{Name: "ssh2", Protocol: "ssh", TargetHost: "10.0.0.2", TargetPort: 2222},
	}}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	// RemoveRule 按 protocol 删除，应移除所有 ssh 规则
	if err := cm.RemoveRule("ssh"); err != nil {
		t.Fatalf("RemoveRule: %v", err)
	}
	cfg, err := cm.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.Rules) != 1 {
		t.Fatalf("expected 1 rule after removal, got %d", len(cfg.Rules))
	}
	if cfg.Rules[0].Protocol != "http" {
		t.Errorf("remaining rule should be http, got %s", cfg.Rules[0].Protocol)
	}
}

func TestConfigManager_RemoveRule_NotFound(t *testing.T) {
	cm, _ := newConfigManagerFile(t)
	if err := cm.SaveConfig(&Config{ListenPort: 8080, Rules: []Rule{
		{Name: "http", Protocol: "http", TargetHost: "127.0.0.1", TargetPort: 80},
	}}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	// 删除不存在的协议不应报错，且不影响现有规则
	if err := cm.RemoveRule("nonexistent"); err != nil {
		t.Fatalf("RemoveRule(nonexistent) error: %v", err)
	}
	cfg, _ := cm.LoadConfig()
	if len(cfg.Rules) != 1 {
		t.Errorf("rules should remain 1, got %d", len(cfg.Rules))
	}
}

func TestConfigManager_LoadConfig_NotExist_CreatesDefault(t *testing.T) {
	// ConfigManager.LoadConfig 委托给 loadConfig，文件不存在时应自动创建默认配置。
	path := filepath.Join(t.TempDir(), "absent.json")
	cm := NewConfigManager(path)
	cfg, err := cm.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig on absent file: %v", err)
	}
	if cfg.ListenPort != 8080 {
		t.Errorf("default ListenPort=%d want 8080", cfg.ListenPort)
	}
}

func TestConfigManager_SaveConfig_ProducesValidJSON(t *testing.T) {
	cm, path := newConfigManagerFile(t)
	if err := cm.SaveConfig(&Config{ListenPort: 8080, Rules: []Rule{
		{Name: "http", Protocol: "http", TargetHost: "127.0.0.1", TargetPort: 80},
	}}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved file: %v", err)
	}
	if !json.Valid(data) {
		t.Errorf("saved config is not valid JSON")
	}
}
