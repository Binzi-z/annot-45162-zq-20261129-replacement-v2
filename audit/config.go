package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
)

// LoadConfig 从只读文件加载合成配置；函数本身不发起任何网络/抓包调用。
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取配置失败: %w", err)
	}
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("解析配置失败: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate 对输入做结构性自检：所有引用必须闭合，边界为正，枚举合法。
func (c *Config) Validate() error {
	if c.Name == "" {
		return fmt.Errorf("config.name 不能为空")
	}
	if c.Bounds.MaxHops <= 0 || c.Bounds.MaxOuterStack <= 0 ||
		c.Bounds.MaxInnerStack <= 0 || c.Bounds.FailoverLimit < 0 {
		return fmt.Errorf("bounds 必须为正值且 failoverLimit 非负: %+v", c.Bounds)
	}
	domainSet := map[int]bool{}
	for i := range c.Domains {
		d := &c.Domains[i]
		if domainSet[d.ID] {
			return fmt.Errorf("域 ID 重复: %d", d.ID)
		}
		if d.OuterGen < 0 {
			return fmt.Errorf("域 %d 的 outerGen 不能为负", d.ID)
		}
		domainSet[d.ID] = true
	}
	nodeSet := map[int]bool{}
	nodeMap := map[int]*Node{}
	for i := range c.Nodes {
		n := &c.Nodes[i]
		if nodeSet[n.ID] {
			return fmt.Errorf("节点 ID 重复: %d", n.ID)
		}
		nodeSet[n.ID] = true
		nodeMap[n.ID] = n
		if !domainSet[n.Domain] {
			return fmt.Errorf("节点 %d 引用了不存在的域 %d", n.ID, n.Domain)
		}
		switch n.Role {
		case RoleIngress, RoleTransit, RoleEgress:
		default:
			return fmt.Errorf("节点 %d 角色非法: %q", n.ID, n.Role)
		}
		for _, a := range n.Actions {
			switch a.Type {
			case ActPushOuter, ActPushInner, ActStripOuter:
			default:
				return fmt.Errorf("节点 %d 动作类型非法: %q", n.ID, a.Type)
			}
			if a.Gen < 0 {
				return fmt.Errorf("节点 %d 动作信任代为负: %q", n.ID, a.Type)
			}
		}
	}
	for i := range c.Domains {
		d := &c.Domains[i]
		for _, t := range d.Trusts {
			if !domainSet[t.Issuer] {
				return fmt.Errorf("域 %d 信任了不存在的签发域 %d", d.ID, t.Issuer)
			}
		}
		for _, eg := range d.EgressTo {
			if !domainSet[eg] {
				return fmt.Errorf("域 %d 的出口目的域 %d 不存在", d.ID, eg)
			}
		}
	}
	for i, lk := range c.Links {
		if !nodeSet[lk.From] || !nodeSet[lk.To] {
			return fmt.Errorf("第 %d 条链路引用了不存在的节点: %+v", i, lk)
		}
	}
	if len(c.Classes) == 0 {
		return fmt.Errorf("至少需要一个初始类别")
	}
	for i := range c.Classes {
		cl := &c.Classes[i]
		start, ok := nodeMap[cl.StartNode]
		if !ok {
			return fmt.Errorf("类别 %q 的入口节点 %d 不存在", cl.Name, cl.StartNode)
		}
		if start.Role != RoleIngress {
			return fmt.Errorf("类别 %q 的入口节点 %d 角色不是 ingress", cl.Name, cl.StartNode)
		}
		if len(cl.AllowedEgress) == 0 {
			return fmt.Errorf("类别 %q 必须声明允许交付的目的域", cl.Name)
		}
		for _, eg := range cl.AllowedEgress {
			if !domainSet[eg] {
				return fmt.Errorf("类别 %q 允许的目的域 %d 不存在", cl.Name, eg)
			}
		}
		for _, lb := range cl.InitialInner {
			if lb.Layer != LayerInner {
				return fmt.Errorf("类别 %q 初始标签 %q 不是 inner 层", cl.Name, lb.ID)
			}
			if !domainSet[lb.Issuer] {
				return fmt.Errorf("类别 %q 初始标签 %q 的签发域 %d 不存在", cl.Name, lb.ID, lb.Issuer)
			}
		}
	}
	return nil
}

// Index 保存核验过程中反复使用的派生查找表。
type Index struct {
	domain   map[int]*Domain
	node     map[int]*Node
	adj      map[int][]Link
	domainOf map[int]int
}

// BuildIndex 构造派生索引（只读）。
func (c *Config) BuildIndex() *Index {
	idx := &Index{
		domain:   map[int]*Domain{},
		node:     map[int]*Node{},
		adj:      map[int][]Link{},
		domainOf: map[int]int{},
	}
	for i := range c.Domains {
		d := &c.Domains[i]
		idx.domain[d.ID] = d
	}
	for i := range c.Nodes {
		n := &c.Nodes[i]
		idx.node[n.ID] = n
		idx.domainOf[n.ID] = n.Domain
	}
	for _, lk := range c.Links {
		idx.adj[lk.From] = append(idx.adj[lk.From], lk)
	}
	return idx
}
