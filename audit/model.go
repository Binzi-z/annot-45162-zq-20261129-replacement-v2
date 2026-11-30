// Package main 实现两层虚构封装的只读离线核验器。
//
// 模型约定（全部为内存中的合成数据结构，不对应任何真实协议）：
//
//   - 外层扩展标签（outer）：节点对进入本节点的外层断言只在“签发域==本域”
//     且“信任代==本域当前代”时采信；出口网关在鉴权完成后剥离外层标签。
//   - 内层下沉标签（inner）：由前跳受信域建立，节点按本域信任表中的
//     (issuer, gen) 二元组核验，不做外层代校验之外的任何隐式信任。
//   - 链路分主用/备用；一条路径只允许在边界内进行有限次故障切换（演练取 1）。
//   - 递归跃点数、外层标签栈深、内层标签栈深、故障切换次数均为硬边界。
//
// 本文件只声明数据结构，所有 I/O 集中在 config.go 与 main.go。
package main

// 标签层别。
const (
	LayerOuter = "outer" // 外层扩展标签
	LayerInner = "inner" // 内层下沉标签
)

// 节点动作类型。
const (
	ActPushOuter  = "pushOuter"  // 压入本域外断言（配置漂移时 gen 可过期）
	ActPushInner  = "pushInner"  // 压入前跳受信域的下沉标签
	ActStripOuter = "stripOuter" // 鉴权完成后剥离一个外层标签
)

// 节点角色。
const (
	RoleIngress = "ingress" // 入口
	RoleTransit = "transit" // 中间节点（重点核验对象）
	RoleEgress  = "egress"  // 出口（交付=对某域的一次访问）
)

// Label 是两层封装中的最小信任载体。
type Label struct {
	ID     string `json:"id"`
	Layer  string `json:"layer"`  // outer | inner
	Issuer int    `json:"issuer"` // 签发域 ID
	Gen    int    `json:"gen"`    // 信任代
}

// Action 是节点对标签栈施加的一个本地动作。
// pushOuter 使用 Gen（签发域固定为本节点所属域）；
// pushInner 使用 Issuer+Gen（前跳受信域建立的下沉标签）。
type Action struct {
	Type    string `json:"type"`
	LabelID string `json:"labelId"`
	Issuer  int    `json:"issuer,omitempty"`
	Gen     int    `json:"gen,omitempty"`
}

// Node 是一个转发/交付节点。
type Node struct {
	ID      int      `json:"id"`
	Domain  int      `json:"domain"`
	Role    string   `json:"role"`
	Actions []Action `json:"actions,omitempty"`
}

// Link 是有向邻接边；Backup=true 表示备用路径，Failed=true 表示故障主路。
type Link struct {
	From   int  `json:"from"`
	To     int  `json:"to"`
	Backup bool `json:"backup,omitempty"`
	Failed bool `json:"failed,omitempty"`
}

// TrustRule 是域信任表中的一行：接受 (Issuer, Gen) 的下沉标签。
type TrustRule struct {
	Issuer int `json:"issuer"`
	Gen    int `json:"gen"`
}

// Domain 描述一个信任域的自我断言与对前跳域的下沉信任。
type Domain struct {
	ID       int         `json:"id"`
	Name     string      `json:"name"`
	OuterGen int         `json:"outerGen"` // 本域当前外层信任代
	Trusts   []TrustRule `json:"trusts,omitempty"`
	EgressTo []int       `json:"egressTo,omitempty"` // 本域出口可交付的目的域清单
}

// Class 是给定的初始类别：入口节点、初始下沉标签、允许交付的目的域。
type Class struct {
	Name          string  `json:"name"`
	StartNode     int     `json:"startNode"`
	InitialInner  []Label `json:"initialInnerLabels,omitempty"`
	AllowedEgress []int   `json:"allowedEgressDomains"`
}

// Bounds 是全部递归/叠加边界。
type Bounds struct {
	MaxHops       int `json:"maxHops"`       // 最大递归跃点
	MaxOuterStack int `json:"maxOuterStack"` // 外层标签最大叠加层数
	MaxInnerStack int `json:"maxInnerStack"` // 内层标签最大叠加层数
	FailoverLimit int `json:"failoverLimit"` // 一次路径允许的故障切换次数
}

// Config 是一次离线核验的完整合成输入。
type Config struct {
	Name    string   `json:"name"`
	Bounds  Bounds   `json:"bounds"`
	Domains []Domain `json:"domains"`
	Nodes   []Node   `json:"nodes"`
	Links   []Link   `json:"links"`
	Classes []Class  `json:"classes"`
}
