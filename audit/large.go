package main

import (
	"encoding/json"
	"fmt"
	"sort"
)

// trieNode 是路径前缀压缩树的节点：相同 (节点, 事件) 前缀只存一份。
type trieNode struct {
	key      string
	children map[string]*trieNode
	ends     int // 在该节点终止的路径数
}

// PrefixTrie 对全部终止路径的逐跳前缀做共享压缩。
type PrefixTrie struct {
	root           *trieNode
	rawTransitions int // 压缩前：所有路径的跃点事件总数
	trieNodes      int // 压缩后：树节点总数（含根）
	pathCount      int
}

func NewPrefixTrie() *PrefixTrie {
	return &PrefixTrie{root: &trieNode{children: map[string]*trieNode{}}, trieNodes: 1}
}

// Insert 按一条终止路径的事件序列插入；共享前缀在树中自动合并。
func (t *PrefixTrie) Insert(trace []Step) {
	t.pathCount++
	cur := t.root
	for _, s := range trace {
		t.rawTransitions++
		key := fmt.Sprintf("%d@%d:%s", s.Node, s.Hop, s.Event)
		next, ok := cur.children[key]
		if !ok {
			next = &trieNode{key: key, children: map[string]*trieNode{}}
			cur.children[key] = next
			t.trieNodes++
		}
		cur = next
	}
	cur.ends++
}

// TrieStats 是大模型模式的前缀压缩统计。
type TrieStats struct {
	PathCount         int     `json:"pathCount"`
	RawTransitions    int     `json:"rawTransitions"`
	CompressedNodes   int     `json:"compressedNodes"`
	SavedTransitions  int     `json:"savedTransitions"`
	PrefixSharingRate float64 `json:"prefixSharingRate"`
}

func (t *PrefixTrie) Stats() TrieStats {
	saved := t.rawTransitions - (t.trieNodes - 1)
	rate := 0.0
	if t.rawTransitions > 0 {
		rate = float64(saved) / float64(t.rawTransitions)
	}
	return TrieStats{
		PathCount:         t.pathCount,
		RawTransitions:    t.rawTransitions,
		CompressedNodes:   t.trieNodes - 1,
		SavedTransitions:  saved,
		PrefixSharingRate: rate,
	}
}

// MutationImpact 是“改一处标签”后的局部重查报告。
type MutationImpact struct {
	Site   string `json:"site"`
	Node   int    `json:"node"`
	Change string `json:"change"`
	// 基线中依赖该站点的终止结论数——这就是必须局部重查的集合大小。
	DependentOutcomes int `json:"dependentOutcomes"`
	// 局部重查集合占全部终止结论的比例（体现重查局部性）。
	RecheckFraction float64 `json:"recheckFraction"`
	// 完整重跑后的类别签名是否变化。
	SignatureChanged bool   `json:"signatureChanged"`
	VerdictFlip      string `json:"verdictFlip,omitempty"`
	NewSignature     string `json:"newSignature"`
}

// LargeResult 是大模型模式对一个类别的完整统计。
type LargeResult struct {
	ClassName    string           `json:"className"`
	Trie         TrieStats        `json:"trie"`
	UniqueStates int              `json:"uniqueStates"`
	MergedStates int              `json:"mergedStates"`
	TotalSites   int              `json:"totalLabelSites"`
	BaselineSig  string           `json:"baselineSignature"`
	Mutations    []MutationImpact `json:"mutations"`
	// 局部重查的总体局部性。
	AvgRecheckFraction float64 `json:"avgRecheckFraction"`
}

// RunLarge 在 strict 语义下执行：穷举 + 前缀压缩 + 逐站点单标签改动分析。
func RunLarge(cfg *Config) []*LargeResult {
	base := NewEngine(cfg, PolicyStrict)
	out := make([]*LargeResult, 0, len(cfg.Classes))
	for _, cl := range cfg.Classes {
		res := base.RunClass(cl)
		trie := NewPrefixTrie()
		siteSet := map[string]bool{}
		for _, o := range res.Outcomes {
			trie.Insert(o.Trace)
			for _, s := range o.SiteDeps {
				siteSet[s] = true
			}
		}
		sites := make([]string, 0, len(siteSet))
		for s := range siteSet {
			sites = append(sites, s)
		}
		sort.Strings(sites)

		baselineSig := outcomeSignature(res)
		mutations := make([]MutationImpact, 0, len(sites))
		sumFraction := 0.0
		for _, site := range sites {
			depCount := 0
			for _, o := range res.Outcomes {
				if containsString(o.SiteDeps, site) {
					depCount++
				}
			}
			fraction := 0.0
			if len(res.Outcomes) > 0 {
				fraction = float64(depCount) / float64(len(res.Outcomes))
			}
			sumFraction += fraction

			// 深拷贝配置后仅改动该站点，再完整重跑，校验局部重查结论。
			mutated := cloneConfig(cfg)
			change := mutateSite(mutated, site)
			reEngine := NewEngine(mutated, PolicyStrict)
			reRes := reEngine.RunClass(cl)
			newSig := outcomeSignature(reRes)
			flip := ""
			if classVerdict(res) != classVerdict(reRes) {
				flip = fmt.Sprintf("%s -> %s", classVerdict(res), classVerdict(reRes))
			}
			mutations = append(mutations, MutationImpact{
				Site: site, Node: siteNode(site), Change: change,
				DependentOutcomes: depCount, RecheckFraction: fraction,
				SignatureChanged: newSig != baselineSig,
				VerdictFlip:      flip, NewSignature: newSig,
			})
		}
		if len(sites) > 0 {
			sumFraction /= float64(len(sites))
		}
		out = append(out, &LargeResult{
			ClassName: cl.Name, Trie: trie.Stats(),
			UniqueStates: res.UniqueStates, MergedStates: res.MergedStates,
			TotalSites: len(sites), BaselineSig: baselineSig,
			Mutations: mutations, AvgRecheckFraction: sumFraction,
		})
	}
	return out
}

// outcomeSignature 生成类别终止结论的稳定签名（类别 + 各类数量）。
func outcomeSignature(r *ClassResult) string {
	keys := make([]string, 0, len(r.CountByKind))
	for k := range r.CountByKind {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	sig := r.ClassName + "|"
	for _, k := range keys {
		sig += fmt.Sprintf("%s=%d;", k, r.CountByKind[k])
	}
	return sig
}

func classVerdict(r *ClassResult) string {
	if r.CountByKind[KindViolation] > 0 {
		return "UNSAFE"
	}
	return "SAFE"
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// cloneConfig 通过 JSON 往返做深拷贝（标准库，无第三方依赖）。
func cloneConfig(cfg *Config) *Config {
	raw, _ := json.Marshal(cfg)
	var cp Config
	_ = json.Unmarshal(raw, &cp)
	return &cp
}

// mutateSite 对一个标签站点做“改一处”的最小改动，返回人类可读的变更说明。
func mutateSite(cfg *Config, site string) string {
	nodeID, actIdx, _ := parseSite(site)
	for i := range cfg.Nodes {
		n := &cfg.Nodes[i]
		if n.ID != nodeID || actIdx < 0 || actIdx >= len(n.Actions) {
			continue
		}
		a := &n.Actions[actIdx]
		switch a.Type {
		case ActPushOuter, ActPushInner:
			old := a.Gen
			a.Gen++ // 单点信任代推进，模拟一次标签改配置
			return fmt.Sprintf("%s 信任代 %d -> %d", a.Type, old, a.Gen)
		case ActStripOuter:
			// 剥离点改为额外下压一层，模拟剥离策略被改写。
			a.Type = ActPushOuter
			old := a.Gen
			a.Gen = cfg.BuildIndex().domain[n.Domain].OuterGen
			return fmt.Sprintf("stripOuter 改为 pushOuter(gen=%d，原 gen=%d)", a.Gen, old)
		}
	}
	return "消费点不在可变动作集合内（随上游站点改动间接重查）"
}

// parseSite 解析 siteID（n3#a1:oa3 / n5#consume:oa2）。
func parseSite(site string) (nodeID, actIdx int, label string) {
	var rest string
	if _, err := fmt.Sscanf(site, "n%d#%s", &nodeID, &rest); err != nil {
		return 0, -1, ""
	}
	if len(rest) > 1 && rest[0] == 'a' {
		var labelPart string
		if _, err := fmt.Sscanf(rest, "a%d:%s", &actIdx, &labelPart); err != nil {
			return nodeID, -1, ""
		}
		return nodeID, actIdx, labelPart
	}
	if _, err := fmt.Sscanf(rest, "consume:%s", &label); err != nil {
		return nodeID, -1, ""
	}
	return nodeID, -1, label
}

func siteNode(site string) int {
	n, _, _ := parseSite(site)
	return n
}
