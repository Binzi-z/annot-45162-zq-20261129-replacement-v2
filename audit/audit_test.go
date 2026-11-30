package main

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestOfflineImports 静态审计全部非测试源文件：
// 核验器只能使用标准库，且禁止任何网络/抓包相关导入，
// 从构建层面保证“无抓包、无网络调用”。
func TestOfflineImports(t *testing.T) {
	banPrefixes := []string{"net", "net/", "golang.org/x/", "github.com/", "pcap"}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(".", name), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("解析 %s 失败: %v", name, err)
		}
		for _, spec := range f.Imports {
			path := strings.Trim(spec.Path.Value, `"`)
			for _, ban := range banPrefixes {
				if path == ban || strings.HasPrefix(path, ban) {
					t.Errorf("%s 导入了离线核验禁止的包 %q", name, path)
				}
			}
		}
	}
}

func loadEmbedded(t *testing.T, file string) *Config {
	t.Helper()
	raw, err := embeddedFixtures.ReadFile("fixtures/" + file)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := decodeConfig(raw, file)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestSafeBaselineHasNoViolationUnderAnyPolicy(t *testing.T) {
	cfg := loadEmbedded(t, "safe.json")
	for _, p := range []Policy{PolicyStrict, PolicyStripFirst, PolicySharedGen} {
		res := NewEngine(cfg, p).RunClass(cfg.Classes[0])
		if got := res.CountByKind[KindViolation]; got != 0 {
			t.Fatalf("safe 场景在 %s 下出现 %d 条未授权访问", p, got)
		}
		if res.Verdict != "SAFE" {
			t.Fatalf("safe 场景在 %s 下判定应为 SAFE，实际 %s", p, res.Verdict)
		}
	}
}

func TestSafeBaselineHasAuthorizedEvidenceAndFailover(t *testing.T) {
	cfg := loadEmbedded(t, "safe.json")
	res := NewEngine(cfg, PolicyStrict).RunClass(cfg.Classes[0])
	if res.ShortestAuthorized == nil {
		t.Fatal("safe 场景缺少最短合法访问证据")
	}
	// 合法证据必须在出口节点终止，且经过至少一次主备交错。
	last := res.ShortestAuthorized.Trace[len(res.ShortestAuthorized.Trace)-1]
	if cfg.Nodes[nodeIndex(cfg, last.Node)].Role != RoleEgress {
		t.Fatal("合法访问证据未在出口节点终止")
	}
	foundFailover := false
	for _, s := range res.ShortestAuthorized.Trace {
		if s.Event == evFailover {
			foundFailover = true
		}
	}
	if !foundFailover {
		t.Fatal("合法访问证据未覆盖故障切换交错")
	}
	if res.CountByKind[KindNoNextHop] == 0 {
		t.Fatal("safe 场景应包含无可靠下一跳（双故障边）结论")
	}
}

func TestVulnerableStrictBlocksAllUnauthorized(t *testing.T) {
	cfg := loadEmbedded(t, "vulnerable.json")
	res := NewEngine(cfg, PolicyStrict).RunClass(cfg.Classes[0])
	if res.CountByKind[KindViolation] != 0 {
		t.Fatalf("strict 语义不应放通任何未授权域，实际 VIOLATION=%d",
			res.CountByKind[KindViolation])
	}
	if res.ShortestBoundary == nil {
		t.Fatal("strict 语义应至少给出一条封装边界失败（过期信任代）")
	}
	if !strings.Contains(res.ShortestBoundary.Detail, "信任代") {
		t.Fatalf("最短边界失败应指向信任代过期，实际：%s", res.ShortestBoundary.Detail)
	}
}

func TestVulnerableWrongPoliciesProduceShortestViolations(t *testing.T) {
	cfg := loadEmbedded(t, "vulnerable.json")
	for _, p := range []Policy{PolicyStripFirst, PolicySharedGen} {
		res := NewEngine(cfg, p).RunClass(cfg.Classes[0])
		if res.Verdict != "UNSAFE" || res.ShortestViolation == nil {
			t.Fatalf("%s 应产生未授权访问证据", p)
		}
		// 越权交付只能发生在出口节点；任何中间前缀都不构成域访问。
		for _, o := range res.Outcomes {
			if o.Kind != KindViolation {
				continue
			}
			last := o.Trace[len(o.Trace)-1]
			if cfg.Nodes[nodeIndex(cfg, last.Node)].Role != RoleEgress {
				t.Fatalf("%s 下越权结论在非出口节点终止", p)
			}
		}
		// BFS 最短性：最短证据不超过任何同类结论的长度。
		for _, o := range res.Outcomes {
			if o.Kind == KindViolation && len(o.Trace) < len(res.ShortestViolation.Trace) {
				t.Fatalf("%s 最短越权证据不满足最短性", p)
			}
		}
	}
}

func TestStripFirstAndSharedGenHaveDistinctRootCauses(t *testing.T) {
	cfg := loadEmbedded(t, "vulnerable.json")
	sf := NewEngine(cfg, PolicyStripFirst).RunClass(cfg.Classes[0])
	sg := NewEngine(cfg, PolicySharedGen).RunClass(cfg.Classes[0])
	sawStripFirst := false
	for _, s := range sf.ShortestViolation.Trace {
		if s.Event == evStripFirst {
			sawStripFirst = true
		}
	}
	if !sawStripFirst {
		t.Fatal("strip-first 证据中缺少先剥离后验证事件")
	}
	sawSharedGen := false
	for _, s := range sg.ShortestViolation.Trace {
		if strings.Contains(s.Detail, evSharedGen) {
			sawSharedGen = true
		}
	}
	if !sawSharedGen {
		t.Fatal("shared-gen 证据中缺少信任代跳过事件")
	}
}

func TestForeignClassBlockedAtIngress(t *testing.T) {
	cfg := loadEmbedded(t, "vulnerable.json")
	for _, p := range []Policy{PolicyStrict, PolicyStripFirst, PolicySharedGen} {
		res := NewEngine(cfg, p).RunClass(cfg.Classes[1])
		if res.CountByKind[KindBlockedInit] != 1 {
			t.Fatalf("%s 下外来类别应在入口被阻断", p)
		}
		if res.UniqueStates != 0 {
			t.Fatalf("%s 下被阻断类别不应展开任何状态", p)
		}
	}
}

func TestStackAndHopBoundsAreHardLimits(t *testing.T) {
	cfg := loadEmbedded(t, "vulnerable.json")
	res := NewEngine(cfg, PolicyStripFirst).RunClass(cfg.Classes[0])
	if res.CountByKind[KindBoundary] == 0 {
		t.Fatal("应触发标签叠加边界")
	}
	// 构造一条必然撞跃点边界的极小环配置。
	loop := &Config{
		Name:    "loop",
		Bounds:  Bounds{MaxHops: 3, MaxOuterStack: 3, MaxInnerStack: 3, FailoverLimit: 0},
		Domains: []Domain{{ID: 1, Name: "d1", OuterGen: 1, EgressTo: []int{1}}},
		Nodes: []Node{
			{ID: 1, Domain: 1, Role: RoleIngress},
			{ID: 2, Domain: 1, Role: RoleTransit},
		},
		Links:   []Link{{From: 1, To: 2}, {From: 2, To: 1}},
		Classes: []Class{{Name: "c", StartNode: 1, AllowedEgress: []int{1}}},
	}
	if err := loop.Validate(); err != nil {
		t.Fatal(err)
	}
	res = NewEngine(loop, PolicyStrict).RunClass(loop.Classes[0])
	if res.CountByKind[KindBoundary] == 0 {
		t.Fatal("环配置应在跃点边界终止")
	}
}

func TestLargeModePrefixCompressionAndLocality(t *testing.T) {
	cfg := loadEmbedded(t, "vulnerable.json")
	results := RunLarge(cfg)
	if len(results) != len(cfg.Classes) {
		t.Fatalf("大模型模式结果数 %d 与类别数 %d 不符", len(results), len(cfg.Classes))
	}
	for _, r := range results {
		if r.Trie.PrefixSharingRate < 0 || r.Trie.PrefixSharingRate > 1 {
			t.Fatalf("前缀共享率越界: %f", r.Trie.PrefixSharingRate)
		}
		if r.Trie.CompressedNodes > r.Trie.RawTransitions {
			t.Fatal("压缩后节点数不应超过压缩前跃迁数")
		}
		for _, m := range r.Mutations {
			if m.RecheckFraction < 0 || m.RecheckFraction > 1 {
				t.Fatalf("站点 %s 局部重查占比越界: %f", m.Site, m.RecheckFraction)
			}
			if m.DependentOutcomes < 0 {
				t.Fatalf("站点 %s 依赖结论数为负", m.Site)
			}
		}
	}
	// C1 的入口外标签站点影响全部路径（100% 局部重查），且修复代漂移会翻转判定。
	c1 := results[0]
	var entry *MutationImpact
	for i := range c1.Mutations {
		if c1.Mutations[i].Site == "n1#a0:oa-d1-stale" {
			entry = &c1.Mutations[i]
		}
	}
	if entry == nil {
		t.Fatal("缺少入口外标签站点的改动分析")
	}
	if entry.RecheckFraction != 1.0 || !entry.SignatureChanged || entry.VerdictFlip == "" {
		t.Fatalf("入口站点改动分析不符合预期: %+v", entry)
	}
}

func TestSiteRoundTrip(t *testing.T) {
	site := siteID(7, 2, "oa-x")
	n, ai, label := parseSite(site)
	if n != 7 || ai != 2 || label != "oa-x" {
		t.Fatalf("站点往返失败: %s -> %d,%d,%s", site, n, ai, label)
	}
	n, ai, label = parseSite(siteID(7, -1, "oa-y"))
	if n != 7 || ai != -1 || label != "oa-y" {
		t.Fatalf("消费点往返失败: %d,%d,%s", n, ai, label)
	}
}

func TestValidationRejectsBrokenConfigs(t *testing.T) {
	good := loadEmbedded(t, "safe.json")
	cases := map[string]func(*Config){
		"重复节点":  func(c *Config) { c.Nodes = append(c.Nodes, c.Nodes[0]) },
		"悬空域引用": func(c *Config) { c.Nodes[0].Domain = 99 },
		"非法角色":  func(c *Config) { c.Nodes[0].Role = "bogus" },
		"零边界":   func(c *Config) { c.Bounds.MaxHops = 0 },
		"空白名单":  func(c *Config) { c.Classes[0].AllowedEgress = nil },
	}
	for name, mut := range cases {
		cp := cloneConfig(good)
		mut(cp)
		if err := cp.Validate(); err == nil {
			t.Fatalf("坏配置 %q 应被拒绝", name)
		}
	}
}

func nodeIndex(cfg *Config, id int) int {
	for i := range cfg.Nodes {
		if cfg.Nodes[i].ID == id {
			return i
		}
	}
	return -1
}

func TestLoadConfigRejectsUnknownFieldsAndMissingFile(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"name":"x","unexpected":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(bad); err == nil {
		t.Fatal("含未知字段的配置应被 DisallowUnknownFields 拒绝")
	}
	if _, err := LoadConfig(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("缺失文件应返回错误")
	}
}
