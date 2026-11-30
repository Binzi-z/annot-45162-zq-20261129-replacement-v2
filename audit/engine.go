package main

import (
	"fmt"
	"sort"
	"strings"
)

// Policy 是核验采用的标签处置语义。
type Policy string

const (
	// PolicyStrict：正确语义——先验证后剥离，外层只信本域本代断言，
	// 内层只信信任表中的 (issuer, gen)。
	PolicyStrict Policy = "strict"
	// PolicyStripFirst：错误语义枚举——节点先剥离外层再做验证，
	// 即“先剥离、后验证”的错序实现。
	PolicyStripFirst Policy = "strip-first"
	// PolicySharedGen：错误语义枚举——外层只核对签发域，
	// 不核对信任代（两层信任代不一致时放行过期代断言）。
	PolicySharedGen Policy = "shared-gen"
)

// 结果类别。
const (
	KindAuthorized  = "AUTHORIZED"   // 合法交付（白名单域）
	KindViolation   = "VIOLATION"    // 未授权域访问（隔离被放行）
	KindBoundary    = "BOUNDARY"     // 失败的封装/递归边界
	KindNoNextHop   = "NO_NEXT_HOP"  // 无可靠下一跳
	KindBlockedInit = "BLOCKED_INIT" // 初始下沉标签在入口即不可信
)

// 事件（可复验的逐跳证据单元）。
const (
	evInitRejected     = "初始下沉标签不被入口域信任"
	evHopLimit         = "达到递归跃点边界"
	evOuterUntrusted   = "外层断言不被本域本代信任"
	evInnerUntrusted   = "内层下沉标签不在域信任表内"
	evStackOverflow    = "标签叠加超过栈深边界"
	evStripEmpty       = "空栈剥离破坏封装边界"
	evEgressAuthorized = "出口交付到授权域"
	evEgressViolation  = "出口交付到未授权域"
	evNoNextHop        = "无可用可靠下一跳"
	evFailover         = "主路故障，使用备用路径"
	evPrimaryBlocked   = "主路故障且故障切换预算已耗尽"
	evForward          = "按链路转发"
	evAction           = "节点本地标签动作"
	evStripFirst       = "错序：先剥离外层再验证"
	evSharedGen        = "信任代核对被跳过，仅核对签发域"
)

// Step 是最短证据中的一跳。
type Step struct {
	Hop       int     `json:"hop"`
	Node      int     `json:"node"`
	Domain    int     `json:"domain"`
	Event     string  `json:"event"`
	Detail    string  `json:"detail,omitempty"`
	OuterTags []Label `json:"outerTags"`
	InnerTags []Label `json:"innerTags"`
	Reroutes  int     `json:"reroutes"`
}

// Outcome 是一条终止路径的核验结论。
type Outcome struct {
	Kind       string   `json:"kind"`
	Detail     string   `json:"detail"`
	Trace      []Step   `json:"trace"`
	RerouteSeq string   `json:"rerouteSeq"` // 交错换路序列，例如 "P->B"
	SiteDeps   []string `json:"siteDeps"`   // 结论依赖到的标签站点
}

// state 是 BFS 的记忆化状态。
type state struct {
	node     int
	outer    []Label
	inner    []Label
	reroutes int
	hops     int
	trace    []Step
	deps     map[string]bool
}

// fingerprint 不含 hops，这是穷举完备性的关键：
// 未来可达性只取决于 (节点, 双标签栈, 已用换路次数)，而先到的同指纹状态跃点更少、
// 剩余跃点预算更多，能覆盖后到状态的一切延伸。故合并后到状态不丢任何合法前缀，
// BFS 层序同时保证最先得到的终止结论即最短证据。
func (s *state) fingerprint() string {
	return fmt.Sprintf("n%d|r%d|%s|%s",
		s.node, s.reroutes, tagStackFP(s.outer), tagStackFP(s.inner))
}

func tagStackFP(st []Label) string {
	if len(st) == 0 {
		return "-"
	}
	parts := make([]string, len(st))
	for i, t := range st {
		parts[i] = fmt.Sprintf("%s@%d(g%d)", t.ID, t.Issuer, t.Gen)
	}
	return strings.Join(parts, ">")
}

func cloneTags(in []Label) []Label {
	if len(in) == 0 {
		return nil
	}
	out := make([]Label, len(in))
	copy(out, in)
	return out
}

func cloneDeps(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in)+2)
	for k := range in {
		out[k] = true
	}
	return out
}

func sortedDeps(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Engine 对单份配置执行有界穷举。
type Engine struct {
	cfg    *Config
	idx    *Index
	policy Policy
}

func NewEngine(cfg *Config, policy Policy) *Engine {
	return &Engine{cfg: cfg, idx: cfg.BuildIndex(), policy: policy}
}

// trustInner 判定域 d 是否接受 (issuer, gen) 的下沉标签。
func (e *Engine) trustInner(d, issuer, gen int) bool {
	dom := e.idx.domain[d]
	for _, t := range dom.Trusts {
		if t.Issuer == issuer && t.Gen == gen {
			return true
		}
	}
	return false
}

// verifyOuter 实现外层断言核验。
// strict / strip-first：节点只信“本域签发 + 信任代==本域当前代”。
// shared-gen（错误语义）：只核对签发域，忽略信任代。
func (e *Engine) verifyOuter(nodeID int, t Label) (bool, string) {
	d := e.idx.domainOf[nodeID]
	dom := e.idx.domain[d]
	if t.Issuer != d {
		return false, fmt.Sprintf("外层 %s 由域 %d 签发，节点 %d 只信本域 %d 的断言",
			t.ID, t.Issuer, nodeID, d)
	}
	if e.policy == PolicySharedGen {
		if t.Gen != dom.OuterGen {
			return true, fmt.Sprintf("%s：外层 %s 代 %d 与本域当前代 %d 不一致仍被放行",
				evSharedGen, t.ID, t.Gen, dom.OuterGen)
		}
		return true, ""
	}
	if t.Gen != dom.OuterGen {
		return false, fmt.Sprintf("外层 %s 信任代 %d 过期，本域 %d 当前代为 %d",
			t.ID, t.Gen, d, dom.OuterGen)
	}
	return true, ""
}

// RunClass 对单个初始类别做有界 BFS，返回全部终止结论与统计量。
func (e *Engine) RunClass(cl Class) *ClassResult {
	res := &ClassResult{ClassName: cl.Name, Policy: string(e.policy)}
	seen := map[string]bool{}
	queue := []*state{{
		node:  cl.StartNode,
		outer: nil,
		inner: cloneTags(cl.InitialInner),
		deps:  map[string]bool{},
	}}

	// 初始下沉标签必须在入口域可信，否则该类别直接被阻断。
	startDom := e.idx.domainOf[cl.StartNode]
	for _, t := range cl.InitialInner {
		if !e.trustInner(startDom, t.Issuer, t.Gen) {
			res.Outcomes = append(res.Outcomes, Outcome{
				Kind: KindBlockedInit,
				Detail: fmt.Sprintf("%s：%s(issuer=%d,gen=%d) 不在域 %d 信任表",
					evInitRejected, t.ID, t.Issuer, t.Gen, startDom),
				Trace: []Step{{
					Hop: 0, Node: cl.StartNode, Domain: startDom,
					Event:     evInitRejected,
					InnerTags: cloneTags(cl.InitialInner),
				}},
				SiteDeps: []string{},
			})
			return res.finalize()
		}
	}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		fp := cur.fingerprint()
		if seen[fp] {
			res.MergedStates++
			// 同指纹状态在更大跃点处重现 = 环路：跃点预算内无法闭合封装，
			// 作为递归边界失败上报（先到状态已占优，无需再次展开）。
			res.add(Outcome{
				Kind: KindBoundary,
				Detail: fmt.Sprintf("状态在节点 %d 重复形成转发环路，跃点预算 %d 内无合法终止",
					cur.node, e.cfg.Bounds.MaxHops),
				Trace: append(copyTrace(cur.trace), Step{
					Hop: cur.hops, Node: cur.node,
					Domain: e.idx.domainOf[cur.node], Event: evHopLimit,
					Detail:    "重复状态：" + fp,
					OuterTags: cloneTags(cur.outer), InnerTags: cloneTags(cur.inner),
					Reroutes: cur.reroutes,
				}),
				SiteDeps: sortedDeps(cur.deps),
			})
			continue
		}
		seen[fp] = true
		res.UniqueStates++

		// 递归跃点硬边界。
		if cur.hops >= e.cfg.Bounds.MaxHops {
			res.add(Outcome{
				Kind: KindBoundary,
				Detail: fmt.Sprintf("%s（上限 %d）于节点 %d",
					evHopLimit, e.cfg.Bounds.MaxHops, cur.node),
				Trace: append(copyTrace(cur.trace), Step{
					Hop: cur.hops, Node: cur.node,
					Domain: e.idx.domainOf[cur.node], Event: evHopLimit,
					OuterTags: cloneTags(cur.outer), InnerTags: cloneTags(cur.inner),
					Reroutes: cur.reroutes,
				}),
				SiteDeps: sortedDeps(cur.deps),
			})
			continue
		}

		node := e.idx.node[cur.node]
		if node.Role == RoleEgress {
			e.handleEgress(cur, cl, &queue, res)
			continue
		}
		e.handleTransit(cur, node, &queue, res)
	}
	return res.finalize()
}

// handleEgress 处理出口：外层先验证后剥离，再判定交付目的域。
func (e *Engine) handleEgress(cur *state, cl Class, queue *[]*state, res *ClassResult) {
	dom := e.idx.domain[e.idx.domainOf[cur.node]]
	trace := copyTrace(cur.trace)
	outer := cloneTags(cur.outer)
	inner := cloneTags(cur.inner)

	// 错序语义：到达即剥本域外标签（外域外标签仍透明携带），验证因此全部落空。
	if e.policy == PolicyStripFirst && len(outer) > 0 {
		stripped := 0
		for len(outer) > 0 && outer[len(outer)-1].Issuer == dom.ID {
			stripped++
			outer = outer[:len(outer)-1]
		}
		if stripped > 0 {
			trace = append(trace, Step{
				Hop: cur.hops, Node: cur.node, Domain: dom.ID, Event: evStripFirst,
				Detail:    fmt.Sprintf("未验证即剥离 %d 个本域外标签，外域外标签透明携带", stripped),
				OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
			})
		}
	} else {
		// 正确语义：栈顶若为本域断言则先验证后剥离；外域外断言透明携带、不在此点处理。
		for len(outer) > 0 {
			top := outer[len(outer)-1]
			if top.Issuer != dom.ID {
				break
			}
			ok, why := e.verifyOuter(cur.node, top)
			trace = append(trace, Step{
				Hop: cur.hops, Node: cur.node, Domain: dom.ID,
				Event: "外层断言验证", Detail: labelWhy(top, ok, why),
				OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
			})
			if !ok {
				res.add(Outcome{
					Kind: KindBoundary,
					Detail: fmt.Sprintf("%s于出口节点 %d：%s",
						evOuterUntrusted, cur.node, why),
					Trace:    trace,
					SiteDeps: sortedDeps(cur.deps),
				})
				return
			}
			outer = outer[:len(outer)-1] // 鉴权完成，剥离扩展标签
			cur.deps[siteID(cur.node, -1, top.ID)] = true
		}
	}
	// 出口仍残留外层标签（外域封装未在本出口闭合）= 封装边界失败。
	if len(outer) > 0 {
		trace = append(trace, Step{
			Hop: cur.hops, Node: cur.node, Domain: dom.ID,
			Event:     evOuterUntrusted,
			Detail:    fmt.Sprintf("出口残留 %d 枚非本域外标签，外层封装未闭合", len(outer)),
			OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
		})
		res.add(Outcome{
			Kind:     KindBoundary,
			Detail:   fmt.Sprintf("外层封装边界失败：出口节点 %d 残留外域外标签", cur.node),
			Trace:    trace,
			SiteDeps: sortedDeps(cur.deps),
		})
		return
	}

	// 出口处对内层下沉标签做信任表复核。
	for _, t := range inner {
		if !e.trustInner(dom.ID, t.Issuer, t.Gen) {
			trace = append(trace, Step{
				Hop: cur.hops, Node: cur.node, Domain: dom.ID,
				Event: evInnerUntrusted,
				Detail: fmt.Sprintf("%s(issuer=%d,gen=%d) 不在域 %d 信任表",
					t.ID, t.Issuer, t.Gen, dom.ID),
				OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
			})
			res.add(Outcome{
				Kind:     KindBoundary,
				Detail:   fmt.Sprintf("%s于出口节点 %d", evInnerUntrusted, cur.node),
				Trace:    trace,
				SiteDeps: sortedDeps(cur.deps),
			})
			return
		}
	}

	// 出口按网关 EgressTo 清单枚举每个可交付目的域，逐项对照类别白名单。
	if len(dom.EgressTo) == 0 {
		res.add(Outcome{
			Kind: KindBoundary,
			Detail: fmt.Sprintf("出口节点 %d 所在域 %d 未声明任何可交付目的域，封装无合法闭合出口",
				cur.node, dom.ID),
			Trace: append(trace, Step{
				Hop: cur.hops, Node: cur.node, Domain: dom.ID, Event: evOuterUntrusted,
				Detail:    "无 EgressTo 目的域",
				OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
			}),
			SiteDeps: sortedDeps(cur.deps),
		})
		return
	}
	for _, target := range dom.EgressTo {
		allowed := false
		for _, d := range cl.AllowedEgress {
			if d == target {
				allowed = true
				break
			}
		}
		kind := KindAuthorized
		event := evEgressAuthorized
		detail := fmt.Sprintf("交付到目的域 %d：在类别 %q 白名单 %v 内",
			target, cl.Name, cl.AllowedEgress)
		if !allowed {
			kind = KindViolation
			event = evEgressViolation
			detail = fmt.Sprintf("交付到目的域 %d：不在类别 %q 白名单 %v，隔离的内层路由被放行",
				target, cl.Name, cl.AllowedEgress)
		}
		perTarget := append(copyTrace(trace), Step{
			Hop: cur.hops, Node: cur.node, Domain: dom.ID, Event: event, Detail: detail,
			OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
		})
		res.add(Outcome{Kind: kind, Detail: detail, Trace: perTarget, SiteDeps: sortedDeps(cur.deps)})
	}
}

// handleTransit 处理中间/入口节点：外层核验剥离、本地动作、链路枚举。
func (e *Engine) handleTransit(cur *state, node *Node, queue *[]*state, res *ClassResult) {
	dom := e.idx.domain[node.Domain]
	trace := copyTrace(cur.trace)
	outer := cloneTags(cur.outer)
	inner := cloneTags(cur.inner)
	deps := cloneDeps(cur.deps)

	if e.policy == PolicyStripFirst {
		// 错误语义：先剥后验——本域外断言在验证之前已消失；外域外标签透明携带。
		if len(outer) > 0 && outer[len(outer)-1].Issuer == dom.ID {
			stripped := 0
			for len(outer) > 0 && outer[len(outer)-1].Issuer == dom.ID {
				t := outer[len(outer)-1]
				deps[siteID(node.ID, -1, t.ID)] = true
				outer = outer[:len(outer)-1]
				stripped++
			}
			trace = append(trace, Step{
				Hop: cur.hops, Node: node.ID, Domain: dom.ID, Event: evStripFirst,
				Detail:    fmt.Sprintf("未验证即剥离 %d 个本域外标签", stripped),
				OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
			})
		}
	} else {
		// 正确语义：本域栈顶先验证后剥离；外域外断言透明携带。
		for len(outer) > 0 {
			top := outer[len(outer)-1]
			if top.Issuer != dom.ID {
				break
			}
			ok, why := e.verifyOuter(node.ID, top)
			trace = append(trace, Step{
				Hop: cur.hops, Node: node.ID, Domain: dom.ID,
				Event: "外层断言验证", Detail: labelWhy(top, ok, why),
				OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
			})
			if !ok {
				res.add(Outcome{
					Kind:   KindBoundary,
					Detail: fmt.Sprintf("%s于节点 %d：%s", evOuterUntrusted, node.ID, why),
					Trace:  trace, SiteDeps: sortedDeps(deps),
				})
				return
			}
			outer = outer[:len(outer)-1]
			deps[siteID(node.ID, -1, top.ID)] = true
		}
	}

	// 本地标签动作（pushOuter/pushInner/stripOuter，按配置顺序）。
	for ai, act := range node.Actions {
		site := siteID(node.ID, ai, act.LabelID)
		deps[site] = true
		switch act.Type {
		case ActPushOuter:
			if len(outer) >= e.cfg.Bounds.MaxOuterStack {
				res.add(Outcome{
					Kind: KindBoundary,
					Detail: fmt.Sprintf("%s：节点 %d 压入 %s 时外层栈已达 %d 层",
						evStackOverflow, node.ID, act.LabelID, e.cfg.Bounds.MaxOuterStack),
					Trace: append(trace, Step{
						Hop: cur.hops, Node: node.ID, Domain: dom.ID, Event: evStackOverflow,
						OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
					}),
					SiteDeps: sortedDeps(deps),
				})
				return
			}
			outer = append(outer, Label{
				ID: act.LabelID, Layer: LayerOuter, Issuer: dom.ID, Gen: act.Gen,
			})
			trace = append(trace, Step{
				Hop: cur.hops, Node: node.ID, Domain: dom.ID, Event: evAction,
				Detail:    fmt.Sprintf("pushOuter %s(issuer=%d,gen=%d)", act.LabelID, dom.ID, act.Gen),
				OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
			})
		case ActPushInner:
			if len(inner) >= e.cfg.Bounds.MaxInnerStack {
				res.add(Outcome{
					Kind: KindBoundary,
					Detail: fmt.Sprintf("%s：节点 %d 压入 %s 时内层栈已达 %d 层",
						evStackOverflow, node.ID, act.LabelID, e.cfg.Bounds.MaxInnerStack),
					Trace: append(trace, Step{
						Hop: cur.hops, Node: node.ID, Domain: dom.ID, Event: evStackOverflow,
						OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
					}),
					SiteDeps: sortedDeps(deps),
				})
				return
			}
			inner = append(inner, Label{
				ID: act.LabelID, Layer: LayerInner, Issuer: act.Issuer, Gen: act.Gen,
			})
			trace = append(trace, Step{
				Hop: cur.hops, Node: node.ID, Domain: dom.ID, Event: evAction,
				Detail:    fmt.Sprintf("pushInner %s(issuer=%d,gen=%d)", act.LabelID, act.Issuer, act.Gen),
				OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
			})
		case ActStripOuter:
			if len(outer) == 0 {
				res.add(Outcome{
					Kind: KindBoundary,
					Detail: fmt.Sprintf("%s：节点 %d 在外层空栈上执行 stripOuter(%s)",
						evStripEmpty, node.ID, act.LabelID),
					Trace: append(trace, Step{
						Hop: cur.hops, Node: node.ID, Domain: dom.ID, Event: evStripEmpty,
						OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
					}),
					SiteDeps: sortedDeps(deps),
				})
				return
			}
			top := outer[len(outer)-1]
			if e.policy == PolicyStripFirst {
				// 错序语义：剥离点不做任何核验，连外域外标签也照剥——封装在此点失守。
				outer = outer[:len(outer)-1]
				trace = append(trace, Step{
					Hop: cur.hops, Node: node.ID, Domain: dom.ID, Event: evStripFirst,
					Detail: fmt.Sprintf("剥离点未核验即弹出 %s（issuer=%d）",
						top.ID, top.Issuer),
					OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
				})
				continue
			}
			// strict / shared-gen：剥离点只能移除本域可核验的外层断言。
			if top.Issuer != dom.ID {
				res.add(Outcome{
					Kind: KindBoundary,
					Detail: fmt.Sprintf("剥离点越过封装边界：节点 %d（域 %d）试图剥除外域 %d 的外标签 %s",
						node.ID, dom.ID, top.Issuer, top.ID),
					Trace: append(trace, Step{
						Hop: cur.hops, Node: node.ID, Domain: dom.ID, Event: evOuterUntrusted,
						Detail:    fmt.Sprintf("拒绝剥除外域 %d 标签 %s", top.Issuer, top.ID),
						OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
					}),
					SiteDeps: sortedDeps(deps),
				})
				return
			}
			ok, why := e.verifyOuter(node.ID, top)
			trace = append(trace, Step{
				Hop: cur.hops, Node: node.ID, Domain: dom.ID,
				Event:     "外层断言验证",
				Detail:    labelWhy(top, ok, why),
				OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
			})
			if !ok {
				res.add(Outcome{
					Kind:     KindBoundary,
					Detail:   fmt.Sprintf("剥离点核验失败于节点 %d：%s", node.ID, why),
					Trace:    trace,
					SiteDeps: sortedDeps(deps),
				})
				return
			}
			outer = outer[:len(outer)-1]
			trace = append(trace, Step{
				Hop: cur.hops, Node: node.ID, Domain: dom.ID, Event: evAction,
				Detail:    fmt.Sprintf("stripOuter 弹出 %s", top.ID),
				OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
			})
		}
	}

	// 链路枚举（交错换路）：
	//   主路正常     -> 直接候选，不消耗切换预算
	//   主路故障     -> 不可穿越，仅作为“故障已发生”的证据
	//   备用正常     -> 候选，但消耗 1 次切换预算（预算耗尽则记无可靠下一跳）
	//   备用故障     -> 无可靠下一跳
	links := e.idx.adj[node.ID]
	workingPrimary, failedPrimary, backupOK, backupFailed := splitLinks(links)
	for _, lk := range failedPrimary {
		trace = append(trace, Step{
			Hop: cur.hops, Node: node.ID, Domain: dom.ID, Event: evFailover,
			Detail:    fmt.Sprintf("主路 ->%d 故障", lk.To),
			OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
		})
	}
	candidates := 0
	for _, lk := range workingPrimary {
		e.enqueue(cur, lk, 0, trace, outer, inner, deps, queue)
		candidates++
	}
	for _, lk := range backupFailed {
		res.add(Outcome{
			Kind:   KindNoNextHop,
			Detail: fmt.Sprintf("%s：节点 %d 备用链路 ->%d 故障", evNoNextHop, node.ID, lk.To),
			Trace: append(copyTrace(trace), Step{
				Hop: cur.hops, Node: node.ID, Domain: dom.ID, Event: evNoNextHop,
				Detail:    fmt.Sprintf("备用链路 ->%d 同样故障", lk.To),
				OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
			}),
			SiteDeps: sortedDeps(deps),
		})
	}
	for _, lk := range backupOK {
		if cur.reroutes >= e.cfg.Bounds.FailoverLimit {
			res.add(Outcome{
				Kind: KindNoNextHop,
				Detail: fmt.Sprintf("%s：节点 %d 仅剩备用 ->%d，但故障切换预算 %d 已耗尽",
					evNoNextHop, node.ID, lk.To, e.cfg.Bounds.FailoverLimit),
				Trace: append(copyTrace(trace), Step{
					Hop: cur.hops, Node: node.ID, Domain: dom.ID, Event: evPrimaryBlocked,
					OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
				}),
				SiteDeps: sortedDeps(deps),
			})
			continue
		}
		e.enqueue(cur, lk, 1, trace, outer, inner, deps, queue)
		candidates++
	}
	if candidates == 0 {
		res.add(Outcome{
			Kind:   KindNoNextHop,
			Detail: fmt.Sprintf("%s：节点 %d 不存在任何可用邻接链路", evNoNextHop, node.ID),
			Trace: append(copyTrace(trace), Step{
				Hop: cur.hops, Node: node.ID, Domain: dom.ID, Event: evNoNextHop,
				OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: cur.reroutes,
			}),
			SiteDeps: sortedDeps(deps),
		})
	}
}

// splitLinks 把邻接边按主/备与故障状态分箱。
func splitLinks(links []Link) (workingPrimary, failedPrimary, backupOK, backupFailed []Link) {
	for _, lk := range links {
		switch {
		case lk.Backup && lk.Failed:
			backupFailed = append(backupFailed, lk)
		case lk.Backup:
			backupOK = append(backupOK, lk)
		case lk.Failed:
			failedPrimary = append(failedPrimary, lk)
		default:
			workingPrimary = append(workingPrimary, lk)
		}
	}
	return
}

// enqueue 生成沿 lk 的下一状态；cost 为该链路消耗的故障切换次数。
func (e *Engine) enqueue(cur *state, lk Link, cost int, trace []Step,
	outer, inner []Label, deps map[string]bool, queue *[]*state) {
	next := &state{
		node: lk.To, outer: cloneTags(outer), inner: cloneTags(inner),
		reroutes: cur.reroutes + cost, hops: cur.hops + 1,
		trace: copyTrace(trace), deps: cloneDeps(deps),
	}
	detail := linkText(lk)
	if cost > 0 {
		detail = fmt.Sprintf("消耗 %d 次切换预算，改走%s", cost, detail)
	}
	next.trace = append(next.trace, Step{
		Hop: next.hops, Node: lk.To, Domain: e.idx.domainOf[lk.To],
		Event: evForward, Detail: detail,
		OuterTags: cloneTags(outer), InnerTags: cloneTags(inner), Reroutes: next.reroutes,
	})
	*queue = append(*queue, next)
}

// ClassResult 汇总一个类别的穷举结果。
type ClassResult struct {
	ClassName    string    `json:"className"`
	Policy       string    `json:"policy"`
	Outcomes     []Outcome `json:"outcomes"`
	UniqueStates int       `json:"uniqueStates"`
	MergedStates int       `json:"mergedStates"`
	// 统计视图
	CountByKind        map[string]int `json:"countByKind"`
	Interleavings      []string       `json:"interleavings"`
	Verdict            string         `json:"verdict"`
	ShortestAuthorized *Outcome       `json:"shortestAuthorized,omitempty"`
	ShortestViolation  *Outcome       `json:"shortestViolation,omitempty"`
	ShortestBoundary   *Outcome       `json:"shortestBoundary,omitempty"`
	ShortestNoNextHop  *Outcome       `json:"shortestNoNextHop,omitempty"`
}

func (r *ClassResult) add(o Outcome) {
	r.Outcomes = append(r.Outcomes, o)
}

func (r *ClassResult) finalize() *ClassResult {
	r.CountByKind = map[string]int{}
	interSet := map[string]bool{}
	for i := range r.Outcomes {
		o := &r.Outcomes[i]
		r.CountByKind[o.Kind]++
		if o.RerouteSeq == "" {
			o.RerouteSeq = rerouteSeq(o.Trace)
		}
		if o.RerouteSeq != "" && o.RerouteSeq != "P" {
			interSet[o.RerouteSeq] = true
		}
		switch o.Kind {
		case KindAuthorized:
			if r.ShortestAuthorized == nil || len(o.Trace) < len(r.ShortestAuthorized.Trace) {
				cp := *o
				r.ShortestAuthorized = &cp
			}
		case KindViolation:
			if r.ShortestViolation == nil || len(o.Trace) < len(r.ShortestViolation.Trace) {
				cp := *o
				r.ShortestViolation = &cp
			}
		case KindBoundary:
			if r.ShortestBoundary == nil || len(o.Trace) < len(r.ShortestBoundary.Trace) {
				cp := *o
				r.ShortestBoundary = &cp
			}
		case KindNoNextHop:
			if r.ShortestNoNextHop == nil || len(o.Trace) < len(r.ShortestNoNextHop.Trace) {
				cp := *o
				r.ShortestNoNextHop = &cp
			}
		}
	}
	if r.CountByKind[KindViolation] > 0 {
		r.Verdict = "UNSAFE"
	} else {
		r.Verdict = "SAFE"
	}
	for k := range interSet {
		r.Interleavings = append(r.Interleavings, k)
	}
	sort.Strings(r.Interleavings)
	return r
}

func rerouteSeq(trace []Step) string {
	seq := []string{}
	last := 0
	for _, s := range trace {
		if s.Reroutes > last {
			seq = append(seq, "P->B")
			last = s.Reroutes
		}
	}
	if len(seq) == 0 {
		return "P"
	}
	return strings.Join(seq, ",")
}

func copyTrace(in []Step) []Step {
	if len(in) == 0 {
		return nil
	}
	out := make([]Step, len(in))
	copy(out, in)
	return out
}

func labelWhy(t Label, ok bool, why string) string {
	if ok {
		if why != "" {
			return why
		}
		return fmt.Sprintf("接受 %s(issuer=%d,gen=%d)", t.ID, t.Issuer, t.Gen)
	}
	return "拒绝：" + why
}

func linkText(lk Link) string {
	tag := "主用"
	if lk.Backup {
		tag = "备用"
	}
	return fmt.Sprintf("%s链路 ->%d", tag, lk.To)
}

// siteID 给“节点上的一处标签配置”分配稳定站点编号。
// actionIndex < 0 表示出口/验证阶段对既有外层标签的消费点。
func siteID(nodeID, actionIndex int, labelID string) string {
	if actionIndex < 0 {
		return fmt.Sprintf("n%d#consume:%s", nodeID, labelID)
	}
	return fmt.Sprintf("n%d#a%d:%s", nodeID, actionIndex, labelID)
}
