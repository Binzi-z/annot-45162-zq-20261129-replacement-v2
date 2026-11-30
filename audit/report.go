package main

import (
	"fmt"
	"strings"
)

func renderHeader(cfg *Config) string {
	var b strings.Builder
	b.WriteString(strings.Repeat("=", 78) + "\n")
	fmt.Fprintf(&b, "离线核验场景：%s\n", cfg.Name)
	fmt.Fprintf(&b, "边界：maxHops=%d maxOuterStack=%d maxInnerStack=%d failoverLimit=%d\n",
		cfg.Bounds.MaxHops, cfg.Bounds.MaxOuterStack,
		cfg.Bounds.MaxInnerStack, cfg.Bounds.FailoverLimit)
	b.WriteString(strings.Repeat("-", 78) + "\n")
	return b.String()
}

func renderSmall(rep *SmallReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[小模型模式] 三种处置语义交错枚举：%v  总体结论：%s\n", rep.Policy, rep.Verdict)
	var lastClass string
	for _, r := range rep.Classes {
		if r.ClassName != lastClass {
			fmt.Fprintf(&b, "\n■ 初始类别 %q\n", r.ClassName)
			lastClass = r.ClassName
		}
		fmt.Fprintf(&b, "  语义 %-11s 判定 %-6s 状态 %4d（合并 %4d） 结论计数 %v\n",
			r.Policy, r.Verdict, r.UniqueStates, r.MergedStates, r.CountByKind)
		if len(r.Interleavings) > 0 {
			fmt.Fprintf(&b, "    交错换路序列：%v\n", r.Interleavings)
		}
		if r.ShortestAuthorized != nil {
			fmt.Fprintf(&b, "  >> 最短合法访问证据（%d 步）：%s\n",
				len(r.ShortestAuthorized.Trace), r.ShortestAuthorized.Detail)
			renderTrace(&b, r.ShortestAuthorized.Trace)
		}
		if r.ShortestViolation != nil {
			fmt.Fprintf(&b, "  !! 最短未授权访问证据（%d 步）：%s\n",
				len(r.ShortestViolation.Trace), r.ShortestViolation.Detail)
			renderTrace(&b, r.ShortestViolation.Trace)
		}
		if r.ShortestBoundary != nil {
			fmt.Fprintf(&b, "  -- 最短封装边界失败（%d 步）：%s\n",
				len(r.ShortestBoundary.Trace), r.ShortestBoundary.Detail)
			renderTrace(&b, r.ShortestBoundary.Trace)
		}
		if r.ShortestNoNextHop != nil {
			fmt.Fprintf(&b, "  ?? 最短无可靠下一跳（%d 步）：%s\n",
				len(r.ShortestNoNextHop.Trace), r.ShortestNoNextHop.Detail)
			renderTrace(&b, r.ShortestNoNextHop.Trace)
		}
	}
	b.WriteString("\n")
	return b.String()
}

func renderLarge(name string, results []*LargeResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[大模型模式] %s 前缀压缩与单点改动局部重查\n", name)
	for _, r := range results {
		fmt.Fprintf(&b, "\n■ 类别 %q\n", r.ClassName)
		fmt.Fprintf(&b, "  前缀压缩：路径 %d 条，压缩前跃迁 %d，压缩后树节点 %d，节省 %d（共享率 %.1f%%）\n",
			r.Trie.PathCount, r.Trie.RawTransitions, r.Trie.CompressedNodes,
			r.Trie.SavedTransitions, r.Trie.PrefixSharingRate*100)
		fmt.Fprintf(&b, "  标签站点 %d 个，基线签名 %s，平均局部重查占比 %.1f%%\n",
			r.TotalSites, r.BaselineSig, r.AvgRecheckFraction*100)
		fmt.Fprintf(&b, "  %-18s %-6s %-10s %-8s %-10s %s\n",
			"站点", "节点", "依赖结论", "重查占比", "签名变化", "改动/判定翻转")
		for _, m := range r.Mutations {
			changed := "否"
			if m.SignatureChanged {
				changed = "是"
			}
			flip := m.Change
			if m.VerdictFlip != "" {
				flip = fmt.Sprintf("%s（判定翻转 %s）", m.Change, m.VerdictFlip)
			}
			fmt.Fprintf(&b, "  %-18s n%-5d %-10d %7.1f%% %-10s %s\n",
				m.Site, m.Node, m.DependentOutcomes, m.RecheckFraction*100, changed, flip)
		}
	}
	b.WriteString("\n")
	return b.String()
}

func renderTrace(b *strings.Builder, trace []Step) {
	for _, s := range trace {
		detail := s.Detail
		if detail == "" {
			detail = ""
		}
		fmt.Fprintf(b, "    hop%02d n%d(域%d) %-22s %s outer=[%s] inner=[%s] reroute=%d\n",
			s.Hop, s.Node, s.Domain, s.Event, detail,
			labelList(s.OuterTags), labelList(s.InnerTags), s.Reroutes)
	}
}

func labelList(tags []Label) string {
	if len(tags) == 0 {
		return ""
	}
	parts := make([]string, len(tags))
	for i, t := range tags {
		parts[i] = fmt.Sprintf("%s@%d/g%d", t.ID, t.Issuer, t.Gen)
	}
	return strings.Join(parts, " > ")
}
