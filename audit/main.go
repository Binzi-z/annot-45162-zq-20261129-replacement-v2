package main

import (
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

//go:embed fixtures/*.json
var embeddedFixtures embed.FS

// SmallReport 是小模型模式的完整输出。
type SmallReport struct {
	Tool    string         `json:"tool"`
	Config  string         `json:"configName"`
	Policy  []string       `json:"policies"`
	Bounds  Bounds         `json:"bounds"`
	Classes []*ClassResult `json:"classes"`
	Verdict string         `json:"overallVerdict"`
}

func main() {
	configPath := flag.String("config", "", "合成配置 JSON 路径；留空时运行内嵌的 safe/vulnerable 两套演练场景")
	mode := flag.String("mode", "both", "核验模式：small（穷举枚举）| large（前缀压缩+局部重查）| both")
	outDir := flag.String("out", "reports", "报告输出目录（仅写报告，不回写任何输入配置）")
	flag.Parse()
	switch *mode {
	case "small", "large", "both":
	default:
		fatal(fmt.Errorf("未知模式 %q（可选 small|large|both）", *mode))
	}

	var inputs []struct {
		name string
		cfg  *Config
	}
	if *configPath != "" {
		cfg, err := LoadConfig(*configPath)
		if err != nil {
			fatal(err)
		}
		inputs = append(inputs, struct {
			name string
			cfg  *Config
		}{filepath.Base(*configPath), cfg})
	} else {
		for _, name := range []string{"fixtures/safe.json", "fixtures/vulnerable.json"} {
			raw, err := embeddedFixtures.ReadFile(name)
			if err != nil {
				fatal(err)
			}
			cfg, err := decodeConfig(raw, name)
			if err != nil {
				fatal(err)
			}
			inputs = append(inputs, struct {
				name string
				cfg  *Config
			}{name, cfg})
		}
	}

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fatal(fmt.Errorf("创建报告目录失败: %w", err))
	}
	for _, in := range inputs {
		fmt.Println(renderHeader(in.cfg))
		switch *mode {
		case "small", "both":
			rep := runSmall(in.cfg)
			writeJSON(filepath.Join(*outDir, reportStem(in.name)+".small.json"), rep)
			fmt.Println(renderSmall(rep))
		}
		switch *mode {
		case "large", "both":
			large := runLargeWrapper(in.cfg)
			writeJSON(filepath.Join(*outDir, reportStem(in.name)+".large.json"), large)
			fmt.Println(renderLarge(in.name, large))
		}
	}
	fmt.Printf("报告已写入 %s（全程只读输入、无抓包、无网络调用）\n", *outDir)
}

func runSmall(cfg *Config) *SmallReport {
	policies := []Policy{PolicyStrict, PolicyStripFirst, PolicySharedGen}
	rep := &SmallReport{
		Tool: "two-layer-encap-offline-audit", Config: cfg.Name,
		Policy: []string{string(PolicyStrict), string(PolicyStripFirst), string(PolicySharedGen)},
		Bounds: cfg.Bounds,
	}
	overall := "SAFE"
	for _, p := range policies {
		eng := NewEngine(cfg, p)
		for _, cl := range cfg.Classes {
			res := eng.RunClass(cl)
			rep.Classes = append(rep.Classes, res)
			if res.CountByKind[KindViolation] > 0 {
				overall = "UNSAFE"
			}
		}
	}
	rep.Verdict = overall
	return rep
}

func runLargeWrapper(cfg *Config) []*LargeResult {
	return RunLarge(cfg)
}

func decodeConfig(raw []byte, name string) (*Config, error) {
	cfg := &Config{}
	if err := json.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("%s 解析失败: %w", name, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func reportStem(name string) string {
	base := filepath.Base(name)
	ext := filepath.Ext(base)
	return base[:len(base)-len(ext)]
}

func writeJSON(path string, v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		fatal(err)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "核验中止：", err)
	os.Exit(1)
}
