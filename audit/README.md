# 两层虚构封装 · 只读离线核验器（Windows / Go 标准库）

针对演练出口网关“两层虚构封装、外层鉴权后剥离扩展标签”的改配置风险，
在**纯内存合成模型**上预判：中间节点是否会把原本隔离的内层路由放行到未授权域。

- 仅使用 Go 标准库（`encoding/json`、`embed`、`flag`、`go/parser` 等），**无第三方依赖**
- **无抓包、无网络调用**：不导入 `net` 族任何包；`audit_test.go` 的
  `TestOfflineImports` 用 `go/parser` 静态扫描全部非测试源文件，出现网络/抓包/第三方导入即测试失败
- 只读输入：配置经 `os.ReadFile`/`embed` 读入，程序只写 `reports/` 下的报告，不回写任何输入

## 信任模型

| 层 | 载体 | 节点采信条件 |
| --- | --- | --- |
| 外层扩展标签 | `pushOuter`，字段 `(issuer=本域, gen)` | 节点**只信本域签发且信任代等于本域当前代**的断言；鉴权完成后剥离 |
| 内层下沉标签 | `pushInner`，字段 `(issuer, gen)` | 仅当 `(issuer, gen)` 命中本域 `trusts` 信任表；由前跳受信域建立 |

- 外域外标签在非签发域节点**透明携带**，只能在签发域执行点验证后剥离；
  出口若残留外域外标签 = 外层封装未闭合（BOUNDARY）。
- 链路分主用/备用，`failed` 标记故障；一条路径的故障切换次数受 `failoverLimit` 约束。
- 四个硬边界：`maxHops`（递归跃点）、`maxOuterStack`、`maxInnerStack`（标签叠加）、
  `failoverLimit`（交错换路）。同指纹状态重复即判转发环路并按递归边界上报。

## 三种处置语义（小模型枚举的三类实现偏差）

1. `strict` 正确语义：**先验证后剥离**，外层校签发域+信任代，内层校信任表。
2. `strip-first` 错误语义：节点**先剥离再验证**，剥离点不核验（含外域外标签），封装在剥离点失守。
3. `shared-gen` 错误语义：外层**只校签发域、跳过信任代**，两层信任代不一致时过期代断言被放行。

## 核验算法

- 有界 BFS 穷举 `(节点, 外层栈, 内层栈, 已切换次数)` 状态空间，按
  `(节点, 换路次数, 双栈指纹)` 记忆化；BFS 层序保证**最短证据**天然可复验。
- 域访问只在 `egress` 节点成立：出口枚举网关 `egressTo` 每个目的域，对照类别
  `allowedEgressDomains` 白名单逐项判定 AUTHORIZED / VIOLATION；
  任何中间前缀都不构成域访问（有测试锁定）。
- 终止结论五类：`AUTHORIZED`、`VIOLATION`、`BOUNDARY`、`NO_NEXT_HOP`、`BLOCKED_INIT`。

大模型模式额外做两件事：

- **前缀压缩**：把全部终止路径的逐跳事件插入 Trie，统计压缩前跃迁数、压缩后树节点数与共享率。
- **改一处标签的局部重查**：为每个标签站点统计基线中依赖它的结论数（即必须重查的集合）、
  重查占比；深拷贝配置对该站点做单点改动后完整重跑，给出类别签名变化与 SAFE/UNSAFE 判定翻转。

## 复现步骤（PowerShell）

```powershell
# 在仓库根目录
go vet ./...
go test ./...                 # 含根目录自带 fixture_test.go 与 audit 全部性质测试
cd audit
go run .                      # 默认跑内嵌 safe / vulnerable 两套场景，报告写入 reports/
go run . -mode small          # 只做小模型穷举枚举
go run . -mode large          # 只做前缀压缩+局部重查
go run . -config <你的配置.json> -out reports
```

## 内嵌场景与核验结论

### safe.json（配置正确的基线）

- strict / strip-first / shared-gen 三语义均 **SAFE**，无任何 VIOLATION。
- 给出最短**合法**访问证据（经一次主→备交错后在出口交付授权域 D2）。
- 覆盖无可靠下一跳：主路与备用边双故障时输出 NO_NEXT_HOP。

### vulnerable.json（改配置漂移）

- `strict`：过期信任代外断言在出口/剥离点被拒（BOUNDARY），无越权；外来类别 C2
  因初始下沉标签不在入口信任表，零状态展开即 BLOCKED_INIT。
- `strip-first` 与 `shared-gen`：均 **UNSAFE**，各自给出到受限域 D3 的最短越权证据，
  根因事件不同（先剥后验 / 跳过信任代），并有栈深越界、无可靠下一跳等边界结论。
- 大模型模式：修复入口过期信任代（单点 gen 2→3）后 strict 判定 **SAFE→UNSAFE**——
  边界拦截此前掩盖了出口 `egressTo` 过宽（含 D3）的下游缺陷；该站点局部重查占比 100%。

## 输入 schema 摘要

`bounds / domains(outerGen,trusts[(issuer,gen)],egressTo) / nodes(domain,role,actions) /
links(backup,failed) / classes(startNode,initialInnerLabels,allowedEgressDomains)`；
动作类型 `pushOuter | pushInner | stripOuter`，角色 `ingress | transit | egress`。
`LoadConfig` 开启 `DisallowUnknownFields`，并对所有引用闭合、枚举合法、边界为正做校验。
