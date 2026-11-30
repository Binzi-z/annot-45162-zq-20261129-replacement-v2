题面见 `task/PROMPT.txt`。仓库包含合成输入和对应的输入检查。

离线核验器位于 [`audit/`](audit/README.md)：仅用 Go 标准库、无抓包无网络调用，
对两层虚构封装做有界穷举（小模型模式）与前缀压缩/单点改动局部重查（大模型模式）。
复现：`go test ./...` 后在 `audit/` 下执行 `go run .`，报告写入 `audit/reports/`。
