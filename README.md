# 星枢 · AstralHub 官方扩展市场

本仓库是 **星枢 · AstralHub** 的官方插件与工作流市场索引（同时镜像至腾讯 CNB，国内免代理高速直连）。

## 安全与稳定机制

- **单文件 Ed25519 签名目录**：`market-index` Release 下的 `catalog.signed.json` 将清单与 Ed25519 签名原子封装在同一文件中，附带单调递增 `sequence` 防回滚。
- **不可变版本产物 + SHA-256 强校验**：每个插件 / 工作流版本均发往独立 Release Tag，客户端下载后先核验 `SHA-256` 再热装。
- **社区 PR 投稿**：开发者在 `entries/<game>/<id>.json` 提交元数据 PR，GitHub Actions 自动校验格式、ASCII 文件名、哈希和依赖环，审核合并后统一签名发布并镜像至 CNB。

## 社区投稿方式

1. 将 `.yotta-workflow` 或开源 `.ynp` 插件发布到你自己的仓库 Release，并计算 `SHA-256`；
2. Fork 本仓库，在 `entries/<游戏标识>/` 下新增 JSON 条目文件（参考 `entries/wuwa/`）；
3. 提交 Pull Request，待 CI 体检通过与维护者审核合并后，即可出现在所有星枢客户端的「扩展市场」中。
4. 如需搭建私有/小圈子订阅源，也可直接使用 `cmd/market-tool` 生成自己的 `catalog.signed.json`，由用户在星枢「扩展市场 → 市场源」中添加 HTTPS 订阅链接。
