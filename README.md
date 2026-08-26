# TraffMonetizer on Back4app (free container) — NO PROXY edition

把 TraffMonetizer CLI 容器化，部署到 Back4app Containers 免费档做拉流测试。
**本版本不含任何代理逻辑**（无 gost / 无 /etc/hosts 改写 / 无 TM_PROXY），
cli 直接走 Back4app 自身出网，已验证可上线赚钱。

## 镜像入口
- 上游 `traffmonetizer/cli_v2` 的真实二进制是 `/usr/local/bin/cli`（Rust musl 静态编译）。
- 运行参数：`start accept --token <TOKEN>`。
- 本 Dockerfile 用 alpine 重新打包，仅为了让容器有 `/bin/sh`，从而支持从运行时环境变量 `TM_TOKEN` 注入 token（不把 token 写进 git）。

## 部署步骤（GitHub → Back4app）
1. 登录 https://dashboard.back4app.com/ （Google / GitHub）。
2. New App → **Containers as a Service**。
3. 安装 Back4app GitHub App，授权本仓库 `shenping1200/traffmonetizer-noproxy`。
4. 选仓库、分支 `main`，Dockerfile 路径默认 `/Dockerfile`。
5. 在 Environment Variables 里加：**只需 `TM_TOKEN`** = 你的 TraffMonetizer token（本版无需任何代理变量）。
6. **重要**：Settings → Build and Deploy → 把 `Container Port` 设为 `8080`（不设置 Back4app 会杀容器）。
7. Create App → 自动 build 并部署，给一个 `*.b4a.run` HTTPS 地址。

## 查看状态
- 后台看 Container Metrics / 日志里的 `[TM_DIAG]` 行。
- 用浏览器开部署给的 URL（或 `/diag`），可看到诊断页。

## 注意
- 免费档：0.25 CPU / 256 MB / 100 GB 流量 / USA 区，空闲会休眠。
- token 只放在 Back4app 环境变量的 `TM_TOKEN`，切勿写进公开仓库。
- 多号提醒：Back4app 免费容器共用同一 AWS 出口池，多个 fork 在 TraffMonetizer 看来是同一台机器、不重复计费；要 N 份收益需每容器独立出口 IP（换平台或自托管 VPS）。
