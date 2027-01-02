# OClash Rules Auto Builder

这个仓库现在支持通过 **GitHub Actions + Python** 自动更新规则，保持现有发布文件名不变（`NewRule.ini` 可继续直接使用）。

## 目标

- 保留现有产物文件名（例如 `GWAI.list` / `GWAI.mrs`）
- 自动拉取多个上游规则
- 统一规范化、去重、裁剪后输出
- 支持 `custom/*.add.list` 与 `custom/*.del.list` 自定义增删
- 定时自动提交更新

## 自动化入口

- 工作流：`.github/workflows/update-rules.yml`
- 构建脚本：`scripts/build_rules.py`
- 配置文件：`rules-config.json`

## 当前产物与职责

- `GWAI.list` + `GWAI.mrs`：AI 相关规则（OpenAI/Claude 等）
- `GW.list` + `GW.mrs`：通用代理
- `CN.list` + `CN.mrs`：国内直连
- `others.list` + `others.mrs`：兜底规则
- `ProxyMedia.list` + `ProxyMedia.mrs`：流媒体代理
- `CNIP.mrs` / `GWIP.mrs` / `ProxyMediaIP.mrs`：IP-CIDR 规则集

## 自定义覆盖

可通过 `custom/` 目录注入你的自定义：

- `custom/GWAI.add.list`
- `custom/GWAI.del.list`
- `custom/GW.add.list`
- `custom/GW.del.list`
- `custom/CN.add.list`
- `custom/CN.del.list`
- `custom/others.add.list`
- `custom/others.del.list`

处理顺序：

1. 上游合并
2. 规范化
3. 去重
4. 应用 add
5. 应用 del
6. 再次去重并输出

## 如何本地运行

```bash
python scripts/build_rules.py
```

## GitHub Actions 调度

`update-rules.yml` 支持：

- `workflow_dispatch`（手动触发）
- `schedule`（每 6 小时）

工作流会在有变更时自动提交。

## 说明

- `.list` 为文本规则输出（classical）
- `.mrs` 当前采用上游成熟产物直连下载，减少二进制编译链不稳定因素
- 如后续需要本仓库自行编译 `.mrs`，可在 `build_rules.py` 基础上扩展 mihomo 转换步骤

## AdGuard Home 合并规则

把 AdGuard Home 里订阅的多个过滤列表合并成一个文件，每天自动更新。

- 订阅地址：`https://raw.githubusercontent.com/zzaolv/OClash/adguard/adguard.txt`
- 工作流：`.github/workflows/update-adguard.yml`（北京时间每天 03:30，也可手动触发）
- 配置文件：`adguard/hostlist-compiler.json`，上游列表都写在这里
- 合并工具：AdGuard 官方的 [HostlistCompiler](https://github.com/AdguardTeam/HostlistCompiler)

处理步骤：

1. 下载各上游列表，hosts 格式和纯域名统一转成 `||域名^`
2. 白名单订阅（8680 allow）转成 `@@` 放行规则一起合并
3. 去掉 AdGuard Home 用不上的规则：浏览器元素隐藏规则、只对某些网站生效的规则、不支持的修饰符、整个顶级域名的拦截
4. 去重，并去掉已被父域名规则覆盖的子域名规则（有 `||example.com^` 就不再需要 `||ads.example.com^`）
5. 应用 `custom/adguard.del.txt` 里的剔除规则，追加 `custom/adguard.add.txt` 里的自定义规则

保护措施：

- 任何一个上游下载失败，或者结果少于 15 万条，本次都不发布，AdGuard Home 继续用上一版
- 结果发布在单独的 `adguard` 分支，每次覆盖成一个提交，不会让 main 的历史越来越大
- 改动规则配置的 PR 只编译检查、不发布，编译结果可以在该次运行的 Artifacts 里下载

自定义：

- `custom/adguard.add.txt`：追加规则，AdGuard 语法，例如 `||example.com^`、`@@||example.com^`
- `custom/adguard.del.txt`：剔除规则，写规则原文，或通配符、`/正则/`；默认剔除了会拦掉所有反向解析的 `||in-addr.arpa^` 和 `||ip6.arpa^`

AdGuard Home 里自己写的「自定义过滤规则」不受影响，继续在 AdGuard Home 里维护。

## AdStop 去广告重写/脚本合并规则

把多个上游的去广告模块合并成一个能直接被 `luci-app-adstop` 订阅的 `.sgmodule`，引用的脚本一并镜像，每天自动更新。

- 订阅地址：`https://raw.githubusercontent.com/zzaolv/OClash/adstop/adstop.sgmodule`
- 镜像脚本目录：`https://raw.githubusercontent.com/zzaolv/OClash/adstop/scripts/`
- 工作流：`.github/workflows/update-adstop.yml`（北京时间每天 03:45，也可手动触发）
- 配置文件：`adstop/sources.json`
- 构建脚本：`scripts/build_adstop.py`

每天构建时，`scripts/adstop_sites.py` 从 51cg1、MRDS 和 Ac_fan 的已知入口检查跳转和地址列表，并通过页面标记或应用清单核对候选站点。只把验证通过的完整主机名加到对应的过滤规则和 MITM 列表，不自动生成通配符。手写规则保持不变。

自动收录记录保存在 `adstop` 分支的 `sites.json`，每站最多 64 个。网络故障时保留距上次验证不足 7 天的记录，标记不符的候选会移除。可在 Actions 摘要中查看结果，或在 `custom/adstop.del.txt` 排除自动域名。仅通过登录、动态接口或运行网页脚本才能取得的地址可能无法发现。手动运行工作流也会检测。

处理步骤：

1. 下载 `adstop/sources.json` 里的来源，顺序就是优先级；某个来源失效只告警，不影响其他来源
2. 规则原样保留（AdStop 能直接识别 Surge、Loon、Quantumult X 的写法），只改写 AdStop 不支持、但能等价替换的正则和 jq
3. 不收这些内容：伪造会员或破解的脚本、会连第三方服务器的脚本、混淆过看不出内容的脚本、银行支付证券政务类域名、没有限定域名或范围太宽的规则
4. 同一个接口只留优先级最高的来源，避免两位作者的脚本先后改同一份内容
5. 只解密真正有规则要处理的域名；按域名拦截的规则对全家生效，只留名字明确是广告的
6. 脚本每次下载都重新检查，新版本没通过时继续用上一版
7. 应用 `custom/adstop.add.sgmodule` 与 `custom/adstop.del.txt`

没收的每条规则和原因在每次运行的附件 `dropped.tsv` 里，汇总在运行页面。网址规则少于 1500 条或解密域名少于 600 个时视为上游异常，不发布。

自定义：

- `custom/adstop.add.sgmodule`：追加自定义规则，支持完整 `.sgmodule` 语法
- `custom/adstop.del.txt`：剔除规则或 MITM 域名，支持普通子串或 `/正则/`

