Clash Rules V0.1.3 修改说明
本补丁统一实现按规则类型划分数据目录：
`data/zdy/domain/`：自定义域名规则。
`data/zdy/ipcidr/`：自定义 IPv4 / IPv6 地址和 CIDR。
`data/Geo/geosite/`：MetaCubeX GeoSite 类目，生成 `behavior: domain`。
`data/Geo/geoip/`：MetaCubeX GeoIP 类目，生成 `behavior: ipcidr`。
通用 URL、Tracker 专用解析，以及 V0.1.2 的编码和注释解析处理保持不变。
GeoSite 与 GeoIP 在数据下载和整理阶段独立，最终继续共用 `product/`、manifest、`scripts/build_mrs.py`、`dist/` 和 Release 发布流程。
详细迁移说明见 `MIGRATION.md`；具体数据文件格式见 `data/zdy/README.md` 和 `data/Geo/README.md`。
