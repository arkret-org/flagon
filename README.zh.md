# flagon

[项目说明](README.md)

Flagon 提供 Arkret v1 公开 Realm 目录服务。索引初始为空，由运维人员使用本地 `flagon-index` 核验并导入公开元数据。查询结果仅供发现，成员资格、加入权限与治理状态由主管 Station 决定。

## 本地运行

安装 Rust 和 PostgreSQL，将 `.env.example` 复制为 `.env`。设置 `DATABASE_URL`、`FLAGON_SERVICE_DID`，并填写已核验的 `FLAGON_SERVICE_METHOD_HISTORY_HEAD` 与 `FLAGON_SERVICE_VERSION_ID`。数据库需在 public schema 提供 `pg_trgm` 扩展。执行 `cargo run -p server` 启动服务，首次启动会应用数据库基线。

- 服务说明可从 `GET /_arkret/describe` 和 `GET /_arkret/find/directory/describe` 获取。
- 搜索与精确解析分别使用 `POST /_arkret/find/directory/realms/search` 和 `POST /_arkret/find/directory/realms/resolve`。
- 通过 `python scripts/build-admin-web.py --release` 构建管理界面。参考[管理端说明](crates/admin/README.md)与[运维手册](docs/operations.md)。

## 容器镜像

首次稳定发布前或跟踪 `main` 时，请用 `docker pull ghcr.io/arkret-org/flagon-server:edge`（也可用 `:main`）。
只有 GitHub 当前 Latest 同时是最高稳定版时，发布流程才会更新 `:latest`。
生产部署请使用发布说明中的 `ghcr.io/arkret-org/flagon-server@sha256:<digest>`。
[标签表、双仓库发布与令牌轮换](docs/container-images.zh.md)
