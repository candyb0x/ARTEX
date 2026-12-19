# ARTEX 二开（二次开发）补丁基线清单

本仓库是 [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) 的 fork（AGPL-3.0）。
为避免升级上游版本时把改动弄丢或产生大量冲突，采用如下分支约定：

## 分支约定

| 分支 | 用途 | 规则 |
|---|---|---|
| `main` | 上游镜像 | **永远不放自己的修改**，只用 `gh repo sync` / `git pull upstream` 同步 |
| `patch/v0.7.2` | 当前二开基线 | 基于上游 tag `v0.7.2`，所有自己的改动都提交在这个分支上 |
| `patch/v0.8.0` 等 | 升级后新基线 | 上游发版时从旧 `patch/*` rebase 重放到新 tag 上，得到的新分支 |

## 升级上游版本的标准流程

```bash
cd ARTEX
git fetch upstream --tags --prune           # 1. 拉取上游最新代码与 tag

git checkout patch/v0.7.2                   # 2. 站在当前补丁分支上
git branch patch/v0.8.0                     # 3. 新建新版本分支（名字=上游新 tag）
git rebase --onto v0.8.0 v0.7.2 patch/v0.8.0
                                            # 4. 把 v0.7.2..HEAD 的补丁重放到 v0.8.0
#    冲突：改文件 -> git add -> git rebase --continue
#    放弃：git rebase --abort

git push -u origin patch/v0.8.0             # 5. 推送新补丁分支

gh repo sync candyb0x/ARTEX --branch main   # 6. 同步 fork 的 main（只镜像上游）
```

## 当前补丁清单

> 每加一个补丁，就在下面登记一行：改了什么、动了哪些文件、对应上游哪个版本。

| # | 补丁 | 改动文件 | 基于版本 |
|---|---|---|---|
| - | （尚未开始） | | |

## 注意事项

- 每次 `git commit` 尽量拆成小提交、单一主题，冲突时只需解一小块。
- 优先改配置、脚本、独立目录，少改上游核心逻辑文件，能显著减少升级冲突。
- fork 仓库的 Actions 默认可能被禁用；如需 CI，到 fork 的 Settings → Actions 里开启。
- 上游 `main` 有分支保护（`protected: true`），**不要**尝试直接向上游 push。
- AGPL-3.0 要求：对外分发（含网络服务）需保留许可证并公开修改后的源码。
