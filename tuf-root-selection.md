# Cosign 从镜像到 TUF 信任根的实际选择路径

> 本报告仅做代码分析，未修改任何实现。
> 贡献前置要求（来自仓库 `AGENTS.md` / `CONTRIBUTING.md`）：请先阅读 Sigstore AI Policy —— <https://github.com/sigstore/.github/blob/main/AI_POLICY.md>。

分析对象：`github.com/sigstore/cosign/v3`，分支 `task/541`，基线提交 `fd42a8c`。
关键依赖版本（`go.mod`）：

| 依赖 | 版本 | 角色 |
| --- | --- | --- |
| `github.com/sigstore/sigstore-go` | v1.4.1 | 提供 `pkg/tuf` 客户端封装、`root.NewLiveTrustedRoot`、`root.FetchSigningConfigWithOptions` |
| `github.com/theupdateframework/go-tuf/v2` | v2.4.2 | TUF 客户端工作流真正的执行者（`metadata/updater`、`metadata/trustedmetadata`） |
| `github.com/sigstore/sigstore` | v1.11.4 | 旧版 TUF 客户端（`pkg/tuf`，写入 `tuf.db`），当前仅用于 `cosign initialize` 的兜底路径 |

---

## 0. 结论摘要

1. **镜像的来源**只有两个：`TUF_MIRROR` 环境变量优先；否则读缓存目录下的 `remote.json`（由 `cosign initialize` 写入）；两者都没有才回落到公共镜像 `https://tuf-repo-cdn.sigstore.dev`。
2. **根锚（trust anchor）的来源**只有一个显式入口 `TUF_ROOT_JSON`，其次是缓存中的 `<cache>/<url-to-path>/root.json`；**自定义镜像找不到这两者时直接失败（fail closed）**，不会拿内置的公共根去“顶替”。
3. **公共镜像（`tuf.DefaultMirror`）走短路分支**：编译器内嵌的 `root.json` 生效，`TUF_ROOT_JSON` 和缓存里的 `root.json` 都被**静默忽略**。这是“缓存 vs 显式根材料”里唯一的隐式优先级，也是本报告认为最需要修的一致性缺口。
4. **根轮换、元数据过期、回滚**三者全部由 `go-tuf/v2`（`trustedmetadata` + `updater`）实现，cosign 没有任何自己的轮换/过期/回滚判定；cosign 只负责“选锚”和“选缓存路径”。但 cosign 的 `initialize` 会 `os.RemoveAll` 缓存，**间接**影响回滚保护所依赖的版本历史。
5. 自定义镜像下，缓存里的 `root.json` **本身就是信任锚**，因此“谁能写 `TUF_ROOT`，谁就能替换信任根”。这与公共镜像下缓存“只影响回滚状态、不能伪造密钥”的性质不同，必须在文档和权限模型里讲清楚。
6. 存在若干会导致“已有初始化配置不可解释/不可用”的具体缺陷：`URLToPath` 缓存键碰撞、默认镜像尾斜杠被误判为自定义镜像、`initialize` 先清缓存后校验、`file://` 镜像在 v2 路径完全不可用、`initialize` 不读 `TUF_MIRROR`、签名路径对信任材料失败采取 fail-open。

---

## 1. 代码路径梳理

### 1.1 入口：谁会加载信任材料

| 命令 / 调用点 | 代码位置 | 走 TUF 的方式 |
| --- | --- | --- |
| `cosign verify` / `verify-blob` / `verify-attestation` | `cmd/cosign/cli/verify/common.go:67` → `:79` `cosign.TrustedRoot()` | 仅 bundle 验证；失败即报错（fail closed） |
| `cosign sign` / `attest` / `sign-blob` | `cmd/cosign/cli/signcommon/common.go:479` | 先取 signing config，再按需取 trusted root；**trusted root 失败只告警** |
| `cosign initialize` | `cmd/cosign/cli/initialize/init.go:47` | 显式初始化，写 `remote.json` 与缓存 |
| `cosign bundle inspect` | `cmd/cosign/cli/bundle/inspect.go:128` | 失败仅打印警告，省略部分输出 |
| `cosign trusted-root create --with-default-services` | `cmd/cosign/cli/trustedroot/trustedroot.go:101` | 失败即报错 |
| `cosign signing-config create --with-default-*` | `cmd/cosign/cli/signingconfig/signingconfig.go:89-91` | 失败即报错 |

旧的逐密钥取根函数 `GetRekorPubs`（`pkg/cosign/tlog.go:136`）、`GetCTLogPubs`（`pkg/cosign/ctlog.go:35`）以及 `internal/pkg/cosign/fulcio/fulcioroots`（`internal/pkg/cosign/fulcio/fulcioroots/fulcioroots.go:94`）在当前仓库的非测试代码中**已无调用者**；`CheckOpts.RekorPubKeys` 在生产代码中也从未被赋值（`pkg/cosign/verify.go:469` 只保留了判空）。也就是说，**当前的信任材料加载只有 sigstore-go/go-tuf v2 一条主路径**，旧版 `sigstore/pkg/tuf` 仅剩 `initialize` 的兜底。

### 1.2 核心函数：`setTUFOpts` 的决策顺序

`pkg/cosign/tuf.go:83-107`：

```
opts = tuf.DefaultOptions()          // 根=内嵌公共根, mirror=DefaultMirror, cache=$HOME/.sigstore/root
if TUF_ROOT 非空: opts.CachePath = TUF_ROOT
opts.Fetcher = 自带 UA 的 DefaultFetcher   // 覆盖 sigstore-go 默认的 httpretry 客户端

setTUFMirror(opts):                   // tuf.go:109
    if TUF_MIRROR 非空: 用它, return
    if <cache>/remote.json 存在: 读 remote["mirror"], 用它
    else: 保持 DefaultMirror

if opts.RepositoryBaseURL == tuf.DefaultMirror:   // tuf.go:98  ← 短路
    return opts                       // 使用内嵌 root.json，忽略 TUF_ROOT_JSON 与缓存 root.json

setTUFRootJSON(opts):                 // tuf.go:132
    if TUF_ROOT_JSON 非空: opts.Root = 读取该文件, return   // ← 显式根优先
    if <cache>/<URLToPath(mirror)>/root.json 存在: opts.Root = 该文件, return
    else: error "could not find cached root.json"          // ← fail closed
```

随后 `TrustedRoot()`/`SigningConfig()`（`pkg/cosign/tuf.go:32-75`）把 opts 交给 sigstore-go：
`root.NewLiveTrustedRoot`（`sigstore-go/pkg/root/trusted_root.go:486`）→ `tuf.New`（`sigstore-go/pkg/tuf/client.go:35`）→ `go-tuf metadata/updater.New`。

### 1.3 初始化：`cosign initialize` 写了什么

`cmd/cosign/cli/initialize/init.go:47-127`：

1. `--root` 给定则读文件/URL（URL 无 checksum 时打印弃用告警，`cmd/cosign/cli/options/deprecate.go:23`）。
2. `--staging` 时强制 `opts.Root = tuf.StagingRoot()`（init.go:74-76）；`--root` 优先于内嵌根。
3. `TUF_ROOT` 决定缓存目录；**注意 `initialize` 不读 `TUF_MIRROR` 环境变量**，镜像只来自 `--mirror` 标志（默认值即公共 CDN，`cmd/cosign/cli/options/initialize.go:35`）。
4. `os.RemoveAll(opts.CachePath)` → `MkdirAll(0700)` → 写 `remote.json`（`{"mirror": ...}`, 0600）。
5. 用 go-tuf v2 拉 `signing_config.v0.2.json`（失败仅告警）与 `trusted_root.json`（失败仅告警）；**只要 `trusted_root.json` 成功即返回**，不会进入旧客户端。
6. 若 `trusted_root.json` 取不到，回落到旧版 `sigstore/pkg/tuf.Initialize`（写 `tuf.db`），并打印 root status。

`updater.New` 会把 `opts.Root` 持久化成 `<cache>/<URLToPath(mirror)>/root.json`（`go-tuf/metadata/updater/updater.go:98`），这正是后续 `setTUFRootJSON` 读到的“缓存根”。

### 1.4 依赖链与各自职责边界

```
cosign (选锚/选缓存)  →  sigstore-go/pkg/tuf.Client (决定是否刷新、target 缓存)
                      →  go-tuf v2 updater (下载 N.root.json 轮换链、验签、持久化)
                      →  go-tuf v2 trustedmetadata (过期、回滚、版本单调、阈值签名)
                      →  fetcher.DefaultFetcher (纯 HTTP GET)
```

---

## 2. 信任根选择优先级（含实测）

### 2.1 优先级表

设缓存目录 `C`（`TUF_ROOT` 或 `$HOME/.sigstore/root`）。

| # | 场景 | 解析出的镜像 | 实际根锚 | 结果 |
| --- | --- | --- | --- | --- |
| 1 | `TUF_MIRROR=<custom>` + `TUF_ROOT_JSON=<f>` | env | **`<f>`（显式根压过缓存）** | 成功 |
| 2 | `TUF_MIRROR=<custom>`，无 env 根，`C/<url-path>/root.json` 存在 | env | 缓存根 | 成功 |
| 3 | `TUF_MIRROR=<custom>`，无 env 根，无缓存根 | env | 无 | **报错 `could not find cached root.json`（fail closed）** |
| 4 | `TUF_MIRROR` 空，`C/remote.json` = custom，无 env 根 | remote.json | 缓存根 | 成功（`initialize` 的配置被完整继承） |
| 5 | `TUF_MIRROR` 空，无 `remote.json` | 公共 CDN | **内嵌公共根（忽略 `TUF_ROOT_JSON` 与缓存根）** | 成功 |
| 6 | `TUF_MIRROR` 恰等于 `DefaultMirror` | 公共 CDN | 内嵌公共根（同上，忽略 env 根） | 成功 |
| 7 | `TUF_MIRROR=<staging>`，未执行过 initialize | staging | 无 | **报错**（`StagingRoot()` 仅在 `initialize --staging` 里注入） |
| 8 | 先 `initialize --staging`，再留空 `TUF_MIRROR` | staging（来自 remote.json） | 缓存根（由 `StagingRoot()` 持久化而来） | 成功 |

实测（临时探针测试，运行于 Go 1.27.4 本地工具链，验证后已删除，工作树保持干净）：

```
default mirror ignores TUF_ROOT_JSON          err=<nil> mirror="https://tuf-repo-cdn.sigstore.dev" usesEmbedded=true
default mirror ignores cached rotated root    err=<nil> usesEmbedded=true usesCached=false
custom mirror no cache no env root            err=error setting root: could not find cached root.json
custom mirror env root wins over cached root  err=<nil> usesEnvRoot=true
custom mirror falls back to cached root       err=<nil> mirror="https://unknown.example/tuf" usesCached=true
```

### 2.2 “显式根 vs 缓存”的确切关系

- **自定义镜像**：`TUF_ROOT_JSON` > 缓存根 > 失败。显式根是“每次运行都重新钉死的锚”，缓存根是“上次运行结束时留下的锚”。
- **公共镜像**：内嵌根 > 一切。`TUF_ROOT_JSON` **完全不生效**，也不产生任何警告。环境变量文档 `pkg/cosign/env/env.go:165-170` 描述的是“会尝试使用 trusted_root.json 并忽略自定义 TUF 元数据”，并未说明“对公共镜像设置它会被忽略”，属于文档与实现的可解释性缺口（见 R1）。
- **锚会“向前漂移”**：`go-tuf` 每次刷新都把已验证的最新 `root.json` 写回同一个路径（`updater.go:98`、`:515`、`:591`）。因此自定义镜像下，**第二次及以后的运行实际锚定的是上一轮的“最新根”而不是用户最初钉的根**。这在功能上等价于“跟上轮换”，但意味着：
  - 只要 `TUF_ROOT_JSON` 持续设置，锚就每轮重置为固定值；若该根过老且镜像已不再提供中间 `N.root.json`，轮换链会断（链长受 `MaxRootRotations=256` 限制）。
  - 不设置 `TUF_ROOT_JSON` 时，锚随缓存漂移；这也意味着**对缓存目录的写权限等价于对自定义镜像信任根的替换权**（`trustedmetadata.loadTrustedRoot` 只校验根的自签名，见 `trustedmetadata.go:337-361`）。

### 2.3 缓存里到底存了什么，各自的可信地位

| 缓存内容 | 路径 | 作用 | 被篡改的后果 |
| --- | --- | --- | --- |
| 锚根 | `<C>/<url-path>/root.json` | 自定义镜像的信任锚；公共镜像下不被用作锚 | 自定义镜像：**可替换信任根**；公共镜像：无影响（锚仍是内嵌根） |
| `timestamp/snapshot/targets.json` | 同上目录 | 回滚保护基线 | 只能造成拒绝服务；远端元数据必须由根密钥签名 |
| target 文件 | `<C>/<url-path>/targets/` | 命中缓存可跳过下载 | 无影响：`GetTarget` 用 targets 元数据做长度/哈希校验（`sigstore-go/pkg/tuf/client.go:175-192`，`go-tuf updater.go:296-303`） |
| `remote.json` | `<C>/remote.json` | 镜像提示 | 把后续命令导向另一个镜像；但该镜像仍必须能通过锚验签 |
| `tuf.db`（旧版） | `<C>/tuf.db` | 旧客户端状态 | 当前仅 `initialize` 兜底写入，验证路径不读 |

一个重要的操作性事实：`initialize` 在**校验之前**就 `RemoveAll` 了整个缓存（`init.go:88`），所以旧版 `tuf.db`、其它镜像的缓存、以及回滚基座都会被清空。若随后初始化失败，用户会处于“`remote.json` 已指向新镜像、但没有任何根锚”的半初始化状态（R4）。

---

## 3. 责任划分：根轮换 / 元数据过期 / 回滚

| 主题 | 由谁负责 | 关键实现 | cosign 的职责/缺口 |
| --- | --- | --- | --- |
| **根轮换** | `go-tuf/v2` 的 `updater.loadRoot` | `metadata/updater/updater.go:487-522`：从 `当前版本+1` 顺序下载 `N.root.json`，逐个 `trustedmetadata.UpdateRoot`（要求“由旧根签名 + 新根自签 + 版本恰好 +1”，`trustedmetadata.go:61-95`），上限 `MaxRootRotations=256`（`metadata/config/config.go:64`）；404 视为“已是最新”并停止 | cosign **不做**轮换，只决定起始锚；`initialize` 的 `RemoveAll` 会**重置**轮换所依赖的本地版本历史 |
| **元数据过期** | `go-tuf/v2` 的 `trustedmetadata` | 最终根过期：`trustedmetadata.go:109-114`；timestamp 过期：`:163-169`；snapshot 过期 + 版本必须等于 timestamp 记录：`:250-260`；targets 过期：`:329-331`；参考时间 `RefTime=time.Now().UTC()`（`:47`）。初始根允许已过期（`:337-339` 注释） | cosign 没有过期判定，也没有暴露 `CacheValidity`/`ForceCache`；因此**每次命令都会做一次在线刷新**（`sigstore-go/pkg/tuf/client.go:97-123`：本地 unsafe 刷新成功后仍 `return c.Refresh()`）。离线且缓存已过期时直接失败 |
| **回滚** | `go-tuf/v2` 的 `trustedmetadata` + 缓存中的持久状态 | timestamp 版本不得回退、且 timestamp 指定的 snapshot 版本不得回退（`:129-147`）；snapshot 不得删除任何角色、版本不得回退（`:221-234`）；targets 版本必须等于 snapshot 记录（`:325-327`）；根版本必须 +1（`:83-85`） | cosign 提供“被持久化的基线”，本身不做判断。**`initialize` 清空缓存 = 清除回滚基线**，这是唯一由 cosign 引入的回滚相关缺口（R4） |

补充边界：

- `sigstore-go` 的 `loadMetadata` 会先用 `UnsafeLocalMode` 只读本地元数据（`client.go:97-103`），这一步**仍然执行过期与签名校验**；过期即退回完整在线刷新，而不是接受过期数据。
- 旧版 `sigstore/pkg/tuf` 也实现了同样的检查，但它已不在验证主路径上；`initialize` 的兜底分支会使用它并写入 `tuf.db`。
- 结论：**除非 cosign 主动传入错误的锚或破坏缓存，轮换/过期/回滚的判定完全由依赖负责**。cosign 的代码里没有可被绕过的“版本比较”或“时间比较”逻辑。

---

## 4. 风险与缺陷清单

按“对信任判断的影响”排序。

### R1（高，一致性）公共镜像下 `TUF_ROOT_JSON` 被静默忽略
`pkg/cosign/tuf.go:98-101` 在解析镜像后立即返回，`setTUFRootJSON` 不会执行。用户显式钉根却无任何提示，且内嵌根过老时无法用更新后的 `root.json` 补救。这直接违背“显式根材料优先于缓存/默认”的直觉。

### R2（高，可用性）默认镜像的别名被误判为“自定义镜像”
比较是精确字符串相等。`TUF_MIRROR=https://tuf-repo-cdn.sigstore.dev/`（尾斜杠）或大小写变体都会进入自定义分支，随后去 `<C>/tuf-repo-cdn.sigstore.dev-/root.json` 找锚（`URLToPath` 不去尾斜杠，实测得到 `tuf-repo-cdn.sigstore.dev-`），必然失败。同理，`setTUFMirror` 从 `remote.json` 读到的镜像若与初始化时的写法不一致，也会找不到锚。

### R3（高，安全/正确性）缓存键碰撞：不同镜像共享同一信任锚目录
`sigstore-go/pkg/tuf/client.go:196-206` 的 `URLToPath` 只去掉 `http(s)://`、把 `/` 和 `:` 换成 `-` 并小写，因此：
- `https://example.com/a-b` 与 `https://example.com/a/b` → 同为 `example.com-a-b`（实测确认）；
- `http://example.com/x` 与 `https://example.com/x` → 同为 `example.com-x`；
- `http://x:8080/a` 与 `https://x-8080/a` → 同为 `x-8080-a`。

后果：为镜像 A 准备的 `root.json` 会被当作镜像 B 的锚；`remote.json` 与 target 缓存也混用。这不会让攻击者伪造密钥，但会让“信任来源不可解释”，并让 `http://` 与 `https://` 之间共享状态。

### R4（中高，状态一致性）`initialize` 先清空缓存、先写 `remote.json`，然后才校验
`init.go:88-96` 与 `:99-115` 的顺序意味着：失败初始化后，`remote.json` 已指向新镜像、根锚却不存在，且其它镜像的缓存与回滚基线已被删除。对使用自定义镜像的用户，这会把“初始化失败”放大成“此前所有镜像都不可用”。

### R5（中高，兼容性）`file://` 镜像只在旧客户端可用，v2 路径之后必然失败
`initialize` 的帮助文本宣传 `file:///` 用于气隙场景（`cmd/cosign/cli/options/initialize.go:36`），旧版 `sigstore/pkg/tuf` 确实用 `client.NewFileRemoteStore` 支持它（`sigstore/pkg/tuf/client.go:710-721`）。但 `go-tuf/v2` 的 `DefaultFetcher.DownloadFile` 只做 `http.NewRequest`（`metadata/fetcher/fetcher.go:63-66`），`file://` 会因 “unsupported protocol scheme” 失败；`initialize` 于是静默回落到旧客户端、只写 `tuf.db`。而 `setTUFOpts` 只读 `<C>/<url-path>/root.json`（`tuf.go:143`），永远读不到 `tuf.db`，因此**“initialize --mirror file:///...”成功后，后续 verify/sign 仍会报 `could not find cached root.json`**，除非另设 `TUF_ROOT_JSON`。

### R6（中，fail-open）签名路径对信任材料失败只告警后继续
`cmd/cosign/cli/signcommon/common.go:504-509`：只要 signing config 里配置了服务，就会尝试取 trusted root，失败只 `ui.Warnf` 并继续。验证路径（`verify/common.go:79-82`）则直接返回错误。同一份信任材料在两条路径上语义不一致：签名可能在缺少 trusted material 的情况下产出 bundle。

### R7（中，信任模型）自定义镜像下缓存即锚，且元数据文件权限为 0644
`go-tuf` 的 `persistMetadata` 把临时文件 `Chmod(0644)` 后 rename（`updater.go:591-636`）；目录由 `EnsurePathsExist` 建为 `0700`（`metadata/config/config.go:81-98`），`initialize` 也建为 `0700` 并把 `remote.json` 写成 `0600`。只要 `TUF_ROOT` 指向共享/可写目录（例如 NFS、CI 共享卷、容器挂载），写权限就等于自定义镜像的锚替换权。公共镜像不受此影响（锚是内嵌的）。

### R8（低，运维）cosign 覆盖了 sigstore-go 的重试客户端
`pkg/cosign/tuf.go:89-92` 用 `fetcher.NewDefaultFetcher()` 覆盖了 `DefaultOptions` 里带 `httpretry` 的客户端（`sigstore-go/pkg/tuf/options.go:149-154`），默认只尝试一次。CDN 瞬时故障会直接表现为“无法获取信任材料”。

### R9（低，健壮性）`remote.json` 结构过弱
只解析 `map[string]string`，无版本、无校验、无锚指纹。`"mirror"` 缺失或为空时 `RepositoryBaseURL` 变成 `""`，既不等于 `DefaultMirror`，又会去 `URLToPath("")` 对应的目录找根，错误信息无法定位原因（`tuf.go:109-152`）。

### R10（低，文档）注释声称存在旧客户端兜底，实际没有
`pkg/cosign/tuf.go:77-82` 注释写“若找不到 TUF 选项，调用方应回退到旧版 TUF 客户端取单个密钥”，但所有调用方（`verify/common.go:79`、`signcommon/common.go:490`/`:505`、`trustedroot.go:101`、`signingconfig.go:89`、`bundle/inspect.go:128`）都只把错误返回或告警，**没有任何旧客户端回落**。注释与实现不一致会误导后续维护者判断“谁负责提供信任”。

### R11（低，可用性）`initialize` 不读 `TUF_MIRROR`
镜像只来自 `--mirror`（`options/initialize.go:35`），而 `TUF_MIRROR` 只影响后续命令。用户在环境里设置 `TUF_MIRROR=<custom>` 后执行 `cosign initialize`，`remote.json` 记录的是公共 CDN；随后 `verify` 走自定义镜像却没有缓存锚，直接失败。

---

## 5. 兼容方案（不把未知镜像默认为受信，且让已有配置可解释）

设计目标：
- （G1）**未知镜像永不获得任何默认信任**：非公共镜像必须显式提供锚（env 根或已记录来源的缓存根），否则失败。
- （G2）**已有初始化配置继续可用且可解释**：老格式 `remote.json` + 老缓存的用户行为不变；新代码能回答“这次用了哪个锚、它从哪来、指纹是什么”。
- （G3）所有改动都在 cosign 侧完成，不修改依赖语义（轮换/过期/回滚仍归 `go-tuf`）。

### P1 把“锚解析”抽成显式、可审计的步骤（核心）
在 `pkg/cosign/tuf.go` 引入结构化的解析结果，而不是只返回 `*tuf.Options`：

```go
type TrustAnchor struct {
    Mirror    string // 规范化后的镜像
    Source    string // "env:root" | "cache:root" | "embedded:public" | "embedded:staging"
    Root      []byte
    SHA256    string // root.json 的摘要，用于日志与 remote.json 校验
}

func resolveTrustAnchor(opts *tuf.Options) (TrustAnchor, error)
```

- 顺序保持“显式 > 缓存 >（仅公共/暂存镜像）内嵌”，**不新增任何隐式回退**；自定义镜像仍然 fail closed。
- 对公共镜像也执行 `setTUFRootJSON` 的**显式分支**：若 `TUF_ROOT_JSON` 已设置则采用（G1 不违背，因为这是用户显式声明）；未设置时维持内嵌根。这样 R1 消除，且“显式根优先”在两种镜像下语义一致。
- 结果通过 `ui.Infof` 记录一行，例如：
  `trust anchor: mirror=https://... source=cache:root sha256=ab12…`。仅在 info 级别，不改变默认输出。

### P2 扩展 `remote.json` 记录锚来源，并做指纹校验（可解释性 + 防篡改）
`initialize` 成功后写入：

```json
{
  "mirror": "https://example.com/tuf",
  "version": 2,
  "rootSource": "flag:root",
  "rootSHA256": "<sha256 of persisted root.json>",
  "initializedAt": "2026-11-29T..."
}
```

`setTUFMirror`/`setTUFRootJSON` 的读取规则：
- 无 `version` 字段 → **旧格式**：完全按当前逻辑处理（不校验、不拒绝），只打一条 debug/info 说明“legacy remote.json, anchor provenance unknown”。保证 G2。
- 有 `version>=2` 且带了 `rootSHA256` → 读取缓存根后比对摘要；不一致则报错并提示重新 `initialize`（检测缓存被替换/半初始化）。
- 未知的更高 `version` → 报错（不猜测），避免未来格式被降级解释。

> 注意顺序：`initialize` 应在**锚成功持久化并通过一次刷新之后**才写 `remote.json`（或先写 `remote.json.pending` 再原子 rename）。这样 R4 的“半初始化”状态不再产生一个看似有效的镜像提示。

### P3 镜像规范化 + 版本化缓存键（消除 R2/R3）
- 新增 `canonicalMirror(raw string) (string, error)`：仅做安全规范化——小写 scheme 与 host、去掉默认端口（80/443）、去掉尾部 `/`、拒绝空 host 与未知 scheme；**不做**任何“别名等价”推断（尤其不把 GCS bucket 名映射成 CDN，以免扩大受信集合）。
- 公共/暂存判定改为对规范化后的字符串比较，R2 消除。
- 缓存键从 `URLToPath(mirror)` 换成 `"v2-" + hex(sha256(canonicalMirror))`，从根本上消除 R3 的碰撞。迁移策略：
  1. 先查新键目录；
  2. 不存在则查旧 `URLToPath` 目录，**命中就迁移**（读取后按新键写一份）并记日志；
  3. 两者都不存在，走既定规则（自定义镜像 fail closed）。
  
  这样已有用户无需重新 `initialize`，同时新写入不再共享目录。

### P4 `initialize` 的原子性与失败语义（消除 R4）
- 先在临时目录完成“锚持久化 + 一次刷新”，成功后再替换正式缓存目录（`os.Rename`）；失败则保留旧缓存不动。
- 若要保留“清空缓存”的旧行为，提供显式 `--reset-cache` 标志，默认不清空。默认行为变更需在 CHANGELOG 与 `doc/cosign_initialize.md` 中说明。
- 失败时不写 `remote.json`（或写入 `pending: true`），使后续命令不会把“未验证的镜像”当作已初始化配置。

### P5 明确“未知镜像不获得默认信任”的不变式，并补齐两个漏洞
- 代码层不变式（加单元测试）：`if anchor.Source == "embedded:*" then canonicalMirror(anchor.Mirror) must be in {DefaultMirror, StagingMirror}`。当前唯一违反点是“`initialize --mirror <custom>` 未给 `--root` 时用内嵌公共根”，因此人工把公共根挂到了自定义镜像上。
- 处理方式（两选一，推荐 a）：
  - (a) `initialize` 对非公共/暂存镜像且未提供 `--root` 时**直接报错**，提示“自定义镜像必须提供初始 root（或设置 `TUF_ROOT_JSON`）”。这是显式的、可解释的失败，且不改变“公共镜像无需 --root”的现有用法。
  - (b) 保留现状但把 `rootSource=embedded:public` 写入 `remote.json` 并在每次运行打警告。行为兼容但风险仍在。
- 同时把 `StagingMirror` 纳入同一判定（消除 R7 的对称性缺口）：`TUF_MIRROR=<staging>` 且无缓存锚时，可用内嵌的 `StagingRoot()`，因为 staging 是**编译期已知**的锚，不属于“未知镜像”。

### P6 签名路径与验证路径的失败语义统一（消除 R6）
- 当 signing config 声明了服务（`signingConfigHasServices`）且未提供 `--trusted-root` 时，trusted root 获取失败应**默认返回错误**（与 `verify` 一致）；
- 为确有需要的场景提供显式逃生口 `--allow-missing-trusted-root`（或复用 `--no-signing-config` 的语义），并在帮助文本中说明“这是降低保障的显式选择”。

### P7 `file://` 镜像：支持或明确拒绝（消除 R5）
推荐**明确拒绝 + 引导**，成本最低且不引入新的文件系统攻击面：
- `canonicalMirror` 对 `file` scheme 直接报错，错误信息给出两条可行路径：
  - 气隙/本地仓库：`cosign verify --trusted-root <trusted_root.json>`（不经过 TUF）；或
  - 自建 HTTP 镜像（含内网 `http://localhost`），再 `initialize --mirror http://... --root ...`。
- 如果确实要支持本地 TUF 仓库，需要实现一个受限的 `fetcher.Fetcher`：只允许 `file://` 下的固定根路径、禁止软链接逃逸、复用 `io.LimitReader` 的长度上限语义。这属于新增功能，应单独评审，不宜与本修复混提。
- 无论选哪条，都必须让 `initialize` 的持久化结果与 `setTUFOpts` 的读取路径一致（要么都写 `root.json`，要么都明确要求 `TUF_ROOT_JSON`）。

### P8 文档与可观测性（消除 R9/R11 的解释成本）
- `doc/cosign_initialize.md` 与 `pkg/cosign/env/env.go` 的变量描述里补上**优先级表**（即本报告 §2.1），并明确“`TUF_MIRROR` 不作用于 `cosign initialize`，初始化请用 `--mirror`”。
- `setTUFOpts` 的注释（`tuf.go:77-82`）改掉不存在的“旧客户端兜底”描述（R10），改为“失败即由调用方决定 fail closed / 显式降级”。
- `verify` 成功时若使用了非公共镜像，在 `PrintVerificationHeader`（`cmd/cosign/cli/verify/common.go:87`）里增加一行 `Trust anchor: <mirror> (<source>, sha256=…)`，让“这次为什么信这个根”可被用户直接看到。

### 5.1 兼容性矩阵

| 现有状态 | 本方案下的行为 |
| --- | --- |
| 仅用公共镜像、无 env | 不变（内嵌根 + 在线刷新） |
| `initialize --mirror <custom> --root <f>` 已有缓存 | 不变；新增 provenance 记录；缓存键迁移一次后透明 |
| 旧格式 `remote.json`（无 `version`） | 按旧逻辑读取，仅提示 provenance 未知；不拒绝、不重新初始化 |
| `TUF_MIRROR` + `TUF_ROOT_JSON` 组合 | 不变（显式根仍压过缓存） |
| `initialize --mirror <custom>` 但未给 `--root` | 由“静默使用公共根”变为**显式报错**（P5a）；这是唯一有意收紧的行为，需在 CHANGELOG 标注 |
| `initialize --mirror file:///...` | 由“看似成功、后续必失败”变为**初始化阶段即报错并给出替代方案**（P7） |
| 公共镜像 + `TUF_ROOT_JSON` | 由“静默忽略”变为“生效”（P1）；这是纯增强，不改变未设置时的行为 |

---

## 6. 建议补充的测试

1. `setTUFOpts` 表驱动测试，覆盖 §2.1 的 8 种组合；断言 `opts.Root` 的具体来源（可用根内容中的标记字段区分）。
2. 公共镜像 + `TUF_ROOT_JSON`：断言显式根生效（P1）。
3. 尾斜杠/大小写镜像：断言被规范化为公共镜像而非自定义镜像（P2/P3）。
4. 缓存键碰撞：`https://h/a-b` 与 `https://h/a/b` 必须落在不同目录（P3）。
5. 旧格式 `remote.json` 迁移：仍能定位到旧 `URLToPath` 目录中的根，并完成一次性迁移（P3）。
6. `initialize` 失败原子性：给定坏的 `--root`，旧缓存与旧 `remote.json` 保持不变（P4）。
7. `initialize --mirror <custom>` 无 `--root`：返回错误且缓存中不出现“公共根 + 自定义镜像”组合（P5a）。
8. 自定义镜像无锚：`SetTrustedMaterial` 返回错误且 `co.TrustedMaterial == nil`（沿用 `cmd/cosign/cli/verify/common_test.go:25` 的现有风格）。
9. 签名路径：`LoadSigningConfigAndTrustedMaterial` 在配置了服务且 TUF 失败时返回错误（P6，需同步更新 `cmd/cosign/cli/signcommon/common_test.go:535-556` 这条现有断言）。

---

## 7. 附：本次核实方法

- 代码阅读：本仓库 `pkg/cosign/tuf.go`、`cmd/cosign/cli/initialize/init.go`、`cmd/cosign/cli/verify/common.go`、`cmd/cosign/cli/signcommon/common.go`、`pkg/cosign/env/env.go`、`pkg/cosign/{tlog,ctlog,verify}.go`、相关 `options/*`。
- 依赖阅读（GOPATH 模块缓存，只读）：`sigstore-go@v1.4.1/pkg/{tuf,root}`、`go-tuf/v2@v2.4.2/metadata/{updater,trustedmetadata,config,fetcher}`、`sigstore@v1.11.4/pkg/tuf`。
- 行为验证：在 `pkg/cosign` 下临时新增一个探针测试，直接调用 `setTUFOpts` 并按 §2.1 场景断言 `opts.Root` 来源与 `URLToPath` 结果；使用本地 `go1.27.4` 工具链离线构建/运行（`GOPROXY=off GOTOOLCHAIN=local`）。验证完成后删除探针文件，`git status` 保持干净。
- 未运行 `make test` / `make lint`：本任务只产出分析报告，未改动任何代码。
