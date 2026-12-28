<p align="center">
  <img src="docs/assets/hero.svg" width="100%" alt="HX-DataLock: 写入方只能加密, 只有你本地能解密的加密 SDK; 看板娘一手按着水晶匣, 纸鹤信使叼着开口的小锁把信投进单向投递口, 唯一的主钥匙挂在她胸前">
</p>

<p align="center">
  <a href="https://github.com/HengXin666/HX-DataLock/actions/workflows/sdk-tests.yml"><img src="https://github.com/HengXin666/HX-DataLock/actions/workflows/sdk-tests.yml/badge.svg" alt="sdk-tests 工作流状态"></a>
  <a href="https://github.com/HengXin666/HX-DataLock/actions/workflows/keyring-private.yml"><img src="https://github.com/HengXin666/HX-DataLock/actions/workflows/keyring-private.yml/badge.svg" alt="keyring-private 工作流状态"></a>
  <img src="https://img.shields.io/badge/version-0.1.0-dd7bff?style=flat-square" alt="版本 0.1.0">
  <img src="https://img.shields.io/badge/X25519%20%C2%B7%20AES--256--GCM%20%C2%B7%20scrypt-4ade80?style=flat-square" alt="X25519, AES-256-GCM, scrypt">
  <img src="https://img.shields.io/badge/Python%20%C2%B7%20Node%20%C2%B7%20Kotlin%20%C2%B7%20Swift-58c4ff?style=flat-square" alt="Python, Node/TypeScript, Kotlin, Swift 四种 SDK">
  <img src="https://img.shields.io/badge/lock%20%E4%B8%8D%20pin%20keyId-%E9%BB%98%E8%AE%A4%E6%8B%92%E7%BB%9D-dd7bff?style=flat-square" alt="lock 不 pin keyId 默认拒绝">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-4ade80?style=flat-square" alt="MIT 许可证"></a>
</p>

<p align="center"><b>密文放哪都行, 拿到公钥的人只能往里锁, 打开它的永远只有你本地的口令</b><br>公钥锁 · 口令开 · keyId pinning · 四种语言读同一份 Data Envelope</p>

<p align="center">
  <img src="docs/assets/terminal.svg" width="100%" alt="终端卡: 在一次性临时目录里真跑 hxdl init, export-public, lock 与 open; pin 错 keyId 的 lock 和口令错的 open 都以 exit 1 被拒, 最后打开出明文 hello from the write-only side">
</p>

---

HX-DataLock 是一个面向"公共存储可读、写入方不可读、用户本地可解密"场景的加密 SDK。它把应用传入的 `Payload Bytes` 转成可携带的 `Data Envelope` JSON 密文, 让密文可以放在网盘、对象存储、数据库或其他不可信存储中。

核心边界是: 写入方只拿 `Public Key Document`, 因此只能加密新数据; 用户本地持有完整 `Keyring` 和 `Master Password`, 才能解封 `Read Key` 并打开历史密文。

`Public Key Document` 不需要保密, 但必须保证真实性。发送方如果从不可信位置读取到被替换的公钥文档, 新数据会被加密给替换者的 Write Key。应用层应通过认证通道分发、公钥指纹确认、`keyId` pinning 或后续签名机制防止 key-substitution。

## 📦 它是怎么工作的

<p align="center">
  <img src="docs/assets/flow.svg" width="100%" alt="数据流卡: Payload Bytes 经 Sender DataLock (Public Key, pin keyId) 锁成 Data Envelope, 放进不可信存储, 再由 User DataLock (Keyring 加 Master Password) 在你的设备上还原成 Payload Bytes">
</p>

1. **Payload Bytes**: 应用自己的数据, HX-DataLock 不管业务序列化
2. **Sender DataLock**: 只拿 `Public Key Document`, 用 X25519 和一次性临时密钥给新数据建共享密钥; CLI 默认要求 `--expect-key-id`
3. **Data Envelope**: `hxdl.envelope.v1` JSON, 只带解密需要的公开元数据, AES-256-GCM 认证加密
4. **不可信存储**: 网盘, 对象存储, 数据库; 假设它会读取, 复制, 删除, 重放或篡改密文
5. **User DataLock**: 本地的 `Keyring` 加 `Master Password` 经 scrypt 解封 `Read Key`, 打开密文, 明文只出现在你的设备上

<details>
<summary>原来的三张原理图 (信任边界, 加密流程, 解密流程)</summary>

![HX-DataLock trust boundary](docs/assets/hxdl-trust-boundary.png)

发送方只需要 `Public Key Document`。它可以加密新数据, 但没有 `Master Password` 和 `Read Key`, 不能打开已有密文。

![HX-DataLock encryption flow](docs/assets/hxdl-encryption-flow.png)

用户本地使用完整 `Keyring` 和 `Master Password` 解封 `Read Key`, 再打开 `Data Envelope`。Master Password 不写入 Keyring、Public Key Document 或 Data Envelope。

![HX-DataLock decryption flow](docs/assets/hxdl-decryption-flow.png)

</details>

## 🔑 Write Key 和 Read Key 的关系

`Write Key` 是 X25519 密钥对的公开半边，写在 `Public Key Document` 里；`Read Key` 是匹配的私有半边，被 Master Password 派生出的 wrapping key 加密后写在 `Keyring` 里。Write-only Sender 用 Write Key 和一次性临时密钥为新的 `Data Envelope` 建立共享密钥，所以它能 Lock 新数据；但 X25519 的单向性质不允许从 Write Key 推回 Read Key，所以它不能 Open 已有密文。

如果完整 `Keyring` 泄漏，攻击者仍然拿不到明文 Read Key，但可以离线猜 Master Password 来尝试解封 `encryptedReadKey`。因此 Keyring 默认是私有本地文件。适合放入公共或自动化环境的是 `Public Key Document`，不是完整 Keyring。只有显式选择公开 Keyring 时，创建才会被接受，并且 Master Password 必须达到约 80 bit 的估算熵。

CLI `lock` 默认要求 `--expect-key-id`。不 pin 的发送方需要 `--allow-unpinned-key`。静态存储上的注入、调换和回滚要靠 [attestation](docs/spec/attestation-v1.md)，不能只靠 AES-GCM。

## ✨ 特性

<p align="center">
  <img src="docs/assets/features.svg" width="100%" alt="特性卡: 写入方只能锁, 解密只在本地, 跨语言同一份密文, 大文件与证明四格">
</p>

<p align="center">
  <img src="docs/assets/metrics.svg" width="100%" alt="指标卡: 4 种 SDK, 67 个 Python 测试通过, 解锁 Keyring 约 0.59 s, lockBytes 25 MB 约 58 ms">
</p>

<details>
<summary>实测条件</summary>

2026-12-29 在 Hark 的容器里测 (2 vCPU aarch64, Python 3, `uv run`), 单次运行, 只当量级参考:

- `uv run pytest -q tests/py`: 67 passed
- `uv run hxdl bench --keyring keyring.hxdl.json --password-env HXDL_MASTER_PASSWORD` (一次性 Keyring): `unlockKeyring` 585 ms, `lockBytes` 25 MB 58 ms, `openBytes` 25 MB 83 ms
- Benchmark 只用于本机观察, 不是性能承诺; 你的机器上数字会不同

</details>

## 🎯 什么时候适合

- 前端、CLI、自动化任务或第三方系统需要提交加密数据, 但不应该具备解密能力。
- 用户愿意在本地输入高熵 `Master Password`, 解密只发生在自己的设备上。
- 密文需要跨语言流转: Python、Node/TypeScript、Kotlin 读取同一种 JSON 文档。
- 存储层不可信, 只能假设它会读取、复制、删除、重放或篡改密文。

不适合的范围:

- HX-DataLock 是加密 codec, 不是同步、数据库、对象存储或业务序列化框架。
- v1 文件助手仍面向 25 MB 以内的完整数据包。更大的载荷使用 `hxdl.stream.v1` 和 `hxdl.manifest.v1`，见 [docs/spec/stream-v1.md](docs/spec/stream-v1.md)。
- `Data Envelope` 会保留解密所需的公开元数据, 用于跨语言解析、收件方匹配和认证解密; 业务隐私边界应放在 `Payload Bytes` 内部。

## 🚀 快速开始

Python CLI 是当前仓库的最短体验路径:

```sh
uv sync --dev
export HXDL_MASTER_PASSWORD="use-a-long-high-entropy-password"

uv run hxdl init --keyring keyring.hxdl.json --password-env HXDL_MASTER_PASSWORD
uv run hxdl export-public --keyring keyring.hxdl.json --out public.hxdl.json
uv run hxdl lock --public public.hxdl.json --expect-key-id "x25519:..." --in message.txt --out message.hxdl.json
uv run hxdl open --keyring keyring.hxdl.json --in message.hxdl.json --out message.opened.txt --password-env HXDL_MASTER_PASSWORD
```

更多安装方式、API 示例和 CLI 命令见对应 SDK 自述文档。

<details>
<summary>📚 SDK 文档</summary>

| SDK | 范围 | 自述文档 |
| --- | --- | --- |
| Python | 完整 SDK、Sender DataLock、User DataLock、CLI、本地文件助手 | [sdk/py/README.md](sdk/py/README.md) |
| Node/TypeScript | 完整 SDK、Sender DataLock、User DataLock、CLI、本地文件助手 | [sdk/node/README.md](sdk/node/README.md) |
| Kotlin/JVM 与 Android AAR | 可打开 Envelope，可用 Keyring 本地加密，也有 Sender、字符串解析和 stream。iOS 走 Swift 包 | [sdk/kotlin/README.md](sdk/kotlin/README.md) |

Swift 包在 `sdk/swift/`, 说明见 [sdk/swift/README.md](sdk/swift/README.md)

</details>

<details>
<summary>📐 设计与规范</summary>

- [格式与 SDK 规范](docs/spec/v1.md): 算法、JSON 文档格式、错误码、SDK 表面和兼容性规则。
- [加密与解密数据流](docs/data-flow-v1.zh-CN.md): 从 Master Password、Keyring、Public Key Document 到 Data Envelope 的实现数据流。
- [架构决策记录](docs/adr/): 关键取舍, 例如密钥模型、CLI 密码输入、错误码、压缩、分块和平台 keychain 边界。

</details>

## 🛡️ 安全边界

HX-DataLock 是 Crypto Codec。应用仍然需要自己处理 Master Password 的生成和保存、Keyring 备份、Public Key Document 真实性、公共存储的删除/重放/冲突解决、Payload Bytes 的业务序列化, 以及设备入侵、运行时内存抓取、恶意依赖和 UI 钓鱼等本地风险。

HX-DataLock 不把密码尝试锁定当作离线安全控制: 一旦 Keyring 被复制, 攻击者可以脱离服务端限制进行猜测。真正有效的防线是高熵 Master Password、scrypt 成本和尽量减少 Master Password 驻留。

## 🔒 Keyring 必须保持私有

Keyring 含有被 Master Password 包裹的 Read Key。它只能留在私有本地存储。公共 GitHub、GitHub Actions 和其他公共或自动化环境只能接收 Public Key Document。

`.github/workflows/keyring-private.yml` 在每次 push 和 pull request 上运行。仓库里如果出现 Keyring 文档（`*keyring*.hxdl.json`，或 JSON 中的 `hxdl.keyring.v1`），公开仓库会失败；私有或 internal 仓库只发出警告。看不出可见性时同样失败。没有提交 Keyring 时检查成功，并说明没有 Keyring 被校验。

`.github/workflows/keyring-check.yml` 仍会在根目录存在 `keyring.hxdl.json` 时做 v1 结构校验，并扫描明显的原始私钥标记。公开仓库会在结构校验之前被上面的私有性检查拦住。没有提交根目录 Keyring 时，结构校验明确输出 skipped；这只表示没有那份文件，不表示已经验证过某个 Keyring。当前仓库不要求、也不应该提交 Keyring。

## ✍️ Signed Manifests

兼容性 manifest 和发布安全元数据可以用独立 signed manifest 包装认证，不改变 Keyring、Public Key Document 或 Data Envelope 格式。设计见 [ADR 0022](docs/adr/0022-signed-security-and-compatibility-manifests.md)。当前原型脚本是 `scripts/hxdl-manifest-sign.py`，用于 CI/release rehearsal；正式公开信任发现和自动 key rotation 不属于 v1 范围。

## 📈 项目进展

<p align="center"><img src="https://github.com/HengXin666/HX-DataLock/raw/readme-stats/stats.svg" width="100%" alt="HX-DataLock 进展卡: 提交数, 合入的 PR, 净增代码行, 活跃天数, 右边是从第一次提交到今天的净代码行折线与提交柱, 旁边是竖起食指比嘘, 背后藏着钥匙的看板娘贴纸"></p>

进展卡由 `.github/workflows/readme-stats.yml` 从 git 历史重画, 发到 `readme-stats` 分支

## 🗺️ 路线图

- [x] v1 发送方 API 与不可信输入校验 (#2)
- [x] Keyring 保持私有, 拒绝弱口令与不 pin 的默认 (#3)
- [x] 收成可承担通用编解码的库: stream, manifest, attestation, 跨语言修正 (#4)
- [ ] Kotlin `rewrapKeyring` 与 Python, Node 对齐 (#5)
- [ ] 公开 Keyring 的约 80 bit 下限覆盖 create, init 和 rewrap (#5)
- [ ] Swift 包补齐 stream, manifest, Ed25519 证明与口令强度, 在 Xcode 上编过 iOS 与 macOS (#5)

## 🛠️ 开发

<details open>
<summary>本地验证</summary>

```sh
uv run pytest -q
```

```sh
cd sdk/node
npm install
npm run build
```

```sh
cd sdk/kotlin
gradle test
```

性能观察:

```sh
uv run hxdl bench --keyring keyring.hxdl.json --password-env HXDL_MASTER_PASSWORD
node sdk/node/hx-datalock.mjs bench --keyring keyring.hxdl.json --password-env HXDL_MASTER_PASSWORD
```

Benchmark 输出是 JSON lines, 覆盖 Keyring unlock、`lockBytes`、`openBytes`、`lockFile`、`openFile` 的 1 MB、10 MB 和 25 MB 场景。它用于本机观察, 不是硬性性能承诺。

</details>

<details>
<summary>仓库布局</summary>

- `sdk/py/`: Python SDK 和 CLI。
- `sdk/node/`: Node/TypeScript SDK 和 CLI。
- `sdk/kotlin/`: Kotlin/JVM 用户侧 SDK。
- `docs/spec/`: 规范文档。
- `docs/adr/`: 架构决策记录。
- `docs/assets/`: README 和文档图片资产。
- `tests/py/`: Python SDK/CLI 测试。
- `tests/compat/`: Python 与 Node/TypeScript 互通测试。
- `tests/kotlin/`: Kotlin 跨 SDK 测试。
- `.scratch/v1-spec/issues/`: 规格拆分与验收记录。

</details>

## 🤝 参与贡献

- 先开 issue 说清问题, 再从 `main` 开分支
- 改动跑 `uv run pytest -q`, 动到 Node 或 Kotlin 时跑对应的构建与测试 (见 "开发")
- PR 正文写 `## Why` 并带 `Closes #N`, CI 全绿后 squash 合入
- 不要提交任何 Keyring (`*keyring*.hxdl.json`), `keyring-private` 工作流会拦
- README 卡片改 `docs/assets/showcase.json`, 再用 HX-Home 的 `hx-readme-showcase` skill 生成, 不手改生成的 SVG

## 📄 许可

[MIT](LICENSE) © 2026 Heng_Xin

<p align="center">
  <img src="docs/assets/art/sticker.png" width="96" alt="看板娘贴纸: 眨着一只眼竖起食指比嘘, 钥匙藏在身后">
  <br><sub>她把唯一的主钥匙藏在身后: 公钥谁都能拿去锁, 能打开的只有你</sub>
</p>
