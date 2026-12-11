# pqscan

Find the cryptography in your code, dependencies, certificates, configs and servers that is at risk after the December 2026 elliptic-curve weakness reports, ranked by what to fix first. Output is a terminal table, JSON, a [CycloneDX 1.6](https://cyclonedx.org/capabilities/cbom/) Cryptography Bill of Materials (CBOM), SARIF for GitHub code scanning, or a Markdown summary. Runs in CI as a [GitHub Action](#github-action).

Built for Web3 developers, Web3 projects and general developers: one static binary, no config, nothing leaves your machine.

> **Status: v0.1, early.** Tiers are inferences from public reporting. No algorithm has been officially named as broken. Every finding carries evidence and a confidence level; see [`pqscan rules`](#risk-rule-pack) for the sources.

[中文说明](#中文说明)

## Install

```sh
go install github.com/tokhive/pqscan/cmd/pqscan@latest
```

## Use

```sh
pqscan scan .                                   # scan the current repo
pqscan scan . --endpoint example.com            # also probe a TLS server you own
pqscan scan . --endpoint ssh://git.example.com  # and an SSH server
pqscan scan . --format cbom -o crypto.cbom.json # CycloneDX 1.6 CBOM
pqscan scan . --format sarif -o pqscan.sarif    # for GitHub code scanning
pqscan scan . --format markdown                 # summary for a PR comment or job summary
pqscan gate .                                   # CI: exit 1 if any P0 finding
pqscan report --in old.json --rules new.json    # re-score saved results with a newer rule pack
pqscan rules                                    # show tiers and sources
```

Example output:

```
TIER    SCORE  ALGORITHM           DETECTOR    LOCATION                EVIDENCE
P0      67     P-256               config      infra/nginx.conf:5      ssl_ecdh_curve prime256v1:X25519;
P0      59     P-256               source      contracts/Vault.sol:12  return P256.verify(h, r, s, x, y);
P1      49     classical-kex-only  config      infra/nginx.conf:2      ssl_ecdh_curve lists no X25519MLKEM768 hybrid group
P1      41     secp256k1           source      contracts/Vault.sol:9   return ecrecover(h, v, r, s);
...
```

Add `// pqscan:ignore` (or `# pqscan:ignore`) to a line to suppress findings on it. `--exclude GLOB` skips paths; `node_modules`, `vendor`, `.git`, virtualenvs and build output are skipped by default.

## GitHub Action

Add one step to any workflow. It builds pqscan from the action's ref, scans the repository, uploads SARIF to GitHub code scanning (alerts appear under **Security → Code scanning** and on pull request diffs), writes a summary to the job page, and fails the job if any P0 finding exists.

```yaml
name: pqscan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # upload SARIF
  actions: read            # upload SARIF from private repositories
jobs:
  pqscan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: tokhive/pqscan@main
```

Pin `@main` to a release tag or commit SHA for reproducible builds.

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Paths to scan, separated by spaces or new lines |
| `fail-on` | `P0` | Fail when a finding is at or above `P0`, `P1`, `P2`, `legacy`; `none` never fails |
| `exclude` | | Globs to skip, one per line, relative to the repository root (`test/**`) |
| `rules` | built-in | Rule pack JSON file |
| `upload-sarif` | `true` | Upload to code scanning. Skipped on pull requests from forks and Dependabot, whose tokens cannot write |
| `category` | `pqscan` | Code scanning category, to tell several runs apart |
| `sarif-file` | temp dir | Where to write the SARIF file |
| `job-summary` | `true` | Write a Markdown summary to the job page |
| `checkout-path` | workspace | Repository root; file paths in SARIF are relative to it |
| `token` | `github.token` | Token for the SARIF upload |

Outputs: `sarif-file`, `json-file` (keep it to re-score later with `pqscan report`), `total`, `p0`, `p1`, `p2`, `legacy`.

The SARIF is uploaded before the gate runs, so failed builds still show their alerts. Code scanning on private repositories needs GitHub Advanced Security (or GitHub Code Security); without it set `upload-sarif: false` and rely on the gate and the job summary. Findings from `--endpoint` probes have no file location, so the action does not probe endpoints; run `pqscan scan --endpoint` separately for those.

## What it checks

| Detector | Reads | Finds |
|---|---|---|
| source | `.go`, `.py`, `.ts/.js`, `.sol` | P-256 / P-384 / secp256k1 / Ed25519 / X25519 / RSA (with key size) / BN254 / BLS12-381 API calls, JWT `ES256`, WebAuthn `alg: -7`, Solidity `ecrecover`, OpenZeppelin `ECDSA` and `P256`, pairing verifiers, MD5/SHA-1/3DES/RC4, and ML-KEM/ML-DSA use |
| dependency | `package.json`, `requirements*.txt`, `pyproject.toml`, `go.mod` | Libraries whose default curve is known (ethers, viem, web3, @solana/web3.js, go-ethereum, gnark-crypto, py-ecc, …) |
| certificate | `.pem`, `.crt`, `.cer`, `.der`, `.key`, `.pub` | Key type of every certificate in a chain, with its role (leaf, intermediate, root). **P-256 CA keys** rank highest because Chrome stops trusting them on 2027-03-15. Private keys in the tree are reported by type only. |
| config | nginx, `sshd_config`, `openssl.cnf`, Terraform/YAML | Key-exchange groups, missing X25519MLKEM768 / mlkem768x25519 hybrid, old TLS versions, KMS key specs such as `ECC_NIST_P256` |
| endpoint | `--endpoint` | TLS certificate chain, whether the server accepts X25519MLKEM768, P-256 or X25519 groups; SSH host key types and ML-KEM hybrid kex |

Only probe endpoints you own or are authorized to test. pqscan never reads, logs or uploads private key material: it records only the key type, size and fingerprint.

## Risk rule pack

Tiers come from a versioned [rule pack](internal/rules/rulepack.json), not code. When news changes the picture, ship a new pack and re-score old results with `pqscan report`; no re-scan needed.

| Tier | Meaning | Default contents |
|---|---|---|
| P0 | Act now | ECDSA / ECDH P-256 (especially CA keys) |
| P1 | Act soon | Other non-CNSA curves: secp256k1, Ed25519, X25519, P-224, Brainpool, BN254, BLS12-381; DSA; finite-field DH; TLS/SSH without a post-quantum hybrid |
| P2 | Plan migration | RSA-2048, RSA-3072+, P-384, P-521 |
| legacy | Weak for other reasons | RSA-1024, MD5, SHA-1, 3DES, RC4, TLS 1.0/1.1 |
| safe | Not affected | ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768 |

secp256k1 is P1 with the note that its risk is unconfirmed. pqscan reports it so you know where it is, not as a reason to move funds.

The score (0-100) combines tier, exposure (endpoint > certificate/config > source > dependency), an external deadline (P-256 CA keys before 2027-03-15), ease of migration, and confidence (`confirmed` from a handshake or certificate, `high` from an explicit constant, `inferred` from defaults or a dependency).

## Roadmap

- **v0.1:** scan, gate, report, rules; table / JSON / CBOM / SARIF.
- **v0.2 (this):** GitHub Action with SARIF upload and P0 gate; Markdown summary; `--relative-to`.
- **Next:** MCP server so coding agents can call scan and fix, tree-sitter based source analysis, lock-file (transitive) dependencies, local JSON-RPC `serve` mode.
- **Then:** fix → test → re-scan → pull request loop with agents; web self-check on the [tracker site](https://tokhive.github.io/crypto-ai-crisis-tracker/); container images; desktop app.

## Develop

```sh
go test ./...
go run ./cmd/pqscan scan testdata/repo
```

Go 1.24+. The engine (`internal/engine`) is UI-agnostic; the CLI, and later the MCP server and desktop app, are thin shells over it.

## License

Apache-2.0

---

## 中文说明

pqscan 帮你找出代码、依赖、证书、配置和服务器里受 2026 年 12 月椭圆曲线弱点事件影响的密码算法，并按"先修什么"排序。输出终端表格、JSON、CycloneDX 1.6 CBOM 或 SARIF。

- `pqscan scan .` 扫描当前仓库；加 `--endpoint 域名` 检测你自己的 TLS/SSH 服务器
- `pqscan gate .` 给 CI 用，发现 P0 即返回失败
- GitHub Action：在 workflow 里加一行 `- uses: tokhive/pqscan@main`（需要 `security-events: write` 权限），即可扫描仓库、把 SARIF 上传到 GitHub 代码扫描、在任务页写摘要，并在发现 P0 时让构建失败。可用 `fail-on`、`exclude`、`path` 等输入调整，详见上文 [GitHub Action](#github-action)
- `pqscan report --in 旧结果.json --rules 新规则包.json` 用新规则包重新评分，不必重扫
- 风险分级放在带版本号的规则包里：P0 是 P-256（尤其是 CA 密钥，Chrome 将于 2027-03-15 停止信任），P1 是其他非 CNSA 曲线（含 secp256k1，风险未证实），P2 是 RSA-2048 和 P-384
- 只扫描你有权检测的端点；工具从不读取或上传私钥内容，只记录类型、长度和指纹
