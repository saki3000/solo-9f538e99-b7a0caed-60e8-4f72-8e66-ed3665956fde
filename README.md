# Edge HTTPS 换根 · 离线配链 API（Edge Chain Planner）

边缘 HTTPS 网关更换根证书期间，**旧终端与新终端必须同时能连上**。本服务是一个
**离线 FastAPI 配链器**：接收域名、启用时刻、叶证书、最多 12 张候选中间/交叉证书、
各终端组的信任根与整条链的 DER 字节上限，为网关选出**唯一一份从叶证书起的有序
PEM 链**——相邻证书逐级签发、链中不附自签根——要求它在限额内被**所有组**用
**OpenSSL** 核验通过，并返回其中 **DER 总字节最小**的链与大小；若不存在共同链，
则逐组说明在同一限额内能否单独配成。

此外，服务还内置 **OCSP 装订（stapling）收发台**：值班员离线提交叶证书、直签 CA
的 PEM 与一份单证书 OCSP 响应（DER），服务核对**叶证签发关系、CertID、直签 CA
签名**与 **thisUpdate/nextUpdate 时间窗**后，按”每张叶证只留 thisUpdate 最新”
的规则持久化存储；网关在 TLS 握手时凭**叶证 SHA-256 指纹**取回原始 DER——只有
最新记录状态为 **good 且尚未到期**才发件，较新的 revoked/unknown 一入库即停发，
到期即停发，重启后记录与到期时间原样恢复。

- 运行时**不访问任何网络服务**，唯一的外部进程是本机 `openssl verify`。
- 交叉签名证书（同名同公钥、不同签发者/签名）按**不同证书节点**分别参与搜索。
- 组判定完全以 OpenSSL CLI 对”返回的同一份链 PEM”的核验结果为准，且只信任该组
  给定的根（显式关闭系统默认 CA）。
- OCSP 验签（签发关系 → CertID → CA 签名 → 时间窗）在**存储锁之外**完成：
  验签期间取件照常；提交与落盘只在极短的临界区内串行化。

---

## 1. 快速开始（Docker Compose，推荐）

```bash
docker compose up --build
# API:  http://localhost:8080
# 文档: http://localhost:8080/docs   （Swagger UI 资源已内置，离线可用）
# 健康: http://localhost:8080/healthz
```

`docker-compose.yml` 把容器 8000 端口映射到宿主 **8080**。镜像基于
`python:3.12-slim`，安装 `openssl` CLI 与 `requirements.txt` 中的依赖，内置
健康检查与 `/tmp` 临时卷；OCSP 装订记录写入命名卷 `ocsp-data`
（容器内 `/data/ocsp-store`，由 `OCSP_STORE_DIR` 指定），**容器重启后记录与
到期时间原样恢复**。

在 `/docs` 页面：找到 **POST /api/v1/chain/plan** → **Try it out** → 粘贴请求
JSON → **Execute**。

### 用自带 OCSP 夹具试装订（/docs 演示）

```bash
# 1) 生成演示 PKI（直签 CA + 叶证）与各类 OCSP 响应/payload
python3 scripts/make_ocsp_fixtures.py test-work/ocsp

# 2) /docs 里打开 POST /api/v1/ocsp/staples → Try it out，
#    粘贴 test-work/ocsp/payload_good.json → Execute（201）
#    再依次试 payload_revoked.json（入库即停发）、payload_bad_sig.json（400）等

# 3) 网关取件（指纹见 POST 响应的 leaf_sha256；或命令行计算）
FP=$(openssl x509 -in test-work/ocsp/leaf.pem -outform DER | sha256sum | cut -d' ' -f1)
curl -sS -OJ http://localhost:8080/api/v1/ocsp/staples/$FP     # 200 + 原始 DER
curl -sS -D - http://localhost:8080/api/v1/ocsp/staples/$FP    # X-OCSP-* 元数据头

# 4) 端到端自测（自动起停服务、含并发补交/到期停发/重启恢复）
python3 scripts/ocsp_selftest.py
```

### 用自带 PKI 夹具试配（含交叉签名场景）

```bash
# 1) 用 OpenSSL 生成两套根、同名同公钥的交叉中间证、根名桥接交叉证和叶证书
bash scripts/make_fixtures.sh test-work/fixtures

# 2) 生成可直接粘贴进 /docs 的请求体（激活时刻取当前 UTC）
python3 scripts/payload_from_fixtures.py cross     test-work/fixtures --out test-work/cross.json
python3 scripts/payload_from_fixtures.py nocommon  test-work/fixtures --out test-work/nocommon.json

# 3) 在 /docs 中粘贴 test-work/cross.json ；或命令行：
curl -sS -X POST http://localhost:8080/api/v1/chain/plan \
  -H 'Content-Type: application/json' --data @test-work/cross.json | jq
```

> 也可以直接运行端到端自测（会自动重新生成夹具、起好的服务需已在运行）：
> `python3 scripts/selftest.py --base-url http://localhost:8080`

### 本地直接运行（无 Docker 时）

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt          # 需要本机存在 openssl CLI
uvicorn app.main:app --host 127.0.0.1 --port 8000
# 然后打开 http://127.0.0.1:8000/docs
```

---

## 2. API 契约

### `POST /api/v1/chain/plan`

请求体（JSON）：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `domain` | string | 叶证书必须覆盖的 DNS 名（小写、去尾点），传给 `openssl verify -verify_hostname` |
| `activation_time` | string \| number | 启用时刻：ISO-8601（`2026-12-02T15:30:00Z`、带偏移均可；无时区按 UTC）或 Unix 秒（数字/数字字符串）。传给 `-attime` |
| `max_chain_bytes` | int | **共享限额**：整条链（叶 + 选中中间证）DER 字节总和的上限，`>0` |
| `leaf_certificate` | string | 叶证书 PEM，必须恰为一张证书，始终是链的第一块 |
| `intermediate_certificates` | string[] | **0–12** 张候选中间/交叉证书 PEM，每个元素一张 |
| `groups` | object[] | 至少 1 个终端组：`name`、`trust_roots`（PEM 字符串数组，每个可含多块）、可选 `max_chain_bytes`（组级限额覆盖） |

校验失败：Pydantic 结构/长度错误返回 `422`；PEM 解析失败、时间/域名非法等语义
错误返回 `400`，体为 `{"error":{"code":"INVALID_PEM"|"INVALID_REQUEST", ...}}`。

### 响应一：存在共同链 `status = "common_chain_found"`

关键字段：

- `chain`：网关应部署的**有序 PEM 链**（叶在前，随后按签发顺序的中间/交叉证），
  也是 OpenSSL 实际核验的同一份字符串。
- `chain_der_bytes`：整条链 DER 总字节（= 各选中证书 `der_bytes` 之和），
  且 `≤ cap_bytes`（`cap_bytes = min(共享限额, 所有组级限额)`）。
- `selected_certificates[]`：每张选中证书的角色、链上位置、对应候选下标、
  Subject/Issuer/CN/序列号/有效期/DER 字节/SHA-256。
- `group_results[]`：每组对**同一条链**的 OpenSSL 核验结果，含 `ok`、
  `returncode`、完整 `command`（argv）、`output`、`openssl_version` 与该组信任根
  Subject。
- `group_standalone_minimums[]`：各组在自身限额下的单独最优链（便于对照）。
- `search`：探索序列数、OpenSSL 实际子进程调用数（其余命中缓存）、候选数、
  被排除的自签候选及原因。
- `notes[]`：口径说明。

### 响应二：配不出共同链 `status = "no_common_chain"`

- `group_plans[]`：逐组结论——
  - `individually_configurable`：该组在其有效限额（组级 `max_chain_bytes` 或共享
    限额）内是否能配成；为真时给出 `chain`、`chain_der_bytes`、
    `selected_certificates` 与该组 OpenSSL 核验明细；
  - `within_shared_limit`：该组最优链是否也满足**共享限额**（回答”同一限额内能否
    单独配成”）；
  - 失败时 `failure.code` 为 `CHAIN_EXCEEDS_LIMIT`（附无上限最小字节）、
    `NO_VERIFIABLE_CHAIN`（根不匹配/过期/域名或用途不符等）或
    `SEARCH_SPACE_TOO_LARGE`，并附 `diagnostic_verification`（最后探索链的
    OpenSSL 输出）与 `unconstrained_min_chain_bytes`。

---

## 3. OCSP 装订 API（两个离线端点）

### `POST /api/v1/ocsp/staples` —— 值班员提交/补交

请求体（JSON）：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `leaf_certificate` | string | 配链用的叶证书 PEM，恰为一张 |
| `issuer_certificate` | string | 叶证**直签 CA** 的 PEM，恰为一张 |
| `ocsp_response_der` | string | 单证书 OCSP 响应 DER 的 base64（允许空白/换行，≤100 KB） |

**核验链（全部通过才入库，任一失败原记录不动）**：

1. **签发关系**：`leaf.issuer == CA.subject`（DER Name 精确相等）且 CA 公钥能验过
   叶证签名，否则 `400 ISSUANCE_MISMATCH`；
2. **响应封套**：`responseStatus == successful`（否则 `400 OCSP_RESPONSE_STATUS`），
   且**恰含一个 SingleResponse**（多响应 `400 OCSP_MULTI_RESPONSE`）；
3. **CertID**：序列号、`issuerNameHash`（CA subject DER 的哈希）、
   `issuerKeyHash`（CA subjectPublicKey 位串的哈希）三者都与叶证/CA 对匹配，
   否则 `400 CERTID_MISMATCH`；
4. **直签 CA 签名**：响应签名必须能被提交的直签 CA 公钥验过
   （RSA PKCS#1 v1.5 / ECDSA / Ed25519 / Ed448；不接受委托响应人证书），
   否则 `400 OCSP_SIGNATURE_INVALID`；
5. **时间窗**：只收 `thisUpdate <= now < nextUpdate` 的响应
   （未到：`400 OCSP_NOT_YET_VALID`；已过：`400 OCSP_EXPIRED`；
   **无 nextUpdate 一律拒收** `400 OCSP_NO_NEXT_UPDATE`——网关必须能在确定时刻
   停发）。

**入库规则（按叶证 SHA-256 指纹分桶，thisUpdate 最新者胜）**：

- 首次入库 → `201`，`outcome=stored_new`；
- thisUpdate **更新** → 原子替换（先落盘后换内存）→ `200`，
  `outcome=replaced_with_newer`；
- thisUpdate **相同**且 DER 逐字节一致（原样重传）→ `200`，
  `outcome=duplicate_identical`，幂等不重写；
- thisUpdate **相同**但字节不同 → `409 THIS_UPDATE_CONFLICT`，保留原记录；
- thisUpdate **更旧**（哪怕验签全过、提交更晚）→ `409 STALE_THIS_UPDATE`，
  **不得覆盖**新记录；
- 验签失败或落盘失败（`500 STORE_WRITE_FAILED`）→ **原记录保留**。

成功响应体含 `record`（状态、this/nextUpdate、序列号、responder、DER 哈希等）
与 `verification`（逐项核验结果、算法、验签时刻）。

### `GET /api/v1/ocsp/staples/{leaf_sha256}` —— 网关取件

- 指纹 = 叶证 DER 的 SHA-256（64 位十六进制，大小写均可；非法 →
  `400 INVALID_FINGERPRINT`）；
- 最新记录 **good 且 now < nextUpdate** → `200`，`Content-Type:
  application/ocsp-response`，**原始 DER** 字节，并附 `X-OCSP-Leaf-SHA256 /
  X-OCSP-Cert-Status / X-OCSP-This-Update / X-OCSP-Next-Update /
  X-OCSP-DER-SHA256` 元数据头；
- 无记录 → `404 STAPLE_NOT_FOUND`；
- 最新记录为 revoked → `409 STAPLE_REVOKED`；unknown → `409 STAPLE_UNKNOWN`
  （**一入库即停发**，即使旧 good 响应仍在有效期内——因为它已被取代）；
- 已过 nextUpdate → `409 STAPLE_EXPIRED`（**到期停发**，每次取件实时判定）。

### 并发与持久化语义

- **验签期间可照常取件**：签发关系/CertID/签名/时间窗核验不持锁；只有
  “比较 thisUpdate + 落盘 + 换内存”的临界区串行化（毫秒级）。
- 每张叶证一个 JSON 记录文件（`OCSP_STORE_DIR/<指纹>.json`），
  `tempfile + fsync + os.replace` 原子写入；写失败内存不动，原记录保留。
- 重启时从该目录恢复全部记录与到期时间（epoch 秒精确保存）；损坏文件跳过并
  告警，不影响其余记录。
- Docker Compose 下该目录在命名卷 `ocsp-data` 上，容器重建不丢记录。

---

## 4. 配链算法与 OpenSSL 核验

1. **解析与节点身份**：用 `cryptography` 解析全部 PEM/DER；每张证书以其
   DER 的 SHA-256 为唯一身份。同名同公钥的交叉证书 DER 不同 → 搜索图中是
   不同节点，可分别被选中。候选中的自签证书（Subject==Issuer 且自验签通过）
   一律排除并在 `search.ignored_certificates` 中说明——链中不附自签根。
2. **邻接签发边**：对“子证书 `c` → 父证书 `p`”要求
   `c.issuer` 与 `p.subject` 的 DER Name 精确相等，且 `p` 的公钥能验过 `c` 的
   签名（`verify_directly_issued_by`）。边结果按证书哈希缓存。
3. **链搜索（字节最优）**：状态为候选下标序列（不重复使用证书），代价为
   `叶 DER + Σ 选中候选 DER`。用按字节数排序的 best-first（Dijkstra）枚举所有
   邻接合法的有序链；每个弹出的前缀本身就是一条可部署链，立即交给 OpenSSL
   判定。第一条被**所有组** OpenSSL 通过且不超 `cap_bytes` 的链即全局最小字节
   共同链（扩展只增字节，故首次命中即最优）。堆耗尽则无共同链。
4. **OpenSSL 终判（唯一验收标准）**：把返回的链字符串原样写入临时目录，拆出
   叶证书为目标、其余块为 `-untrusted`，各组根拼接为 `roots.pem`，执行：

   ```bash
   openssl verify \
     -no-CAfile -no-CApath [-no-CAstore] \
     -CAfile roots.pem \
     -attime <启用时刻 epoch 秒> \
     -purpose sslserver \
     -verify_hostname <domain> \
     -untrusted untrusted.pem \
     leaf.pem
   ```

   - 只信任该组给定根：显式禁用默认 CA 文件/目录/存储，并清理
     `SSL_CERT_FILE/DIR/PATH` 环境变量；
   - 启用时刻有效性由 `-attime` 判定（过期/未生效都会失败，输出含
     `certificate has expired`）；
   - TLS 服务端用途由 `-purpose sslserver` 判定（叶需 `serverAuth` EKU，
     CA 需 `CA:TRUE`/`keyCertSign`）；
   - 域名由 `-verify_hostname` 判定（不匹配输出 `hostname mismatch`）；
   - 命令、退出码、合并输出与 OpenSSL 版本都回传响应，可审计、可复算。
   - 核验结果按（链哈希、根哈希、时刻、域名） memoize，共同搜索与逐组搜索共享。
5. **无共同链的逐组评估**：对每组单独跑同一搜索（限额为其有效限额）；失败时
   再做一次不限字节搜索以区分“根本配不出”与“能配但超限”，并给出最小字节数。

> 说明：OpenSSL 的 `-untrusted` 是证书池而非强制顺序，链构造可能在某一前缀就
> 到达受信根（这正是交叉签名的价值：同一条 `叶→旧中间证→旧根名桥接交叉证`
> 链，旧组可在旧中间证处直接锚定旧根，新组可经桥接交叉证锚定新根）。我们的
> 顺序约束由第 2 步的邻接图保证，组接受性由 OpenSSL 对该链的真实核验决定。

---

## 5. 自测：交叉签名与“各组有解却无共同链”

### 夹具拓扑（`scripts/make_fixtures.sh`，全部用 OpenSSL 生成）

- `ROOT_OLD`（密钥 KO，CN=GSB Test Root Old）与 `ROOT_NEW`（KN，
  CN=GSB Test Root New）；
- 中间证 **A=`i_old.pem`**：Subject=`GSB Edge Intermediate`、公钥 KI，由
  ROOT_OLD 签发；
- 交叉证 **B=`i_newcross.pem`**：与 A **同名、同公钥 KI**，但由 ROOT_NEW 签发
  （A/B 的 DER/SHA-256 不同——脚本自测会断言这四点）；
- 桥接交叉证 **C=`x_oldroot_by_new.pem`**：Subject=ROOT_OLD 名、公钥 KO，
  由 ROOT_NEW 签发；**D=`x_newroot_by_old.pem`** 反向同理；
- 叶 `leaf.pem`：CN/SAN=`gsb-example.test`，`EKU=serverAuth`，由 KI 签发。

两套候选：

- **cross**（4 张 `[A,B,C,D]`）：存在共同链。最优为
  `L → A → C`（DER 911+863+859 = **2633 B**）：旧组经 A 直接信任 ROOT_OLD，
  新组经 C（KO 公钥、KN 签名）锚定 ROOT_NEW；`L→B→D` 等长（2633 B），
  搜索按确定性次序选中前者。
- **nocommon**（仅 `[A,B]`）：旧组单独最优 `L→A` = **1774 B**，新组单独最优
  `L→B` = **1774 B**；两者之间没有邻接桥接边，故**不存在**任何一条共同链。

### 端到端自测 `scripts/selftest.py`（仅标准库 + OpenSSL，打真实 HTTP）

它除调用 API 外，还内置一个**独立暴力预言机**：枚举候选的全部有序子集
（4 张时 65 条、2 张时 5 条），每条都用测试脚本自己拼的严格
`openssl verify` 命令逐组核验，算出真实的共同/逐组最小字节，再与 API 答案比对。

最近一次在本仓库环境的运行结果：

```
== RESULT: 55 passed, 0 failed, 55 total ==
```

覆盖要点：

- `/healthz`、`/docs`、内置 Swagger 资源（bundle/CSS）、`/openapi.json` 可访问；
- 夹具确实构成“同名同公钥、不同 DER/签发者”的交叉对；
- cross：API 返回 `common_chain_found`，大小与暴力预言机一致（2633 B），
  ≤ 限额，报告大小=选中 DER 之和；返回链被自测脚本对两组**独立复算 OpenSSL
  均 OK**；响应中的命令含 `-attime/-purpose sslserver/-verify_hostname`；
  最优链确实使用了根名桥接交叉证；
- nocommon：API 返回 `no_common_chain`；两组 `individually_configurable=true`，
  各自大小与预言机最小值一致（1774 B），返回的单组链独立核验通过且满足共享限额；
  预言机同时证明不存在共同链；
- 紧限额（1838 B：可容纳 1774 B 单分支、容不下 2633 B 三证共同链）：
  仍判无共同链，但两组各自可配；
- 启用时刻改到 `2030-01-01`：OpenSSL 报 `certificate has expired`，两组均不可配；
- 域名改 `wrong.example`：OpenSSL 报 `hostname mismatch`，无共同链；
- 13 张候选 → 422；垃圾叶 PEM → 400 `INVALID_PEM`；空 groups → 422；
  非法时间 → 400；数字 epoch 与组级限额覆盖的语义也已手工验证。

复现：先启动服务（Compose 映射 8080 或本地 8000），再运行
`python3 scripts/selftest.py --base-url http://127.0.0.1:8000`
（脚本会自行生成夹具到 `test-work/selftest-pki/` 并写出
`selftest-report.txt` 与可粘贴的 `request-*.json`）。

### OCSP 装订端到端自测 `scripts/ocsp_selftest.py`

自带服务管理模式（默认）：自动挑选空闲端口、以独立 `OCSP_STORE_DIR` 启动
uvicorn、跑完后关停；`--base-url URL` 则改为打已在运行的服务（此时跳过
重启恢复用例）。夹具由 `scripts/make_ocsp_fixtures.py` 现场生成（专用 CA +
叶证 + 各类 OCSP 响应，多响应 DER 用 OpenSSL CLI 构造）。

最近一次在本仓库环境的运行结果：

```
== RESULT: 53 passed, 0 failed, 53 total ==   （含重启恢复）
== RESULT: 46 passed, 0 failed, 46 total ==   （--base-url 模式，跳过重启用例）
```

覆盖要点：

- 提交→核验→入库→按指纹取回**逐字节一致**的 DER 与 `X-OCSP-*` 元数据头；
- 原样重传幂等（`duplicate_identical`）；同 thisUpdate 不同字节 → 409 冲突；
  旧 thisUpdate → 409  stale，**新记录不被覆盖**；
- 负路径矩阵：错误 CA（签发关系）、幽灵序列号/他证响应（CertID）、他钥签名、
  非 successful、多 SingleResponse、未生效/已过期/无 nextUpdate、坏 base64、
  坏 DER、坏 PEM、缺字段 422——**每次失败后原记录逐字节还在**；
- 较新 revoked/unknown **入库即停发**（409），更新的 good 恢复发件；
- **到期停发**：nextUpdate 仅数秒的响应，到期前 200、到期后 409 STAPLE_EXPIRED；
- **并发补交**：24 线程提交递增 thisUpdate（乱序到达）+ 4 线程并发取件——
  最终记录必为 thisUpdate 最大者，取件全程 200 且只能是已入库的 DER；
  8 线程同时原样重传同一响应 → 恰好 1 个入库、7 个幂等接受；
- **重启恢复**：关停后以同一存储目录重启，good 记录继续发件、已过期记录
  仍以原 nextUpdate 判停发，健康检查报告恢复条数。

复现：`python3 scripts/ocsp_selftest.py`（报告写入
`test-work/ocsp-selftest/ocsp-selftest-report.txt`）。

---

## 6. 仓库结构

```
Dockerfile              # python:3.12-slim + openssl + 依赖
docker-compose.yml      # 8080:8000、健康检查、/tmp tmpfs、ocsp-data 命名卷（OCSP 持久化）
requirements.txt        # fastapi/uvicorn/pydantic/cryptography 固定版本
.dockerignore
app/
  main.py               # FastAPI、离线 /docs（内置 Swagger 资源）、路由、异常处理
  schemas.py            # 请求/响应 Pydantic 模型与校验（配链 + OCSP）
  certstore.py          # PEM 拆分/解析、证书元数据、签发边图、时间/域名归一
  openssl_verify.py     # openssl verify 子进程封装（隔离信任、缓存、审计）
  planner.py            # 按 DER 字节最小的 best-first 链搜索
  service.py            # 配链编排：解析→共同搜索→逐组评估→响应组装
  ocsp_staple.py        # OCSP 验签（签发关系/CertID/CA 签名/时间窗）+ 持久化存储
  static/swagger/       # 内置 Swagger UI 5.x 资源（离线 /docs）
scripts/
  make_fixtures.sh      # OpenSSL 生成交叉签名/无共同链两套 PKI
  payload_from_fixtures.py  # 生成可粘贴 /docs 的配链请求 JSON
  selftest.py           # 55 项配链端到端自测 + 独立暴力 OpenSSL 预言机
  make_ocsp_fixtures.py # 生成 OCSP 演示 PKI/响应/payload（可被自测复用）
  ocsp_selftest.py      # 53 项 OCSP 端到端自测（并发补交/到期停发/重启恢复）
test-work/              # （gitignore）生成的夹具、请求体与报告
data/                   # （gitignore）本地运行时的默认 OCSP 存储目录
```

---

## 7. 交付核对：已实现 / 已验证 / 待完成

### 已实现

- FastAPI 离线配链 API（`POST /api/v1/chain/plan`），含请求校验、结构化错误、
  `/healthz`、`/openapi.json` 与**资源本地化的 `/docs`**（断网浏览器也能打开）。
- 完整需求链路：域名、启用时刻（ISO/epoch）、叶证书、≤12 候选、多组信任根、
  全链 DER 字节上限；组级限额可选；共同链与逐组结论两种响应。
- 严格的“相邻逐级签发 + 不含自签根”有序链构造；交叉证书按 DER 身份分别参与。
- 字节数按整条链 DER 总和计量；best-first 保证返回限额内全组通过的**最小字节**链。
- 每组都用 OpenSSL CLI 核验**同一份返回链**，只信任该组根，覆盖启用时刻有效性、
  `sslserver` 用途与域名；响应带完整命令与输出供审计。
- 无共同链时逐组给出“同一限额内能否单独配成”、最小链/大小或超限/不可核验诊断。
- **OCSP 装订两个离线 API**：`POST /api/v1/ocsp/staples`（提交/补交）与
  `GET /api/v1/ocsp/staples/{leaf_sha256}`（网关取原始 DER）。
- OCSP 核验链：叶证↔直签 CA 签发关系（名称 + 签名）、响应封套（successful、
  恰一个 SingleResponse）、CertID（序列号 + issuerNameHash + issuerKeyHash）、
  **直签 CA 签名**、时间窗（只收 `thisUpdate <= now < nextUpdate`，无
  nextUpdate 拒收）；全部失败路径保留原记录。
- 按叶证指纹分桶的 **thisUpdate 最新者胜**存储：更新的替换、相同的只收原样
  重传（幂等）、更旧的 409 不覆盖；落盘先成功后换内存，写失败原记录不动。
- 验签在存储锁之外执行（**验签期间可照常取件**）；取件只认最新记录
  good 且未到期，revoked/unknown 一入库即停发，到期实时停发。
- 每叶证一个 JSON 记录文件原子落盘（`OCSP_STORE_DIR`），**重启后恢复原记录与
  到期时间**；Compose 下记录在 `ocsp-data` 命名卷。
- Dockerfile + Docker Compose（含 openssl、健康检查、OCSP 卷）、两套 PKI/OCSP
  夹具脚本、payload 助手、55 项配链自测 + 53 项 OCSP 自测（含并发与重启）、本说明。

### 已验证（本工作环境实测）

- 应用在 Python 3.11 + `requirements.txt` 同版本依赖
  （fastapi 0.115.6 / uvicorn 0.34.0 / pydantic 2.14.4 / cryptography 44.0.0）
  下以 uvicorn 真实启动；`/openapi.json` 与 `/docs`（含本地静态资源）200。
- 系统 OpenSSL 3.0.22 下，手工矩阵确认：`L+A+C` 与 `L+B+D` 对旧/新两组
  严格隔离核验均 `OK`；`L+A` 仅旧组、`L+B` 仅新组；2030 时刻报过期、
  错误域名报 `hostname mismatch`。
- `scripts/selftest.py` 对运行中的 HTTP 服务 **55/55 全部通过**（改动后回归），
  且 API 的最优大小/逐组大小与独立暴力枚举 + 直接 OpenSSL 核验的预言机完全一致。
- `scripts/ocsp_selftest.py` 自管理模式 **53/53 全部通过**、`--base-url` 模式
  **46/46 全部通过**（该模式按设计跳过重启用例）：覆盖提交/取件字节一致、
  幂等重传、同 thisUpdate 冲突、旧响应不覆盖、全部验签负路径、revoked/unknown
  入库即停发、到期实时停发、24 线程并发补交 + 并发取件、8 线程并发重传、
  重启后记录与到期时间恢复。
- `docker-compose.yml` 通过 YAML 解析与配置核对（含 `ocsp-data` 卷与
  `OCSP_STORE_DIR`）；Python 文件均通过编译/导入。

### 待完成 / 已知限制

- **本沙箱没有 Docker 运行时**（无 `docker`/`podman` 二进制与 daemon、非 root），
  因此 `docker compose up --build` 未在本机实际执行；镜像与编排已按标准方式编写、
  依赖版本与实测一致，请在有 Docker 的环境执行一次
  `docker compose up --build`，并跑
  `python3 scripts/selftest.py --base-url http://localhost:8080` 与
  `python3 scripts/ocsp_selftest.py --base-url http://localhost:8080`
  做容器化验收（另可用 `docker compose restart` 复核命名卷上的记录恢复）。
- OCSP 只接受**直签 CA 亲自签名**的响应（RFC 6960 的委托响应人
  delegated responder 不在本口径内）；签名算法支持 RSA PKCS#1 v1.5、ECDSA、
  Ed25519/Ed448（RSASSA-PSS 暂拒）；无 nextUpdate 的响应按口径拒收。
- 取件端点按“只认最新记录”口径工作：不提供历史记录列表/元数据查询端点
  （记录元数据随 POST 响应与 GET 错误详情的 `record` 字段、以及 200 响应的
  `X-OCSP-*` 头暴露）。
- 服务定位为离线内网/运维工具，**未内置鉴权与 TLS 监听**；生产部署应由网关/
  反向代理或网络策略限制访问。
- 搜索设有 100,000 状态的安全阀，超出返回 `500 SEARCH_SPACE_TOO_LARGE`；
  12 候选与真实 PKI 的稀疏签发图下不会触发（自测最大枚举仅 65 个排列）。
- 内置 Swagger UI 资源取自 `swagger-ui-dist@5`（已随仓库 vendored，含许可证
  文件）；若有严格供应链要求，可替换为内部托管的同版本资源。
- 按约定未主动创建 git commit；全部改动位于工作区，可自行核对 `git status`
  与 `git diff`（新文件未跟踪）。
