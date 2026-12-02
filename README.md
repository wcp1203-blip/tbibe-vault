# TB-IBE Vault

以門檻盲式 IBE 為基礎的加密檔案分享平台：任何單一管理員或金鑰機構都無法解密使用者檔案，部分機構故障時系統仍能運作。

> 研究原型，未經安全稽核，請勿用於正式環境。

## 快速開始

需要 Python 3.11 以上、Docker（要在執行中）與 Git Bash 或任何 POSIX shell。從乾淨的 clone 開始，先安裝本專案：

```bash
python -m venv .venv
source .venv/bin/activate      # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[client,dev]"
```

產生開發用的金鑰材料，啟動 3 個金鑰機構（門檻 2）、身分驗證服務、檔案 API、網頁前端、物件儲存與 Nginx：

```bash
python deploy/compose/setup.py
docker compose -f deploy/compose/docker-compose.yml up --build --wait
```

瀏覽器打開 <https://localhost:8443>（自簽憑證，瀏覽器會警告，選擇繼續），按登入，輸入 `alice`，就以 `alice@example.com` 登入。這是模擬登入，任何人都能登入成任何人，只供開發用（見「登入方式」）。

接著用命令列工具，讓 bob 寄一個檔案給 alice。`setup.py` 已經在 `deploy/compose/client/` 產生了命令列工具的設定，指向它，不會寫到你的家目錄：

```bash
export TBIBE_VAULT_HOME=deploy/compose/client   # PowerShell: $env:TBIBE_VAULT_HOME = "deploy/compose/client"
tbibe-vault login                                # 瀏覽器打開登入頁，輸入 bob
echo "only alice can read this" > note.txt
tbibe-vault send note.txt --to alice@example.com
```

換 alice 登入，列出寄給她的檔案，用 `list` 印出的 id 收下並解密：

```bash
tbibe-vault logout
tbibe-vault login                                # 這次輸入 alice
tbibe-vault list
tbibe-vault receive <檔案 id> -o received.txt
```

`receive` 向各機構取私鑰碎片，在本機組合私鑰後解密；伺服器端看不到私鑰，也看不到檔案內容。停掉一個機構，剩下 2 個，仍然達到門檻，再收一次照樣成功；再停一個就低於門檻，取不到金鑰：

```bash
docker compose -f deploy/compose/docker-compose.yml stop authority-2
tbibe-vault receive <檔案 id> -o received-again.txt
```

結束後停掉整套服務：

```bash
docker compose -f deploy/compose/docker-compose.yml down
```

要在 Kubernetes 上跑同一套、看容錯 demo 與監控儀表板，見「用 kind 在本機跑 Kubernetes」與「容錯 demo」。

## 架構

```mermaid
flowchart LR
    subgraph client["使用者的電腦"]
        cli["命令列工具 tbibe-vault<br/>加密、組合私鑰、解密"]
        browser["瀏覽器<br/>登入、列出與下載密文"]
    end

    subgraph stack["伺服器端（compose 或 kind）"]
        gw["入口<br/>Nginx / Gateway API + Traefik<br/>TLS、限流、大小上限"]
        auth["身分驗證服務（ICA）<br/>GitHub OAuth、簽盲化標籤"]
        api["檔案 API<br/>只經手密文"]
        store[("物件儲存<br/>SeaweedFS")]
        subgraph authorities["n 個金鑰機構，各持一份 share"]
            a1["機構 1"]
            a2["機構 2"]
            an["機構 n"]
        end
    end

    cli -- HTTPS --> gw
    browser -- HTTPS --> gw
    gw --> auth
    gw --> api
    gw --> a1
    gw --> a2
    gw --> an
    api --> store
```

- 寄件者用收件者的 email 加密：IBE 保護一把隨機的 AES-GCM 金鑰，檔案本體用 AES-GCM 加密，伺服器只收到密文（ADR-001 決定 4）。
- 收件者登入後，身分驗證服務替他自己的 email 簽發盲化標籤；客戶端拿標籤向任意 t 個機構各取一份碎片。**私鑰只在客戶端組合**，機構看不到 email，檔案 API 與物件儲存看不到任何碎片或私鑰（ADR-001 決定 1、2）。
- 少於 t 個機構無法還原任何私鑰；最多 n − t 個機構故障時仍能解密。系統不防什麼（身分驗證服務被入侵、dealer、叢集管理員等）寫在 ADR-001 的威脅模型。

## 開發

```bash
python -m venv .venv
source .venv/bin/activate      # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
ruff check .
pytest
```

## 程式結構

| 路徑 | 內容 |
| --- | --- |
| `tbibe/` | 密碼學核心：TB-IBE 協定（`scheme`）、混合加密（`hybrid`）、配對與序列化（`primitives`） |
| `services/authority/` | 金鑰機構（FastAPI）：驗 ICA 簽章後發盲化的私鑰碎片 |
| `services/api/` | 檔案 API（FastAPI）：上傳、列出、下載密文封裝，不接觸任何金鑰；每個請求都要帶 session token，只有收件者能列出與下載 |
| `services/auth/` | 身分驗證服務（FastAPI）：GitHub OAuth 登入，並擔任 ICA 替登入者自己的 email 簽發盲化標籤 |
| `services/session.py` | session token 的簽發與驗證（Ed25519），身分驗證服務簽、檔案 API 驗 |
| `services/metrics.py` | 三個服務共用的 Prometheus 指標：請求數與延遲，在 9100 埠另外提供 `/metrics` |
| `services/dealer.py` | 一次性產生各機構的 share 與公開參數 |
| `frontend/` | 網頁前端（靜態檔案）：登入、列出寄給自己的檔案、下載密文；不做加解密 |
| `client/` | 客戶端與命令列工具 `tbibe-vault`：登入、加密上傳、取碎片並在本機組合私鑰、下載解密 |

## 用 Docker 啟動整套服務

需要 Docker 與已安裝本專案的 Python 環境（見「開發」）。第一次先產生開發用的金鑰材料：

```bash
python deploy/compose/setup.py
```

啟動 3 個金鑰機構（門檻 2）、身分驗證服務、檔案 API、網頁前端、物件儲存與 Nginx：

```bash
docker compose -f deploy/compose/docker-compose.yml up --build --wait
```

只有 Nginx 對外開埠（`https://localhost:8443`，自簽憑證），路由是 `/auth/`、`/api/` 與 `/authority/<i>/`，其餘是網頁前端。跑一次完整流程驗證：

```bash
python deploy/smoke_test.py compose
```

smoke test 用和 `tbibe-vault` 相同的客戶端程式，讓兩個使用者經由身分驗證服務登入、寄檔、取金鑰並解密，再以瀏覽器的方式登入、讀到同一份檔案列表。compose 與 kind 共用這一份程式，參數決定讀哪一邊的公開參數與憑證；入口不是 `https://localhost:8443` 時加 `--base https://<主機>:<埠>`。停掉一個機構後再跑一次，仍然會通過：

```bash
docker compose -f deploy/compose/docker-compose.yml stop authority-2
```

`setup.py` 產生的東西都在 `deploy/compose/secrets/` 與 `deploy/compose/.env`，已列在 `.gitignore`，只供本機開發使用。

### 登入方式

`setup.py` 不帶參數時，登入走模擬的 OAuth 提供者（`deploy/compose/fake_github.py`）：它不驗證任何東西，任何人都能以任何身分登入，只供開發、smoke test 與 CI 使用。它只在 compose 的 `fake-github` profile 下啟動，也不會進任何 image。

登入時（網頁上按登入，或 `tbibe-vault login` 打開的瀏覽器）會看到它的登入頁，輸入一個名字（小寫英數字），例如 `alice`，就以 `alice@example.com` 登入；換個名字就是另一個人。入口只對外開放這一頁（`/fake-github/login/oauth/authorize`），換 token 與讀 email 只在內部網路上，由身分驗證服務直接呼叫。

要用真的 GitHub 登入，另建一個 OAuth App，callback URL 填 `https://localhost:8443/auth/callback`，然後：

```bash
python deploy/compose/setup.py --github-client-id <Client ID> --github-client-secret-file <存有 secret 的檔案>
```

這時 smoke test 無法執行（它沒辦法替你按 GitHub 的授權），改照「快速開始」用命令列工具手動驗證；`setup.py` 產生的 `deploy/compose/client/` 設定不受登入方式影響。

## 用 kind 在本機跑 Kubernetes

和 compose 相同的整套服務跑在本機的 kind 叢集上：金鑰機構（預設 3 個、門檻 2，可以改，見「機構數與門檻」）、物件儲存、檔案 API、身分驗證服務、前端與入口（Gateway API + Traefik），連線以 NetworkPolicy 限制，每個容器都有 probe 與 resource requests / limits。

需要 Docker（要在執行中）、[kind](https://kind.sigs.k8s.io/docs/user/quick-start/#installation)、kubectl、[helm](https://helm.sh/docs/intro/install/)，以及已安裝本專案的 Python 環境。從零開始到跑完 smoke test 是三個指令；第一次 `up` 要建叢集、build image、裝 chart，在 CI 上大約三分半鐘：

```bash
python deploy/k8s/setup.py
```

```bash
python deploy/k8s/cluster.py up
```

```bash
python deploy/smoke_test.py kind
```

刪掉 n − t 個機構的 Pod、不讓它們補回來，smoke test 仍然會通過；再多刪一個，解密時取不到金鑰；放回來後又會通過，其他 Pod 都沒有重啟。把這整套做一次：

```bash
python deploy/k8s/check_threshold.py
```

要自己動手，就把某個機構的 StatefulSet 縮到 0，跑完再放回 1：

```bash
kubectl --context kind-tbibe-vault -n tbibe-vault scale statefulset authority-2 --replicas=0
```

```bash
kubectl --context kind-tbibe-vault -n tbibe-vault scale statefulset authority-2 --replicas=1
```

只刪 Pod 不夠：StatefulSet 幾秒內就會補一個回來。

CI 的 `kind` job 就是照這幾步從零建叢集，加上下面各個 `check_*.py`，用 3 個機構（門檻 2）和 5 個機構（門檻 3）各跑一次。PR 只改到叢集以外的檔案時只跑 3 個機構的那一組，main 上兩組都跑。CI 先用 layer cache 建好四個 image，再以 `cluster.py up --prebuilt` 直接載入叢集，不在 `up` 裡重新 build。以下是每一部分的細節。

### 金鑰材料與叢集

`setup.py` 產生金鑰材料，和 compose 的 `setup.py` 相同，放在 `deploy/k8s/secrets/`（已列在 `.gitignore`），另外多一個 `settings.json`。要用真的 GitHub 登入時，參數也和 compose 相同。

### 機構數與門檻

預設是 3 個機構、門檻 2，和 compose 相同。`setup.py` 可以指定別的機構數 n 與門檻 t，t 至少是 2（不能讓單一機構自己發出金鑰），也不能超過 n：

```bash
python deploy/k8s/setup.py --n 5 --t 3
```

`up` 依金鑰材料裡的 share 數部署機構，不用改任何 manifest：kustomize 沒有迴圈，所以 `up` 每次都從 `deploy/k8s/authority-instance.yaml.in` 為每個機構產生一份 kustomization，連同把它們加進 `deploy/k8s/base/` 的那一份，寫進 `deploy/k8s/generated/`（已列在 `.gitignore`，不要手改）。身分驗證服務要簽幾個機構的標籤（`AUTHORITY_COUNT`）也從這裡來。

換 n 或 t 要重新產生金鑰材料，舊的不能沿用；新的每個 share 都和叢集裡的不同，`up` 會停下來，所以要先刪掉叢集：

```bash
python deploy/k8s/cluster.py down
```

```bash
rm -r deploy/k8s/secrets
```

```bash
python deploy/k8s/setup.py --n 5 --t 3
```

```bash
python deploy/k8s/cluster.py up
```

compose 固定是 3 個機構、門檻 2。

### 建立叢集

建立叢集（一個 control plane、兩個 worker），build 四個 image 並載入叢集，再建立 namespace `tbibe-vault`，以及金鑰材料的 Secret 與 ConfigMap：

```bash
python deploy/k8s/cluster.py up
```

| 名稱 | 種類 | 內容 |
| --- | --- | --- |
| `authority-<i>-share` | Secret | 第 i 個機構的 share，每個機構各一個 |
| `auth-keys` | Secret | ICA 與 session 的簽章私鑰、OAuth client secret |
| `gateway-tls` | Secret（TLS） | `localhost` 的自簽憑證 |
| `storage-s3-config` | Secret | 物件儲存的 S3 帳號設定 |
| `api-s3-credentials` | Secret | 檔案 API 連物件儲存用的金鑰 |
| `public-params` | ConfigMap | `public.json`、ICA 公鑰、session 公鑰 |
| `oauth` | ConfigMap | OAuth App 的 client ID 與網址 |

Secret 不寫成 YAML 檔，不進 repo。`up` 可以重跑：已存在而且內容相同的 Secret 不會動；內容不同時停下來，不會覆蓋。`setup.py` 發現 `deploy/k8s/secrets/` 不是空的就拒絕執行。kubectl 一律指定 `kind-tbibe-vault` context，不會動到你其他的叢集。

#### Secret 的保管（ADR-007）

- **etcd 裡是加密的。** `setup.py` 另外產生 `deploy/k8s/secrets/etcd-encryption.key`（32 bytes）。`up` 建好叢集後、建立任何 Secret 之前，把它寫成 `EncryptionConfiguration` 放進控制平面節點，並在 kube-apiserver 的 static Pod 加上 `--encryption-provider-config`。API server 從此用 `secretbox` 加密 Secret 再寫進 etcd。經由 API 讀到的仍是明文，所以 Pod 與 `kubectl` 都不受影響。
- **Traefik 只讀得到我們 namespace 的 Secret。** Traefik chart 預設的 ClusterRole 能讀整個叢集的所有 Secret。現在關掉 chart 的 RBAC，改用 `deploy/k8s/traefik-rbac.yaml`：照抄 chart 的規則、拿掉 Secret，再只在 `tbibe-vault` 給一個讀 Secret 的 Role，因為 Gateway 的憑證在那裡。
- **仍然不防的：** Traefik 讀得到 `tbibe-vault` 裡所有的 Secret，包括各機構的 share（它用 list/watch 監看 Secret，沒辦法只限定一個名稱）；叢集管理員與 `kube-system` 的控制器讀得到所有 Secret；`deploy/k8s/secrets/` 在你的電腦上放著所有的 share 與 etcd 的加密金鑰。理由與正式環境的做法見 ADR-007。

檢查 etcd 裡每個 Secret 都是加密的、經由 API 讀到的 share 和本機檔案相同、叢集裡除了 Traefik 沒有其他 ServiceAccount（`kube-system` 除外）讀得到 share，以及 Traefik 讀不到其他 namespace 的 Secret：

```bash
python deploy/k8s/check_secrets.py
```

**重建：** 叢集用完就 `down`，下一次 `up` 用 `deploy/k8s/secrets/` 裡同樣的 share 與加密金鑰重建。2026-12-03 以前建立的金鑰材料沒有 `etcd-encryption.key`，`up` 會自動補一把。已經在跑的舊叢集重跑 `up` 時，會開啟加密，並把現有的 Secret 全部重寫一次，加密後存回 etcd。

**輪換 etcd 的加密金鑰：** 在控制平面節點的 `/etc/kubernetes/encryption/config.yaml` 把新金鑰加在 `keys` 的第一個，等 API server 重啟，再用 `kubectl --context kind-tbibe-vault get secrets -A -o json | kubectl --context kind-tbibe-vault replace -f -` 把所有 Secret 用新金鑰重寫一次，最後移除舊金鑰。kind 叢集通常直接 `down` 再 `up` 比較簡單，這時要先刪掉 `etcd-encryption.key`。share 本身的輪換不在範圍內（ADR-001）。

compose 沒有 etcd，也不做這些：金鑰材料以檔案唯讀掛進各自的容器，維持原樣。

每個金鑰機構是一個副本數 1 的 StatefulSet `authority-<i>`（i 從 1 開始），唯一的 Pod 是 `authority-<i>-0`，只掛自己的 `authority-<i>-share`，也不帶 K8s API 的 token；理由見 ADR-004。`up` 最後會等所有機構 Ready；重跑 `up` 會把機構重啟到剛載入的 image。檢查每個機構的 `/public`、看得到的 Secret，以及刪掉 Pod 後重建的是否還是同一個機構：

```bash
python deploy/k8s/check_authorities.py
```

物件儲存用官方的 SeaweedFS Helm chart（版本固定在 `deploy/k8s/cluster.py` 的 `SEAWEEDFS_VERSION`，設定在 `deploy/k8s/seaweedfs-values.yaml`），和 compose 一樣是單一 Pod（all-in-one），資料放在 PVC 上。S3 帳號設定來自 Secret `storage-s3-config`，不寫在 values 檔裡；S3 端點 `http://seaweedfs-all-in-one:8333` 只在叢集內。`up` 直接用 chart 的網址安裝，不會改動你本機的 helm repo 清單。檢查 bucket 與物件的讀寫、錯的金鑰被拒絕，以及刪掉儲存的 Pod 後物件還在：

```bash
python deploy/k8s/check_storage.py
```

檔案 API、身分驗證服務、前端各是一個 Deployment（各 2 個副本）加 Service，金鑰以檔案掛入、設定來自 ConfigMap，容器強化與 compose 相同（非 root、唯讀根檔案系統、移除所有 capabilities、不允許提權），也都不帶 K8s API 的 token。manifest 寫的是 CI 推到 GHCR 的 image 名稱（`ghcr.io/wcp1203-blip/tbibe-vault-<服務>`），本機 build 的版本用同樣的名稱加上 CI 不會推的 `dev` tag，再 `kind load` 進叢集。

`setup.py` 沒有給 GitHub OAuth App 時，`up` 套用 `deploy/k8s/overlays/fake-oauth/`：在基本設定之外多部署模擬的 OAuth 提供者，程式碼從 `deploy/compose/fake_github.py` 建成 ConfigMap 掛進去，和 compose 一樣不進任何 image。給了 OAuth App 時只套用 `deploy/k8s/base/`，叢集裡不會有模擬提供者的任何資源。檢查各服務 Ready、叢集內互相呼叫得到，以及由一個檔案 API 副本上傳、另一個副本列出與下載的結果一致：

```bash
python deploy/k8s/check_services.py
```

入口用 Gateway API，實作是 Traefik（ADR-005）：`up` 先裝 Gateway API 的 CRD 與 Traefik 的 Helm chart（版本固定在 `deploy/k8s/cluster.py`，設定在 `deploy/k8s/traefik-values.yaml`），Gateway、HTTPRoute 與 Traefik 的 Middleware 在 `deploy/k8s/base/gateway/` 與機構的範本裡。和 compose 一樣只有 `https://localhost:8443` 對外（自簽憑證，`deploy/k8s/secrets/tls.crt`），路由也相同：`/auth/`、`/api/`、`/authority/<i>/`，其餘是網頁前端；取金鑰請求限流、請求大小上限與安全標頭也和 compose 的 Nginx 一致。從叢集外檢查路由、標頭、413、429，以及停掉一個機構時其他路由照常：

```bash
python deploy/k8s/check_gateway.py
```

namespace 裡預設拒絕所有進入的連線，我們自己的工作負載也預設不能往外連，再由 `deploy/k8s/base/network/` 的 NetworkPolicy 逐條放行。kind 內建的 CNI（kindnet）透過 kube-network-policies 執行 NetworkPolicy。誰可以連誰：

| 來源 | 可以連到 | 埠 |
| --- | --- | --- |
| Gateway（`traefik` namespace 的 Traefik） | 檔案 API、身分驗證服務、各金鑰機構 | 8000 |
| Gateway | 網頁前端 | 8080 |
| 檔案 API | 物件儲存（S3） | 8333 |
| 檔案 API、身分驗證服務 | 叢集的 DNS | 53 |
| 身分驗證服務 | 叢集外的 HTTPS（GitHub；不含私有網段） | 443 |
| 身分驗證服務 | 模擬的 OAuth 提供者（只在 fake-oauth 設定裡） | 8000 |
| Gateway | 模擬的 OAuth 提供者的登入頁（只在 fake-oauth 設定裡） | 8000 |
| 物件儲存 | 自己（經由自己的 Service） | 全部 |
| Prometheus（`monitoring` namespace） | 檔案 API、身分驗證服務、各金鑰機構的 `/metrics` | 9100 |

表上沒有的都不通，特別是：金鑰機構之間、機構到物件儲存、檔案 API 與身分驗證服務到機構。金鑰機構與網頁前端完全不能往外連。物件儲存不是我們的工作負載，不限制它往外的連線，但我們的 Pod 都不收它的連線。`tests/test_k8s_manifests.py` 拿這張表逐項比對 NetworkPolicy；從各 Pod 裡實際連一次，確認允許的通、拒絕的不通：

```bash
python deploy/k8s/check_network.py
```

每個容器都有 liveness 與 readiness probe，打各服務的 `/healthz`；Python 的服務另有 startupProbe，啟動最多給 60 秒，期間 liveness 不算。檔案 API 的 readiness 改打 `/readyz`，會實際問一次物件儲存：連不到時 Pod 變成 NotReady、從 Service 移出，恢復後自動回來；liveness 不看物件儲存，所以儲存故障不會讓檔案 API 被一直重啟。每個容器都設 CPU 與記憶體的 requests 與 limits，數值是量出來的，量法與數字見 `docs/devlog/2026-11-11.md`，CPU 用 `python scripts/measure_cpu.py` 重量。印出每個容器到目前為止的記憶體峰值與 CPU 被節流的次數、把物件儲存縮到 0 確認檔案 API 變 NotReady 再恢復，以及凍結一個機構的行程、確認它被 liveness 重啟（需要 `docker`，從 kind 的節點送 `SIGSTOP`）：

```bash
python deploy/k8s/check_probes.py
```

刪除叢集（金鑰材料留在本機，下次 `up` 會用同一份）：

```bash
python deploy/k8s/cluster.py down
```

## 在本機跑一個金鑰機構

```bash
python -m services.dealer --n 3 --k 2 --out secrets/
```

`secrets/` 已列在 `.gitignore`。啟動機構前要設定 `AUTHORITY_INDEX`、`AUTHORITY_SHARE_FILE`（例如 `secrets/authority-1.share`）與 `ICA_PUBLIC_KEY`（ICA 的 Ed25519 公鑰，hex），然後：

```bash
uvicorn services.authority.app:app_from_env --factory --port 8001
```

完整流程（多個機構、加密、取金鑰、解密、機構故障）見 `tests/test_integration.py`。

## 在本機跑身分驗證服務

先在 GitHub 建一個 OAuth App（Settings → Developer settings → OAuth Apps），Authorization callback URL 填 `PUBLIC_URL` 加上 `/callback`。client secret 存成檔案，不要放進環境變數或 repo。

| 環境變數 | 內容 |
| --- | --- |
| `ICA_KEY_FILE` | ICA 的 Ed25519 私鑰（原始 32 bytes 的 hex）；對應的公鑰就是各機構的 `ICA_PUBLIC_KEY` |
| `SESSION_KEY_FILE` | 簽 session token 的 Ed25519 私鑰，格式同上，和 ICA 金鑰分開 |
| `GITHUB_CLIENT_ID` | OAuth App 的 client ID |
| `GITHUB_CLIENT_SECRET_FILE` | 存有 client secret 的檔案 |
| `PUBLIC_URL` | 瀏覽器連到這個服務的網址 |
| `AUTHORITY_COUNT` | 金鑰機構數量 n |
| `SESSION_TTL_SECONDS` | 選填，session token 效期，預設 3600 |

```bash
uvicorn services.auth.app:app_from_env --factory --port 8002
```

瀏覽器開 `/login` 完成 GitHub 登入後會拿到 session token；帶著它 `POST /cert`，取得登入者自己 email 的盲化標籤 (u_i, σ_i) 與 td_i。命令列工具用 `/login?cli_port=N`，token 會轉交到 `http://127.0.0.1:N/callback`。

## 容錯 demo

在 kind 叢集上一邊讓客戶端不停地下載、解密同一個檔案，一邊把金鑰機構拿掉，看系統是不是照門檻 t 的規則運作：剩 t 個以上時能解密，少於 t 個時取不到金鑰，恢復後又能解密。每一次嘗試的結果都會被檢查，有一次不符合就算失敗。

從零開始，需要 Docker（執行中）、kind、kubectl、helm。以下用 Git Bash：

1. 產生金鑰材料並建好叢集，預設 3 個機構、門檻 2。第一次 `up` 要 build image、裝四個 chart，在 CI 上約 5 分半鐘：

   ```bash
   python deploy/k8s/setup.py
   ```

   ```bash
   python deploy/k8s/cluster.py up
   ```

   要 5 個機構、門檻 3，第一步改成 `python deploy/k8s/setup.py --n 5 --t 3`。

2. 在另一個終端機連上 Grafana，再用瀏覽器打開 http://localhost:3000。首頁就是 TB-IBE Vault 的儀表板，不用登入，每 5 秒更新一次，顯示最近 15 分鐘：

   ```bash
   kubectl --context kind-tbibe-vault -n monitoring port-forward svc/grafana 3000:80
   ```

3. 先看一次計畫（同一個 seed，每次刪的機構都一樣），再開始跑。預設刪 6 次 Pod、每個階段穩定後停 20 秒，大約要 4 到 5 分鐘：

   ```bash
   python deploy/k8s/chaos.py --seed 7 --plan
   ```

   ```bash
   python deploy/k8s/chaos.py --seed 7
   ```

腳本會先登入兩個使用者、讓一個寄檔給另一個，然後依序跑下面幾個階段。客戶端從頭到尾每隔一下就下載並解密一次：

| 階段 | 做什麼 | 解密應該 | 儀表板上看到 |
| --- | --- | --- | --- |
| baseline | 全部都在 | 成功 | 可用 = n，「能否取得金鑰」是綠的 |
| delete-one | 刪掉一個機構的 Pod，讓 StatefulSet 補回來，重複幾次 | 成功 | 那個機構離線約 6 秒，可用數掉 1 再回來 |
| exactly-t | 把 n − t 個機構縮到 0 | 成功 | 可用 = t，碰到門檻那條虛線，仍是綠的 |
| below-t | 再多縮一個 | 失敗（`KeyRetrievalError`） | 可用 < t，轉成紅色的「低於門檻」；Gateway 那格出現 5xx |
| restored | 全部放回來 | 成功 | 可用回到 n |
| node | drain 一台 worker，所有東西搬到另一台 | 全部搬好後成功 | 機構一起離線再回來；監控在控制平面上，不受影響 |

最後印出時間軸、每個階段的統計與恢復時間，並確認所有工作負載都回到 Ready、一直在的 Pod 沒有重啟。CI 跑的是短版（`--seed 1 --rounds 2 --hold 8`），n = 3、t = 2 時的結果是：

```
== per phase
  phase       expect    attempts   ok  fail judged wrong  p50 s  max s recover s
  baseline    decrypts         6    6     0      5     0   0.80   1.09       2.5
  delete-one  decrypts        18   18     0     17     0   0.79   1.24       1.3
  exactly-t   decrypts         9    9     0      6     0   0.73   0.96       1.8
  below-t     refused         13    0    13      9     0   0.00   0.00         -
      refused with: KeyRetrievalError: fewer than 2 of 3 authorities returned a valid share
  restored    decrypts        23   17     6      6     0   0.79   1.33       6.1
  node        decrypts        32   13    19      6     0   0.75   1.79      21.4
== 61 of 98 attempts decrypted (62%)
== every workload Ready, no Pod that stayed was restarted
chaos passed (seed 1)
```

怎麼讀：

- **judged** 是拿來判斷的嘗試，**wrong** 是其中結果不符合預期的次數，要是 0。只有整段都落在一個階段穩定期間的嘗試才算數；動作剛做下去、Pod 還在換的那幾秒，結果會印出來，但不判斷。
- **fail 不等於錯**：below-t 的 13 次失敗正是預期的；restored 和 node 的失敗，發生在機構或節點還沒回來的過渡期間。
- **recover s** 是動作之後到第一次成功的時間。node 的 21 秒是整台 worker 上的 Pod 都要搬到另一台；delete-one 只有約 1 秒，因為只少一個機構時，剩下的仍然有 t 個以上。
- 刪 Pod 那段沒有失敗，是因為客戶端拿到 t 個驗證通過的碎片就組合私鑰，不等被刪掉的那一個（#55）。

跑完之後，可以檢查 Prometheus 有沒有記錄到可用數降到 t 以下再恢復（`START` 要在 chaos 開始前記下）：

```bash
START=$(date +%s); python deploy/k8s/chaos.py --seed 7; python deploy/k8s/check_monitoring.py --after-chaos "$START"
```

## 指標

金鑰機構、檔案 API、身分驗證服務都在自己的 9100 埠提供 Prometheus 格式的 `/metrics`（`services/metrics.py`），和服務本身的 8000 埠分開。Gateway 和 compose 的 Nginx 只會轉送到 8000，所以從外面打 `https://localhost:8443/.../metrics` 只會拿到 404。叢集裡誰能連 9100 由預設全擋的 NetworkPolicy 決定：只有 `monitoring` namespace 裡的 Prometheus 可以（見下一節）。

| 指標 | 標籤 | 服務 |
| --- | --- | --- |
| `http_requests_total`、`http_request_duration_seconds` | `route`、`method`、`status` | 三個都有 |
| `authority_extract_total` | `outcome`：`issued`、`not_hex`、`bad_signature`、`bad_encoding`、`invalid_tag` | 金鑰機構 |
| `api_upload_bytes_total`、`api_download_bytes_total` | 無 | 檔案 API |
| `api_storage_errors_total` | `operation`：`put`、`get`、`list`、`check` | 檔案 API |

`route` 是路由的樣板（例如 `/files/{file_id}`），不是請求實際送來的路徑，對不到任何路由的請求一律記成 `unmatched`。所以標籤裡不會出現 email 或檔案 id，指標不會變成另一份「誰在什麼時候取了金鑰」的紀錄。另外還有 `process_*`（CPU、記憶體、開啟的檔案數）。

## 監控

`cluster.py up` 會把 Prometheus 與 Grafana 裝進 `monitoring` namespace（ADR-006），兩個 Helm chart 的版本固定在 `deploy/k8s/cluster.py`，設定在 `deploy/k8s/prometheus-values.yaml` 與 `deploy/k8s/grafana-values.yaml`。它們都放在控制平面節點上，不佔兩個 worker 的資源，容錯 demo drain worker 時也不會被搬走。不想裝的話用 `cluster.py up --no-monitoring`。

Prometheus 每 5 秒抓一次：三個服務的 `/metrics`、Gateway（Traefik）、kube-state-metrics。儀表板是 `deploy/k8s/dashboards/tbibe-vault.json`，`up` 時自動載入 Grafana，畫面上不能改；要改就改這個檔案，再跑一次 `up`。

Grafana 不經由 Gateway 對外，用 port-forward 連（Git Bash）：

```bash
kubectl --context kind-tbibe-vault -n monitoring port-forward svc/grafana 3000:80
```

然後打開 http://localhost:3000，不用登入就能看儀表板（匿名，只能看）。要改 Grafana 的設定才需要管理員密碼：

```bash
kubectl --context kind-tbibe-vault -n monitoring get secret grafana -o jsonpath='{.data.admin-password}' | base64 -d
```

儀表板上有：可用機構數與門檻 t 的對照、能不能取得金鑰、各機構是否在線、`/extract` 依結果的請求率與延遲、Gateway 回給客戶端的結果、Pod 重啟次數，以及各服務的請求率、檔案 API 的傳輸量與物件儲存錯誤。解密在客戶端進行，伺服器看不到成功或失敗；最接近的是 Gateway 對每個機構路由回的狀態碼：至少 t 個回 200，客戶端才組得出金鑰。

邊跑容錯 demo 邊看儀表板，就能看到機構被刪掉、可用數降到 t 以下、再恢復，步驟見「容錯 demo」。檢查每個抓取目標都是 up、儀表板已載入：

```bash
python deploy/k8s/check_monitoring.py
```

## 漏洞掃描

CI 的 `scan` job 用 [Trivy](https://trivy.dev) 掃四個 image（authority、api、auth、frontend）：有 HIGH 或 CRITICAL、而且已經有修補版本的漏洞，或 image 裡留了密鑰，PR 就不能合併，main 上也不會發布到 GHCR（`publish` 要等 `scan`）。還沒有修補版本的漏洞只會列在報告裡，不擋。Trivy 的版本與安裝檔的 SHA-256 固定在 `.github/actions/setup-trivy/action.yml`，漏洞資料庫每次抓最新的。

真的修不了、或確定不影響本專案的漏洞，才寫進 `.trivyignore.yaml`，每一條要寫明是哪個漏洞、哪個套件、理由與到期日，過期就會再擋下來；`tests/test_trivy_ignore.py` 檢查這些規則。

叢集裡的第三方 image（SeaweedFS、Traefik、Prometheus、Grafana 等）不是我們能修的，`kind` job 建好叢集後掃一次、結果放進 job summary，只報告不擋（`deploy/k8s/scan_third_party.sh`）。

在本機跑同樣的掃描（Git Bash，需要 Docker 與 [Trivy](https://trivy.dev/latest/getting-started/installation/)），以 api 為例：

```bash
docker build -t tbibe-vault-api:scan -f services/api/Dockerfile .
trivy image --scanners vuln,secret --severity HIGH,CRITICAL --ignore-unfixed \
  --ignorefile .trivyignore.yaml --exit-code 1 tbibe-vault-api:scan
```

前端是 `docker build -t tbibe-vault-frontend:scan frontend`。結束碼是 1 就表示有要處理的漏洞。

## Image 簽章

main 上的 `publish` job 推到 GHCR 之後，用 [cosign](https://docs.sigstore.dev/cosign/) keyless 依 digest 簽署四個 image：簽章憑證由 Sigstore 依 GitHub Actions 的 OIDC 身分發出，寫明是這個 repo 的 `images.yml` 在 main 上簽的，所以沒有任何私鑰要保管。同一個 job 也用 Trivy 產生 CycloneDX 格式的 SBOM，以簽過的 attestation 附在 image 上，簽完馬上驗證。cosign 的版本與 SHA-256 固定在 `.github/actions/setup-cosign/action.yml`。

在自己的電腦上驗證（需要 [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 2.x 以上），以 api 為例：

```bash
cosign verify \
  --certificate-identity https://github.com/wcp1203-blip/tbibe-vault/.github/workflows/images.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/wcp1203-blip/tbibe-vault-api:latest
```

另外三個把 `api` 換成 `authority`、`auth`、`frontend`。驗證 SBOM 是把 `cosign verify` 換成 `cosign verify-attestation --type cyclonedx`，加上 `| jq -r .payload | base64 -d | jq .predicate` 可以看內容。`--certificate-identity` 換成別的值（例如 `.../workflows/ci.yml@refs/heads/main`，或別的分支）就會驗證失敗：只有 main 上的 `images.yml` 簽的才算數。

不想安裝 cosign，有 Docker 就能用 Sigstore 發布的 cosign image 跑同一個指令（Git Bash 要先 `export MSYS_NO_PATHCONV=1`，不然 `/.github/...` 這類參數會被改寫成 Windows 路徑）：

```bash
docker run --rm ghcr.io/sigstore/cosign/cosign:v3.1.4 verify \
  --certificate-identity https://github.com/wcp1203-blip/tbibe-vault/.github/workflows/images.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/wcp1203-blip/tbibe-vault-api:latest
```

已知限制：叢集沒有強制只跑簽過的 image（沒有裝 Kyverno 或 policy-controller），因為 kind 叢集跑的是本機 build 的 `:dev` image，本來就沒有簽章。

## 網頁前端

`frontend/` 是不需要建置的靜態網頁：用 GitHub 登入後列出寄給自己的檔案，可以下載密文，並給出每個檔案的解密指令。它不解密也不上傳，這兩件事要在本機做加解密，只能用命令列工具（ADR-001 決定 1、ADR-003 決定 5）。

改前端時不需要 Docker，用預覽腳本在單一行程裡跑前端、身分驗證服務與檔案 API：

```bash
python scripts/preview.py
```

打開 `http://localhost:8080`。預覽裡的登入是模擬的（固定登入成 `alice@example.com`），列出的檔案是不能解密的佔位資料。

## 命令列工具

安裝後會有 `tbibe-vault` 指令（或用 `python -m client.cli`）。設定放在一個目錄裡：`--home` 指定的，或 `TBIBE_VAULT_HOME`，都沒有時是 `~/.tbibe-vault`。用 compose 時不必自己寫，`deploy/compose/setup.py` 會產生 `deploy/compose/client/`（已列在 `.gitignore`）。要連別的部署時，`config.json` 長這樣：

```json
{
  "auth_url": "https://localhost:8443/auth",
  "api_url": "https://localhost:8443/api",
  "authorities": {"1": "https://localhost:8443/authority/1", "2": "https://localhost:8443/authority/2", "3": "https://localhost:8443/authority/3"},
  "public_params": "public.json",
  "ca_bundle": "tls.crt"
}
```

`public_params` 是 dealer 產生的 `public.json`，`ca_bundle` 只有用自簽憑證時才需要，兩者的路徑都相對於設定檔。

```bash
tbibe-vault login
tbibe-vault send report.pdf --to alice@example.com
tbibe-vault list
tbibe-vault receive <檔案 id> -o report.pdf
tbibe-vault logout
```

`login` 會開瀏覽器登入（GitHub，或開發時的模擬登入頁），session token 存在設定目錄的 `token` 檔，效期內不用重新登入。`receive` 向各機構取碎片後在記憶體裡組合私鑰並解密，私鑰不會寫到磁碟。

## 量測

`deploy/k8s/measure.py` 在 kind 叢集上量機構 Pod 的重建時間和取金鑰的延遲，GitHub 上的 measure workflow 會對 (n, t) = (3, 2)、(5, 3)、(7, 4) 各跑一次。下面的數字是在 GitHub Actions 的 2 CPU runner 上量的，叢集和客戶端在同一台機器上，詳細的量法和完整的表格在[開發日誌 2026-11-18](docs/devlog/2026-11-18.md)。

- **刪掉一個機構的 Pod 到它恢復，約 6 秒。** 三組的中位數在 5.6 到 5.9 秒之間，最大 7.9 秒，和 n 無關。新 Pod 變成 Ready 後，約 0.04 秒內就能經由 Gateway 回應 `/extract`。
- **取一次金鑰（`obtain_key`）的中位數：** (3, 2) 是 0.39 秒，(5, 3) 是 1.00 秒，(7, 4) 是 1.41 秒。客戶端拿到 t 個驗證通過的碎片就組合私鑰，不等其他機構；時間大多花在驗證這 t 個碎片的配對運算。完整接收一個 64 KiB 的檔案再多約 0.2 到 0.4 秒。
- **有一個機構不回應或被拿掉時，延遲幾乎不變。** 逾時設 10 秒時，有一個機構不回應的情況是 (3, 2) 0.36 秒、(7, 4) 1.37 秒，和全部都在時差不多。改成拿到 t 個就組合之前（#55），這要 10.69 秒和 13.33 秒，因為客戶端會等所有機構回來，或等到逾時。

要自己量：

```bash
python deploy/k8s/measure.py run --out measure.json
python deploy/k8s/measure.py summarize measure.json
```

## 文件

- [開發時程與版本控制規劃](tbibe-vault-plan.md)
- [ADR-001：系統架構與威脅模型](docs/adr/001-architecture-and-threat-model.md)
- [ADR-002：物件儲存用 SeaweedFS](docs/adr/002-object-storage.md)
- [ADR-003：檔案 API 的身分驗證與下載權限](docs/adr/003-file-api-authentication.md)
- [ADR-004：金鑰機構在 K8s 上，每個機構各一個 StatefulSet](docs/adr/004-key-authorities-on-kubernetes.md)
- [ADR-005：K8s 的入口用 Gateway API，實作選 Traefik](docs/adr/005-gateway-api-with-traefik.md)
- [ADR-006：監控用 prometheus 與 grafana 兩個 chart，放在控制平面節點](docs/adr/006-monitoring-with-prometheus-and-grafana.md)
- [ADR-007：key share 與其他 Secret 的保管方式](docs/adr/007-secrets.md)
- [TB-IBE 協定規格](docs/spec/01-tbibe-spec.md)
- [CHANGELOG](CHANGELOG.md)
- [開發日誌](docs/devlog/)
