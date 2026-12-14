# CHANGELOG

各版的完整說明在 GitHub 的 Release notes。這裡整理每一版改了什麼，格式參考 [Keep a Changelog](https://keepachangelog.com/zh-TW/1.1.0/)，版號遵循[語意化版本](https://semver.org/lang/zh-TW/)。

> 研究原型，未經安全稽核，請勿用於正式環境。

## [Unreleased]

### 變更

- **網頁前端的介面**：重新整理版面與樣式，資料與 API 不變。未登入頁說明三個步驟；檔案列表多了檔案代號（id 隨機部分的前 8 碼）、相對時間與完整時間、檔案數與重新整理按鈕；載入中、沒有檔案、載入失敗各有清楚的畫面，載入失敗可以重試。窄螢幕上每個檔案改成一張卡片。剪貼簿不能用時改為選取指令讓人手動複製。加上鍵盤焦點框、跳到主要內容的連結與螢幕閱讀器的提示。

## [1.0.0]：收尾

v0.6.0 沒有另外發布，階段 6 的安全強化併入這一版。

### 新增

- **image 漏洞掃描**（#61、#66）：CI 用 Trivy 掃四個 image。有已修補的 HIGH 或 CRITICAL 漏洞，或 image 裡留了密鑰，就擋下 PR，也不發布到 GHCR。Trivy 的版本與安裝檔的 SHA-256 都固定。例外寫在 `.trivyignore.yaml`，每條都要有理由與到期日。叢集裡的第三方 image 只出報告、不擋。
- **image 簽章與 SBOM**（#62、#68、#69）：main 上發布到 GHCR 後，用 cosign keyless 依 digest 簽署，並附上簽過的 CycloneDX SBOM。README 有本機或 Docker 裡的驗證指令。
- **etcd 裡的 Secret 加密**（#63、#64、ADR-007）：kind 叢集的 API server 用 `secretbox` 加密 Secret 後才寫進 etcd，金鑰由 `deploy/k8s/setup.py` 產生。
- **Traefik 的 Secret 權限縮小**（#64）：不用 chart 的 ClusterRole（能讀整個叢集的 Secret），改用 `deploy/k8s/traefik-rbac.yaml`，只能讀 `tbibe-vault` 裡的 Secret。
- **`deploy/k8s/check_secrets.py`**（#64）：CI 直接讀 etcd 確認 Secret 已加密，並列出叢集裡讀得到 share 的 ServiceAccount。
- **模擬登入的登入頁**（#71、#74）：模擬的 OAuth 提供者有自己的登入頁，經由入口對外，輸入名字就能登入。瀏覽器與 `tbibe-vault login` 都能直接完成，不必再手動抄 `state`。
- **快速開始**（#72）：README 開頭從 clone 到「bob 寄檔給 alice、停掉一個機構仍能解密」的完整步驟，加上 Mermaid 架構圖。
- **命令列工具的設定由 `setup.py` 產生**（#72）：`deploy/compose/setup.py` 會在 `deploy/compose/client/`（git 忽略）產生 `config.json`、`public.json`、`tls.crt`，用 `TBIBE_VAULT_HOME` 指向它。

### 變更

- 三個 Python image 在最後一個 stage 執行 `apt-get upgrade`，套用 base image 之後才發布的 Debian 修補，和前端的 `apk upgrade` 一樣（#71）。
- 四個 Dockerfile 的套件升級那一層以 `UPGRADE_DATE` 為 key，CI 每天重建一次。之前 GitHub Actions 的 build cache 一直沿用舊的那一層，前端的 `apk upgrade` 實際上沒有拿到新修補（#71）。
- `check_monitoring.py` 改用 `max_over_time` 讀 `/extract` 的計數，最多等 60 秒，smoke test 之後才重啟的機構不會再讓檢查失敗（#71）。
- CI 的 kind job 先用 layer cache 建好 image，再以 `cluster.py up --prebuilt` 載入；PR 只在改到叢集時才跑 n = 5 那組，main 上兩組都跑（#67）。
- 金鑰機構的 `terminationGracePeriodSeconds` 從預設的 30 秒改成 10 秒。liveness probe 維持每 10 秒、連續 3 次失敗；`check_probes.py` 等凍結的機構被重啟時，少等約 20 秒（#67）。
- 規劃文件改成實際的走向；新增專案總結的開發日誌與本檔。

## [0.5.0]：容錯 demo 與監控（2026-11-24）

### 新增

- 機構數 n 與門檻 t 可以設定（#45）：`deploy/k8s/setup.py --n 5 --t 3`，CI 用 (3, 2) 與 (5, 3) 各跑一次。
- 容錯 demo `deploy/k8s/chaos.py`（#46）：依 seed 可重現，過程包括刪 Pod、縮到剛好 t 個、低於 t 個、全部放回、drain worker，每次嘗試都檢查結果。
- 量測 `deploy/k8s/measure.py` 與 measure workflow（#47）：Pod 重建時間、取金鑰延遲對 (n, t)。
- 三個服務在 9100 埠提供 Prometheus 指標（#48），標籤不帶身分或檔案 id。
- Prometheus 與 Grafana，儀表板放在 repo 裡（#49、ADR-006）。

### 變更

- 客戶端拿到 t 個驗證通過的碎片就組合私鑰（#55）。一個機構不回應時，取金鑰從 10.69 秒降到 0.36 秒，n = 3、t = 2。
- 物件儲存的 volume 數量固定，不再依主機剩餘空間決定。

### 修正

- 門檻檢查不把被換掉的機構算進重啟次數（#52）。
- 主機剩餘空間較少時，物件儲存分不到 volume，所有上傳都失敗（#59）。

## [0.4.0]：Kubernetes（2026-11-13）

### 新增

- kind 叢集：`deploy/k8s/setup.py`、`cluster.py up` / `down`。Secret 不寫成檔案，重跑 `up` 時不覆蓋內容不同的 Secret。
- 每個金鑰機構一個 StatefulSet，只掛自己的 share、不帶 API token（ADR-004）。
- SeaweedFS Helm chart 搭配 PVC；檔案 API、身分驗證服務、前端用 Deployment。
- Gateway API（Traefik）當入口，行為和 compose 的 Nginx 一致（ADR-005）。
- NetworkPolicy 預設全擋、逐條放行。每個容器都有 probe，requests 與 limits 是量出來的。
- `deploy/k8s/check_*.py` 與 CI 的 `kind` job。

### 變更

- smoke test 搬到 `deploy/smoke_test.py`，執行時指定 `compose` 或 `kind`。
- 檔案 API 新增 `/readyz`，bucket 改由第一次 `/readyz` 建立。

## [0.3.0]：登入與前端（2026-10-12）

### 新增

- 身分驗證服務（GitHub OAuth），同時擔任 ICA，只替登入者自己的 email 簽發盲化標籤。
- 檔案 API 的身分驗證：只有收件者能列出與下載。
- 命令列工具 `tbibe-vault`：`login`、`send`、`list`、`receive`、`logout`。
- 靜態網頁前端：登入、列出、下載密文，不在瀏覽器解密。
- 模擬的 OAuth 提供者，只在 compose 的 `fake-github` profile 下啟動（ADR-003）。

### 變更

- 檔案 API 不再信任 `X-Recipient` 標頭來決定列出誰的檔案。
- `setup.py` 產生的金鑰改名，舊的 `deploy/compose/secrets/` 要刪掉重來。

## [0.2.0]：一鍵啟動（2026-10-07）

### 新增

- 檔案 API，儲存層支援任何 S3 相容後端（ADR-002：SeaweedFS）。
- 每個服務的 Dockerfile（multi-stage、非 root），docker compose 啟動整套服務。
- Nginx 入口：自簽憑證 HTTPS、取金鑰限流、請求大小上限。
- image CI：PR 上跑 compose 的 smoke test，合併後推到 GHCR。

## [0.1.0]：本機可跑（2026-10-07）

### 新增

- TB-IBE 核心套件 `tbibe/`：BLS12-381 上的門檻盲式 IBE。
- 混合加密 `tbibe.hybrid`：IBE 保護 AES-256-GCM 金鑰，封裝格式 `TBV1`。
- 金鑰機構服務 `POST /extract`，dealer 腳本，客戶端在本機組合私鑰。
- 整合測試：n − t 個機構離線仍能解密，低於門檻時明確失敗。

[1.0.0]: https://github.com/wcp1203-blip/tbibe-vault/compare/v0.5.0...v1.0.0
[0.5.0]: https://github.com/wcp1203-blip/tbibe-vault/releases/tag/v0.5.0
[0.4.0]: https://github.com/wcp1203-blip/tbibe-vault/releases/tag/v0.4.0
[0.3.0]: https://github.com/wcp1203-blip/tbibe-vault/releases/tag/v0.3.0
[0.2.0]: https://github.com/wcp1203-blip/tbibe-vault/releases/tag/v0.2.0
[0.1.0]: https://github.com/wcp1203-blip/tbibe-vault/releases/tag/v0.1.0
