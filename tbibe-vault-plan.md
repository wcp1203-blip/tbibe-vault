# TB-IBE 加密檔案分享平台：開發時程與版本控制規劃

2026-10-04 · Wei-Cheng Pan

這份規劃用 12 週、每週約 10–12 小時，把 TB-IBE 研究實作成一個部署在 Kubernetes 上的加密檔案分享平台，全程用 GitHub 留下可以在面試時指給人看的開發紀錄。

## 專案目標

任何單一管理員或金鑰機構都無法解密使用者檔案，而且部分機構節點故障時系統仍能運作。

面試一句話：「我把自己的門檻盲式 IBE 研究實作成加密檔案分享平台，部署在 Kubernetes 上，讓任何單一管理員都無法解密使用者資料，並驗證機構節點故障時系統仍能運作。」

| 元件 | 用途 | 技術 |
| --- | --- | --- |
| 金鑰機構 × n | 各持一份 master key share，發私鑰碎片 | Python + FastAPI，K8s StatefulSet |
| API 服務 | 上傳、下載、組合私鑰碎片 | Python + FastAPI，K8s Deployment |
| 身分驗證 | 證明使用者擁有某個 email | GitHub OAuth 或 email 驗證碼 |
| 檔案加密 | IBE 包住檔案金鑰，檔案本體用 AES-GCM | 混合加密 |
| 物件儲存 | 存加密後的檔案 | SeaweedFS 或 Garage（S3 相容） |
| 入口 | 反向代理、HTTPS、限流 | Compose 階段用 Nginx，K8s 階段用 Gateway API |
| 監控 | 指標與儀表板 | Prometheus + Grafana |
| CI/CD | 測試、建 image、掃描、簽署 | GitHub Actions、GHCR、Trivy、cosign |

儲存不用 MinIO：它的社群版 2025 年 12 月進入維護模式，主程式庫 2026 年 4 月已封存（[來源](https://www.youngju.dev/blog/2026-07-17-minio-archived-garage-seaweedfs-ceph-rgw.en)）。入口不用 ingress-nginx：社群版 2026 年 3 月停止維護，官方建議改用 Gateway API（[來源](https://kubernetes.io/blog/2025/11/11/ingress-Nginx-retirement/)）。這兩個選型理由本身就是面試素材。

## GitHub 版本控制工作流程

一個人開發也照團隊的規矩走：每件事先開 issue，在分支上做，用 PR 合併回 main。這樣每個功能都有「為什麼做、怎麼做、通過什麼測試」的紀錄。

### Repo 結構（一個 repo 放全部）

```
tbibe-vault/
├── services/
│   ├── authority/      # 金鑰機構
│   ├── api/            # 上傳下載、組合金鑰
│   └── auth/           # 身分驗證
├── tbibe/              # 密碼學核心套件（來自現有 TBIBE 程式）
├── frontend/
├── deploy/
│   ├── compose/        # docker compose 設定
│   └── k8s/            # K8s YAML 與 Helm values
├── docs/
│   ├── adr/            # 架構決策紀錄
│   └── devlog/         # 每週開發日誌
└── .github/workflows/  # CI/CD
```

### 規則

| 項目 | 做法 | 面試時可以講 |
| --- | --- | --- |
| 分支策略 | GitHub Flow：main 永遠可執行，每個 issue 開一個 `feat/xxx` 或 `fix/xxx` 分支 | 為什麼不用 Git Flow：單人、持續部署，分支越少越好 |
| Commit 規範 | Conventional Commits：`feat:` `fix:` `docs:` `test:` `ci:` `refactor:` | commit 歷史可以自動產生 CHANGELOG |
| Issues | 每個任務一個 issue，寫清楚要做什麼、完成條件 | 完整的需求追蹤 |
| GitHub Projects | 看板欄位 Todo / In progress / Done，每個階段一個 Milestone | 自己管理進度的方法 |
| Pull Request | 自己開 PR 給自己，描述改了什麼、怎麼測，用 squash merge | 每個功能一個乾淨的 commit |
| 分支保護 | main 禁止直接 push，必須 PR 且 CI 通過 | 壞掉的程式碼進不了 main |
| CI（GitHub Actions） | PR：lint + 單元測試。合併後：建 image → Trivy 掃描 → 推到 GHCR | 完整 CI/CD 流程 |
| Release | 每個階段結束打 tag（`v0.1.0` → `v1.0.0`），寫 Release notes | 語意化版本與里程碑 |
| ADR | 重大技術選擇寫一頁：背景、選項、決定、後果 | 「為什麼這樣設計」的標準答案 |

### 一個功能的完整流程

1. 開 issue：「金鑰機構提供發金鑰碎片的 API」，放進 Projects 的 Todo
2. 開分支：`git switch -c feat/authority-keygen-api`
3. 小步 commit：`feat: add /extract endpoint`、`test: add extract unit tests`
4. push 後開 PR，內文寫 `Closes #12`，等 CI 變綠
5. 自己 review 一次 diff，squash merge，issue 自動關閉，分支刪掉

## 12 週時程

從 10 月 5 日開始，12 月 27 日發布 v1.0.0。每個階段結束都是一個可以 demo 的版本，中途被研究打斷也有東西可以拿出來。

| 階段 | 週次 | 版本 |
| --- | --- | --- |
| 階段 0 準備 | W1 | v0.0.1 |
| 階段 1 核心服務 | W2–W3 | v0.1.0 |
| 階段 2 Docker 化 | W4–W5 | v0.2.0 |
| 階段 3 身分驗證與前端 | W6 | v0.3.0 |
| 階段 4 Kubernetes | W7–W9 | v0.4.0 |
| **階段 5 容錯 demo 與監控** | **W10** | **v0.5.0** |
| 階段 6 安全強化 | W11 | 不另發版，併入 v1.0.0 |
| 階段 7 收尾 | W12 | v1.0.0 |

粗體的階段 5 是最低目標：做到這裡就有完整的 K8s 容錯 demo，後面兩個階段是加分。

> **實際走向（2026-12-02 調整）：** 階段 0–5 照計畫完成，v0.5.0 已發布。階段 6 原本決定只做 Trivy 與 cosign；12-03 依指示在 `claude/finish-v1` branch 上補做了 Secret 保管（#63 ADR-007、#64 etcd 加密與 Traefik 權限）。v0.6.0 不另外發布，直接收尾 v1.0.0。下面的清單已依實際狀況勾選，沒做的項目註明原因。

### 階段 0｜準備（第 1 週）→ v0.0.1

- [x] 學 Git 基礎：clone、branch、commit、push、PR、merge
- [x] 建 repo，每個階段一個 Milestone，每件事一個 issue
- [ ] 設定 main 分支保護：目前沒有設定（私人 repo 在 GitHub Free 方案下不支援），實際靠「每件事都走 PR、CI 綠了才合併」的習慣維持
- [x] 把現有 TBIBE 程式整理成 `tbibe/` 套件，補上 pytest 單元測試
- [x] 第一個 GitHub Actions：PR 時自動跑測試
- [x] 寫 ADR-001：系統架構與威脅模型（防的是誰、不防什麼）

### 階段 1｜核心服務（第 2–3 週）→ v0.1.0「本機可跑」

- [x] 金鑰機構服務：用 FastAPI 提供發私鑰碎片的 API
- [x] 客戶端邏輯：向 t 個機構請求碎片並組合成私鑰
- [x] 混合加密：IBE 加密 AES-GCM 金鑰，AES-GCM 加密檔案
- [x] 整合測試：加密 → 取金鑰 → 解密全流程通過

### 階段 2｜Docker 化（第 4–5 週）→ v0.2.0「一鍵啟動」

- [x] 每個服務一個 Dockerfile，用 multi-stage build、non-root 使用者
- [x] docker compose：3 個機構 + API + 物件儲存 + Nginx
- [x] Nginx：反向代理、自簽憑證 HTTPS、金鑰請求限流、上傳大小限制
- [x] CI：合併後自動建 image 並推到 GHCR

### 階段 3｜身分驗證與前端（第 6 週）→ v0.3.0

- [x] 身分驗證服務：GitHub OAuth 或 email 驗證碼
- [x] 簡單網頁：登入、列出寄給自己的檔案、下載密文（上傳與解密不在瀏覽器做，見 ADR-001 決定 1）
- [x] 命令列工具 `tbibe-vault`：登入、加密上傳給某個 email、下載並解密

### 階段 4｜Kubernetes（第 7–9 週）→ v0.4.0「上 K8s」

- [x] 本機用 kind 架叢集
- [x] API、身分驗證、前端用 Deployment + Service
- [x] 金鑰機構用 StatefulSet，每個機構掛自己的 Secret
- [x] 物件儲存用 Helm 安裝，搭配 PVC
- [x] Gateway API 當入口，NetworkPolicy 限制服務互連
- [x] liveness / readiness probe、resource requests / limits

### 階段 5｜容錯 demo 與監控（第 10 週）→ v0.5.0

- [x] 寫腳本隨機刪掉機構 Pod，驗證剩 t 個時仍能解密
- [x] 量測數字：Pod 重建時間、取金鑰延遲隨 t、n 的變化
- [x] Prometheus + Grafana 儀表板
- [ ] ~~錄 demo 影片~~：不做，改成 README「容錯 demo」一節的文字步驟稿與 CI 的實際輸出（#50）

### 階段 6｜安全強化（第 11 週）→ v0.6.0

- [x] CI 加 Trivy 掃描，有高風險漏洞就擋下
- [x] 用 cosign 簽署 image
- [x] Secret 管理方案，寫成 ADR：ADR-007 比較後不用 Sealed Secrets，改成 etcd 靜態加密（secretbox），並把 Traefik 的 Secret 讀取範圍從整個叢集縮到我們的 namespace（#63、#64）。叢集管理員讀得到所有 share 仍是已知限制

### 階段 7｜收尾（第 12 週）→ v1.0.0

- [x] README：架構圖（Mermaid）、快速開始、量測結果（#72）。demo GIF 不做，理由同 demo 影片
- [x] Release notes 與 CHANGELOG（#73）
- [x] 寫一篇技術文章：草稿在 `docs/article.md`。發表到 Medium 或個人網站要等論文審查與 repo 公開的狀況（見「注意事項」）
- [ ] Pin 到 GitHub 主頁：論文接受、repo 公開之後再做（見「注意事項」）

## 每週固定節奏

固定節奏讓開發軌跡自然連續，不用刻意刷 commit。

| 時間 | 做什麼 | 約多久 |
| --- | --- | --- |
| 週一 | 從本階段清單挑這週要做的項目，開成 issue 放進看板 | 30 分鐘 |
| 平日 | 一次做一個 issue，完成一個小功能就 commit，當天結束前 push | 每次 1–2 小時 |
| 週末 | 合併本週 PR，在 `docs/devlog/` 寫本週日誌：做了什麼、卡在哪、怎麼解 | 30 分鐘 |
| 階段結束 | 打 tag、寫 Release notes、更新 README | 1 小時 |

開發日誌是整個規劃裡最重要的習慣：三個月後面試，你不會記得第 7 週踩到什麼坑，但日誌會。

## 面試素材

面試官問的不是「你做了什麼」，而是「你為什麼這樣做、遇到問題怎麼解」。下面四種素材在開發中順手留，面試前不用重整理。

- 決策：ADR，每個重大選擇一頁
- 問題：踩坑記在 issue 和開發日誌，面試時可以直接給連結
- 數字：Pod 重建秒數、取金鑰延遲、image 大小優化前後
- 成品：demo 影片、架構圖、README

### 預先準備的問題

| 問題 | 答案來自 |
| --- | --- |
| 金鑰機構為什麼用 StatefulSet 而不是 Deployment？ | 階段 4 的 ADR |
| key share 怎麼保管？K8s Secret 安全嗎？ | ADR-007：預設只是 base64；我們加密了 etcd、收緊了 Traefik，並在 CI 列出誰讀得到 share。叢集管理員仍拿得到全部（ADR-001），正式環境要由不同組織各自營運 |
| 一個 Pod 掛掉時系統發生什麼事？ | 階段 5 的 demo 與量測 |
| 你的 CI/CD 流程是什麼？ | `.github/workflows/` |
| 為什麼不用 MinIO 和 ingress-nginx？ | 專案目標一節的選型理由 |
| 遇過最難的 bug 是什麼？ | 開發日誌 |
| 如果要上正式環境，還缺什麼？ | 威脅模型與已知限制（ADR-001） |

## 注意事項

- 論文審查：TB-IBE 論文還在審，公開 repo 前先確認期刊的匿名規定，也問一下指導老師。不確定就先開 private，論文接受後再公開。
- 計畫保密：只用自己的 TBIBE 程式，不放入政大計畫或實習單位的程式碼與資料。
- 不要把金鑰 commit 進 repo：測試用的 share 也一樣，放 `.env` 並加進 `.gitignore`，開啟 GitHub 的 secret scanning。
- 時程彈性：研究或考試衝突時，整個階段往後移，不要縮減階段內容。最低目標是做完階段 5，就已經有完整的 K8s 容錯 demo。
- 底層密碼學庫：可以用現有 TBIBE 的實作，README 註明這是研究原型、未經安全稽核。

來源

- [Ingress NGINX Retirement: What You Need to Know](https://kubernetes.io/blog/2025/11/11/ingress-Nginx-retirement/)
- [How MinIO Community Edition Ended](https://www.youngju.dev/blog/2026-07-17-minio-archived-garage-seaweedfs-ceph-rgw.en)
