# ADR-004：金鑰機構在 K8s 上，每個機構各一個 StatefulSet

- 狀態：已採用
- 日期：2026-10-21

## 背景

每個金鑰機構持有一份不同的 master key share，系統的安全性建立在「拿到少於 k 份 share 就解不了密」（ADR-001）。所以部署到 K8s 時，第 i 個機構的 Pod 只能拿到第 i 份 share，連 Pod 的 spec 都不該寫到別人的 Secret。另外每個機構有固定的編號 i：它決定發出去的是哪一份碎片，客戶端也靠它對應 `public.json` 裡的 v_i、w_i。

要決定兩件事：用哪一種工作負載，以及怎麼讓第 i 個 Pod 只拿到第 i 個 Secret。

## 選項

**工作負載**

| 選項 | 優點 | 缺點 |
| --- | --- | --- |
| Deployment | 最常見 | Pod 名稱是隨機的；滾動更新時新舊 Pod 會同時存在，同一個機構短暫有兩份 |
| StatefulSet | Pod 名稱與 DNS 名稱固定（`authority-1-0.authority-1`）；同一個身分的 Pod 一次最多一個，替換時先刪舊的再建新的 | 更新比 Deployment 慢；多數功能（有序啟動、每個 Pod 一個 PVC）這裡用不到 |

**怎麼讓第 i 個 Pod 只拿到第 i 個 Secret**

| 選項 | 做法 | 問題 |
| --- | --- | --- |
| 一個 StatefulSet，n 個副本，init container 依序號挑 Secret | 把 n 個 Secret 都掛進 Pod，init container 依 Pod 序號複製其中一份 | 每個 Pod 都掛得到全部的 share，只靠 init container 的程式不去讀；被攻破的 Pod 拿得到全部，違反 ADR-001 |
| 一個 StatefulSet，Pod 啟動時向 K8s API 拿自己的 Secret | 每個 Pod 帶 ServiceAccount token，用 RBAC 限制 | 同一個 StatefulSet 的 Pod 共用 ServiceAccount，RBAC 不能依 Pod 序號限制 `resourceNames`，結果還是每個 Pod 都能讀全部 |
| 每個機構各一個 StatefulSet（副本數 1） | kustomize 從同一份範本產生 `authority-1`…`authority-n`，各自的 spec 只寫自己的 Secret | n 個 StatefulSet 要一起維護；增加機構要多一個 overlay |

## 決定

每個機構各一個副本數 1 的 StatefulSet，搭配各自的 headless Service。範本在 `deploy/k8s/base/authority/`，`deploy/k8s/base/authorities/authority-<i>/` 用 `nameSuffix` 改名，再用 patch 填入編號 i 與 Secret `authority-<i>-share`。

- 編號對應：機構編號 i 從 1 開始，寫在 StatefulSet 的名稱 `authority-<i>` 與環境變數 `AUTHORITY_INDEX`，不取自 Pod 序號。StatefulSet 序號從 0 開始，所以第 i 個機構唯一的 Pod 是 `authority-<i>-0`。
- 叢集內的名稱 `authority-<i>` 和 compose 的服務名稱相同，Gateway 的路由照搬即可。
- Pod 不掛 ServiceAccount token（`automountServiceAccountToken: false`），被攻破也沒有憑證能向 K8s API 要別的 Secret。
- share 以檔案掛入，權限 0440、群組是服務的使用者，不放進環境變數。
- 用 topologySpreadConstraints 把機構盡量分散到不同節點，一個節點故障時，受影響的機構越少越好。

選 StatefulSet 而不是 Deployment，是因為它的兩個保證正好是機構要的：固定的名稱，以及同一個機構一次最多一個 Pod。機構不保存狀態，替換時短暫停機由門檻 k 吸收：n 個機構只要 k 個在線，客戶端就拿得到私鑰。

## 後果

- `check_authorities.py` 驗證：每個 Pod 只看得到自己的 share、沒有 API token、spec 不提到別的 Secret，刪掉 Pod 後重建的是同一個編號、同一份 share。
- 換機構數 n 要改 dealer 參數、加減 overlay，並更新 Gateway 路由；目前 n = 3、k = 2 是寫死的。
- 這只防住「一個機構的 Pod 被攻破」。能讀 namespace 裡所有 Secret 的叢集管理員仍然拿得到全部 share（ADR-001 威脅模型）。Secret 的保管方式見 ADR-007。
- 同一個機構不會同時有兩個 Pod，所以替換的那段時間該機構不在線；k-of-n 的設計允許這件事。
