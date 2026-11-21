# ADR-006：監控用 prometheus 與 grafana 兩個 chart，放在控制平面節點

- 狀態：已採用
- 日期：2026-11-21

## 背景

階段 5 要在 kind 叢集裡裝 Prometheus 與 Grafana（#49），抓三個服務在 9100 埠的 `/metrics`（#48）與 Pod 狀態，儀表板要看得出容錯 demo（`deploy/k8s/chaos.py`）的過程：機構被刪掉、可用數降到門檻 t 以下、再恢復。

限制：

- kind 叢集是一個控制平面加兩個 worker，CI 上三個節點都在同一台 2 CPU 的 runner 裡，和我們的服務、Traefik、SeaweedFS 搶資源。
- chaos 會 drain 一個 worker（沒有物件儲存的那台）。Prometheus 如果在那台上，Pod 會被搬走，沒有持久化的資料跟著消失，儀表板正好看不到 demo 最重要的那一段。
- 儀表板要是 repo 裡的檔案，`cluster.py up` 時自動載入，不能靠手動在畫面上建。
- `/metrics` 不能經由 Gateway 對外（#48），Grafana 也不經由 Gateway。

## 選項

| 選項 | 內容 | 適不適合 |
| --- | --- | --- |
| kube-prometheus-stack | Prometheus Operator 與它的 CRD、Prometheus、Alertmanager、node-exporter（每個節點一個）、kube-state-metrics、Grafana，加上一大組預設的告警規則與儀表板 | 功能完整，但大部分用不到：我們不做告警，也不看節點；Operator、CRD 與每個節點的 node-exporter 都要資源。抓取設定要寫成 ServiceMonitor／PodMonitor |
| prometheus-community 的 `prometheus` chart，加上 `grafana` chart | Prometheus server 一個 Pod，可以關掉 Alertmanager、node-exporter、Pushgateway，只留 kube-state-metrics 子 chart；Grafana 另一個 chart，用 values 提供資料來源與儀表板 | 只裝需要的。抓取設定就是 Prometheus 的設定檔，在 values 裡直接看得到 |
| 自己寫 Deployment | 用官方映像自己寫 manifest | 不必依賴 chart，但 RBAC、設定重載都要自己維護，升級也要自己追 |

## 決定

用第二個選項，兩個 chart 都固定版本，由 `deploy/k8s/cluster.py` 安裝到 namespace `monitoring`：

- `prometheus` chart 29.47.2（Prometheus v3.16.0），設定在 `deploy/k8s/prometheus-values.yaml`。只有 server 與 kube-state-metrics；kube-state-metrics 只看 `tbibe-vault` namespace 的 Pod、StatefulSet、Deployment。
- `grafana` chart 14.4.1，設定在 `deploy/k8s/grafana-values.yaml`。這個 chart 已經從 `grafana/helm-charts` 移到 `grafana-community/helm-charts`，repo 用 `https://grafana-community.github.io/helm-charts`。

細節：

- **放在控制平面節點上。** Prometheus、kube-state-metrics、Grafana 都用 `nodeSelector` 指定控制平面，並容忍它的 `NoSchedule` taint。它們不佔兩個 worker 的資源，chaos drain worker 時也不會被搬走，資料留得住。正式環境不會這樣做，但這裡的控制平面本來就是一台 kind 的容器。
- **抓取。** 關掉 chart 預設那些抓整個叢集的工作，只留三個加上 Prometheus 自己：`tbibe-vault`（我們 namespace 裡每個有 `metrics` 埠的 Pod，機構編號變成 `authority` 標籤）、`traefik`（Gateway 的 Pod，它的 `metrics` 埠 9100 本來就不在 Service 上）、`kube-state-metrics`。每 5 秒抓一次，因為一個機構的 Pod 重建只要 6 秒左右（#47），抓得太疏就看不到。資料只留一天，不用持久化。
- **n 與 t。** 它們屬於整個部署，不屬於哪一個機構，所以不從服務拿。`cluster.py` 依金鑰材料（`public.json` 的 `n` 與 `k`）寫出 recording rules：`tbibe_vault:authorities`、`tbibe_vault:threshold`，以及 `tbibe_vault:authorities_ready`（StatefulSet 有 Ready Pod 的機構數）。可用數用 kube-state-metrics 的 `kube_statefulset_status_replicas_ready`，不用 `up`：Pod 被刪掉時抓取目標會直接消失，`up` 不會變成 0；StatefulSet 一直都在，它的 ready 數會。
- **NetworkPolicy。** 只多一條 `prometheus-to-metrics`：`monitoring` namespace 裡的 Prometheus server 可以連到檔案 API、身分驗證服務與各機構的 9100 埠，其他 Pod（Gateway 也一樣）都不行。
- **儀表板。** `deploy/k8s/dashboards/tbibe-vault.json`，`cluster.py` 放進 ConfigMap `tbibe-vault-dashboards`，Grafana 從檔案載入（provisioned），畫面上不能改也不能刪。資料來源也是 values 裡提供的。
- **存取。** Grafana 不經由 Gateway，用 `kubectl port-forward`。能 port-forward 的人就能看，不用登入（匿名、Viewer 權限）；要改設定得用 chart 產生在 Secret `grafana` 裡的管理員密碼。

## 後果

- 儀表板有：可用機構數與 t 的對照（以及能不能取得金鑰）、各機構是否在線、`/extract` 依結果的請求率與延遲、Gateway 回給客戶端的結果、Pod 重啟次數，另外有各服務的請求率、檔案 API 的傳輸量與物件儲存錯誤。
- **「解密成功與失敗」只能間接看。** 解密在客戶端進行，伺服器看不到，這是設計（ADR-001）。儀表板上最接近的是兩件事：Gateway 對每個機構路由回的狀態碼（至少 t 個回 200，客戶端才組得出金鑰），以及可用機構數是否至少為 t。所以 Traefik 打開了 router 標籤，機構不在時，打到它路由的請求也會被記到。
- `measure.yml` 用 `cluster.py up --no-monitoring`，量測時不裝監控，數字才能和 #47 比較。
- `deploy/k8s/check_monitoring.py` 在 CI 的 kind job 裡檢查：每個抓取目標都是 up、recording rules 的 n 與 t、我們的指標沒有多餘的標籤，也沒有像 email 或檔案 id 的值、儀表板已載入。chaos 跑完後再檢查一次：從 chaos 開始到現在，Prometheus 看到可用數低於 t，最後全部回來。
- 換成 kube-prometheus-stack 時，儀表板與 recording rules 可以照用，抓取設定要改寫成 PodMonitor。
