# ADR-005：K8s 的入口用 Gateway API，實作選 Traefik

- 狀態：已採用
- 日期：2026-10-21

## 背景

compose 的入口是 Nginx（`deploy/compose/nginx.conf`），除了 TLS 終止與路由，還做三件事：取金鑰請求依 client 位址限流（5 r/s、burst 10，超過回 429）、請求大小上限（上傳 50 MB，其餘 16 KB，超過回 413）、安全標頭（HSTS、`nosniff`）。

K8s 上不用 ingress-nginx：社群版 2026 年 3 月已停止維護，官方建議改用 Gateway API（規劃文件）。Gateway API 是標準，但它的標準資源（Gateway、HTTPRoute）只涵蓋路由、改寫、標頭等，限流與請求大小沒有標準欄位，要用各實作自己的擴充資源。所以要選的，其實是「哪一個實作能把這兩件事做到和 Nginx 一樣」。

## 選項

| 選項 | 限流 | 請求大小上限 | 其他 |
| --- | --- | --- | --- |
| Envoy Gateway | `BackendTrafficPolicy` 的本機限流沒辦法依 client 位址分開計數（官方文件建議改用全域限流，要另外架 Redis） | `BackendTrafficPolicy.requestBuffer` 會拒絕過大的請求，但文件沒寫明回 413 | 功能最完整，擴充資源最多 |
| NGINX Gateway Fabric | 有 RateLimit 的 policy，但目前的文件沒寫清楚能不能依 client 位址 | `ClientSettingsPolicy` | 底層是 Nginx，和 compose 最接近 |
| Traefik | `RateLimit` Middleware，預設就依 client 位址分開計數 | `Buffering` Middleware 的 `maxRequestBodyBytes`，文件寫明超過回 413 | HTTPRoute 用標準的 `ExtensionRef` filter 引用 Middleware；一個 Helm chart 裝好 GatewayClass 與 Middleware 的 CRD |

## 決定

用 Traefik（chart 41.7.1、Traefik v3.7.14），Gateway API 的 CRD 用 standard channel v1.6.3，兩者都固定版本，由 `deploy/k8s/cluster.py` 安裝。Traefik 只負責提供 GatewayClass `traefik` 與資料平面，裝在自己的 namespace `traefik`；Gateway、HTTPRoute、Middleware 是我們的，放在 `deploy/k8s/base/gateway/` 與機構的範本裡。

哪些是標準、哪些是 Traefik 專屬：

| 功能 | 做法 | 標準？ |
| --- | --- | --- |
| HTTPS、TLS 終止，憑證來自 Secret `gateway-tls` | Gateway listener（`HTTPS`、`tls.mode: Terminate`、`certificateRefs`） | 標準（Core） |
| `/auth/`、`/api/`、`/authority/<i>/…`，其餘給前端 | HTTPRoute 的 `PathPrefix` / `Exact` 比對 | 標準（Core） |
| 去掉 `/auth`、`/api` 前綴；`/authority/<i>/extract` 改寫成 `/extract` | `URLRewrite` filter | 標準（Extended） |
| 取金鑰只收 POST、前端只收 GET | match 的 `method` | 標準（Extended） |
| HSTS、`X-Content-Type-Options: nosniff` | `ResponseHeaderModifier` filter | 標準（Extended） |
| 取金鑰限流：每個 client 位址 5 r/s、burst 10，回 429 | Middleware `extract-rate-limit`（`rateLimit`），以 `ExtensionRef` 引用 | Traefik 專屬 |
| 請求大小：上傳 50 MiB、其餘 16 KiB，回 413 | Middleware `upload-body`、`small-body`（`buffering`），以 `ExtensionRef` 引用 | Traefik 專屬 |

## 後果

- 換成別的實作時，標準的部分（Gateway、路由、改寫、method、標頭）不用改，只要把三個 Middleware 換成那個實作的對應資源，並拿掉 HTTPRoute 裡的 `ExtensionRef`。
- 從叢集外只有一條路：Traefik 的 Service 只開 websecure（NodePort 30443，kind 對應到 `127.0.0.1:8443`），不開 plain HTTP；namespace 裡的 Service 全是 ClusterIP。
- 機構停掉時只有它自己的路由回 503，其餘照常，因為每條路由各自有 backend。
- 和 Nginx 不同的地方：
  - 限流的計數是每條路由各自一份。Nginx 是所有機構共用一個 zone，Traefik 則是每個機構的 extract 各自計數；客戶端一次取金鑰對每個機構各發一個請求，所以實際的效果一樣。
  - 計數放在 Traefik Pod 的記憶體裡，只有一個副本時才準確；要開多副本得另外接 Redis。
  - 在 kind 裡，外面進來的連線都經過 Docker 的 port 轉發與 NodePort，Traefik 看到的 client 位址都一樣，限流其實是全體共用一份。compose 的 Nginx 在 Docker 底下也一樣，正式環境要讓 Service 保留來源位址（`externalTrafficPolicy: Local`）。
  - Nginx 對被拒絕的 method 回 403；這裡沒有任何路由符合，所以回 404。
  - Gateway 不再提供 `/healthz`；健康檢查改看 Gateway 的 `Programmed` 狀態與各服務自己的 probe。
- `Buffering` 會先收完整個請求再轉給後端，上傳的 50 MiB 由 Traefik 先暫存（超過 1 MiB 的部分寫到它的 `/tmp` emptyDir）；檔案 API 自己也有同樣的上限。
- `deploy/k8s/check_gateway.py` 從叢集外驗證上面每一項，CI 的 `kind` job 會執行。
