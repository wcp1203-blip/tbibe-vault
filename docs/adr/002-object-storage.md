# ADR-002：物件儲存用 SeaweedFS

- 狀態：已採用
- 日期：2026-10-07

## 背景

API 服務需要一個存放密文封裝的地方。程式只透過 S3 API 存取（`services/api/storage.py`），所以後端可以替換；這裡決定的是 compose 與之後 K8s 階段預設部署哪一個。

## 選項

| 選項 | 優點 | 缺點 |
| --- | --- | --- |
| MinIO | 最多人用、文件最多 | 社群版 2025 年 12 月進入維護模式，主程式庫 2026 年 4 月封存 |
| Garage | 輕量、為小型自架設計 | 啟動後要另外下指令設定 layout 與金鑰，compose 需要額外的初始化容器 |
| SeaweedFS | 單一容器、一個指令就能同時起 master、volume、filer 與 S3 閘道；金鑰用設定檔提供；有官方 Helm chart | 元件多，正式環境要分開部署與調校 |

## 決定

用 SeaweedFS，compose 階段以 `weed server -s3` 單一容器執行，S3 金鑰由 `setup.py` 產生的設定檔提供。

## 後果

- compose 不需要初始化容器，bucket 由 API 服務啟動時建立。
- 單一容器沒有備援，資料只在一個 named volume 裡。這個專案要展示的容錯在金鑰機構那一層，儲存層的高可用不在範圍內。
- 儲存管理員能讀到所有物件，但裡面只有密文（ADR-001 威脅模型）。
- 之後要換成 Garage 或雲端 S3，只需要改 `S3_ENDPOINT_URL` 與金鑰。
