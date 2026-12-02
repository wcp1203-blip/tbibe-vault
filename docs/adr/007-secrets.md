# ADR-007：key share 與其他 Secret 的保管方式

- 狀態：已採用（實作見 #64）
- 日期：2026-12-02

## 背景

每個金鑰機構的 master key share 是整個系統最敏感的東西：拿到 t 份就能替任何人算出私鑰（ADR-001）。ADR-004 已經做到「一個機構的 Pod 被攻破，只拿得到自己那一份」。這份 ADR 處理剩下的問題：share 放在 K8s 裡，還有誰拿得到。

### 現況

- `deploy/k8s/setup.py` 在操作者的電腦上產生金鑰材料，寫進 `deploy/k8s/secrets/`（git 忽略）。repo 裡沒有任何 Secret 的 manifest，也沒有 share。
- `cluster.py up` 從這些檔案建立 Secret：每個機構一個 `authority-<i>-share`，另外有 `auth-keys`（ICA 與 session 的簽章金鑰）、`gateway-tls`、`storage-s3-config`、`api-s3-credentials`。內容和本機檔案不同時，`up` 會停下來，不會覆蓋。
- K8s Secret 只是 base64。kind 的 API server 沒有設定 encryption at rest，所以 etcd 裡存的是明文：拿到 etcd 的資料檔或備份，就拿到所有 share。
- 機構的 Pod 不掛 ServiceAccount token，share 以 0440 的檔案掛入（ADR-004）。
- Gateway（Traefik）要讀 `gateway-tls` 才能終止 TLS，所以它的 ServiceAccount 有讀 Secret 的權限。依 Traefik chart 的 `templates/rbac/clusterrole.yaml`，預設（`rbac.namespaced: false`）是一個 ClusterRole，對 `secrets` 有 `get`、`list`、`watch`，沒有 `resourceNames`，也不受 provider 的 `namespaces` 設定影響：**整個叢集的 Secret 它都讀得到**，被攻破的 Gateway 就拿得到全部 share。#64 用 `kubectl auth can-i` 在實際的叢集上確認並修正。
- ADR-001 已經承認：能讀 Secret 的叢集管理員拿得到所有 share。

### 要防的對象

| 對象 | 拿得到什麼 | 現況 |
| --- | --- | --- |
| 看得到 repo 的人 | repo 的內容與歷史 | 已防：repo 裡沒有 Secret，也沒有 share |
| 拿得到 etcd 資料檔或備份的人 | etcd 裡的所有物件 | **不防**：Secret 是明文 |
| 被攻破的機構 Pod | 自己的檔案系統、網路 | 已防（ADR-004）：只有自己的 share，沒有 API token |
| 被攻破的其他 Pod | 它的 ServiceAccount 的權限 | 大多已防；Gateway 待確認（見上） |
| 叢集管理員（能讀 Secret、能 exec 進 Pod） | 所有 Secret、所有 Pod 的記憶體 | **不防** |
| 操作者的電腦 | `deploy/k8s/secrets/` 裡所有的 share | **不防**，和 ADR-001 的「dealer 不誠實」同一件事 |

## 選項

| 選項 | 做法 | 防得住 | 防不住 | 在 kind 上 |
| --- | --- | --- | --- | --- |
| 維持現狀 | 本機檔案 → `cluster.py` → Secret | 看得到 repo 的人 | etcd 備份、叢集管理員 | 已經在跑 |
| Sealed Secrets | 用叢集裡 controller 的公鑰加密，加密後的 SealedSecret 可以放進 git，controller 解開後建立一般的 Secret | 看得到 repo 的人（加密後才放進 git） | etcd 備份（解開後還是一般的 Secret）、叢集管理員（controller 的私鑰也在叢集裡） | 可以，多一個 controller。但每次 `up` 都是新叢集、新的 controller 私鑰，放進 git 的檔案下次就解不開 |
| SOPS + age | 在 git 裡放加密過的檔案，部署時用 age 私鑰解開再建立 Secret | 看得到 repo 的人 | etcd 備份、叢集管理員；age 私鑰在操作者電腦上，等同現在的 `deploy/k8s/secrets/` | 可以，不需要 controller |
| External Secrets + Vault | Secret 的來源放在 Vault，External Secrets Operator 依設定同步成 K8s Secret | 看得到 repo 的人；集中稽核、輪換 | etcd 備份（同步出來的仍是一般的 Secret）、叢集管理員。Vault 若也跑在同一個叢集裡，它的 unseal key 又是一個要保管的 Secret | 可以，但多兩個元件；Vault 放在叢集裡等於繞一圈回到原點 |
| etcd encryption at rest（本機金鑰） | API server 用 `EncryptionConfiguration` 把 Secret 加密後才寫進 etcd，例如 `secretbox` provider | etcd 資料檔或備份單獨外流 | 叢集管理員（經由 API 讀到的是明文）；拿得到控制平面主機的人（加密金鑰就在那台主機上） | 可以：kind 的 `extraMounts` 把設定檔放進控制平面節點，`kubeadmConfigPatches` 加上 API server 參數 |
| etcd encryption at rest（KMS v2） | 同上，但資料加密金鑰再由外部 KMS（雲端 KMS、HSM）加密，主機上沒有明文金鑰 | etcd 備份、控制平面主機的磁碟 | 叢集管理員（經由 API 讀到的仍是明文） | 要自己跑一個 KMS plugin，沒有真的 KMS 就只是示範 |

這些選項分成兩類，解決的是不同的問題：

- **Sealed Secrets、SOPS、External Secrets**：讓 Secret 能放進 git 或從集中的地方同步（GitOps）。我們的 repo 本來就沒有 Secret，這類工具在這裡幾乎不多防任何東西。
- **etcd encryption at rest**：保護的是 etcd 裡存的資料，正好是現況唯一「明顯沒防、又防得了」的缺口。

沒有任何一個選項防得住叢集管理員：只要 Pod 讀得到 share，能建立 Pod、exec 進 Pod 或讀 Secret 的人就讀得到。

## 決定

1. **啟用 etcd encryption at rest，provider 用 `secretbox`。** `setup.py` 多產生一把 32 bytes 的隨機金鑰，放在 `deploy/k8s/secrets/`，和其他金鑰材料一樣不進 git。`cluster.py` 寫出 `EncryptionConfiguration`，只加密 `secrets` 這個資源，掛進控制平面節點，由 API server 的 `--encryption-provider-config` 讀取。叢集一建立就啟用，所以每一個 Secret 從一開始就是加密後才寫進 etcd。
   - 選 `secretbox` 而不是 `aescbc` 或 `aesgcm`：K8s 文件不建議新設定用 `aescbc`；`aesgcm` 用同一把金鑰寫入太多次後必須輪換；`secretbox`（XSalsa20-Poly1305）沒有這兩個問題。
   - 不用 KMS v2：kind 上沒有真的 KMS，自己跑一個 KMS plugin，主機上一樣找得到金鑰，等於換個形式的本機金鑰。正式環境應該用 KMS v2。
2. **不採用 Sealed Secrets、SOPS、External Secrets。** repo 不放 Secret 的做法維持不變，`cluster.py` 照樣從本機檔案建立 Secret，也照樣不覆蓋內容不同的 Secret。
3. **收緊 Gateway 讀 Secret 的權限。** Traefik 改用 namespace 範圍的 Role（chart 的 `rbac.namespaced: true`），只監看 `tbibe-vault`，不再讀得到其他 namespace 的 Secret。同一個 namespace 裡它仍讀得到所有 Secret：Traefik 用 list/watch 監看 Secret，`resourceNames` 對不帶名稱的 list 不起作用，只限定 `gateway-tls` 會讓它讀不到憑證。要讓它完全碰不到 share，得把 share 移到它不監看的 namespace（例如每個機構一個 namespace），牽動 Gateway 的跨 namespace 路由、NetworkPolicy 與監控，這次不做，列為已知限制並由檢查明確記下。
4. **加一個檢查驗證上面的宣稱。** 新的 `check_*.py` 直接讀 etcd（在控制平面節點上用 `etcdctl`），確認每個 Secret 的值以 `k8s:enc:secretbox:v1:` 開頭、看不到 share 的明文；同時確認經由 API 讀到的內容和本機檔案相同，Gateway 讀不到機構的 share。

## 後果

- **多防住的**：etcd 資料檔或備份單獨外流時，拿不到 share；如果第 3 點需要修，也防住被攻破的 Gateway。
- **仍然不防的，而且這個專案不打算防**：
  - **叢集管理員。** 經由 API 讀 Secret、exec 進機構的 Pod、建立一個掛載 share 的 Pod，都拿得到明文。這是「所有機構在同一個叢集」的結構造成的，換任何 Secret 工具都一樣。
  - **拿得到控制平面主機的人。** 加密金鑰和 etcd 在同一台主機上（kind 的控制平面就是一個容器）。
  - **操作者的電腦。** `deploy/k8s/secrets/` 有所有的 share 與 etcd 的加密金鑰，和 ADR-001 的 dealer 是同一個信任問題。
- **正式環境要怎麼做**：門檻密碼學的前提是「t 個機構不會共謀」，所以每個機構應由不同的組織營運，各自有自己的叢集（或根本不用 K8s）、自己的 KMS 或 HSM 保管 share，各自的管理員只看得到自己那一份。share 用 DKG 產生（ADR-001），不經過任何一台集中的電腦。這時 etcd encryption 用 KMS v2，金鑰在各組織自己的 KMS 裡。
- **輪換與重建**：share 本身的輪換不在範圍內（ADR-001：v1.0 不處理金鑰輪替）。etcd 的加密金鑰可以輪換：設定檔加入新金鑰並放在第一個、重啟 API server、把所有 Secret 重寫一次（`kubectl get secrets -A -o json | kubectl replace -f -`）、再移除舊金鑰。kind 的叢集用完就 `down`，下一次 `up` 用同一把金鑰重建，步驟寫進 README。
- compose 不在範圍內：它把金鑰材料以檔案掛進容器，沒有 etcd，維持現狀並在 README 註明。
