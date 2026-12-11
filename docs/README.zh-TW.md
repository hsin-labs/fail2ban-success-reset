# fail2ban-success-reset

讓 Fail2Ban 在 SSH 成功登入後，清除該來源 IP 尚未封鎖的失敗計數，並以持久化事件計算最近 30 天的累計失敗。

## 預設規則

- 同一來源 IP，最近 30 × 24 小時內累積 10 次 Fail2Ban 判定的 SSH 失敗，就永久封鎖 SSH。
- 成功登入任一 SSH 帳號（密碼、公鑰等），該 IP 尚未達門檻的失敗計數歸零。
- 超過 30 天的個別失敗不再計算；不是每月一日歸零。
- 沿用主機自己的白名單、SSH actions、port、backend 和其他 jail，不會自動加入任何內網白名單。
- 計數存入獨立 SQLite，Fail2Ban 重啟後保留。
- 已封鎖或已排入封鎖佇列的來源，不會因成功事件自動解封。

這是自訂 Python action，並非 Fail2Ban 原生的設定開關。目前驗證 **Ubuntu 24.04、Fail2Ban 1.0.2、系統 Python 3.12**；其他版本須先調整並重新測試。

## 安裝

先安裝並設定好 Fail2Ban 的 `sshd` jail，檢查本機應允許的管理來源，再執行：

```bash
git clone https://github.com/hsin-labs/fail2ban-success-reset.git
cd fail2ban-success-reset
bash scripts/install.sh --check
sudo bash scripts/install.sh
```

安裝程式會在暫存目錄檢查完整設定，保留現有 SSH actions 與白名單，備份後安裝並重啟 **Fail2Ban 的 SSH jail**。SSH 服務本身不重啟；Fail2Ban 重啟 jail 時會暫時移除並重新套用既有封鎖規則。安裝失敗會嘗試回復，成功時會印出完整的回復指令。

新機制會接續 jail 保存的 log/journal 位置，不額外重掃整個月的舊紀錄來追溯封鎖。

## 檢查與調整

```bash
sudo fail2ban-client get sshd findtime
sudo fail2ban-client get sshd maxretry
sudo fail2ban-client get sshd bantime
sudo fail2ban-client set sshd action success-reset counters
sudo fail2ban-client set sshd action success-reset counters '{"ip":"192.0.2.10"}'
sudo bash scripts/set-maxretry.sh 20
```

預設前三項是 `2592000`、`10`、`-1`。`counters` 雖透過 `set ... action` 介面呼叫，本身只讀取計數。更新門檻使用重新載入，保留目前計數和既有封鎖。

## 測試、隱私與授權

```bash
make check
make test
```

整合測試以一般帳號啟動獨立 Fail2Ban 實例，封鎖動作只寫暫存檔，不操作實際防火牆。測試涵蓋門檻、成功歸零、白名單、重啟與重讀紀錄；正式防火牆與 root 安裝流程仍需依主機環境確認。

資料庫 `/var/lib/fail2ban/sshd-success-reset.sqlite3` 及其 WAL 檔包含 IP、使用者名稱和 log matches，不應上傳 GitHub 或附在 issue。公開範例皆使用文件保留位址。

成功歸零依來源 IP 跨帳號計算；共用公網 IP 的使用者也會共用計數。詳見 [安全說明](../SECURITY.md)。程式使用 Fail2Ban 內部介面，升級 Fail2Ban 前應先重新跑測試。

本專案使用 **GPL-3.0-only**，詳見 [LICENSE](../LICENSE)。完整英文說明在 [README](../README.md)。
