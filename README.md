# DarkNyx (Pure-Rust Standalone Edition)

純 Rust 編寫的 DarkNyx 單一執行檔版本：無需 Docker、PostgreSQL、Redis、OpenSearch、Playwright 或 LLM 模型權重，專為低於 8GB RAM（實測常駐記憶體約 80–250MB）的單台 VPS 部署設計。

## 主要變更與架構

- **單一靜態執行檔 (`darknyx`)**：內嵌完整前端介面 (`assets/index.html`)、`robots.txt`，以及 SQLite (WAL 模式，靜態連結 `bundled` feature) 與 Tantivy 全文檢索引擎 (`tantivy 0.22`)。
- **已移除的模組**（依需求精簡）：
  - 不使用 Playwright / 無頭瀏覽器為一般 `.onion` 搜尋結果產生網頁截圖（搜尋結果列表不顯示網站截圖）。
  - 不載入本地 LLM（前端已移除 `Summarize (local AI)` 按鈕與呼叫）。
- **保留的完整功能**：
  - BM25 全文檢索、高亮度摘要 (`<em>`)、語意相似搜尋（純 Rust 384 維特徵雜湊向量 + 同義概念擴展）、跨網域鏡像自動摺疊 (`cosine >= 0.97`)。
  - Clone clusters 抽屜面板與 `clone:<code>` 查詢語法。
  - 37 種 OSINT 實體搜尋 + Email SHA-256 外洩查詢 + 近期 CVE 統計。
  - 安全分級 (`Verified` / `Unrated` / `Suspicious` / `Dangerous`) 僅為資訊性標籤，不做任何自動隱匿或下架。`csam-confirmed` 不具特殊地位，與其他分級一樣照常索引、搜尋與顯示；PII 於搜尋摘要中自動遮罩 (`redact`)。
  - **Images / Videos 分頁（純 Rust 媒體搜尋）**：從已爬取的 `.onion` 頁面與公開 Telegram 頻道自動擷取圖片 (`<img>`、`og:image`、圖片連結) 與影片 (`<video>`、`<source>`、影片連結 + `poster`) 中繼資料；僅針對安全/中性評級（`Verified` / `Unrated`）在本機以純 Rust `image` crate 解碼並重繪為最大 400px 的 PNG 縮圖快取（去除 EXIF），高風險內容僅索引中繼資料不快取縮圖並套用模糊防護；支援依來源（`.onion` / `Telegram`）與格式篩選、圖片燈箱預覽及點擊跳轉來源頁面。
  - Ransomware Activity（含 RansomLook 群組鏡像即時查詢 1h 快取、Base64 鏡像預覽圖與受害者截圖純 Rust 解碼儲存、Watchlist Regex Webhook 與追溯比對）、Telegram 公開頻道抓取（7 天視窗 + 30 天自動清除）、Marketplace Trends 價格彙整。
  - 全套 OSINT 工具：網址安全檢查、假網拍偵測、詐騙訊息／求職詐騙／釣魚信件分析（含最多 3 個連結實測）、QR Code 解碼與連結驗證（純 Rust `image` + `rqrr`）、圖片 EXIF/XMP/ICC 偵測與清除（`img-parts` + `image`）、Email 暴露檢查、Tor Browser 設定自我檢測、站點檢舉與 `.onion` 所有權驗證。

## 建置與測試

需要 Rust toolchain (`rustc` / `cargo`，建議 1.78+)，無須額外 C 函式庫（TLS 使用 `rustls-tls`，SQLite 使用 `bundled`）：

```bash
cd darknyx-rs

# 執行單元測試
cargo test

# 編譯 Release 單一執行檔
cargo build --release
```

編譯完成後的執行檔位於 `target/release/darknyx`。

## CLI 使用方式

```bash
# 複製並編輯設定
cp .env.example .env

# 1. 直接啟動 Web 伺服器（首次啟動若資料庫為空且 DARKNYX_SEED_DEMO=true 會自動匯入示範資料）
./target/release/darknyx serve

# 2. 匯入 .onion 種子清單（純文字檔，每行一個 .onion 網址或 host）
./target/release/darknyx import-seeds onions.txt

# 3. 執行一次背景情報同步（RansomLook + 公開 Telegram 頻道）
./target/release/darknyx sync-intel

# 4. 執行一次 .onion 爬蟲（需先啟動本機 tor 並設定 TOR_PROXY=socks5h://127.0.0.1:9050）
TOR_PROXY=socks5h://127.0.0.1:9050 ./target/release/darknyx crawl --max-domains 20
```

## VPS 部署（無 Docker）

```bash
sudo useradd -r -s /usr/sbin/nologin darknyx
sudo mkdir -p /opt/darknyx/data
sudo cp target/release/darknyx /opt/darknyx/darknyx
sudo cp .env.example /opt/darknyx/.env
sudo chown -R darknyx:darknyx /opt/darknyx

sudo cp deploy/darknyx.service /etc/systemd/system/darknyx.service
sudo systemctl daemon-reload
sudo systemctl enable --now darknyx
```

若需要直接抓取 `.onion` 隱藏服務，可在 VPS 安裝標準系統套件 `tor`（佔用約 30–50MB RAM），並在 `.env` 設定 `TOR_PROXY=socks5h://127.0.0.1:9050`。
