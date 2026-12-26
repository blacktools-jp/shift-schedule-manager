# シフト管理ツール（Rust）

複数店舗のシフト希望・確定シフト・勤怠打刻・給与計算を、1つのバイナリと SQLite だけで回すシフト管理システムです。Rust（axum + sqlx / SQLite）で書かれており、起動時にマイグレーションを自動適用します。外部のDBサーバーや Docker は不要です。

もともと Google スプレッドシート／Apps Script で運用していたシフト管理を、単一バイナリの Web アプリへ移行するために作りました。約20名規模の店舗運用を想定し、接続プール制限・WAL・busy timeout など SQLite を実務で使うための設定が入っています。

## できること

- **シフト希望の収集**：スタッフは全店舗共通の希望を提出。締切は全社共通で管理し、未提出者へは締切前にリマインドメールを自動送信（SMTP）
- **確定シフト**：店舗ごとに確定シフトを作成・表示。必要人数ルール（テンプレート／月次）と照合し、人員不足や競合を検出
- **勤怠打刻**：店舗タブレットに当日QRを表示し、スタッフがスマートフォンで読み取って打刻。QRは店舗別キーで署名し、端末登録制
- **給与計算**：時給履歴（有効期間つき）、割増（深夜・残業）、休憩ルールから給与を計算する API
- **店舗経費**：経費の登録と添付ファイル保存
- **Google ログイン連携**：パスコード認証に加え、Google アカウント（OIDC）でのログインと本人連携に対応
- **Google カレンダー同期**：本人の確定シフトを個人カレンダーへ、店舗の確定シフトを共有カレンダーへ同期
- **Google Sheets からの移行**：既存のスプレッドシート運用から、スタッフ・勤怠データを dry-run 検査つきで一括取り込み（手順は `docs/manual/`）
- **MCP 連携**：AI クライアントからシフト情報を扱うための MCP エンドポイント（OAuth 認可つき）
- **監査ログ**：管理操作の記録

## 画面イメージ

勤怠カレンダー（スタッフ別）:

![勤怠カレンダー](docs/images/screenshot-attendance-calendar.png)

店舗タブレット（打刻端末）の登録・管理:

![打刻端末の管理](docs/images/screenshot-clock-device-admin.png)

※ 画面はテストデータで撮影した例です。

## 動作環境

- Rust stable
- SQLite（アプリに同梱。別途インストール不要）
- UI 自動テストを使う場合のみ Node.js 24 / Python 3

## セットアップ

```bash
git clone https://github.com/blacktools-jp/shift-schedule-manager.git
cd shift-schedule-manager
cargo run
```

既定では `127.0.0.1:3000` で待ち受けます。起動時に SQLite データベース（`data/pallog.sqlite3`）を作成し、マイグレーションを適用します。

```bash
curl -fsS http://127.0.0.1:3000/healthz
# {"status":"ok"}
```

スタッフ画面は `http://127.0.0.1:3000/`、管理者画面は `http://127.0.0.1:3000/admin` です。

### Windows でデモを試す

PowerShell から次を実行すると、プレビュー用DBでスタッフ画面が開きます（スタッフIDは `DEMO-001`）。

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-preview.ps1
```

この画面は認証前のプレビューです。実在のスタッフ情報を入れず、公開サーバーへ接続しないでください。

### 主な環境変数

秘密情報はすべて環境変数で渡します。設定項目の一覧は [.env.example](.env.example) を参照してください。

| 変数 | 用途 |
| --- | --- |
| `PALLOG_BIND_ADDR` | 待ち受けアドレス（既定 `127.0.0.1:3000`） |
| `PALLOG_DATABASE_PATH` | SQLite の保存先（既定 `data/pallog.sqlite3`） |
| `PALLOG_ATTACHMENT_DIR` | 添付ファイルの保存先（既定 `data/attachments`） |
| `PALLOG_PUBLIC_ORIGIN` | リバースプロキシ配下で公開するときの公開オリジン |
| `PALLOG_TRUSTED_PROXY_CIDRS` | プロキシの送信元IPを信頼する範囲 |
| `PALLOG_GOOGLE_CLIENT_ID` / `PALLOG_GOOGLE_CLIENT_SECRET` | Google ログイン（OIDC） |
| `PALLOG_GOOGLE_SHEETS_CLIENT_ID` / `PALLOG_GOOGLE_SHEETS_CLIENT_SECRET` | Google Sheets 移行 |
| `PALLOG_GOOGLE_CALENDAR_TOKEN_KEY` | カレンダー連携トークンの暗号化鍵 |
| `PALLOG_QR_MASTER_KEY` | 店舗QRの署名鍵 |
| `PALLOG_SMTP_PASSWORD` | 通知メール送信用の SMTP パスワード |

## 本番運用

`deploy/` に Caddy（リバースプロキシ）と systemd の設定例があります。例の中の `pallog.example.com` は自分のドメインに置き換えてください。

- Caddy: HTTPS 終端、セキュリティヘッダ、機密ファイルパスの 404 ブロック、Cloudflare 経由でないアクセスの `CF-Connecting-IP` 除去
- systemd: サービス定義、journald の保持ポリシー、Google OIDC 設定のプロビジョニングスクリプト（秘密は対話入力または秘密ファイルから。スクリプト内に値は書きません）

データベースと添付ファイルは Web 公開領域に置かず、バックアップはスナップショットを新規ファイルとして作る運用です（`scripts/backup-pallog-state.sh`）。

## 検証

```bash
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

UI 自動テスト（Playwright）:

```bash
npm ci
npx playwright install chromium
npm test
```

ブラウザー試験は専用の一時 SQLite DB と架空のスタッフだけを使い、終了時にテストDBを削除します。GitHub Actions は手動実行（`workflow_dispatch`）のみです。

## ライセンス

MIT License — [LICENSE](LICENSE) を参照してください。

## 問い合わせ

お問い合わせは [X の DM](https://x.com/switch_mk) からお願いします。
