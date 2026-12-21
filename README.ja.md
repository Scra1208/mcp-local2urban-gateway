# <img src="./docs/icon.png" alt="mcp-local2urban-gateway icon" width="44" align="absmiddle" /> mcp-local2urban-gateway

ローカルで稼働する MCP サーバー（**複数 stdio サーバーの集約** と **既存 HTTP MCP コーディングエージェントの直接プロキシ** の両方）を、Tailscale Funnel やリバースプロキシ経由で外部のクラウド AI クライアント（Gemini App / Claude 等）へ安全に公開するための **ゼロ依存 OAuth 2.1 ゲートウェイ＆アグリゲータ** です。

> **コーディングエージェントにセットアップを任せる場合:** [`AGENTS.md`](./AGENTS.md) をエージェントに渡してください。CLI オプション・構成選択ツリー・セキュリティ不変条件・動作確認手順が機械可読に整理されています。
> **English:** [`README.md`](./README.md)

---

![アーキテクチャ概要図](./docs/ARCHITECTURE_OVERVIEW.png)

## 想定クライアントと 2 つの主要ユースケース（単独・同時運用に対応）

ローカルでの MCP 接続が可能なコーディングハーネス（OpenCode・Cursor・Gemini CLI 等）だけでなく、**Gemini App のように外部（Urban / クラウド）から HTTPS + OAuth 2.1 経由での MCP 接続が必要なクライアント**へローカルの MCP サーバーを安全に繋ぐ用途に最適です。

### Pattern A — 複数 `stdio` MCP 集約 + OAuth 2.1 プロキシ
[`gflow-cli`](https://github.com/ffroliva/gflow-cli)（Google Flow 動画・画像生成）や [`flow-music-mcp`](https://github.com/ByteLandTechnology/flow-music-mcp)（Flow Music）などのローカル `stdio` MCP サーバー群を 1 つの **Dual-Endpoint アグリゲータ** に束ねます。
- **ローカルエージェント用 (`/mcp/local` + stdio ブリッジ)**: 制限なしの高速ローカル接続。
- **外部クラウド AI 用 (`/mcp/remote` + OAuth 2.1 プロキシ)**: `X-Proxy-Secret` による経路限定、ツール拒否リスト、`remoteAllowResources: false` デフォルト、厳格な数値 `argCaps`、生成物自動ミラーリング（有効時は `outputMirror.allowedSourceDirs` の設定を推奨）、リモート Kill Switch、UTF-8 安全＋ローテーション付き出力トランケートを適用。

### Pattern B — コーディングエージェント HTTP MCP 直接プロキシ
[**Paseo**](https://github.com/getpaseo/paseo/blob/main/public-docs/mcp.md)（`/mcp`）や [**T3 Code**](https://github.com/pingdotgg/t3code/issues/345)（`/mcp`）のように、最初から Streamable HTTP MCP を持つローカルエージェントの前段に `mcp-local2urban-gateway proxy` を直接配置します。
- **OAuth 2.1 + PKCE (S256)**: 事前登録クライアント方式（RFC 7591 DCR はデフォルト無効）。
- **上流 Bearer トークン自動注入**（`--upstream-bearer-file`、権限 `0600`）。
- **プロキシ層での巨大出力自動トランケート（`--max-text-bytes 65536`）**: UTF-8 マルチバイト文字を壊さない先頭 8KB + 末尾 40KB の切り詰め、全文のオーバーフロー退避（`0600`・50件 / 100MB 自動ローテーション）、および **Hybrid SSE-to-JSON 変換**（単発 SSE 応答を JSON 化して巨大行クラッシュを防止し、長時間ストリームは猶予時間後に生 SSE へ自動切替）。

**Pattern A（メディア生成）と Pattern B（Paseo / T3 Code）を同じ PC で同時に動かしたい場合** は、ポート・状態ファイル・Tailscale ノードの衝突を避ける構成ガイド [`examples/combined-media-and-agent-stack/`](./examples/combined-media-and-agent-stack/) を参照してください。

---

## 主な特徴

- **外部依存ゼロ**: Node.js 18+ 標準モジュールのみで動作（`npm install` 不要）。
- **個人セルフホスト向け軽量 OAuth 2.1 + PKCE (S256) ラッパー**:
  - RFC 9728 / RFC 8414 / RFC 9207 `iss` 準拠
  - CLI によるクライアント事前登録（`mcp-local2urban-gateway client add|list|remove`）、DCR はデフォルト `403`
  - `/oauth/authorize` での Double-Submit CSRF Cookie 検証（リトライ時の再発行にも対応）
  - 偽装可能な `X-Forwarded-For` に依存しないグローバル指数バックオフロックアウト
  - ワイルドカード CORS（`Access-Control-Allow-Origin: *`）撤廃
  - 短命アクセストークン（1 時間）＋ローテーション付きリフレッシュトークン（90 日、**SHA-256 ハッシュ化して `0600` 永続化** / `--password-file`・RFC 8707 `resource` 検証対応）
- **Gemini App / Streamable HTTP 互換**: 認証済み `GET /mcp` に対する `200 text/event-stream` キープアライブ、およびプロキシ層トランケート時の `Mcp-Session-Id` ヘッダ保持。

---

## クイックスタート

### 1. テスト実行（ローカル環境で即検証可能）
```bash
npm test
```

### ※ Option: 構成例を選ぶ（`examples/`）
- **Pattern A（メディア生成スタック）**: [`examples/google-flow-media-stack/`](./examples/google-flow-media-stack/)
- **Pattern B1（Paseo エージェント MCP）**: [`examples/paseo-agent-mcp/`](./examples/paseo-agent-mcp/)
- **Pattern B2（T3 Code MCP）**: [`examples/t3code-mcp/`](./examples/t3code-mcp/)
- **Pattern A + B 同時運用**: [`examples/combined-media-and-agent-stack/`](./examples/combined-media-and-agent-stack/)

---

## 既知の制限事項 (Known Limitations)

- **単一ユーザー前提**: 単一のマスターパスワード（`MCP_GW_PASSWORD` / `--password-file`）で保護する個人セルフホスト用途です（マルチテナント IdP ではありません）。
- **稼働中の `client add`**: `oauth_state.json` は起動時に読み込まれるため、クライアント追加時はプロキシを停止または再起動してください。
- **グローバルロックアウトの解除**: `X-Forwarded-For` 偽装対策としてロックアウトはグローバル管理です。誤試行でロックされた場合はプロキシ再起動で即時解除できます。
- **Keepalive 送信**: `MCP_GW_PUBLIC_URL` が `https://` で始まる場合、Tailscale Funnel の接続維持のため 10 秒ごとに自身の `/health` を叩きます。不要な場合は `--no-keepalive` または `MCP_GW_KEEPALIVE=false` で無効化できます。
- **Refresh Token 再利用検知（ファミリ失効）未実装**: Refresh Token は使用ごとにローテーション（単回使用）されますが、古いトークンの再利用時に発行済みトークンファミリ全体を一括失効する仕組みは未実装です。漏洩が疑われる場合は `mcp-local2urban-gateway client remove --id <client_id>` でクライアント単位で失効してください。

## ドキュメント

- [`AGENTS.md`](./AGENTS.md) — コーディングエージェント向けのセットアップ・CLI・セキュリティ不変条件ガイド
- [`ARCHITECTURE.md`](./ARCHITECTURE.md) — アーキテクチャ詳細・データフロー・Hybrid SSE 仕様
- [`SECURITY.md`](./SECURITY.md) — 脅威モデルとセキュリティ設計
- [`examples/README.md`](./examples/README.md) — 全サンプル構成の比較表

## ライセンス

MITNC-1.0（`LicenseRef-MITNC-1.0` / MIT + NO CLAUDE License）— [`LICENSE`](./LICENSE) を参照してください。
