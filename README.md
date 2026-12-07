# A.E.G.I.S. — Autonomous Personal AI Agent

AWSサーバーレス基盤と Amazon Bedrock を組み合わせた、**フルスタック自律型パーソナルAIエージェント（PWA）**です。  
単なるチャットUIにとどまらず、**リアルタイム音声対話（割り込み対応）・20種類以上の外部ツール連携・隔離サンドボックスでのコード実行・最大20ターンの非同期Deep Research・商用水準のセキュリティ設計**を個人開発で実装し、日常業務・開発・SNS運用で実運用しています。

> 🎥 **Demo Video / GIF**  
> *追加予定*

---

## 🌟 主な特徴（Highlights）

1. **映画的UX：ハンズフリー連続会話 ＆ リアルタイム割り込み（Barge-in）**
   * Web Audio API (`AnalyserNode`) で Amazon Polly の音声振幅を解析し、UIのオーブが声に合わせてリアルタイムに脈動。
   * ブラウザのハードウェアエコーキャンセル（AEC）＋ 発話テキスト一致ガードにより、AIの発話中・生成中でも声で割り込んで即座に中断・話題転換が可能。
   * 生成途中で割り込まれた場合も、途中までの出力を `[ここでユーザーの発話により中断]` 付きで履歴へ保存し、次の会話の文脈を破綻させません。

2. **サーバーレスでの高度なストリーム＆実行制御**
   * **AWS Lambda Response Streaming** による完全SSEストリーミング ＋ 5秒おきのキープアライブ（`: ping`）による無通信切断防止。
   * **サーバー側リアルタイム中断**：DynamoDB（TTL付きキャンセルフラグ）＋ Bedrock SDK の `AbortSignal` を組み合わせ、フロントの停止操作で裏側のトークン課金や副作用ツール実行を即座に停止。
   * **非同期 Deep Research（最大20ターン）**：追加インフラなしで Lambda を非同期自己呼び出し（`InvocationType: "Event"`）。長時間のリサーチや自己修復コード開発を裏側で完走させ、完了時にチャット履歴へ全文保存＆LINEへ自動通知。

3. **実戦的な20種以上のツール統合 ＆ ハイブリッド記憶**
   * **隔離コード実行**：Python / Node.js 専用の別Lambdaサンドボックスでコードを実行・検証。
   * **SNS自律運用（PDCA）**：ライブラリ非依存の OAuth 1.0a 自前署名で X API v2 と連携（投稿・インプレッション/ER%分析・戦略の自己更新・未読リプライ返信・トレンド検索）。
   * **業務連携**：Google Calendar / Sheets（OAuth 2.0）、Gmail（Human-in-the-loop 承認ボタン付き送信）、S3 Presigned URL による成果物納品、Tavily Web検索、定期リマインダー、PC自動操作キュー、Siriショートカット連携。
   * **長期記憶 ＋ 短期要約**：Pinecone（ベクトル検索）＋ DynamoDB（直近履歴・自動タイトル命名・自動要約・ページネーション対応）。

4. **多層防御のセキュリティ設計（Security by Design）**
   * **認証**：Amazon Cognito **PKCE（Authorization Code Flow）**＋ リフレッシュトークン自動更新 ＋ ログアウト時の `/oauth2/revoke` ＆ `/logout` による完全失効。
   * **認可・検証**：JWTの猶予ゼロ厳密検証（`exp` / `iss` / `aud` / `token_use` / JWKS鍵ローテーション自動追従）、LINE Webhook の HMAC-SHA256 署名検証（`crypto.timingSafeEqual`）、承認タスクの暗号学的UUID化＋所有者一致チェック（IDOR対策）。
   * **フロント＆AI防御**：`DOMPurify` によるXSSサニタイズ、厳格な CSP（Content Security Policy）、外部テキストを `<untrusted_reply>` / `<untrusted_tweet>` で隔離するプロンプトインジェクション対策。

5. **パフォーマンス最適化 ＆ FinOps（コスト可視化）**
   * ルールベース前段フィルタ ＋ タスク難易度に応じた自動モデルルーティング（Haiku / Sonnet / Qwen3-Coder / Kimi K3.1）。
   * 読み取り系ツールの複数同時呼び出し時は `Promise.all` で並列実行し、応答レイテンシを大幅短縮。
   * 管理者限定でトークン消費から日本円コストを算出し、月間累計をヘッダーへリアルタイム表示。

---

## 🏗️ システムアーキテクチャ

```mermaid
flowchart TB
    subgraph Client["Client (PWA / PC / Mobile / Siri)"]
        UI["index.html (Tailwind / Vanilla JS)<br/>SSE Streaming / Web Audio Orb / Live Barge-in"]
        Siri["iOS Shortcuts (Siri)"]
        PC["PC Automation Agent"]
    end

    subgraph Auth["Authentication"]
        Cognito["Amazon Cognito<br/>(PKCE + Refresh Token / Revoke / Logout)"]
    end

    subgraph AWS["AWS Serverless Backend (us-east-1)"]
        Lambda["AWS Lambda (Node.js)<br/>Response Streaming (SSE) / Async Self-Invoke"]
        PySand["Lambda Sandbox<br/>(Python)"]
        JsSand["Lambda Sandbox<br/>(Node.js)"]
        Bedrock["Amazon Bedrock<br/>Claude / Kimi K3.1 / Qwen3-Coder / Titan Embed"]
        Polly["Amazon Polly<br/>(Neural TTS)"]
        DDB[("Amazon DynamoDB<br/>History / Sessions / Profile / TTL Cancel / Reminders")]
        S3[("Amazon S3<br/>Deliverables & Presigned URL")]
        EB["Amazon EventBridge<br/>(Cron Triggers)"]
    end

    subgraph External["External APIs & RAG"]
        Pinecone[("Pinecone<br/>(Long-term Memory RAG)")]
        XAPI["X API v2<br/>(OAuth 1.0a Custom Sign)"]
        Google["Google APIs<br/>(Calendar / Sheets / GAS Gmail)"]
        LINE["LINE Messaging API<br/>(Webhook HMAC / Push)"]
        Tavily["Tavily Search / Jina Reader"]
    end

    UI <-->|"PKCE OAuth2"| Cognito
    UI <-->|"HTTPS SSE + JWT"| Lambda
    Siri -->|"x-siri-api-key"| Lambda
    PC <-->|"x-desktop-api-key"| Lambda
    EB -->|"Scheduled Cron"| Lambda
    Lambda -.->|"Async Event (Max 20 Turns)"| Lambda

    Lambda <--> Bedrock
    Lambda --> Polly
    Lambda <--> DDB
    Lambda <--> S3
    Lambda --> PySand
    Lambda --> JsSand

    Lambda <--> Pinecone
    Lambda <--> XAPI
    Lambda <--> Google
    Lambda <--> LINE
    Lambda <--> Tavily
```

---

## 🛠️ 技術スタック

| カテゴリ | 使用技術 |
| :--- | :--- |
| **Frontend** | HTML5, Tailwind CSS, Vanilla JavaScript (PWA), Web Audio API (`AnalyserNode`), Web Speech API, Fetch ReadableStream (SSE), Marked.js, DOMPurify, highlight.js |
| **Backend / Cloud** | Node.js (ESM), AWS Lambda (Response Streaming / Async Invocation), AWS SDK v3, Amazon EventBridge |
| **AI / ML** | Amazon Bedrock (`ConverseStreamCommand`), Claude Haiku / Sonnet, Kimi K3.1, Qwen3-Coder-Next, Amazon Titan Embed v2, Amazon Polly |
| **Database / Storage** | Amazon DynamoDB (`Query`, `BatchWrite` with backoff, TTL), Amazon S3 (Presigned URL), Pinecone |
| **Security / Auth** | Amazon Cognito (PKCE, JWKS verification), HMAC-SHA256, `crypto.timingSafeEqual`, CSP, Human-in-the-loop |
| **External Integrations** | X API v2 (OAuth 1.0a), Google OAuth 2.0 (Calendar / Sheets), LINE Messaging API, Tavily Search API |

---

## 💡 設計上の工夫・技術的チャレンジ（Engineering Decisions）

### 1. Lambdaストリーミングの「サーバー側強制停止」と文脈保持
クライアント側で `AbortController.abort()` を呼ぶだけでは Lambda 裏側の Bedrock 生成やツール実行が止まらず、無駄な課金や意図しないX投稿が発生する課題がありました。  
そこで、停止時に `POST /cancel` で DynamoDB に TTL 付きキャンセルフラグを書き込み、実行中Lambdaが1.5秒間隔でポーリング＋ツール実行直前にチェックして Bedrock SDK の `AbortSignal` を発火させる仕組みを実装。さらに、中断時点で生成済みだったテキストを `[ここでユーザーの発話により中断]` 付きで履歴保存することで、音声割り込み後の会話の繋がりを両立しました。

### 2. Lambda環境凍結によるバックグラウンド処理欠落の解消
`streamifyResponse` 環境で `activeStream.end()` の後に `setTimeout` でタイトル生成・会話要約を遅延実行していた際、Lambdaの実行環境凍結により処理が途中で止まる問題を発見。  
`activeStream.end()` 時点でクライアントへのレスポンス完了は担保されているため、`setTimeout` を廃止して直接 `await` する構成へ改め、ユーザー体感速度を維持したまま100%確実にセッションメタデータを更新できるようにしました。

### 3. 大量履歴削除の堅牢化とページネーション
セッション削除時に個別 `DeleteCommand` を並列発行すると DynamoDB スロットリングを招くため、25件単位の `BatchWriteCommand` ＋ `UnprocessedItems` の指数バックオフリトライを実装。また履歴取得APIも最新100件取得＋カーソル（`before` タイムスタンプ）による追加読み込みに対応させ、長期利用でも軽快に動作する設計にしています。

### 4. 外部API仕様変更・規約を踏まえた現実的なアーキテクチャ
X API の2026年仕様（見知らぬ投稿へのAPI自動リプライ制限・URL付き投稿の従量単価増）を踏まえ、単なる全自動化ではなく「AIが人気投稿を検索し、質の高いリプライ案と直リンクURLを毎朝LINEへ届ける半自動ワークフロー」へ設計を最適化しました。

---

## 🚀 セットアップ概要

### 環境変数（AWS Lambda）
`backend_final.mjs` はすべての機密情報・モデルIDを環境変数から読み込みます。

```bash
COGNITO_USER_POOL_ID=us-east-1_xxxxxxxxx
COGNITO_CLIENT_ID=xxxxxxxxxxxxxxxxxxxxxxxxxx
S3_BUCKET_NAME=your-aegis-bucket
MODEL_HAIKU=us.anthropic.claude-haiku-4-5-20251001-v1:0
MODEL_SONNET=us.anthropic.claude-sonnet-4-5-20250929-v1:0
MODEL_CODER=qwen.qwen3-coder-next
MODEL_REASONER=global.moonshotai.kimi-k3.1
# 以下は利用する外部連携に応じて任意設定
TAVILY_API_KEY=...
PINECONE_API_KEY=...
PINECONE_HOST=...
LINE_CHANNEL_ACCESS_TOKEN=...
LINE_CHANNEL_SECRET=...
GOOGLE_CLIENT_ID=...
GOOGLE_CLIENT_SECRET=...
OAUTH_REDIRECT_URI=https://your-lambda-url/oauth2callback
DESKTOP_API_KEY=...
SIRI_API_KEY=...
```

### フロントエンド設定
`config.example.js` を `config.js` にコピーし、Cognitoドメイン・Client ID・Lambda Function URL を設定して静的ホスティング（S3 / CloudFront / Cloudflare Pages 等）へ配置します。

---

## 📄 ライセンス
This project is for portfolio & personal demonstration purposes.
