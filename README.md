# oauth2-study-example

OAuth2 / OpenID Connect の **認可コードフロー** を、ライブラリで隠さず手書きで動かすための学習用サンプルです。

- **Authorization Server** (Hono on Node) — `/authorize`, `/token`, `/userinfo`, `/jwks`, `/revoke`, `/introspect`
- **Resource Server** (Hono on Node) — JWT を JWKS で検証する `/api/notes`
- **OAuth2 Client** (Next.js App Router) — Route Handler が OAuth2 クライアント、React 画面はブラウザだけ

機能:

- Authorization Code Flow
- PKCE (RFC 7636, S256)
- Refresh Token + **Rotation** + **再利用検知**
- Consent 画面
- OpenID Connect (`id_token`, `nonce`, UserInfo)
- Token Revocation (RFC 7009)
- Token Introspection (RFC 7662)
- OpenID Connect Discovery + JWKS
- 24 件の Vitest テスト (auth-server: 18, resource-server: 6) で主要パスをカバー

## アーキテクチャ

```
┌──────────────────┐    ┌─────────────────────────┐    ┌─────────────────────────┐
│  React Pages     │───▶│  Next.js Route Handler  │───▶│  Auth Server (Hono)     │
│  (Browser)       │    │  (OAuth2 Client)        │    │  http://localhost:4000  │
│  http://:3000    │    │  http://localhost:3000  │    └─────────────────────────┘
└──────────────────┘    │                         │              │
                        │                         │              │ JWKS
                        │                         │              ▼
                        │                         │    ┌─────────────────────────┐
                        │                         │───▶│ Resource Server (Hono)  │
                        │                         │    │ http://localhost:5001   │
                        └─────────────────────────┘    └─────────────────────────┘
```

ブラウザは認可サーバとリソースサーバに **直接アクセスしない** のがポイントです。SPA だけだと client_secret を持てない・トークンが JS から触れる、という二つの問題があるため、Next.js の Route Handler を BFF として OAuth2 クライアントにしています。

### 認可コードフロー (シーケンス)

```
Browser              Next.js (BFF)         Auth Server         Resource Server
   │                       │                    │                       │
   │  GET /                │                    │                       │
   ├──────────────────────▶│                    │                       │
   │                       │                    │                       │
   │  click "Sign in"      │                    │                       │
   │  GET /api/auth/login  │                    │                       │
   ├──────────────────────▶│                    │                       │
   │                       │  generate state,   │                       │
   │                       │  nonce, PKCE       │                       │
   │                       │  → store in        │                       │
   │                       │    session         │                       │
   │ 302 → /authorize?...  │                    │                       │
   │◀──────────────────────┤                    │                       │
   │                       │                    │                       │
   │  GET /authorize?...   │                    │                       │
   ├───────────────────────┼───────────────────▶│                       │
   │ HTML login form       │                    │                       │
   │◀──────────────────────┼────────────────────┤                       │
   │                       │                    │                       │
   │  POST /authorize/login│                    │                       │
   ├───────────────────────┼───────────────────▶│                       │
   │ 302 + Set-Cookie      │                    │                       │
   │◀──────────────────────┼────────────────────┤                       │
   │                       │                    │                       │
   │  GET /authorize?...   │                    │                       │
   ├───────────────────────┼───────────────────▶│                       │
   │ HTML consent form     │                    │                       │
   │◀──────────────────────┼────────────────────┤                       │
   │                       │                    │                       │
   │  POST /authorize/consent                   │                       │
   ├───────────────────────┼───────────────────▶│                       │
   │ 302 → /callback?code  │                    │                       │
   │◀──────────────────────┼────────────────────┤                       │
   │                       │                    │                       │
   │  GET /api/auth/callback?code=&state=       │                       │
   ├──────────────────────▶│                    │                       │
   │                       │ verify state       │                       │
   │                       │ POST /token        │                       │
   │                       │ (code, code_verifier, client_secret)       │
   │                       ├───────────────────▶│                       │
   │                       │ access_token,      │                       │
   │                       │ id_token,          │                       │
   │                       │ refresh_token      │                       │
   │                       │◀───────────────────┤                       │
   │                       │ verify id_token    │                       │
   │                       │ nonce              │                       │
   │                       │ store tokens in    │                       │
   │                       │ session map        │                       │
   │ 302 → /notes          │                    │                       │
   │◀──────────────────────┤                    │                       │
   │                       │                    │                       │
   │ GET /notes            │                    │                       │
   ├──────────────────────▶│                    │                       │
   │                       │ GET /api/notes     │                       │
   │                       │ Authorization:     │                       │
   │                       │   Bearer <jwt>     │                       │
   │                       ├────────────────────┼──────────────────────▶│
   │                       │                    │                       │ verify with JWKS
   │                       │ notes JSON         │                       │ check scope
   │                       │◀───────────────────┼───────────────────────┤
   │ rendered HTML         │                    │                       │
   │◀──────────────────────┤                    │                       │
```

## ディレクトリ構成

```
oauth2-study-example/
├── pnpm-workspace.yaml
├── tsconfig.base.json
├── package.json                 # ルート: dev/build/test/typecheck
├── .env.example
└── apps/
    ├── auth-server/             # Hono Authorization Server (:4000)
    │   ├── src/
    │   │   ├── index.ts         # createAuthServer() + serve()
    │   │   ├── config.ts
    │   │   ├── crypto/          # RSA 鍵生成、JWT 署名/検証、PKCE
    │   │   ├── lib/             # OAuth2 errors, scopes, client auth
    │   │   ├── routes/          # /authorize, /token, /userinfo, /revoke, /introspect, /jwks, /discovery
    │   │   ├── store/           # in-memory: users, clients, codes, refreshTokens, sessions, consents, accessTokens
    │   │   └── views/           # ログイン/同意の HTML テンプレート
    │   └── tests/               # vitest: pkce, authorize, token, revoke, e2e
    │
    ├── resource-server/         # Hono Resource Server (:5001)
    │   ├── src/
    │   │   ├── index.ts         # createResourceServer({ verifier })
    │   │   ├── config.ts
    │   │   ├── lib/jwks.ts      # createRemoteJWKSet ベースの検証
    │   │   ├── middleware/      # requireAuth, requireScope
    │   │   ├── routes/notes.ts  # /api/notes CRUD
    │   │   └── store/notes.ts   # ユーザ別 in-memory メモ
    │   └── tests/               # vitest: notes
    │
    └── client/                  # Next.js 15 App Router (:3000)
        ├── app/
        │   ├── page.tsx         # トップ (Server Component)
        │   ├── notes/page.tsx   # メモ一覧 (Server Component)
        │   ├── notes/NoteForm.tsx, DeleteButton.tsx  # Client Components
        │   └── api/auth/login, callback, logout, me  # OAuth2 Client routes
        │   └── api/notes/[id]   # resource-server へのプロキシ (auto refresh)
        └── lib/
            ├── config.ts
            ├── pkce.ts          # code_verifier / code_challenge
            ├── oauth.ts         # /authorize URL 生成、/token 呼び出し、/revoke
            ├── notesClient.ts   # 401 → refresh → リトライ
            ├── session.ts       # 署名付き Cookie + サーバ側 Map
            └── cookies.ts
```

## 起動方法

```bash
# 1. インストール
pnpm install

# 2. 全部一気に起動 (auth-server, resource-server, client が並列に立ち上がる)
pnpm dev
```

起動後:

| URL | 何が見える |
|-----|------------|
| `http://localhost:3000` | React トップページ。「Sign in」ボタン |
| `http://localhost:3000/notes` | ログイン後のメモ一覧 |
| `http://localhost:4000/.well-known/openid-configuration` | Discovery ドキュメント |
| `http://localhost:4000/.well-known/jwks.json` | 公開鍵 (JWKS) |
| `http://localhost:5001/api/notes` (要 Bearer) | リソースサーバの生 API |

### デモ用アカウント

| username | password |
|----------|----------|
| `alice`  | `password` |
| `bob`    | `password` |

### デモ用クライアント

| 項目 | 値 |
|-----|-----|
| `client_id` | `study-client` |
| `client_secret` | `study-secret` |
| `redirect_uri` | `http://localhost:3000/api/auth/callback` |
| 許可 scope | `openid profile email offline_access notes:read notes:write` |

## 動作確認の手順

### ブラウザから

1. `pnpm dev` を起動
2. `http://localhost:3000` を開く
3. **Sign in with auth-server** をクリック → `localhost:4000` に飛ばされる
4. `alice / password` でログイン
5. 同意画面で **Allow**
6. `localhost:3000/notes` に戻ってくる。メモを作成・削除できる
7. ブラウザの DevTools の Network タブで以下を観察:
   - `/api/auth/login` → `302` で `localhost:4000/authorize?...&code_challenge=...&state=...&nonce=...`
   - `localhost:4000/authorize` → 302 で `localhost:3000/api/auth/callback?code=&state=`
   - `/api/auth/callback` がサーバ側で `/token` を呼び出して JWT を入手 (ブラウザは JWT を見ない)
8. アクセストークンを覗きたい場合: サーバログには出ないので、テストスクリプトか `curl` で `/token` を叩いて [jwt.io](https://jwt.io) に貼ってみる

### コマンドラインから

`apps/auth-server/tests/e2e.test.ts` がそのまま動作する curl 風の流れになっています。Vitest を走らせるのが一番手っ取り早い:

```bash
pnpm test
```

実 HTTP を叩いて確認したい場合 (curl で全部):

```bash
# 別ターミナルで pnpm dev を起動しておく

CODE_VERIFIER=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
CODE_CHALLENGE=$(printf "%s" "$CODE_VERIFIER" | openssl dgst -sha256 -binary \
                  | base64 | tr '+/' '-_' | tr -d '=')

# URL-encoded query string we'll resume after login
QUERY="response_type=code&client_id=study-client&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fapi%2Fauth%2Fcallback&scope=openid+profile+notes%3Aread+notes%3Awrite&state=demo&code_challenge=${CODE_CHALLENGE}&code_challenge_method=S256"

# Step 1: log in
curl -sc cookies.txt -X POST http://localhost:4000/authorize/login \
  --data-urlencode "username=alice" \
  --data-urlencode "password=password" \
  --data-urlencode "resume=$QUERY" -o /dev/null

# Step 2: consent
curl -sb cookies.txt -c cookies.txt -X POST http://localhost:4000/authorize/consent \
  --data-urlencode "decision=allow" \
  --data-urlencode "resume=$QUERY" -o /dev/null

# Step 3: get authorization code
CODE=$(curl -sb cookies.txt -i "http://localhost:4000/authorize?$QUERY" \
       | awk -F'code=|&' '/^location:/{print $2}')

# Step 4: exchange for tokens
curl -s -X POST http://localhost:4000/token \
  --data-urlencode "grant_type=authorization_code" \
  --data-urlencode "code=$CODE" \
  --data-urlencode "redirect_uri=http://localhost:3000/api/auth/callback" \
  --data-urlencode "code_verifier=$CODE_VERIFIER" \
  --data-urlencode "client_id=study-client" \
  --data-urlencode "client_secret=study-secret" | jq .
```

`jwt.io` に access_token を貼ると以下の構造が見えます:

```jsonc
{
  "alg": "RS256",
  "typ": "at+jwt",
  "kid": "key-..."
}
{
  "scope": "openid profile notes:read notes:write",
  "client_id": "study-client",
  "iss": "http://localhost:4000",
  "sub": "user-alice",
  "aud": "resource-server",
  "iat": 1759..., "exp": 1759...,
  "jti": "..."
}
```

## テスト

```bash
pnpm test          # 全アプリ
pnpm typecheck     # 全アプリ
```

カバーしているケース:

| ファイル | テスト |
|---|---|
| `auth-server/tests/pkce.test.ts` | S256 検証 (一致 / 改ざん / 空) |
| `auth-server/tests/authorize.test.ts` | 不正 client_id, 不正 redirect_uri, 不正 scope, 正常系 |
| `auth-server/tests/token.test.ts` | code 交換, PKCE 失敗, code 再利用拒否, クライアント認証, refresh ローテーション + reuse 検出 |
| `auth-server/tests/revoke.test.ts` | introspect の active=true/false, revoke 後の refresh 拒否 |
| `auth-server/tests/e2e.test.ts` | full flow + JWKS / discovery を実 HTTP で |
| `resource-server/tests/notes.test.ts` | Bearer 必須, 改ざん拒否, audience 不一致, scope 強制, 所有者隔離 |

## 学習ポイント (各 RFC の対応)

| 領域 | 場所 | RFC / 仕様 |
|---|---|---|
| 認可エンドポイントの厳格な redirect_uri マッチ | `auth-server/src/routes/authorize.ts` | RFC 6749 §3.1.2.4 |
| エラーは redirect か直接レスポンスかの判定 | `routes/authorize.ts` の `renderClientError` / `errorRedirect` | RFC 6749 §4.1.2.1 |
| 認可コードの単発消費 | `store/authCodes.ts` の `consumeAuthorizationCode` | RFC 6749 §10.5 |
| PKCE S256 検証 | `crypto/pkce.ts` | RFC 7636 §4.6 |
| トークンエンドポイントのクライアント認証 | `lib/clientAuth.ts` | RFC 6749 §2.3 |
| Refresh Token Rotation + Reuse Detection | `store/refreshTokens.ts` | OAuth 2.1 §6.1 |
| OIDC id_token (`nonce`, `aud=client_id`) | `crypto/jwt.ts` の `signIdToken` | OIDC Core 1.0 §2 |
| UserInfo エンドポイント | `routes/userinfo.ts` | OIDC Core 1.0 §5.3 |
| Token Revocation | `routes/revoke.ts` | RFC 7009 |
| Token Introspection | `routes/introspect.ts` | RFC 7662 |
| Discovery / JWKS | `routes/discovery.ts`, `routes/jwks.ts` | RFC 8414 / RFC 7517 |
| BFF でのトークン保管 (ブラウザに見せない) | `client/lib/session.ts`, `client/app/api/auth/*` | OAuth 2.0 for Browser-Based Apps |
| `state` による CSRF 防御 | `client/app/api/auth/callback/route.ts` | RFC 6749 §10.12 |

## 設計上の妥協点

これは **学習用** です。本番運用にはもう一段の厳しさが要ります:

- **HTTPS なし**: クッキーに `Secure` を付けていません。ローカル開発のみ
- **平文クライアントシークレット**: ハッシュ化していません
- **In-memory ストア**: 全部プロセス再起動で消えます。`store/` の各ファイルを SQLite/Redis に差し替えれば永続化できます
- **CORS / レートリミット / CSP / 監査ログ**: なし
- **`id_token` の署名検証**: クライアント側では payload を base64 デコードしてるだけです。本番なら JWKS で必ず検証してください (`apps/client/lib/oauth.ts` の `decodeJwtPayload` のコメント参照)
- **Login session の固定化**: 平文 SID。HMAC 署名はしていません

各妥協点はコードの該当箇所のコメントで明示しています。
