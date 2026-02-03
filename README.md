# Proxy (memcached / lighttpd)

このフォルダには 2 種類のプロキシが入っています。

- `proxy` : memcached (ASCII text protocol) 用 TCP プロキシ
- `proxy_http` : libsei-lighttpd 用 HTTP プロキシ

どちらも **CRC を付与・検証** して End-to-End 保護を行うためのものです。

---

## クイックスタート

### 1 ビルド

```bash
make -C /home/ubuntu/proxy
```

生成物:
- `/home/ubuntu/proxy/proxy`
- `/home/ubuntu/proxy/proxy_http`

### 2 memcached 用プロキシ

```bash
# listen 127.0.0.1:11212 -> backend 127.0.0.1:11211
/home/ubuntu/proxy/proxy

# memtier から確認
memtier_benchmark -s localhost -p 11212 -P memcache_text \
  --test-time=30 --threads=8 --key-maximum=1000000 --data-size=16 \
  --ratio=1:19 --key-pattern=R:R --hide-histogram --clients=4
```

### 3) lighttpd 用プロキシ

```bash
# listen 127.0.0.1:8081 -> backend 127.0.0.1:8080
/home/ubuntu/proxy/proxy_http

# wrk (95% GET / 5% POST)
wrk -t2 -c10 -d10s -s /home/ubuntu/wrk_mix_95_5.lua http://127.0.0.1:8081
```

---

## 共通仕様

- CRC は **CRC32C (Castagnoli)** を使用
- 初期値 `0xFFFFFFFF`、最終 XOR 反転 (`~crc`)
- CRC エラーがあれば **接続を切断**（クライアントへはエラーを返さない）
- `PROXY_CORRUPT_RESPONSE=1` で **次の 1 回だけ CRC を壊す**（テストフック）
- ログは `stderr` に出力

---

## memcached 用プロキシ (proxy)

### 役割
- クライアント→サーバーの **コマンド行** と **value ブロック** それぞれに CRC を付与
- サーバー→クライアントの **レスポンス末尾 CRC トレーラ** を検証

### デフォルトポート

- listen: `127.0.0.1:11212`
- backend: `127.0.0.1:11211`

> つまり、デフォルトでは **クライアントは 11212 に接続**し、
> **memcached は 11211** で待受けます。

### 実行

```bash
/home/ubuntu/proxy/proxy
```

引数を指定する場合:

```bash
./proxy [listen_host listen_port backend_host backend_port]
```

### CRC の付与・検証形式

#### リクエスト (client -> proxy -> memcached)

- **コマンド行**: `CRC(4B)` + `"command line\r\n"`
- **value ブロック**: `CRC(4B)` + `value + "\r\n"`

CRC は **それぞれ独立**して計算されます。

#### レスポンス (memcached -> proxy -> client)

- サーバーが返すレスポンス全体をバッファし、
  **末尾の 4 バイト CRC トレーラ** を検証
- CRC が一致した場合のみ、レスポンス本文をクライアントへ転送

### プロトコルの扱い

- **ASCII text protocol 専用**（binary protocol は未対応）
- パイプライン要求に対応
- `VALUE ...` / `STAT ...` / `ITEM ...` などの **マルチライン応答**は `END` までまとめて検証
- 単一行応答はその直後に CRC トレーラがある前提

### CRC のバイトオーダー

- CRC は `uint32_t` の **生バイト列をそのまま送信**しています
- したがって **エンディアンはホスト依存**です（現在の実装）

### テスト (memtier)

```bash
memtier_benchmark -s localhost -p 11212 -P memcache_text \
  --test-time=30 --threads=8 --key-maximum=1000000 --data-size=16 \
  --ratio=1:19 --key-pattern=R:R --hide-histogram --clients=4
```

### CRC ミスマッチを意図的に発生

```bash
PROXY_CORRUPT_RESPONSE=1 /home/ubuntu/proxy/proxy
```

ログ例:
- `CRC mismatch, closing connection`

### 制限事項

- ASCII text protocol のみ
- TLS/SSL や SASL 認証は未対応
- CRC が不正なら **接続を切断**（エラー応答は返さない）
- レスポンス全体をバッファするため、大きなレスポンスでメモリ消費が増える

---

## libsei-lighttpd 用 HTTP プロキシ (proxy_http)

### 役割
- HTTP リクエストに `X-SEI-CRC` を付与
- HTTP レスポンスの `X-SEI-CRC` を検証
- chunked レスポンスは復元して `Content-Length` に変換

### デフォルトポート

- listen: `127.0.0.1:8081`
- backend: `127.0.0.1:8080`

### 実行

```bash
/home/ubuntu/proxy/proxy_http
```

引数を指定する場合:

```bash
./proxy_http [listen_host listen_port backend_host backend_port]
```

### CRC の付与・検証仕様

#### リクエスト

- CRC 対象文字列: `METHOD + " " + target`
  - `HEAD` は `GET` として扱う
  - `#fragment` は除去
  - query 文字列は含まれる
- `X-SEI-CRC: <8桁hex>` を付与
- 既存の `X-SEI-CRC` があっても **上書き**

#### レスポンス

- `X-SEI-CRC` を読み取り、**レスポンス body の CRC と一致するか検証**
- 一致しない場合は接続を切断
- 正常時は `X-SEI-CRC` と `Transfer-Encoding` を削除し、
  **Content-Length を付与してクライアントへ転送**

### テスト (wrk + Lua: 95% GET / 5% POST)

```bash
wrk -t2 -c10 -d10s -s /home/ubuntu/wrk_mix_95_5.lua http://127.0.0.1:8081
```

### CRC ミスマッチを意図的に発生

```bash
PROXY_CORRUPT_RESPONSE=1 /home/ubuntu/proxy/proxy_http
```

ログ例:
- `CRC mismatch, closing connection`

### 制限事項

- HTTP/1.1 の **Content-Length または chunked** のみ対応
- chunked は **復号して Content-Length に変換**（chunked のまま転送しない）
- `X-SEI-CRC` が無い/不正なら接続を切断
- TLS/SSL は未対応
- HTTP パイプラインは **逐次処理**（同時進行のストリーミングは未対応）

---

## 参考: CRC 付与/検証のイメージ

### memcached

- リクエスト:
  - `[CRC(4B)] + "command line\r\n"`
  - `[CRC(4B)] + "value\r\n"`
- レスポンス:
  - `"response..." + [CRC(4B)]`

### HTTP

- リクエストヘッダ: `X-SEI-CRC: <uint32 hex>`
- レスポンスヘッダ: `X-SEI-CRC: <uint32 hex>`

