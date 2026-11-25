# edge-secure-token (日本語ドキュメント)

Edge、Cloudflare Workers、Node.js 向けのゼロ依存 WebCrypto JWT ライブラリ。フィールドレベルクレーム暗号化と署名比較ヘルパーを備えています。

## セキュリティ互換性と移行

- 暗号化クレームはHKDF-SHA-256を使う `enc_gcm_v2` 形式になりました。旧 `enc_gcm` 形式の暗号化クレームを含むトークンは、このバージョンでは復号できません。アップグレード前に旧バージョンで対象トークンを再発行するか、利用者に再ログインを求めてください。旧形式への復号フォールバックは追加しないでください。クレーム暗号化シークレットはUTF-8で32バイト以上が必要です。
- トークン期限の時計許容差は既定で0です。実測した時計差が必要とする場合だけ `clockTolerance` を明示してください。
- リフレッシュトークンのローテーションには、トークンを原子的に消費する `RevocationStore.consume` が必要です。独自ストアを使う場合は、ローテーション利用前にこの処理を追加してください。確認と保存を別々に行う実装は安全ではありません。
- 署名鍵には暗号学的乱数で生成した32バイト以上の値を使用し、実行環境のシークレットストアから読み込んでください。固定文字列をコードに書いたり、未設定時に公開値へフォールバックしたりしないでください。
- 例えば `openssl rand -base64 32` で値を生成し、`JWT_SECRET` として実行環境のシークレットストアに保存します。

---

## 主な特長

1. **外部依存ゼロ**: WebCrypto の標準 API のみで動作。
2. **署名比較**: バイト単位の定時間比較ヘルパーを使用します。ただし、JavaScript実行環境全体の定時間性は保証されません。
3. **`alg: none` 攻撃の構造的排除**: 署名なしトークンを一切拒絶。
4. **フィールドレベル暗号化 (FLE)**: トークン内の特定の機密クレームのみを AES-GCM で部分暗号化。

---

## 関連エッジセキュリティパッケージ群

- [wasm-crypto-hash](https://github.com/takao-dev/wasm-crypto-hash): 超高速 WebAssembly & WebCrypto 暗号化スイート (SHA-2/3, BLAKE3, PQC, Argon2, TOTP, BIP-39)
- [edge-rate-limiter](https://github.com/takao-dev/edge-rate-limiter): 外部依存ゼロの固定/スライド窓型レートリミッター（ソルト付き匿名化対応）
- [edge-session-crypto](https://github.com/takao-dev/edge-session-crypto): AES-GCM と鍵ローテーションを備えたステートレス暗号化クッキーセッション管理
- [zero-pii-redactor](https://github.com/takao-dev/zero-pii-redactor): ログ・AIプロンプト向けの超高速・ReDoSフリー PII マスキング＆匿名化ツール
- [webcrypto-secure-storage](https://github.com/takao-dev/webcrypto-secure-storage): AES-GCM & HMAC による改ざん検知機能付きセキュアKVストレージ
- [edge-audit-crypto](https://github.com/takao-dev/edge-audit-crypto): 暗号論的ハッシュチェーンによる改ざん耐性監査ログ記録
