# NanoVec MCP Client Release Runbook

## バージョニング方針（ハイブリッド運用）

* **`setup` / `README`**：`nanovec-mcp@stable`（npm の `stable` dist-tag を参照）。

* **Antigravity プラグイン / Pack / MCP Registry**：セキュリティ監査（`C3-PASS`）のため具体版ピン固定を維持し、数版に1回まとめて追随する。

* **Marketplace 審査中のプラグイン**：審査結果が出るまでピンを変更しない。

## 通常リリース手順（クライアント更新）

1. 版数を一括更新（`package.json`・プラグイン2ファイル・`test/client.test.mjs`・あれば `server.json`）：

   ```
   node scripts/bump-version.mjs 0.9.X
   # Pack 側も同時更新する場合:
   # node scripts/bump-version.mjs 0.9.X --pack-config C:\Users\jagsa\Documents\nanovec-pack\nanovec-pack\mcp_config.json
   
   ```

2. テスト全件合格を確認：

   ```
   npm test
   
   ```

3. コミット・タグ・GitHub push・npm 公開：

   ```
   git add -A
   git commit -m "release(v0.9.X): <summary>"
   git tag v0.9.X
   git push origin main --tags
   npm publish
   
   ```

4. **必須：実機で1回動作確認（`npx -y nanovec-mcp@0.9.X --version` 等）したあと、`stable` タグを付け替える**：

   ```
   npm dist-tag add nanovec-mcp@0.9.X stable
   
   ```

   ※ `npm publish` だけでは `latest` しか進まず、`setup` 利用者が参照する `@stable` が古いままになるため忘れないこと。

## 緊急ロールバック

問題が出たら `stable` タグを前版に戻す（新規利用者が即座に前版へ戻る）：

```
npm dist-tag add nanovec-mcp@<前版> stable

```