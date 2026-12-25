# CanSearch — 検索権限の判定

[English](CanSearch.md) · 日本語

[Azukari.Authorization.CanSearch](CanSearch.lean) · [PHP実装](../../../src/Core/VaultSearch.php) · [結合テスト](../../../tests/Integration/Shared/VaultSearchTest.php)

## 判定規則

`VaultSearch::canSearch` は、1回の `Operation::Search` に対する [AccessDecision](../../../src/Core/Authorization/AccessDecision.php) が操作を許可し、かつ検索対象の項目に `Disclosure::Full` を明示的に付与している場合に限り、`true` を返す。

行は `$decision->allowed`、列は `$decision->fields` にある検索対象の項目の権限を示す。各セルは判定の戻り値を表す。

| `allowed` | `Full` | `Masked` | `Denied` | 未指定 |
| --- | --- | --- | --- | --- |
| `true` | **true** | false | false | false |
| `false` | false | false | false | false |

例えば、`city` を検索するときに `building` だけに `Full` が付与されていても、`city` の権限は**未指定**の列で判定する。この場合、PHP の式 `$decision->fields[$field] ?? null` は `null` になる。Lean ではこれを `none` と表す。

## VaultSearch での判定結果の使い方

インデックスを設定した項目について、`VaultSearch::find` はスキーマ単位とレコード単位で個別に認可を求め、それぞれの結果に同じ判定表を適用する。

| 判定単位 | レコード ID | true の場合 | false の場合 |
| --- | --- | --- | --- |
| スキーマ | `null` | 候補を取得する | 候補の取得前に `VaultException` を投げる |
| 失効していない候補ごと | 候補の ID | `Operation::Resolve` の認可に進む | その候補を除外する |

レコードを参照できるか、どの項目を開示するかは `Resolve` で決まる。そのため、検索に使った項目が結果のレコードでは非開示になることがある。結果に含めるには、保存値と検索値の完全一致も必要となる。

## 検証範囲と変更時の確認事項

[CanSearch.lean](CanSearch.lean) は、対象項目の権限を取得した後の判定をモデル化している。定理 `can_search_iff` は、全8通りの入力について、`canSearch` が `true` を返すことと `SearchPermitted` が成立することの同値性を証明する。

| 判定表の変更箇所 | 確認する定理 |
| --- | --- |
| `allowed = false` の行 | `denied_operation_cannot_search` |
| `Masked` の列 | `masked_cannot_search` |
| `Denied` の列 | `denied_field_cannot_search` |
| 未指定の列 | `unspecified_cannot_search` |

証明の対象は真偽値を返す判定に限る。[結合テスト](../../../tests/Integration/Shared/VaultSearchTest.php) では、スキーマとレコードの一方の判定を許可に固定し、もう一方に全8通りの入力を与えて `searchExact` を呼び出す。例外と候補の除外の違いを含め、PHP の公開 API から観測できる動作を確認する。

Markdown の判定表は手動で管理している。セルを変更するときは日英両方の表を更新し、Lean の形式仕様、モデル、影響を受ける定理、PHP 実装、テストの期待値を併せて確認する。

[指定の Lean ツールチェーン](../../lean-toolchain) と PHP の開発用依存関係を用意し、リポジトリのルートから実行する。

```sh
(cd formal && lake build)
vendor/bin/pest tests/Integration/Shared/VaultSearchTest.php --group Azukari.Authorization.CanSearch
```
