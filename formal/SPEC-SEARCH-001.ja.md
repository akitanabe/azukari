# SPEC-SEARCH-001 検索権限の判定

[English](SPEC-SEARCH-001.md) · 日本語

[VaultSearch::canSearch](../src/Core/VaultSearch.php) は、次の両方の条件を満たす場合に限り検索を許可する。

1. `Operation::Search` に対する [AccessDecision](../src/Core/Authorization/AccessDecision.php) の `allowed` が `true` である。
2. 同じ認可結果の `fields` で、検索対象の項目に `Disclosure::Full` が明示的に付与されている。

他の項目に `Full` が付与されていても、検索対象の項目を検索する権限は得られない。
検索対象の項目が `fields` にない場合、PHP の式 `$decision->fields[$field] ?? null` は `null` になる。Lean ではこれを `none` と表す。

| allowed | Full | Masked | Denied | 未指定 |
| --- | --- | --- | --- | --- |
| true | 許可 | 拒否 | 拒否 | 拒否 |
| false | 拒否 | 拒否 | 拒否 | 拒否 |

## 検索が拒否されたときの動作

[VaultSearch::find](../src/Core/VaultSearch.php) は、スキーマ単位とレコード単位で同じ判定規則を使う。

- **スキーマ単位** — レコード ID を `null` として判定する。検索が拒否された場合、`find` は候補を取得する前に `VaultException` を投げる。
- **レコード単位** — 失効していない候補ごとに、レコード ID を指定して判定する。`find` は検索が拒否された候補を結果から除外する。

呼び出し元にどの項目を開示するかは、別途 `Operation::Resolve` で判定する。

## 検証範囲

[Lean 4 モデル](Azukari/Authorization/CanSearch.lean) は、検索対象の項目の権限を取得した後の判定を扱う。
定理 `can_search_iff` は、全8通りの入力について、`canSearch` が `true` を返すことと `SearchPermitted` が成立することの同値性を証明する。
操作自体が拒否された場合と、項目の権限が `Masked`、`Denied`、未指定の場合については、それぞれ個別の定理でも検索が拒否されることを証明する。

PHP の実行、認可ポリシーの妥当性、候補の取得、失効処理、レコードの参照、値の一致判定は証明の対象外とする。

[結合テスト](../tests/Integration/Shared/VaultSearchTest.php) では、公開 API の `searchExact` を使い、スキーマ単位とレコード単位のそれぞれで全8通りを確認する。一方を検証するときは、もう一方の判定を許可に固定する。
判定対象の取り違えを検出するため、`city` を検索する際に別の項目 `building` にも常に `Full` を付与する。

## 検証手順

Lean 4 のバージョンは [lean-toolchain](lean-toolchain) で固定している。Elan と PHP の開発環境を用意し、リポジトリのルートから次のコマンドを実行する。

```sh
(cd formal && lake build)
vendor/bin/pest tests/Integration/Shared/VaultSearchTest.php --filter SPEC-SEARCH-001
```
