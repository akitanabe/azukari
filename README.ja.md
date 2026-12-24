# Azukari

[English](README.md) · 日本語

Azukari は、**機密情報**を業務データと分けて保管し、項目ごとに開示範囲を制御する PHP ライブラリです。アプリケーションは業務レコードにトークンを保存し、必要なときにそのトークンで機密情報を参照します。

契約条件、社内の財務情報、個人情報など、扱うデータに応じてスキーマと認可ポリシーを定義できます。Azukari はレコードごとに暗号化して保存し、参照する人やサービスに応じて、各項目を全開示・マスク・非開示のいずれかで返します。

汎用の **Raw API** を直接使うことも、業務モデルに合わせて **Typed Vault** を作ることもできます。

## SQLite で試す

PHP 8.5 以上、OpenSSL、PDO、PDO SQLite、Composer が必要です。リポジトリを取得し、ルートディレクトリで次のコマンドを実行します。

```sh
composer install
```

ここでは契約情報を例にします。サポート担当者には取引先名と契約番号の末尾4文字を開示し、契約金額は非開示にします。これらの項目と開示ルールはアプリケーション側で定義します。

以下の3つの PHP コードを順番に連結し、リポジトリ直下に `demo.php` として保存して、`php demo.php` を実行してください。デモではインメモリ DB、一時的な鍵、架空の利用者2人を使います。プロセスが終了するとデータは消えます。

<details>
<summary>1. データベース、鍵、認可ポリシーを準備する</summary>

```php
<?php

require __DIR__ . '/vendor/autoload.php';

use Azukari\Core\Authorization\{AccessContext, AccessDecision, AccessRequest, Operation, VaultAuthorizer};
use Azukari\Core\Cryptography\VaultKeyProvider;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\Schema;
use Azukari\Core\Storage\SqliteVaultStore;
use Azukari\Core\Vault;

$pdo = new PDO('sqlite::memory:');
$pdo->exec('PRAGMA foreign_keys = ON');
$pdo->exec(file_get_contents(__DIR__ . '/example/migrations/001_address.sql'));
$pdo->exec('ALTER TABLE address_vault RENAME TO contract_vault');

$keys = new class implements VaultKeyProvider {
    private string $token;
    private string $data;

    public function __construct()
    {
        $this->token = random_bytes(32);
        $this->data = random_bytes(32);
    }

    public function activeTokenKeyVersion(): string { return 't1'; }
    public function activeDataKeyVersion(): string { return 'd1'; }
    public function tokenKey(string $version): string { return match ($version) { 't1' => $this->token }; }
    public function dataKey(string $version): string { return match ($version) { 'd1' => $this->data }; }
};

$authorizer = new class implements VaultAuthorizer {
    public function authorize(AccessRequest $request): AccessDecision
    {
        return match ([$request->context->subjectId, $request->operation]) {
            ['writer', Operation::Issue] => new AccessDecision(true),
            ['support', Operation::Resolve] => new AccessDecision(true, [
                'supplier' => Disclosure::Full,
                'reference' => Disclosure::Masked,
            ]),
            default => new AccessDecision(false),
        };
    }
};

$support = new AccessContext('support');
```

</details>

### 2. スキーマを定義する

各項目は文字列で、`true` を指定した項目は `null` も受け付けます。マスクの方法はスキーマで定義し、誰にマスクした値を返すかは先ほどの認可ポリシーで決めます。

```php
$schema = new Schema(
    'contract',
    ['supplier' => false, 'reference' => false, 'price' => true],
    masks: [
        'reference' => static fn(string $value): string => '****' . substr($value, -4),
    ],
);

$store = new SqliteVaultStore($pdo, $schema);
$vault = new Vault($store, $schema, $authorizer, $keys);
```

### 3. トークンを発行し、開示が許可された項目を読む

[Vault](src/Core/Vault.php) はレコードを暗号化して保存し、トークンを返します。`resolve()` はトークンと参照権限を確認して [Record](src/Core/Record/Record.php) を返します。最初の項目を読むときにレコードを復号して開示ルールを適用し、以降は開示済みの値を再利用します。

```php
$token = $vault->issue(new AccessContext('writer'), [
    'supplier' => 'Example Ltd.',
    'reference' => 'CTR-2026-1234',
    'price' => '500000',
]);

$record = $vault->resolve($support, $token);
echo $record->read('supplier')->value, PHP_EOL;          // Example Ltd.
echo $record->read('reference')->value, PHP_EOL;         // ****1234
echo $record->read('price')->disclosure->name, PHP_EOL;  // Denied
```

各項目の戻り値は [DisclosureValue](src/Core/Record/DisclosureValue.php) です。`value` が `null` の場合は、`disclosure` と `state` を確認すると、値が未設定なのか、旧データに項目がないのか、項目の存在自体が非開示なのかを区別できます。

## 業務モデルへの組み込み

**Typed Vault** は認証済みの利用者のコンテキストを保持し、業務に即した操作を提供します。**Vault DTO** は業務上の名前でプロパティを公開し、値の読み出しを `Record` に委ねます。ラッパーを経由しても、直接呼び出しても、Raw API が同じ認可ポリシーを適用します。

別の題材として、住所を扱う [AddressVault](example/AddressVault.php) と [Address](example/Address.php) の実装例があります。Vault DTO をドメインモデルの一部として保持することも、開示された項目から独自の Value Object を作ることもできます。共通の基底クラスを継承する必要はありません。

取得したレコードとそれを保持するオブジェクトは、そのリクエストやジョブの中で使います。プロパティの読み出し時に復号が失敗すると、`VaultException` が発生することがあります。

## 操作の使い分け

| メソッド | 動作 |
|---|---|
| `issue()` | 発行後に内容を変更できないレコードを暗号化して保存し、トークンを返す。 |
| `resolve()` | 既知のトークンでレコードを特定し、参照権限を確認して返す。 |
| `resolveMany()` | 入力順と重複を維持して一括取得する。存在しない、失効済み、または参照を拒否されたレコードが1件でもあれば呼び出し全体が失敗する。 |
| `VaultSearch::searchExact()` | トークンを知らなくても、索引を設定した項目の完全一致で、権限のあるレコードを検索できる。 |
| `revoke()` | レコードを残したまま、以降の参照と検索の対象から外す。 |
| `erase()` | 稼働中の DB からトークン、暗号化された本体、索引を消去する。失効済みのレコードも消去できる。 |

### ブラインドインデックスによる完全一致検索

検索は必要な項目だけに設定します。検索を有効にするには、追加のマイグレーション 002 を適用します。すべての書き込み元で [Schema](src/Core/Record/Schema.php) のコンストラクターに `blindIndexes: ['reference']` を指定し、[BlindIndexKeyProvider](src/Core/Cryptography/BlindIndexKeyProvider.php) から検索専用の同じ32バイト鍵を供給します。

発行側の `Vault` と同じ索引付きスキーマ、ストア設定、鍵、暗号化形式を使います。`Vault::issue()` はレコードと一緒に索引を保存します。

```php
$search = new \Azukari\Core\VaultSearch($store, $schema, $authorizer, $keys);
$records = $search->searchExact($context, 'reference', 'CTR-2026-1234');
```

デモでは検索権限を付与していません。[認可ポリシー](src/Core/Authorization/VaultAuthorizer.php) では、`Operation::Search` で検索対象の項目に `Disclosure::Full` を許可します。最初にスキーマ単位（レコード ID は `null`）、続いて候補ごとに確認します。結果の各項目をどこまで開示するかは `Operation::Resolve` で別途決めます。Azukari は許可された候補を復号し、検索値と完全に一致することを確認してから返します。

同じ項目の同じ値には同じタグが付くため、DB から値の出現頻度が分かります。この点を考慮して索引を付ける項目を選んでください。タグは新規発行時に作られます。索引の追加や検索鍵の変更時には、既存データのタグを別途再構築する必要があります。自動での再構築には対応していません。

## ストレージと設定

PDO ストアはスキーマごとに `<スキーマ名>_vault` という本体テーブルを使います。マイグレーション 001 は共通テーブルとサンプル用の本体テーブルを作成します。デモでは本体テーブルを `contract_vault` に変更しています。スキーマを追加するときは、対応する本体テーブルだけを作成します。

| ストレージ | マイグレーション例 | ブラインドインデックス（任意） |
|---|---|---|
| SQLite | [001_address.sql](example/migrations/001_address.sql) | [002_blind_indexes.sql](example/migrations/002_blind_indexes.sql) |
| MySQL（`pdo_mysql`） | [001_address.sql](example/migrations/mysql/001_address.sql) | [002_blind_indexes.sql](example/migrations/mysql/002_blind_indexes.sql) |

- 例外モードの専用 PDO 接続を使用します。トランザクションは Azukari が管理します。MySQL では自動コミットと厳格 SQL モードを有効にします。
- `AccessContext` は信頼できる認証結果から作成します。認可ポリシー、スキーマ、鍵はアプリケーションが用意します。Raw API と Typed Vault のどちらから呼び出しても同じ開示ルールが適用されます。
- [既定の暗号化処理](src/Core/Cryptography/OpenSslPayloadCipher.php) は AES-256-GCM を使用します。デモでは実行ごとに鍵を生成しますが、データを永続化する場合はトークン用と本体用に別々の32バイト鍵を用意し、Vault の DB の外で保管してください。鍵のバージョン管理や DB 復元時の注意点は[鍵プロバイダーの契約](src/Core/Cryptography/VaultKeyProvider.php)を参照してください。

## 開発

```sh
vendor/bin/pest
vendor/bin/phpstan analyse
vendor/bin/mago fmt --check src example tests
vendor/bin/mago lint src example tests
```

[MySQL 結合テスト](tests/MysqlVaultStoreTest.php) は `VAULT_MYSQL_TEST_DSN` を設定すると実行されます。テスト中にテーブルを作成・削除するため、空のテスト専用 DB を指定し、`VAULT_MYSQL_TEST_USER` と `VAULT_MYSQL_TEST_PASSWORD` を設定してください。
