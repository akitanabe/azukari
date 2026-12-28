# Azukari

[English](README.md) · 日本語

Azukari は、**機密情報**を業務データと分けて保管し、項目ごとに開示範囲を制御する PHP ライブラリです。`ProtectedRecord` は暗号化した項目を、認可ポリシーに従って開示します。業務 DB からはトークンで機密情報を参照し、Vault の検索結果からは開示が許可された識別子で業務レコードを取得できます。

契約条件、社内の財務情報、個人情報など、扱うデータに応じてスキーマと認可ポリシーを定義できます。Azukari はレコードごとに暗号化して保存し、参照する人やサービスに応じて、各項目を全開示・マスク・非開示のいずれかで返します。

## 4つの責務

| 構成要素 | 責務 |
|---|---|
| [Vault](src/Core/Vault.php) | トークンの発行・参照・失効・消去を担う。発行時には、設定された検索索引をレコードと一緒に保存する。 |
| [VaultSearch](src/Core/VaultSearch.php) | 索引を設定した項目の検索条件からレコードを見つける。検索権限を確認して候補を照合し、参照が許可された結果を `ProtectedRecord` で返す。 |
| TypedVault | リクエストの `AccessContext` を束縛し、`resolve()` や `findByPostalCode()` といった業務向けの操作を提供する。 |
| VaultDTO | `ProtectedRecord` の項目を業務上の名前で公開し、`DisclosureValue` を通じて値と開示状態を伝える。 |

ライブラリは汎用 API として `Vault` と `VaultSearch` を提供します。TypedVault と VaultDTO はアプリケーション側で定義します。

## SQLite で試す

PHP 8.5 以上、mbstring、OpenSSL、PDO、PDO SQLite、Composer が必要です。リポジトリを取得し、ルートディレクトリで次のコマンドを実行します。

```sh
composer install
```

ここでは契約情報を例にします。サポート担当者には取引先名と契約番号の末尾4文字を開示し、契約金額は非開示にします。経理担当者は取引先名で検索し、契約番号の全体を参照できます。

以下の3つの PHP コードを順番に連結し、リポジトリ直下に `demo.php` として保存して、`php demo.php` を実行してください。デモではインメモリ DB、一時的な鍵、架空の利用者3人を使います。プロセスが終了するとデータは消えます。

<details>
<summary>1. データベース、鍵、認可ポリシーを準備する</summary>

```php
<?php

require __DIR__ . '/vendor/autoload.php';

use Azukari\Core\Authorization\{AccessContext, AccessDecision, AccessRequest, Operation, VaultAuthorizer};
use Azukari\Core\Cryptography\BlindIndexKeyProvider;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\SearchIndex;
use Azukari\Core\Storage\SqliteVaultStore;
use Azukari\Core\Vault;

$pdo = new PDO('sqlite::memory:');
$pdo->exec('PRAGMA foreign_keys = ON');
$pdo->exec(file_get_contents(__DIR__ . '/example/migrations/001_address.sql'));
$pdo->exec(file_get_contents(__DIR__ . '/example/migrations/002_blind_indexes.sql'));
$pdo->exec('ALTER TABLE address_vault RENAME TO contract_vault');

$keys = new class implements BlindIndexKeyProvider {
    private string $token;
    private string $data;
    private string $index;

    public function __construct()
    {
        $this->token = random_bytes(32);
        $this->data = random_bytes(32);
        $this->index = random_bytes(32);
    }

    public function indexKey(): string { return $this->index; }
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
            ['billing', Operation::Search] => new AccessDecision(true, ['supplier' => Disclosure::Full]),
            ['billing', Operation::Resolve] => new AccessDecision(true, ['contract_no' => Disclosure::Full]),
            ['support', Operation::Resolve] => new AccessDecision(true, [
                'supplier' => Disclosure::Full,
                'contract_no' => Disclosure::Masked,
            ]),
            default => new AccessDecision(false),
        };
    }
};

$support = new AccessContext('support');
```

</details>

### 2. スキーマを定義する

項目を1つ以上定義します。項目名には、先頭が NUL 文字ではなく、PHP の配列キーにしても文字列のまま残る有効な UTF-8 文字列を使います。例えば `"0"` は整数キーに変換されるため使えませんが、`"01"` は使用できます。

各項目は文字列で、`true` を指定した項目は `null` も受け付けます。マスクの方法はスキーマで定義し、誰にマスクした値を返すかは先ほどの認可ポリシーで決めます。

`referenceKey` には、業務レコードの識別に使う項目名を1つ指定します。定義済みで `null` を許可しない項目が対象です。単独発行でもアンカー指定発行でも値が必須で、他の項目と一緒に暗号化されます。識別子がない場合は `referenceKey: null` を明示します。この場合も通常のスキーマ検証は行います。

スキーマの生成時に、null の許可設定、マスク関数、索引の各要素を PHP の参照を外して値で保持します。マスク関数が内部に持つ状態はアプリケーションが管理し、同じ入力には同じ値を返すようにしてください。

```php
$schema = new Schema(
    'contract',
    ['supplier' => false, 'contract_no' => false, 'price' => true],
    referenceKey: 'contract_no',
    masks: [
        'contract_no' => static fn(string $value): string => '****' . substr($value, -4),
    ],
    blindIndexes: [
        SearchIndex::exact('supplier'),
        SearchIndex::prefix('supplier', lengths: [1, 3]),
        SearchIndex::suffix('supplier', lengths: [4]),
    ],
);

$store = new SqliteVaultStore($pdo, $schema);
$vault = new Vault($store, $schema, $authorizer, $keys);
```

### 3. トークンを発行し、開示が許可された項目を読む

[Vault](src/Core/Vault.php) はレコードを暗号化して保存し、トークンを返します。`resolve()` はトークンと参照権限を確認して [ProtectedRecord](src/Core/Record/ProtectedRecord.php) を返します。最初の項目を読むときにレコードを復号して開示ルールを適用し、以降は開示済みの値を再利用します。

```php
$token = $vault->issue(new AccessContext('writer'), [
    'supplier' => 'Example Ltd.',
    'contract_no' => 'CTR-2026-1234',
    'price' => '500000',
]);

$record = $vault->resolve($support, $token);
echo $record->read('supplier')->value, PHP_EOL;          // Example Ltd.
echo $record->reference()?->value, PHP_EOL;             // ****1234
echo $record->read('price')->disclosure->name, PHP_EOL;  // Denied
```

この例では `$schema->referenceKey` に項目名 `contract_no` が入ります。`reference()` は `read('contract_no')` と同じ [DisclosureValue](src/Core/Record/DisclosureValue.php) を返し、マスクや非開示も同じように適用します。`reference()` 自体が `null` を返すのは `referenceKey: null` の場合だけです。

`value` が `null` の場合は、`disclosure` と `state` を確認すると、値が未設定なのか、旧データに項目がないのか、項目の存在自体が非開示なのかを区別できます。

## Vault でトークンを扱う

| メソッド | 動作 |
|---|---|
| `issue()` | 発行後に内容を変更できないレコードを暗号化して保存し、トークンを返す。索引が設定されていれば同時に保存する。 |
| `issueWithAnchor()` | 有効な `TokenAnchor` 1つに紐づけてトークンを発行する。発行後の紐づけ変更や、失敗時の単独発行への切り替えは行わない。 |
| `resolve()` | トークンでレコードを特定し、参照権限を確認して `ProtectedRecord` を返す。 |
| `resolveMany()` | 入力順と重複を維持して `ProtectedRecord` のリストを返す。存在しない、失効済み、または参照を拒否されたレコードが1件でもあれば呼び出し全体が失敗する。 |
| `revoke()` | レコードを残したまま、以降の参照と検索の対象から外す。 |
| `erase()` | 稼働中の DB からトークン、暗号化された本体、索引を消去する。失効済みのレコードも消去できる。 |

### TokenAnchor で複数レコードへのアクセスを一括で止める

[TokenAnchor](src/Core/TokenAnchor.php) は、複数のトークンをまとめて管理するための識別子です。同じ管理領域で DB、トークン用の鍵、鍵のバージョンを共有していれば、スキーマをまたいで利用できます。アンカー自体にデータを保存したり、アンカーを入れ子にしたりはできません。紐づけはトークンの新規発行時に限ります。

マイグレーション 001 の後に 003 を適用し、**紐づけたトークンを発行する前に、検索や独自ストアを含むすべての読み取り元を更新してください**。旧版ではアンカーの失効が反映されません。既存のトークンは単独のままです。単独発行だけを使う DB では 003 は不要です。

紐づけて発行する場合は [TokenAnchorStore](src/Core/Storage/TokenAnchorStore.php) と、`VaultAuthorizer` と [TokenAnchorAuthorizer](src/Core/Authorization/TokenAnchorAuthorizer.php) の両方を実装した認可クラスを使います。同じ主体がスキーマへの発行権限（`Issue`）と、そのアンカーとスキーマへの紐づけ権限（`Add`）の両方を持つ必要があります。アンカーの管理権限からレコードの操作権限は継承されません。

次の例は冒頭のデモに追記できます。ここでは管理者がすべてのアンカーを管理し、発行担当者がすべてのアンカーに契約を紐づけられます。対象を限定するには、`Add` と `Revoke` の判定時に `$request->anchorId` も確認してください。

```php
use Azukari\Core\Authorization\{TokenAnchorAccessRequest, TokenAnchorAuthorizer, TokenAnchorOperation};
use Azukari\Core\TokenAnchorManager;

$pdo->exec(file_get_contents(__DIR__ . '/example/migrations/003_token_anchors.sql'));
$policy = new class($authorizer) implements VaultAuthorizer, TokenAnchorAuthorizer {
    public function __construct(private VaultAuthorizer $records) {}

    public function authorize(AccessRequest $request): AccessDecision
    {
        return $this->records->authorize($request);
    }

    public function authorizeAnchor(TokenAnchorAccessRequest $request): bool
    {
        return match ($request->operation) {
            TokenAnchorOperation::Create, TokenAnchorOperation::Revoke => $request->context->subjectId === 'manager',
            TokenAnchorOperation::Add => $request->context->subjectId === 'writer' && $request->schema === 'contract',
        };
    }
};

$anchors = new TokenAnchorManager($store, $policy, $keys);
$vault = new Vault($store, $schema, $policy, $keys);
$manager = new AccessContext('manager');
$anchor = $anchors->create($manager);
$token = $vault->issueWithAnchor(new AccessContext('writer'), $anchor, [
    'supplier' => 'Example Ltd.', 'contract_no' => 'CTR-2026-5678', 'price' => null,
]);
$anchors->revoke($manager, $anchor);
```

アンカーの失効は取り消せません。再実行時も認可を確認し、最初の失効日時を保持します。SQLite で他の書き込みと競合するなどして `revoke()` が例外を返した場合、業務側では失効完了と扱わず、一時的な競合であれば同じアンカーで再実行してください。

アンカーが失効済み、または見つからない場合、そのアンカーへの新規発行と紐づくトークンの参照は失敗します。`resolveMany()` は該当トークンが1件でもあれば全体が失敗し、検索では該当レコードを除外します。取得済みの `ProtectedRecord` は取得時の開示権限を維持します。

失効後も暗号化された本体、索引、個々のトークンの状態はそのまま残ります。個別の認可を受けて `Vault::revoke()` や `Vault::erase()` を実行できるよう、トークンを保持してください。自動での一括消去や鍵の破棄は行いません。

## VaultSearch で条件からレコードを探す

[SearchIndex](src/Core/Record/SearchIndex.php) で、同じ項目に複数の検索方式を設定できます。マイグレーション 002 を適用し、発行側と検索側で同じ [Schema](src/Core/Record/Schema.php)、ストア設定、鍵、暗号化形式を使います。[BlindIndexKeyProvider](src/Core/Cryptography/BlindIndexKeyProvider.php) には検索専用の固定の32バイト鍵を用意します。`referenceKey` を指定しても、索引や検索権限は自動で付きません。

| デモの索引 | 検索例 | 候補の抽出に使う部分 |
| --- | --- | --- |
| `exact('supplier')` | `searchExact($billing, 'supplier', 'Example Ltd.')` | `Example Ltd.` 全体 |
| `prefix('supplier', lengths: [1, 3])` | `searchPrefix($billing, 'supplier', 'Exam')` | 先頭3文字の `Exa` |
| `suffix('supplier', lengths: [4])` | `searchSuffix($billing, 'supplier', 'e Ltd.')` | 末尾4文字の `Ltd.` |

同じ項目に同じ方式を複数回指定することはできません。前方・後方一致では、方式ごとに重複のない正の整数を1つ以上指定します。長さの単位は UTF-8 の Unicode コードポイントです。例えば `👍🏻` は2つと数えます。正規化、全角・半角や大小文字の変換は行いません。発行時は値の長さ以下のすべての指定長で索引を作り、検索時は検索文字列の長さ以下で最長の索引を使います。未設定の方式・項目、または前方・後方一致で空文字や最短索引長未満の入力を指定すると、反復開始時に `VaultException` が発生します。全件走査は行いません。

### 検索結果を500件ずつ業務 DB と照合する

3方式とも `Generator` で `ProtectedRecord` を1件ずつ返します。検索条件の検証・認可・DB への問い合わせは反復開始時に実行します。次のコードを SQLite のデモに追加すると、取引先名を前方一致で検索し、全開示で値のある契約番号を最大500件ずつ業務 DB に問い合わせます。契約の参照権限は業務 DB 側でも確認します。Vault は参照キーが未設定の結果も、同じ値を持つ複数の結果もそのまま返します。

```php
$business = new PDO('sqlite::memory:');
$business->exec('CREATE TABLE contracts (number TEXT PRIMARY KEY, owner TEXT, status TEXT)');
$business->exec("INSERT INTO contracts VALUES ('CTR-2026-1234', 'billing', 'Active')");

$billing = new AccessContext('billing');
$search = new \Azukari\Core\VaultSearch($store, $schema, $authorizer, $keys);
$showStatuses = static function (array $numbers) use ($business, $billing): void {
    $slots = implode(', ', array_fill(0, count($numbers), '?'));
    $find = $business->prepare("SELECT status FROM contracts WHERE owner = ? AND number IN ($slots)");
    $find->execute([$billing->subjectId, ...$numbers]);
    while (($status = $find->fetchColumn()) !== false) {
        echo $status, PHP_EOL;  // Active
    }
};

$numbers = [];
foreach ($search->searchPrefix($billing, 'supplier', 'Exam') as $record) {
    $reference = $record->reference();
    if ($reference?->disclosure === Disclosure::Full && $reference->value !== null) {
        $numbers[] = $reference->value;
        if (count($numbers) === 500) {
            $showStatuses($numbers);
            $numbers = [];
        }
    }
}
if ($numbers !== []) {
    $showStatuses($numbers);
}
```

### 反復中の認可・失効・例外

- 反復を開始すると、[認可ポリシー](src/Core/Authorization/VaultAuthorizer.php) で `Operation::Search` の対象項目が `Disclosure::Full` かをスキーマ単位（レコード ID は `null`）、続いて候補ごとに確認します。`Operation::Resolve` が参照可否と項目の開示範囲を決めます。候補単位の拒否はその1件だけを除外します。認可された候補を復号して検索文字列全体と照合し、一致した場合のみ開示処理を行います。`read()` と `reference()` は開示済みの値を再利用します。
- PDO ストアは暗号化された候補を内部 ID 順に分割取得します。処理件数は利用側で決められ、`break` すれば残りの候補を復号しません。検索全体で同一時点の状態は保証しません。各取得時点で確定済みの個別トークンとアンカーの失効・消去を反映します。取得済みの候補は再確認しないため、その後に失効しても返る場合があります。専用接続で別のトランザクションや SQL カーソルを開いたままにしないでください。
- 一致がなければ0件で終了します。スキーマ単位の検索拒否、DB・認可処理・復号・データ整合性の異常は `VaultException` で反復を終了します。返却済みのレコードは取得時の開示範囲を維持します。例外は `foreach` を含めて捕捉し、処理済みの業務データをロールバックするか、再試行するかを利用側で決めてください。

同じ項目・方式で同じ文字列を索引化すると同じタグが付き、DB から出現頻度が分かります。特に短い先頭・末尾の索引は必要なものに絞ってください。索引は発行時に作ります。索引の追加、長さや検索鍵の変更は既存データに自動で反映されません。既存データを新しい索引で検索するには別途再構築が必要です。

## TypedVault と VaultDTO を業務モデルに組み込む

住所の例では、TypedVault にあたる [AddressVault](example/AddressVault.php) が、生成時にリクエストの `AccessContext` を受け取ります。呼び出し側が `resolve($token)` を呼ぶと、`AddressVault` は保持しているコンテキストを `Vault::resolve()` に渡し、結果の `ProtectedRecord` を VaultDTO にあたる [Address](example/Address.php) で包んで返します。`Address` の `postalCode` プロパティは、`ProtectedRecord` の `postal_code` を読み、`DisclosureValue` を返します。

郵便番号検索を組み込む場合は、TypedVault に `findByPostalCode()` を定義します。保持しているコンテキストと郵便番号を `VaultSearch::searchExact()` に渡し、結果の各 `ProtectedRecord` を `Address` に変換します。

VaultDTO はドメインモデルの一部として保持したり、開示された項目を独自の Value Object に変換するために使ったりできます。TypedVault と VaultDTO に共通の基底クラスは不要です。

取得したレコードとそれを保持するオブジェクトは、そのリクエストやジョブの中で使います。プロパティの読み出し時に復号が失敗すると、`VaultException` が発生することがあります。

## ProtectedRecord と SearchIndex への移行

**破壊的変更**として、`blindIndexes` には `SearchIndex` のリストを指定します。既存の完全一致タグは引き続き使えます。`searchExact()` は配列から `Generator` に変わりました。全件を配列で保持する必要がある場合は `iterator_to_array()` を使ってください。`resolveMany()` は従来どおり配列を返します。

旧 `Record` から移行する場合は、`resolve()`、`resolveMany()`、`searchExact()` から取得する各レコードの型を `ProtectedRecord` に変更してください。`Schema` には必須の第3引数 `referenceKey` が加わります。位置引数を使う場合は `masks` と `blindIndexes` の前に挿入します。

```diff
-use Azukari\Core\Record\Record;
+use Azukari\Core\Record\ProtectedRecord;
+use Azukari\Core\Record\SearchIndex;

-$schema = new Schema('member', ['phone' => false], blindIndexes: ['phone']);
+$schema = new Schema('member', ['phone' => false], referenceKey: null, blindIndexes: [SearchIndex::exact('phone')]);
```

既存の暗号化データに識別子がない場合は、[AddressVault](example/AddressVault.php) と同様に `referenceKey: null` を指定できます。すでに `member_id` などの必須項目がある場合は `referenceKey: 'member_id'` を指定できます。新たに指定した項目が旧データにない場合、全開示時の状態は `ValueState::Missing` です。DB 構造と暗号化形式は変わりません。Vault に保存するトークン情報は従来どおり HMAC のみです。

## ストレージと設定

PDO ストアはスキーマごとに `<スキーマ名>_vault` という本体テーブルを使います。マイグレーション 001 は共通テーブルとサンプル用の本体テーブルを作成します。デモでは本体テーブルを `contract_vault` に変更しています。スキーマを追加するときは、対応する本体テーブルだけを作成します。

| ストレージ | マイグレーション例 | ブラインドインデックス（任意） | アンカー（任意） |
|---|---|---|---|
| SQLite | [001_address.sql](example/migrations/001_address.sql) | [002_blind_indexes.sql](example/migrations/002_blind_indexes.sql) | [003_token_anchors.sql](example/migrations/003_token_anchors.sql) |
| MySQL（`pdo_mysql`） | [001_address.sql](example/migrations/mysql/001_address.sql) | [002_blind_indexes.sql](example/migrations/mysql/002_blind_indexes.sql) | [003_token_anchors.sql](example/migrations/mysql/003_token_anchors.sql) |

- 例外モードの専用 PDO 接続を使用します。`PDO::ATTR_STRINGIFY_FETCHES` は無効、`PDO::ATTR_ORACLE_NULLS` は `PDO::NULL_NATURAL` にし、列名は変換しないか小文字にします。Azukari はストアの生成時と各操作の開始時にこれらの設定を確認します。トランザクションは Azukari が管理します。
- MySQL では厳格 SQL モードを有効にしてください。Azukari は自動コミットが有効で、列名にテーブル名を付ける `PDO::ATTR_FETCH_TABLE_NAMES` が無効であることも確認します。
- `AccessContext` は信頼できる認証結果から作成します。認可ポリシー、スキーマ、鍵はアプリケーションが用意します。TypedVault は認可の判定を `Vault` と `VaultSearch` に委ねます。
- [既定の暗号化処理](src/Core/Cryptography/OpenSslPayloadCipher.php) は AES-256-GCM を使用します。デモでは実行ごとに鍵を生成しますが、データを永続化する場合はトークン用と本体用に別々の32バイト鍵を用意し、Vault の DB の外で保管してください。鍵のバージョン管理や DB 復元時の注意点は[鍵プロバイダーの契約](src/Core/Cryptography/VaultKeyProvider.php)を参照してください。

## 開発

```sh
vendor/bin/pest
vendor/bin/pest --testsuite=Unit
vendor/bin/pest --testsuite=Integration
vendor/bin/phpstan analyse
vendor/bin/mago fmt --check src example tests
vendor/bin/mago lint src example tests
```

Unit は DB を使わずに実行できます。Integration では [共通テスト](tests/Integration/Shared/) を SQLite で実行し、接続設定がある場合は MySQL でも実行します。各 DB 固有のテストと SQLite を使った AddressVault の実装例も含みます。

`VAULT_MYSQL_TEST_DSN` を設定すると、共通テストの MySQL 版と [MySQL 固有のテスト](tests/Integration/Mysql/) が実行されます。テスト中にテーブルを作成・削除するため、空のテスト専用 DB を指定し、`VAULT_MYSQL_TEST_USER` と `VAULT_MYSQL_TEST_PASSWORD` を設定してください。
