# rsoftflowd

[irino/softflowd](https://github.com/irino/softflowd)(フローベースの
ネットワークモニタ)の Rust による書き直しです。実行ファイルは `rsoftflowd` と
`rsoftflowctl` です。

## 概要

`rsoftflowd` はネットワークインターフェースをプロミスキャスで監視し、
ネットワークフローをセミステートフルに追跡します。フローは NetFlow
バージョン 1、5、9、10 (IPFIX) のデータグラム、または PSAMP として
エクスポートします。IPv6 のフローの追跡と、IPv6 ホストへのエクスポートに
対応しています。

親ディレクトリの C 版が基準で、Rust 版はそれに合わせます(コマンドライン、
エクスポートするデータグラム、制御ソケット)。残っている少数の違いは
[C 版との違い](#c-版との違い) にあります。バージョン番号 (`0.1.0`) は C 版・C++ 版とは独立です。

## 関連プロジェクト: NetFlow コレクタ

NetFlow コレクタが必要なら、関連プロジェクト "flowd"
(http://www.mindrot.org/projects/flowd/) があります。NetFlow に対応した
コレクタなら rsoftflowd でも使えます。

## ビルド

Rust の版は `rust-toolchain.toml` で固定しています。`rust/` で最初に `cargo` を
実行すると rustup が入れます。最低版は Rust 1.88 です。libpcap
(`libpcap-dev`) も必要です。

```sh
cd rust
cargo build --release      # target/release/ に rsoftflowd と rsoftflowctl
```

## 実行ファイル

- `rsoftflowd`: デーモンです。C 版 `softflowd` のオプションを短い形式と長い形式の
  両方で受け付けます(`rsoftflowd -h`)。
- `rsoftflowctl`: 動作中のデーモンの制御ソケットにコマンドを送ります:
  `rsoftflowctl [-c|--control-socket PATH] <command>`。コマンドは `statistics`、
  `dump-flows`、`expire-all`、`shutdown` などです。既定のソケットは
  `/var/run/softflowd.ctl` です。
- `rsoftflowd_collector`: フローコレクタです。UDPポートに届くNetFlow v1、v5、v9、IPFIXのフローを、
  `nfdump`の列名のCSVで(`-t`なら旧`collector.pl`のテキスト形式で)表示します:
  `rsoftflowd_collector [-p PORT] [-b ADDRESS] [-4|-6] [-t]`。
  `tools/softflowd_collector.py`と同じ動作で、PythonもPerlも要りません。
- `cargo build` はマニュアルページ `man/rsoftflowd.8` と `man/rsoftflowctl.8` を
  書き出します(`build.rs`)。

## 検査とテスト

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

`cargo test` は単体テストと `tests/` の結合テストを実行します。
CI(`.github/workflows/build.yml` のジョブ `rust`)がこの 3 つを実行します。

Rust のソースを変える commit のたびに実行するには、clone ごとに 1 回、
リポジトリの最上位で次のコマンドを実行してフックを有効にします。

```sh
git config core.hooksPath .githooks
```

このフックは、ステージした C の変更の clang-format 検査(従来からの検査)も
そのまま行います。`git commit --no-verify` で 1 回の commit だけ省略できます。
CI は実行されます。

## C 版との違い

同じコマンドラインなら、Rust 版は C 版と同じデータグラムをエクスポートします
(`tools/softflowd_test_parity.py` でバイト単位に比較)。ログの行、統計、
制御ソケットも C 版に合わせています。違う点を次に挙げます。各項目に、
[doc/DIFFERENCES-FROM-C.ja.md](doc/DIFFERENCES-FROM-C.ja.md) の行の ID を付けました。
見つけ方と確認の方法は、その行にあります。

| 項目 | C 版 | Rust 版 |
|---|---|---|
| 17 個以上の宛先を指定した `-n` (D52) | 先頭の 16 個を使い、残りはエラーなしで無視する。 | すべて使う。 |
| `-n` のコンマの前後の空白。例: `127.0.0.1:9, 127.0.0.1:10` (D53) | 拒否する。 | 空白を取り除く。 |
| 同じオプションを2回指定し、最初の値が誤っている場合: `-m 0 -m 5`、`-x 99 -x 2`、`-L 300 -L 5`、`-H zz -H aa:bb:cc:dd:ee:ff` (D54) | 誤った値をその場で拒否する。 | この4つのオプションは最後の値だけを検査する (clap)。 |
| `-M` のスレッド (D57) | パケットのスレッドと、エクスポートごとのスレッド。データグラムの順序は保たれない。 | 全エクスポートで1本のエクスポートスレッド。データグラムは `-M` なしと同じで、順序も同じ。制御ソケットの `statistics` は、キューに残っているバッチを数えない。パケットは `-M` に関係なく常に専用のスレッドで読む。PSAMP は C 版と同じくパケットの経路から送る。 |
| デーモンでの SIGSEGV (D59) | `Exiting immediately on unexpected signal 11` を記録し、終了ステータス 0 で終了する。 | ハンドラなし。`unsafe` なしでは書けず、クレートは `unsafe` を禁止している (`#![forbid(unsafe_code)]`)。 |
| root のデーモン (D48) | ユーザー、グループ、ルートディレクトリは両者で同じ。`statistics` はプロトコル名を `Unknown (N)` と書く (ルートディレクトリの中ではネームサービスを読み込めないため)。root でないプログラムは `chroot` を試み、`Unable to chroot` で終了ステータス 1 になる。`--with-chrootdir` でディレクトリを指定できる。 | ユーザー、グループ、ルートディレクトリは同じ。`statistics` はプロトコル名を書く。root でないプログラムは何も変えない。ユーザー (`nobody`) とディレクトリ (`/var/empty`) は固定。 |
| `-v ntopng-json` (D60) | `./configure --enable-ntopng-json` (`--enable-ntopng` と併用): ntopng 5.x 以前向けの古い JSON エクスポート。C にだけ残る。 | なし: バージョンを拒否する。`-v ntopng` は `cargo build --features ntopng` でビルドする。 |

`doc/` にあるほかの文書: 見つけた差分とその修正・許容の記録
([DIFFERENCES-FROM-C.ja.md](doc/DIFFERENCES-FROM-C.ja.md))、C のソースの各関数の
処理を行う Rust のソースの関数
([c-rust-correspondence.ja.md](doc/c-rust-correspondence.ja.md))、両方が拒否する誤った
コマンドライン ([CLI-PARITY-CASES.md](doc/CLI-PARITY-CASES.md))。

## C 版との比較

ツールは `../tools` にあります(Python、標準ライブラリのみ。
[../tools/README.md](../tools/README.md) を見てください)。最上位ディレクトリで
C 版をビルドし(`autoreconf -if; ./configure; make`、`../README.md` を参照)、
上記のとおり Rust 版もビルドしておく必要があります。実行は最上位ディレクトリから
行います。コマンドと、見つけた違いの記録は
[doc/DIFFERENCES-FROM-C.ja.md](doc/DIFFERENCES-FROM-C.ja.md) にあります。

**ゲート**は `cargo fmt --check`、`cargo clippy`、`cargo test` と、2 つのビルドの
比較(`softflowd_test.py --strict`)を実行し、報告された違いをすべて
`tools/gate_expected.json` で分類します。最後の行は `GATE: PASS` か
`GATE: FAIL` です:

```sh
tools/softflowd_test_suite.py gate --rust-dir rust -- --a ./softflowd \
    --b rust/target/release/rsoftflowd --ctl-a ./softflowctl \
    --ctl-b rust/target/release/rsoftflowctl --skip-build --skip-cpp --skip-rust \
    --skip-static --skip-direct --skip-psamp --collector python --no-benchmark --no-gauge-clock
```

**壊れたパケットのコーパス**は、加工した pcap を両方のビルドで読み、エクスポート
されたフロー、統計、終了ステータスが一致することと、Rust 版がクラッシュしない
ことを確かめます。既定は短い版で、`--full` で全コーパスを実行します:

```sh
tools/softflowd_test_suite.py fuzz --a ./softflowd --b rust/target/release/rsoftflowd
```

**golden データグラム**は、バイト単位の比較(byte for byte)のステップの全ケースに
ついて Rust 版がエクスポートしたデータグラムを保存し、後のビルドをそれと比較します
(C 版は不要です)。フォーマットに関係しないパッチは 1 バイトも変えてはいけません。
ディレクトリは大きい(1 ケース 1 ファイル)ので、リポジトリの外に置いてください:

```sh
tools/softflowd_test_suite.py --b rust/target/release/rsoftflowd --save-golden DIR
tools/softflowd_test_suite.py --b rust/target/release/rsoftflowd --check-golden DIR
```

ライブキャプチャの検査(シグナル、シャットダウン、起動順)は root が必要で、
root でないと SKIPPED になります。

## 開発

規約(コメント、コミットメッセージ、パッチ)は [AGENTS.md](AGENTS.md) を
見てください。
