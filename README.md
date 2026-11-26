# MonaCoinMiner.jl

MonaCoin の Lyra2REv2 proof of work を計算する Julia 製 CPU マイナーです。プレーン TCP の
Stratum で通信し、VIP Pool と相互運用できます。本番の計算経路は Pure Julia 実装で、ステージ順は
BLAKE-256 → Keccak-256 → CubeHash-256 → Lyra2 → Skein-512-256 → CubeHash-256 → BMW-256 です。

英語版ドキュメント: [README_en.md](README_en.md)

## インストールとテスト

64 ビットの Linux または macOS で、最新の安定版 Julia を使ってください。CI は Ubuntu の
x86_64 と ARM64 上で最新安定版 Julia を実行しています。Raspberry Pi 5 には 64 ビット OS と
ローカルでの検証が必要です。ホストされた ARM CI の結果は Pi 5 の性能測定にはなりません。
これまでのクロスプラットフォーム検証は
[AArch64 の調査](docs/aarch64-investigation.md) に記録しています。

```sh
git clone https://github.com/AtelierArith/MonaCoinMiner.jl.git
cd MonaCoinMiner.jl
julia --project=. -e 'using Pkg; Pkg.instantiate()'
julia -t 2 --project=. -e 'using Pkg; Pkg.test(test_args=["runtests.jl"])'
julia --project=. scripts/validate_scan_kernel.jl
```

テストでは固定のハッシュベクタとローカルループバックの Stratum フィクスチャを使うため、
プールには接続しません。依存パッケージは JSON、SIMD、StaticArrays です。アルゴリズムの検証には、
外部の 7 ステージベクタ 686 件と、テスト専用の可読な Julia リファレンス実装を使います。
詳しくは [正しさの検証](test/reference/README.md) を参照してください。

## 認可されたプールでの実行

実行前に、自分のプールとワーカーの認証情報を設定してください。ライブラリにはプールの既定値が
ありません。`MonaCoinMiner.main` はホスト、ポート、ユーザー名、パスワードを CLI オプションか
環境変数から要求します。プロジェクト環境からマイナーを起動します:

```sh
export MONA_MINER_HOST='your-authorized-pool.example'
export MONA_MINER_PORT='8888'
export MONA_MINER_USERNAME='your-account.worker'
read -r -s -p 'Pool password: ' MONA_MINER_PASSWORD
export MONA_MINER_PASSWORD
julia -C native -t auto --project=. -e 'using MonaCoinMiner; MonaCoinMiner.main()'
unset MONA_MINER_PASSWORD
```

認証情報をコミットしたり、問題報告に貼り付けたりしないでください。環境変数を使えば、パスワードを
シェルの履歴やコマンドライン引数に直接残さずに済みますが、十分な権限を持つプロセスからは参照できます。
プレーン TCP の Stratum には通信の暗号化もサーバー認証もありません。信頼できるネットワークか、
別途設定した安全なトンネルを使ってください。マイニングは CPU と電力を継続的に消費します。

| CLI オプション | 環境変数 | 既定値 |
| --- | --- | --- |
| `--host` | `MONA_MINER_HOST` | 必須 |
| `--port` | `MONA_MINER_PORT` | 必須 |
| `--username` | `MONA_MINER_USERNAME` | 必須 |
| `--password` | `MONA_MINER_PASSWORD` | 必須 |
| `--reconnect-delay` | `MONA_MINER_RECONNECT_DELAY` | `5.0` 秒 |

CLI オプションは環境変数より優先されます。`MonaCoinMiner.load_config` と `MonaCoinMiner.main`
は、ホスト、ポート、ユーザー名、パスワードをこれらの経路のいずれかから要求します。
CPU ワーカー数は Julia の `-t` フラグで指定します。停止は
Ctrl-C です。プール固有の拡張機能や収益性は、このプロジェクトが保証する範囲外です。

## ベンチマーク

PoW のスループットは、マイナーの起動経路に計測コードを入れるのではなく、ベンチマークスクリプトで測ってください:

```sh
julia -t 1 --project=. benchmark/pow_hashrate.jl --iterations 100000 --warmup 20000
julia -t 1 -C native --project=. benchmark/pow_hashrate.jl --iterations 100000 --warmup 20000 --samples 5
julia -t 1 -C native --project=. benchmark/pow_hashrate.jl --iterations 100000 --warmup 20000 --samples 5 --pipeline unified2
julia --project=. benchmark/pow_stage_profile.jl --iterations 20000
```

本番経路と、`--pipeline` を省略したベンチマークは `unified` を使います。AArch64 では、SIMD の
Blake と BMW で 4 ノンスをまとめて処理し、Julia が生成する LLVM IR によって、独立した CubeHash の
計算を Lyra2、Skein、Keccak の計算と重ね合わせます。端数はスカラー処理になります。それ以外の
アーキテクチャでは 2 ノンスずつの走査を維持します。バックエンドは Pure Julia のままです。旧来の
2 ノンス比較には `--pipeline unified2` を使ってください。`--pipeline default` を明示すると、旧実装の
`ScanScratch2Way` が選ばれます。その他の比較用経路は `unified4`、`hybrid`、`word`、
`cpuminer_julia` です。`cpuminer_julia` はリファレンスのステージ順に従う Pure Julia コードです。
コマンドと再現手順は [開発者向け情報](docs/development.md) を参照してください。

## ライセンス

Copyright (c) 2026 Satoshi Terasaki and contributors. 本プロジェクトの独自コードは GNU General
Public License バージョン 3、または（任意で）それ以降のバージョン（**GPL-3.0-or-later**）で
ライセンスされ、保証はありません。[LICENSE](LICENSE) を参照してください。第三者の告知と元の条件は
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) と [REFERENCES.md](REFERENCES.md) に分けて
保存しています。
