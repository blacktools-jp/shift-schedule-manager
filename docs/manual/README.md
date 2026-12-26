# Google Sheets移行ガイド資料

## スマートフォン用ガイド

`static/google-sheets-help.html` を `/help/google-sheets` で公開する。ログイン不要で読め、4つの合成画面例それぞれにPNG保存・共有ボタンがある。ガイドを見るためにPCやGoogle認証は必要ない。実際の移行操作にはPalLogの管理者ログインと、Google Sheetsの読み取り専用許可が必要。

## 画面例

`assets/google-sheets-guide-mobile.png` と `assets/google-sheets-guide-desktop.png` はChromiumで撮影したガイド全体の合成表示。`assets/google-sheets-step-1.png` から `step-4.png` は、ガイド上の保存ボタンで生成した個別のPNG。店舗データ、スタッフ情報、実Google認証画面は含まない。

## 管理画面の実スクリーンショット

`assets/admin-migration-mobile-01.png` から `admin-migration-mobile-03.png` は、PalLogの実際の `/admin/migration` 画面をスマートフォン幅（390 CSS px）で撮影したもの。撮影時は破棄可能な一時SQLite DBと一時管理者を使い、本番DB・スタッフ情報・Google認証・移行処理は使っていない。`/help/google-sheets` で実画面を表示し、スマートフォンからPNGを保存・共有できる。

`assets/admin-shift-mobile.png` は、実際の `/admin` シフト画面を390 CSS px幅で撮影したもの。ブラウザUIテストの一時SQLite DB、一時管理者、合成スタッフ・シフトだけを使い、シフト編集は下書きに反映しただけで保存していない。

## Story Video Studio

日本語の台本は `google-sheets-script.txt`。Story Video StudioのPrimaryアカウントにプロジェクト `914fb0ae-5363-4028-8e15-5f63d6f260e0` として登録し、台本検査は通過した。制作Run `d1976e40-5d8e-4d9d-89ab-92ff43855c28` は67%で、4区間中3区間のモーション検査を通過。残り1区間は自動検査が回答を拒否しており、動画レンダーは未生成。実画面のPNGはこのリポジトリにあるが、Story Video Studioへの素材登録はMCPの人間判断ゲートが `procedure_violation` として拒否したため、プロジェクトへ追加できていない。
