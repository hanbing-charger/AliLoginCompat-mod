自签名 keystore：`ali_sign.p12`（PKCS12，口令 `android`，CN=AliLoginCompat-patched）。
这是社区自用的临时签名 key，用来让改版 APK 能覆盖更新（与上游原版签名不同，装改版前需先卸载原版）。
apksigner 用法：
  apksigner sign --ks ali_sign.p12 --ks-type PKCS12 --ks-pass pass:android --key-pass pass:android --out out.apk in.apk
