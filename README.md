# AliLoginCompat-mod

基于 [LIghtJUNction/AliLoginCompat](https://github.com/LIghtJUNction/AliLoginCompat) **alpha.7** 的本地定制版。
针对一台特定设备（OnePlus PHB110 / Android 16 / LSPosed 1.10.2 / 淘宝 10.70.10 / 闲鱼 7.29.60）做的适配，
**不是上游官方版本**。使用前请先读「注意」。

## 改了什么

1. **闲鱼 18 字节状态块匹配放宽**（`libalilogincompat.so` 二进制补丁）
   - 原版 `matches()` 对闲鱼只接受 `0x11` 开头的 18 字节状态块；
   - 本机闲鱼实际发出的是 `00 20 80 00 80 00 00 00 22 33 00 00 00 00 00 00 00 00`（`0x00` 开头），原版 matched=0；
   - 补丁在 `0x193E8` 用 B 跳到 `.rodata` 空洞 `0xE7E4` 的 trampoline：`cbz w9 → 接受`；否则 `cmp w9,#0x11; b.ne 拒绝`；即 **0x00 与 0x11 开头都接受**，其余条件（`22 33` 尾标记、byte10..17 全 0）不变。
2. **淘宝 profile 更新到 `libsgmainso-6.8.261102.so`**
   - 库名 `libsgmainso-6.8.260901.so` → `libsgmainso-6.8.261102.so`
   - file_hash `0bfbff…` → `2f5c6e007ffe47585a2d5467cbc0afc11f96a269e52224dbb6bbf0c4b7d404a5`
   - append_offset `0x14dc40` → `0x14d474`（在本机 6.8.261102 中扫描 64 字节指令指纹 `3a5a44…` 命中）
   - syscall_offset `0x1a7374` → `0`（env_compat/trace 不用）
3. **新增 `PopDenyCloser` Xposed 入口类**（`classes2.dex` + `assets/xposed_init` 追加）
   - 搜索等场景的「访问被拒绝」页是用 `com.taobao.android.tbabilitykit.pop.StdPopContainerActivity` 显示的（通用 H5 弹窗容器，促销弹窗也用它），上游原版的拒绝页悬浮球管不到；
   - 该类 hook 该 Activity 的 `onCreate`，之后每 500ms 扫视图树里的 WebView（最多 24 次）：URL 含 `punish`/`bixi.alicdn.com`/`action=deny`，或 JS 文本含「访问被拒绝」→ `finish()` 掉弹窗，其它弹窗不动。

## 实测结果（2026-12-18，那台设备）

- 日志：闲鱼 `state record matched=2 rewritten=2`；淘宝 `verified native profile installed: libsgmainso-6.8.261102.so`、`state record matched=1 rewritten=1`。
- 闲鱼：登录恢复、可用。
- 淘宝：首页 / 我的淘宝 / 搜索 / 商品详情 / 消息 可用；**购物车仍显示「系统问题，我来康康」**，新版详情 `NewDetailActivity` 可能卡「加载中」，账号级 419 风控未完全解除。
- PopDenyCloser 已安装并验证 hook 能进（促销弹窗不会被误关）；由于搜索已恢复，未再遇到拒绝页去实际关闭它。
- 结论：**不保证能「修复」淘宝**，上游也明确说淘宝 419 未修复。客户端改写突破不了服务端风控，能恢复多少因账号/时间而异。

## 文件

| 路径 | 说明 |
|---|---|
| `dist/AliLoginCompat-alpha7-patched-pop3-signed.apk` | 本改版的签名 APK（直接安装） |
| `scripts/ali_repatch.py` | 自动补丁脚本：更新安全库后重找指纹、改 profile、打补丁、重签 |
| `java/PopDenyCloser.java` + `java/stubs/` | PopDenyCloser 源码与 Xposed API 编译桩 |
| `signing/ali_sign.p12` | 自签名 keystore（PKCS12，口令 `android`，CN=AliLoginCompat-patched） |
| `docs/CHANGES-2026-12-18.md` | 详细改版记录/操作步骤/回退 |

## 安装

1. 如果装过上游原版 AliLoginCompat（签名不同）先卸载：`pm uninstall io.github.lightjunction.alilogincompat`
2. 安装：`pm install dist/AliLoginCompat-alpha7-patched-pop3-signed.apk`
3. LSPosed 管理器里启用模块，作用域勾选 **淘宝 + 闲鱼**。
4. 写模块配置（root）：
   `/data/misc/apexdata/<lspd 的 UUID>/prefs/io.github.lightjunction.alilogincompat/policy.xml`

   ```xml
   <?xml version='1.0' encoding='utf-8' standalone='yes' ?>
   <map>
       <boolean name="deny_bubble" value="true" />
       <long name="deny_bubble_epoch" value="0" />
       <boolean name="trace_business" value="false" />
       <boolean name="rewrite_taobao" value="true" />
       <boolean name="env_trace" value="false" />
       <boolean name="rewrite" value="true" />
       <boolean name="probe" value="false" />
       <boolean name="env_compat" value="false" />
   </map>
   ```
   **关键：`chown` 到模块 App 的 UID，并 `chmod 644`**——文件不是 644（世界可读）时，模块会报 `configured=false` 并跳过所有 hook（踩过的坑）。
5. 重启淘宝/闲鱼生效。

## 回退

卸载本版，装回上游原版 alpha.7 APK，重新在 LSPosed 启用/勾选/写 policy（注意同样要 644）。

## 注意 / 免责

- 本项目只是个人自用修改，与上游作者无关；按 Apache-2.0 提供，**不提供任何担保**。
- 修改 WUA 状态块（把 7 个未知语义的字节清零）属于上游的实验性思路，可能带来未知行为。
- 不能保证解除账号风控；请勿用于违反平台规则的用途。
- 上游：<https://github.com/LIghtJUNction/AliLoginCompat>（Apache-2.0）。本仓库的修改同样以 Apache-2.0 发布，见 `LICENSE`。
