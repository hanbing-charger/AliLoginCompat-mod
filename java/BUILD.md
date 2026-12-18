# 构建 PopDenyCloser（classes2.dex）

依赖：JDK 21、Android 平台 android.jar（platform-36）、r8/d8（这里用 r8-9.6.3.jar）。
Xposed API 的桩类在 `stubs/`（仅编译期用，实际运行时由 LSPosed 提供）。

```bash
mkdir -p out dexout
javac -source 8 -target 8 -bootclasspath /path/to/android.jar \
      -cp stubs -d out stubs/de/robv/android/xposed/*.java \
      stubs/de/robv/android/xposed/callbacks/*.java PopDenyCloser.java
java -cp r8-9.6.3.jar com.android.tools.r8.D8 --min-api 28 \
      --lib /path/to/android.jar --output dexout out/io/github/lightjunction/alilogincompat/*.class
# dexout/classes.dex → 作为 classes2.dex 放进 APK；assets/xposed_init 追加一行：
# io.github.lightjunction.alilogincompat.PopDenyCloser
# 然后 apksigner sign 重签
```
