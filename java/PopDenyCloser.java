package io.github.lightjunction.alilogincompat;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.ValueCallback;
import android.webkit.WebView;

import java.lang.reflect.Method;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 折叠淘宝 StdPopContainerActivity（搜索等场景的 H5 弹窗容器）里的“访问被拒绝”页。
 *
 * 该容器也被促销弹窗复用，Intent 只是普通 URL，拒绝内容在 WebView 加载后才出现。
 * onCreate 之后周期扫描视图树里的 WebView：
 *   - getUrl() 含 punish / bixi.alicdn.com ；
 *   - 或页面文本（evaluateJavascript 取 body.innerText）含“访问被拒绝”；
 * 命中就 finish 掉整个弹窗；其它弹窗不动。
 */
public final class PopDenyCloser implements IXposedHookLoadPackage {
    private static final String STD_POP =
            "com.taobao.android.tbabilitykit.pop.StdPopContainerActivity";
    private static final String TAG = "PopDenyCloser: ";
    private static final String JS_TEXT =
            "(function(){try{return document.body?document.body.innerText:''}catch(e){return ''}})()";

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lp) throws Throwable {
        if (!"com.taobao.taobao".equals(lp.packageName)) return;
        if (!lp.packageName.equals(lp.processName)) return;
        try {
            XposedHelpers.findAndHookMethod(STD_POP, lp.classLoader, "onCreate", Bundle.class,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                startWatch(param.thisObject);
                            } catch (Throwable t) {
                                XposedBridge.log(TAG + "watch error " + t);
                            }
                        }
                    });
            XposedBridge.log(TAG + "hook installed (v3)");
        } catch (Throwable t) {
            XposedBridge.log(TAG + "hook failed " + t);
        }
    }

    private static void startWatch(Object obj) {
        if (!(obj instanceof Activity)) return;
        final Activity act = (Activity) obj;
        final Handler handler = new Handler(Looper.getMainLooper());
        final int[] attempt = {0};
        final boolean[] denyFlag = {false};
        final boolean[] closed = {false};
        final String[] lastUrl = {null};
        final Runnable r = new Runnable() {
            @Override public void run() {
                if (closed[0] || act.isFinishing()) return;
                attempt[0]++;
                try {
                    View root = act.getWindow() == null ? null : act.getWindow().getDecorView();
                    if (root != null) walk(root, attempt[0], denyFlag, lastUrl);
                } catch (Throwable t) {
                    XposedBridge.log(TAG + "scan err " + t);
                }
                if (denyFlag[0] && !closed[0]) {
                    closed[0] = true;
                    XposedBridge.log(TAG + "deny page detected, closing " + act.getClass().getSimpleName());
                    try { act.finish(); } catch (Throwable t) { XposedBridge.log(TAG + "finish err " + t); }
                    return;
                }
                if (attempt[0] < 24) handler.postDelayed(this, 500);
            }
        };
        handler.postDelayed(r, 600);
    }

    private static void walk(View v, int attempt, boolean[] denyFlag, String[] lastUrl) {
        if (v == null || denyFlag[0]) return;
        String cn = v.getClass().getName();
        if (cn.contains("WebView") || cn.contains("webview")) {
            String url = callString(v, "getUrl");
            if (url != null && !url.equals(lastUrl[0])) {
                lastUrl[0] = url;
                XposedBridge.log(TAG + "webview " + cn + " url=" + clip(url, 240));
            }
            if (url != null && isDenyUrl(url)) {
                denyFlag[0] = true;
                XposedBridge.log(TAG + "deny url detected");
                return;
            }
            if (v instanceof WebView && attempt >= 2 && attempt <= 10) {
                try {
                    ((WebView) v).evaluateJavascript(JS_TEXT, new ValueCallback<String>() {
                        @Override public void onReceiveValue(String value) {
                            if (value != null && value.contains("访问被拒绝")) {
                                denyFlag[0] = true;
                                XposedBridge.log(TAG + "deny text detected in webview");
                            } else if (value != null && attempt == 2) {
                                XposedBridge.log(TAG + "webview text sample: " + clip(value, 120));
                            }
                        }
                    });
                } catch (Throwable t) { /* ignore */ }
            }
        }
        if (v instanceof ViewGroup) {
            ViewGroup g = (ViewGroup) v;
            for (int i = 0; i < g.getChildCount(); i++) {
                walk(g.getChildAt(i), attempt, denyFlag, lastUrl);
                if (denyFlag[0]) return;
            }
        }
    }

    private static boolean isDenyUrl(String url) {
        return url.contains("punish") || url.contains("bixi.alicdn.com")
                || url.contains("action=deny") || url.contains("%E6%8B%92%E7%BB%9D");
    }

    private static String callString(View v, String name) {
        try {
            Method m = v.getClass().getMethod(name);
            Object r = m.invoke(v);
            return r instanceof String ? (String) r : null;
        } catch (Throwable t) {
            return null;
        }
    }

    private static String clip(String s, int n) {
        return s.length() > n ? s.substring(0, n) + "..." : s;
    }
}
