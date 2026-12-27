package io.github.atomosink.riskdetector;

import android.annotation.TargetApi;
import android.app.ZygotePreload;
import android.content.pm.ApplicationInfo;
import android.os.SystemClock;

@TargetApi(29)
public class KsuZygotePreload implements ZygotePreload {

    static {
        System.loadLibrary("riskdetector");
    }

    @Override
    public void doPreload(ApplicationInfo appInfo) {
        int result = -1;
        try {
            result = Main.Func9();
        } catch (Throwable ignored) {
        }
        KsuProbeState.selinuxResult = result;
        KsuProbeState.preloadElapsedMs = SystemClock.elapsedRealtime();
    }
}
