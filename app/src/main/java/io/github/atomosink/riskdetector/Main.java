package io.github.atomosink.riskdetector;

import android.app.*;
import android.content.*;
import android.graphics.*;
import android.os.*;
import android.text.*;
import android.text.style.*;
import android.view.*;
import android.widget.*;
import java.nio.charset.*;
import java.util.concurrent.*;

public class Main extends Activity {

    private static final String STR_TRUE = getHiddenString(bytes(0x74, 0x72, 0x75, 0x65));
    private static final String STR_FALSE = getHiddenString(bytes(0x66, 0x61, 0x6C, 0x73, 0x65));
    private static final String STR_UNKNOWN = getHiddenString(bytes(0x55, 0x6E, 0x6B, 0x6E, 0x6F, 0x77, 0x6E));

    static {
         System.loadLibrary("riskdetector");
    }

    public native int Func(String libName);
    public native int Func3();
    public native int Func4();
    public native int Func5();
    public native int Func6();
    public native int Func7();
    public native int Func8();
    public static native int Func9();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(16, 16, 16, 16);
        TextView mark = new TextView(this);
        mark.setTypeface(Typeface.MONOSPACE);
        mark.setTextSize(16);
        layout.addView(mark);
        ScrollView scrollView = new ScrollView(this);
        scrollView.addView(layout);
        setContentView(scrollView);
        new Thread(() -> StartDetection(mark)).start();
    }

    private void StartDetection(TextView mark) {
        int libcStatus = Func("libc.so");
        int libartStatus = Func("libart.so");
        int InlineHookStatus = Func3();
        int SeccompStatus = Func4();
        int PltHookStatus = Func5();
        int HookFrameStatus = Func6();
        int DbiTraceStatus = Func7();
        int PoirotHookStatus = Func8();
        long[] preloadElapsed = {0};
        int KernelSuStatus = queryKernelSuSelinux(preloadElapsed);
        if (KernelSuStatus != -1 && (preloadElapsed[0] <= 0 || SystemClock.elapsedRealtime() - preloadElapsed[0] > 5000L)) {
           KernelSuStatus = -1;
        }
        final int KernelSuResult = KernelSuStatus;
        runOnUiThread(() -> {
            SpannableStringBuilder sb = new SpannableStringBuilder();
            appendWithHeader(sb, "Hook Detection:");
            appendResult(sb,
                "libc.so：",
                getBoolStr(libcStatus == 1),
                libcStatus == 1);
            appendResult(sb,
                "libart.so：",
                getBoolStr(libartStatus == 1),
                libartStatus == 1);
            appendResult(sb,
                "InlineHook：",
                getBoolStr(InlineHookStatus == 1),
                InlineHookStatus == 1);
            appendResult(sb,
                "PLT/GOT Hook：",
                getBoolStr(PltHookStatus == 1),
                PltHookStatus == 1);
            appendResult(sb,
                "ShadowHook：",
                getBoolStr(HookFrameStatus == 1),
                HookFrameStatus == 1);
            appendResult(sb,
                "ByteHook：",
                getBoolStr(HookFrameStatus == 2),
                HookFrameStatus == 2);
            appendWithHeader(sb, "Poirot Detection:");
            appendResult(sb,
                "Shadow：",
                getBoolStr((PoirotHookStatus & 1) != 0),
                (PoirotHookStatus & 1) != 0);
            appendResult(sb,
                "Redirect：",
                getBoolStr((PoirotHookStatus & 2) != 0),
                (PoirotHookStatus & 2) != 0);
            appendResult(sb,
                "HWPoint：",
                getBoolStr((PoirotHookStatus & 4) != 0),
                (PoirotHookStatus & 4) != 0);
            appendWithHeader(sb, "DBI Detection:");
            appendResult(sb,
                "DBI Trace：",
                getBoolStr(DbiTraceStatus == 1),
                DbiTraceStatus == 1);
            appendWithHeader(sb, "Seccomp Detection：");
            appendResult(sb,
                "Seccomp：",
                getBoolStr(SeccompStatus == 1),
                SeccompStatus == 1);
            appendWithHeader(sb, "KernelSU Detection:");
            appendResult(sb,
                "KernelSU：",
                getStatusStr(KernelSuResult),
                KernelSuResult == 1);
            mark.setText(sb);
        });
    }

    private int queryKernelSuSelinux(long[] preloadElapsed) {
        if (Build.VERSION.SDK_INT < 29) return -1;

        final CountDownLatch latch = new CountDownLatch(1);
        final int[] result = {-1};
        final ServiceConnection connection = new ServiceConnection() {
            @Override
            public void onServiceConnected(ComponentName name, IBinder service) {
                Parcel data = Parcel.obtain();
                Parcel reply = Parcel.obtain();
                try {
                    service.transact(KsuProbeService.TRANSACTION_GET_RESULT, data, reply, 0);
                    result[0] = reply.readInt();
                    if (preloadElapsed != null && preloadElapsed.length > 0) {
                        preloadElapsed[0] = reply.readLong();
                    }
                } catch (Throwable ignored) {
                } finally {
                    data.recycle();
                    reply.recycle();
                }
                try {
                    unbindService(this);
                } catch (Throwable ignored) {
                }
                latch.countDown();
            }

            @Override
            public void onServiceDisconnected(ComponentName name) {
                latch.countDown();
            }
        };

        try {
            if (!bindService(new Intent(this, KsuProbeService.class), connection, Context.BIND_AUTO_CREATE)) {
                return -1;
            }
            if (!latch.await(8, TimeUnit.SECONDS)) {
                try {
                    unbindService(connection);
                } catch (Throwable ignored) {
                }
                return -1;
            }
        } catch (Throwable ignored) {
            return -1;
        }
        return result[0];
    }

    private static String getHiddenString(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private static String getBoolStr(boolean value) {
        return value ? STR_TRUE : STR_FALSE;
    }

    private static String getStatusStr(int value) {
        return value == 1 ? STR_TRUE : value == 0 ? STR_FALSE : STR_UNKNOWN;
    }

    private static byte[] bytes(int... values) {
        byte[] result = new byte[values.length];
        for (int i = 0; i < values.length; i++) {
            result[i] = (byte) values[i];
        }
        return result;
    }

    private static void appendWithHeader(SpannableStringBuilder sb, String header) {
        if (sb.length() > 0) sb.append(System.lineSeparator());
        int start = sb.length();
        sb.append(header).append(System.lineSeparator());
        sb.setSpan(new StyleSpan(Typeface.BOLD), start, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
    }

    private static void appendResult(SpannableStringBuilder sb, String label, String status, boolean isError) {
        int start = sb.length();
        sb.append(new String(Character.toChars(0x1F539)))
           .append(label)
           .append(status)
           .append(System.lineSeparator());
       sb.setSpan(new ForegroundColorSpan(isError ? Color.RED : Color.BLUE),
       start, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
    }
}
