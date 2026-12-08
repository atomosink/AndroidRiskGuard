package io.github.atomosink.riskdetector;

import android.app.*;
import android.graphics.*;
import android.os.*;
import android.text.*;
import android.text.style.*;
import android.view.*;
import android.widget.*;
import java.nio.charset.*;

public class Main extends Activity {

    private static final String STR_TRUE = getHiddenString(bytes(0x74, 0x72, 0x75, 0x65));
    private static final String STR_FALSE = getHiddenString(bytes(0x66, 0x61, 0x6C, 0x73, 0x65));

    static {
         System.loadLibrary("riskdetector");
    }

    public native int Func(String libName);
    public native int Func2();
    public native int Func3();
    public native int Func4();
    public native int Func5();
    public native int Func6();
    public native int Func7();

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
        setContentView(layout);
        new Thread(() -> StartDetection(mark)).start();
    }

    private void StartDetection(TextView mark) {
        int libcStatus = Func("libc.so");
        int libartStatus = Func("libart.so");
        int LSPHookStatus = Func2();
        int InlineHookStatus = Func3();
        int SeccompStatus = Func4();
        int PltHookStatus = Func5();
        int HookFrameStatus = Func6();
        int SignatureStatus = Func7();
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
            appendWithHeader(sb, "Signature Detection:");
            appendResult(sb,
                "ApkSignature：",
                SignatureStatus == 1 ? "Success" : "Failure",
                SignatureStatus != 1);
            appendWithHeader(sb, "LSPosed Detection:");
            appendResult(sb,
                "LSPosed：",
                getBoolStr(LSPHookStatus == 1),
                LSPHookStatus == 1);
            appendWithHeader(sb, "Seccomp Detection：");
            appendResult(sb,
                "Seccomp：",
                getBoolStr(SeccompStatus == 1),
                SeccompStatus == 1);
            mark.setText(sb);
        });
    }

    private static String getHiddenString(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private static String getBoolStr(boolean value) {
        return value ? STR_TRUE : STR_FALSE;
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
