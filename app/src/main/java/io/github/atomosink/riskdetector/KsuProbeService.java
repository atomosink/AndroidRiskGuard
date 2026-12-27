package io.github.atomosink.riskdetector;

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;

public class KsuProbeService extends Service {

    public static final int TRANSACTION_GET_RESULT = 1;

    private final Binder binder = new Binder() {
        @Override
        protected boolean onTransact(int code, Parcel data, Parcel reply, int flags)
                throws android.os.RemoteException {
            if (code == TRANSACTION_GET_RESULT) {
                reply.writeInt(KsuProbeState.selinuxResult);
                reply.writeLong(KsuProbeState.preloadElapsedMs);
                return true;
            }
            return super.onTransact(code, data, reply, flags);
        }
    };

    @Override
    public IBinder onBind(Intent intent) {
        return binder;
    }
}
