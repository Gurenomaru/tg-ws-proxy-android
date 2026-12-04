package app.telegramws.proxy;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

public final class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (!Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())
            || !new ProxySettings(context).startOnBoot()) {
            return;
        }
        try {
            ProxyService.start(context, ProxyService.START_ON_BOOT);
        } catch (IllegalStateException | SecurityException error) {
            Log.w("TelegramWS", "Android rejected starting the proxy on boot", error);
        }
    }
}
