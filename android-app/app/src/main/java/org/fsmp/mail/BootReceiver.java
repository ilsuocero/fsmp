package org.fsmp.mail;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;

public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null) return;
        SharedPreferences prefs = context.getSharedPreferences(FsmpBridgeService.PREFS_NAME, Context.MODE_PRIVATE);
        if (!prefs.getBoolean("configured", false)) {
            return;
        }
        String action = (intent != null && intent.getAction() != null) ? intent.getAction() : "boot";
        FsmpKeepaliveJobService.schedule(context);
        FsmpBridgeService.ensureRunningSafely(context, "receiver:" + action);
    }
}
