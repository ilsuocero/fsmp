package org.fsmp.mail;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;

public class FsmpKeepaliveJobService extends JobService {
    public static final int JOB_ID = 7701;
    private static final long INTERVAL_MS = 15L * 60L * 1000L;

    public static void schedule(Context ctx) {
        try {
            JobScheduler js = (JobScheduler) ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            if (js == null) return;
            if (js.getPendingJob(JOB_ID) != null) return;

            ComponentName comp = new ComponentName(ctx, FsmpKeepaliveJobService.class);
            JobInfo info = new JobInfo.Builder(JOB_ID, comp)
                    .setPeriodic(INTERVAL_MS)
                    .setPersisted(true)
                    .build();
            js.schedule(info);
        } catch (Throwable ignored) {
        }
    }

    public static void cancel(Context ctx) {
        try {
            JobScheduler js = (JobScheduler) ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            if (js != null) js.cancel(JOB_ID);
        } catch (Throwable ignored) {
        }
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        SharedPreferences prefs = getSharedPreferences(FsmpBridgeService.PREFS_NAME, MODE_PRIVATE);
        if (prefs.getBoolean("configured", false) && !FsmpBridgeService.isDaemonAlive()) {
            FsmpBridgeService.ensureRunningSafely(this, "keepalive_job");
        }
        return false;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return false;
    }
}
