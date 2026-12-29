package com.d4xton.bypass;

import android.graphics.drawable.Drawable;

final class AppEntry {
    final String packageName;
    final String label;
    final int uid;
    final Drawable icon;
    final boolean gtagLikely;

    int pid;
    boolean protectedFlag;
    int protectedPid;

    AppEntry(String packageName, String label, int uid, int pid, Drawable icon, boolean gtagLikely) {
        this.packageName = packageName;
        this.label = (label == null || label.trim().isEmpty()) ? packageName : label.trim();
        this.uid = uid;
        this.pid = Math.max(pid, 0);
        this.icon = icon;
        this.gtagLikely = gtagLikely;
    }

    boolean isRunning() {
        return pid > 0;
    }
}
