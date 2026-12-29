package com.d4xton.bypass;

import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.drawable.Drawable;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Finds launchable user apps with PackageManager. No root, hidden APIs or background service.
 */
final class InstalledApps {
    private static final String[] SYSTEM_PREFIXES = {
            "android", "com.android.", "com.google.android.", "com.oculus.", "com.facebook.",
            "com.meta.", "com.qualcomm."
    };
    private static final String[] ROOT_TOOL_HINTS = {
            "magisk", "kernelsu", "sukisu", "raspsu", "supersu", "superuser", "apatch",
            "lsposed", "xposed", "shizuku", "rootbeer"
    };
    private static final String[] GTAG_HINTS = {
            "gorilla", "gorillatag", "gtag", "gilla", "monke", "anotheraxiom"
    };

    private InstalledApps() {
    }

    static List<AppEntry> load(Context context) {
        PackageManager pm = context.getPackageManager();
        Map<String, AppEntry> found = new LinkedHashMap<>();
        collect(context, pm, new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), found);
        try {
            Intent vr = new Intent(Intent.ACTION_MAIN).addCategory("com.oculus.intent.category.VR");
            collect(context, pm, vr, found);
        } catch (Throwable ignored) {
        }

        List<AppEntry> list = new ArrayList<>(found.values());
        Collections.sort(list, new Comparator<AppEntry>() {
            @Override
            public int compare(AppEntry a, AppEntry b) {
                if (a.gtagLikely != b.gtagLikely) return a.gtagLikely ? -1 : 1;
                int byName = a.label.compareToIgnoreCase(b.label);
                if (byName != 0) return byName;
                return a.packageName.compareTo(b.packageName);
            }
        });
        return list;
    }

    private static void collect(Context context, PackageManager pm, Intent intent, Map<String, AppEntry> out) {
        List<ResolveInfo> infos;
        try {
            infos = pm.queryIntentActivities(intent, 0);
        } catch (Throwable t) {
            return;
        }
        if (infos == null) return;
        String self = context.getPackageName();
        for (ResolveInfo ri : infos) {
            if (ri == null || ri.activityInfo == null) continue;
            ApplicationInfo info = ri.activityInfo.applicationInfo;
            if (info == null || info.packageName == null) continue;
            String pkg = info.packageName;
            if (self.equals(pkg) || foundAlready(out, pkg)) continue;
            if (isSystemPackage(pkg)) continue;
            boolean system = (info.flags & ApplicationInfo.FLAG_SYSTEM) != 0
                    && (info.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0;
            if (system) continue;
            if (info.uid < 10000) continue;

            CharSequence labelCs;
            Drawable icon;
            try {
                labelCs = ri.loadLabel(pm);
                icon = ri.loadIcon(pm);
            } catch (Throwable t) {
                labelCs = pkg;
                icon = null;
            }
            String label = labelCs == null ? pkg : labelCs.toString().trim();
            String lowerLabel = label.toLowerCase(Locale.ROOT);
            String lowerPkg = pkg.toLowerCase(Locale.ROOT);
            if (looksLikeRootTool(lowerPkg, lowerLabel)) continue;
            boolean gtag = looksLikeGtag(lowerPkg, lowerLabel);
            out.put(pkg, new AppEntry(pkg, label, info.uid, 0, icon, gtag));
        }
    }

    private static boolean foundAlready(Map<String, AppEntry> out, String pkg) {
        return out.containsKey(pkg);
    }

    private static boolean isSystemPackage(String pkg) {
        String lower = pkg.toLowerCase(Locale.ROOT);
        for (String prefix : SYSTEM_PREFIXES) {
            if (lower.equals(prefix) || lower.startsWith(prefix)) return true;
        }
        return false;
    }

    private static boolean looksLikeRootTool(String lowerPkg, String lowerLabel) {
        for (String hint : ROOT_TOOL_HINTS) {
            if (lowerPkg.contains(hint) || lowerLabel.contains(hint)) return true;
        }
        return false;
    }

    static boolean looksLikeGtag(String lowerPkg, String lowerLabel) {
        for (String hint : GTAG_HINTS) {
            if (lowerPkg.contains(hint) || lowerLabel.contains(hint)) return true;
        }
        return false;
    }
}
