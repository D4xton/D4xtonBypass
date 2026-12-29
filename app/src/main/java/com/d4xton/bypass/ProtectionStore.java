package com.d4xton.bypass;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Remembers which game processes carry the hiding agent. A record is valid only while that
 * exact PID is still alive. It never grants root or changes anything outside private prefs.
 */
final class ProtectionStore {
    static final class Record {
        final String packageName;
        final String label;
        final int pid;
        final String mode;
        final long savedAt;

        Record(String packageName, String label, int pid, String mode, long savedAt) {
            this.packageName = packageName;
            this.label = label;
            this.pid = pid;
            this.mode = mode;
            this.savedAt = savedAt;
        }
    }

    private static final String PREFS = "d4xton_protections";
    private static final String KEY_ACTIVE = "active";

    private final SharedPreferences prefs;
    private final LinkedHashMap<String, Record> records = new LinkedHashMap<>();

    ProtectionStore(Context context) {
        this.prefs = context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        load();
    }

    private void load() {
        records.clear();
        String raw = prefs.getString(KEY_ACTIVE, "{}");
        try {
            JSONObject root = new JSONObject(raw);
            Iterator<String> keys = root.keys();
            while (keys.hasNext()) {
                String pkg = keys.next();
                JSONObject obj = root.optJSONObject(pkg);
                if (obj == null) continue;
                int pid = obj.optInt("pid", 0);
                if (pid <= 0) continue;
                records.put(pkg, new Record(pkg, obj.optString("name", pkg), pid,
                        obj.optString("mode", "launched"), obj.optLong("ts", 0L)));
            }
        } catch (Exception ignored) {
            records.clear();
        }
    }

    private void save() {
        JSONObject root = new JSONObject();
        try {
            for (Map.Entry<String, Record> entry : records.entrySet()) {
                Record rec = entry.getValue();
                JSONObject obj = new JSONObject();
                obj.put("pid", rec.pid);
                obj.put("name", rec.label);
                obj.put("mode", rec.mode);
                obj.put("ts", rec.savedAt);
                root.put(entry.getKey(), obj);
            }
        } catch (Exception ignored) {
        }
        prefs.edit().putString(KEY_ACTIVE, root.toString()).apply();
    }

    synchronized Record get(String packageName) {
        return records.get(packageName);
    }

    synchronized void put(String packageName, String label, int pid, String mode) {
        if (packageName == null || pid <= 0) return;
        records.put(packageName, new Record(packageName, label == null ? packageName : label, pid,
                mode == null ? "launched" : mode, System.currentTimeMillis()));
        save();
    }

    synchronized void remove(String packageName, int pid) {
        Record current = records.get(packageName);
        if (current == null) return;
        if (pid > 0 && current.pid != pid) return;
        records.remove(packageName);
        save();
    }

    synchronized List<Record> snapshot() {
        return new ArrayList<>(records.values());
    }
}
