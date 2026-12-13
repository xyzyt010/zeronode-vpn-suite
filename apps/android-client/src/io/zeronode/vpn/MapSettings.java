package io.zeronode.vpn;

import android.content.Context;
import android.content.SharedPreferences;

/** Small prefs holder for map-only settings (currently the touch lock). */
final class MapSettings {
    private static final String PREFS = "map_settings";
    private static final String KEY_LOCKED = "locked";

    private MapSettings() {}

    /** When true the map only moves automatically — touch pan/pinch is off. */
    static boolean locked(Context context) {
        return prefs(context).getBoolean(KEY_LOCKED, false);
    }

    static void setLocked(Context context, boolean locked) {
        prefs(context).edit().putBoolean(KEY_LOCKED, locked).commit();
    }

    private static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}