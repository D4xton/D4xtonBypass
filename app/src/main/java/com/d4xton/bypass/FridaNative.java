package com.d4xton.bypass;

/**
 * JNI bridge to the statically linked frida-core client (17.32.1).
 * All calls are blocking and run on BypassEngine's worker thread.
 */
final class FridaNative {
    static {
        System.loadLibrary("d4xton");
    }

    private FridaNative() {
    }

    static native byte[] nativeListApps(String address);

    static native byte[] nativeProtect(String address, String packageName, byte[] agentBytes);
}
