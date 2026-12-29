# D4xton's Bypass

Anti-root bypass launcher for **Meta Quest 2, 3 and 3S** (arm64-v8a). It pairs with Android Wireless Debugging on the headset, confirms root, then starts a selected game (Gorilla Tag, GTag fan games, or any user app) with a Frida agent that hides root indicators inside that game process only.

Package: `com.d4xton.bypass` · Version: `1.0.0` · Frida: `17.32.1`

## Download

Get the signed APK from the [latest release](https://github.com/D4xton/D4xtonBypass/releases/latest):

- Asset: **`D4xtonsBypass.apk`** (76 MB, `arm64-v8a`) for Meta Quest 2, 3 and 3S.
- You need an **already rooted** headset and **Wireless Debugging** enabled. The app checks both before it unlocks **Run Anti-Root Bypass**.
- Read the in-app **Setup & safety** guide before first use.
- Version 1.0.0 has not been tested on a physical Quest yet. See [Verification status](#verification-status).

## Safety: no system partition writes

The app is built so it never writes to important headset files. Everything it creates lives in normal user storage or game memory:

- Only permission: `INTERNET` (used for loopback Wireless Debugging and Frida on `127.0.0.1`).
- App-private ADB key in app storage.
- Frida server unpacked to app cache, then copied over ADB to **`/data/local/tmp/d4xton/`** on `userdata`. Safe to delete: `adb shell rm -rf /data/local/tmp/d4xton`.
- No remount, no writes to `/system`, `/vendor`, `/product`, `boot`, `vbmeta` or other partitions, no `setprop`, no SELinux changes.
- No background service, boot receiver, accessibility service or device admin.
- Root shell commands are fixed in the app and only manage its own Frida server (`/data/local/tmp/d4xton/frida-server`) with a random loopback port, verified by SHA-256 and killed by PID after injection.

## How it works

1. **Pair & Connect** — `libadb-android` (vendored) pairs with the headset using the 6-digit Wireless Debugging code (SPAKE2 + TLS), then connects to the ADB TLS port and runs a root probe (`id -u`, `su -c`, `su 0 sh -c`). The status pill says **Connected** only after ADB and root both succeed.
2. **Choose a game** — user apps are listed with GTag-like games first. System and root-tool apps are filtered out.
3. **Run Anti-Root Bypass** — this button stays gray until Connected. When tapped (and confirmed if the game is already open):
   - unpacks the bundled official `frida-server 17.32.1` binary, verifies its SHA-256, and uploads it to `/data/local/tmp/d4xton/frida-server` if needed;
   - starts it as root on a random `127.0.0.1` port and waits until Frida answers;
   - spawns the game through Frida, loads `agent.js`, and eternalizes the agent so it survives detach;
   - stops the Frida server, frees the port and disconnects.

## What the agent hides (inside the game process only)

- Root paths and manager packages: `su`, Magisk, KernelSU, SukiSU, APatch, raspSU, Zygisk, Riru, LSPosed, Xposed, Frida, D4xton's own files.
- Root-related system properties, build tags and ADB/developer settings.
- Mount tables (`/proc/self/mounts`, `mountinfo`, `/proc/1/mounts`) that expose overlay/tmpfs/root mounts, via in-memory sanitized views.
- Frida traces in `/proc/self/maps`, `smaps`, thread `comm`/`stat`/`status` (`TracerPid`), and `readlink` results.
- Java `File`, `Runtime.exec`, `ProcessBuilder`, `PackageManager`, `SystemProperties`, RootBeer checks, and shell probes for `su`, `magisk`, `getprop`, `mount`, `pm list packages`, `getenforce`.

The agent never writes files, never changes system properties and never calls `su`.

## Using the app

1. Turn on **Wireless debugging** on Quest: Settings → System → Developer → Wireless debugging.
2. Tap **Pair device with pairing code**. Note the 6-digit code and pairing port. Note the Connect port on the main Wireless debugging screen.
3. Return to D4xton's Bypass. Ports auto-fill via mDNS when available; enter them manually if not. Keep Host as `127.0.0.1` (loopback on the headset itself).
4. Tap **Pair & Connect** and approve the root request on the headset. Wait for **Connected**.
5. Select a game, then tap **Run Anti-Root Bypass**. If the game is already open, confirm **Relaunch & Bypass**.

Pairing codes and ports change when Wireless debugging restarts. The app saves only the host, last connect port, selected game and its own ADB key (never the pairing code).

## Limits

Hides root indicators in user space inside one game process. It cannot defeat hardware-backed attestation (Play Integrity), kernel-level anti-cheat, raw direct syscalls, or every Frida memory scan. The Frida server is stopped after injection and Frida names are masked, but no in-process hiding method is fully undetectable. It does not modify game code, game data or gameplay. Use only where permitted.

## Build

Requirements: JDK 17, Android SDK (platform 35, build-tools, NDK `27.2.12479018`, CMake `3.22.1`), Gradle 8.9, Node.js (for the agent).

### 1. Get the Frida Core devkit

The Frida Core 17.32.1 static library is about 340 MB, so it is not stored in Git. Download the official devkit and unpack it into `third_party/frida/android-arm64`:

```bash
curl -L -o frida-core-devkit.tar.xz \
  https://github.com/frida/frida/releases/download/17.32.1/frida-core-devkit-17.32.1-android-arm64.tar.xz
mkdir -p third_party/frida/android-arm64
tar -xJf frida-core-devkit.tar.xz -C third_party/frida/android-arm64
```

The bundled official `frida-server` asset is already in `app/src/main/assets/frida-server.xz`. It comes from the same Frida release:
`https://github.com/frida/frida/releases/download/17.32.1/frida-server-17.32.1-android-arm64.xz`.

### 2. Build the agent (optional)

`app/src/main/assets/agent.js` is checked in. Rebuild it after editing `agent/src`:

```bash
cd agent
npm ci
npm run check
npm run build
```

### 3. Build the APK

Release signing is optional for local builds. The release keystore is **not** in this repo. Create your own key and a `keystore.properties` file (both are ignored by Git):

```properties
storeFile=keystore/your-release.jks
storePassword=YOUR_PASSWORD
keyAlias=YOUR_ALIAS
keyPassword=YOUR_PASSWORD
```

Then build:

```bash
gradle assembleRelease --no-daemon
```

Output: `app/build/outputs/apk/release/app-release.apk`.

## Project layout

- `app/` — Android app (Java), JNI Frida client, resources, asset `agent.js` and `frida-server.xz`.
- `agent/` — Frida agent source and Node policy tests.
- `libadb/` — vendored `libadb-android 3.1.1` with socket timeouts patched.
- `third_party/frida/android-arm64` — local Frida Core 17.32.1 static devkit (ignored by Git; see Build).
- `keystore/` — local release signing key (ignored by Git). **Back it up; keep it private.**

## Verification status

- `agent/test/policy-check.mjs` passes, and the compiled `agent.js` bundle loaded in a Frida 17.32.x local harness (boot event received).
- `dist/D4xtonsBypass.apk` (76 MB, `arm64-v8a` only): release build succeeds, APK Signature Scheme v2 verifies, 16 KB zipalign check passes, manifest requests only `INTERNET`, and `com.oculus.supportedDevices` is `quest2|quest3|quest3s`.
- **Not device-tested:** on-device Wireless Debugging pairing, the root prompt, Frida server injection, and the live UI were not run because no rooted Quest was connected. Install it on a rooted Quest 2/3/3S to test those paths.
