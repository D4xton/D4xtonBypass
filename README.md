# D4xton's Bypass (WIP!)

D4xton's Bypass is an anti-root bypass launcher for **Meta Quest 2, 3 and 3S**.

It pairs with your headset using Wireless Debugging, asks your root manager for SuperUser access, checks that Frida is installed (and offers to install it), and then starts the game you choose with root hiding active inside that game only. Gorilla Tag and GTag fan games are listed first. It does not change system files, game files or gameplay.

## Download

Download **`D4xtonsBypass.apk`** from the [Releases page](https://github.com/D4xton/D4xtonBypass/releases/latest).

Current version: **1.2.0**.

## What's new in 1.2.0

- New self-made boot-up sound plays with the launch animation.
- Stronger root hiding for **every** game, not just Gorilla Tag:
  - the game's process list (`ActivityManager`) no longer shows the bypass app, root managers or Frida;
  - module scans (`dl_iterate_phdr`) no longer see the bypass agent or Frida;
  - directory listings hide root tool names such as `su`, `magisk`, `ksud` and `frida-server`;
  - anti-debug checks (`ptrace(PTRACE_TRACEME)`) get the "not traced" answer;
  - any system property whose name mentions Magisk, KernelSU, SukiSU, APatch, SUSFS, Zygisk, LSPosed or Frida is reported as empty, and more boot properties report stock values;
  - common root libraries (libsu, RootTools, libsuperuser) and tweak/root-hiding manager packages are hidden too.
- Before every run the app checks two game-login blockers: it turns on automatic date & time if it was off, and removes a tweak that blocks Meta's Companion Server. Gorilla Tag's **"Failed to authenticate with Mothership"** error was caused by these two things (a clock that was hours in the future and Tiramisu's "No Meta" tweak), not by root detection.

## What's new in 1.1.0

- New tabbed UI: **Connect**, **Games** and **Root & Frida**, with a short launch animation and a SuperUser verification animation.
- The pairing port, pairing code and connect port are saved on the headset after a successful pair, so you do not need to type them again. The app reconnects with the saved values on launch.
- The app now asks your root manager for SuperUser access for itself. If access is not granted, it shows a short error: `ERROR: SU not granted! Allow "D4xton's Bypass" in SukiSU Nova / Magisk.`
- **Root & Frida** detects whether the bundled Frida server is installed. If it is missing, the button says **Frida not detected! Install it now?** and installs the verified server into `/data/local/tmp/d4xton`.
- Frida hiding is fixed for Gorilla Tag and other games: the app repairs Frida's zygote hooks before and after every run, starts the Frida server with `--disable-preload`, stops it cleanly, and hides Frida thread names.

## Install

1. Download `D4xtonsBypass.apk`.
2. Put the APK on your headset and install it.
3. Open **D4xton's Bypass**.

## Use

You need a rooted headset and Wireless Debugging turned on.

1. On the **Connect** tab, tap **Pair & Connect** and enter the pairing code and ports from Wireless Debugging. This is only needed once; the values are saved.
2. Wait for **Connected**. The app then checks SuperUser access. Allow the request in SukiSU Nova / Magisk if your root manager asks.
3. Open the **Root & Frida** tab. If it says **Frida not detected! Install it now?**, tap the button and wait for **Frida installed ✓**.
4. Open the **Games** tab, select a game and tap **Run Anti-Root Bypass**.

## Safety

The app writes only to its own private storage and `/data/local/tmp/d4xton`. It never writes to system partitions, boot images or vbmeta, and it only hides root inside the chosen game process. Before a run it may turn on **Automatic date & time** and remove a bind mount that blocks Meta's Companion Server, because both break game logins.
