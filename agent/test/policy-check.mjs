import assert from 'node:assert/strict';
import {
  isSensitivePath,
  isReadOnlySystemPath,
  isSensitiveCommand,
  sanitizeMountText,
  isSuspiciousMapLine,
  sanitizeProcText,
  classifyProcPath,
  isSuspiciousText,
  isSuspiciousThreadName,
  SAFE_PROPS,
  hasSafeProp,
  safePropFor,
  isRootPropName,
  isHiddenEntryName,
  isSuspiciousModuleName
} from '../src/policy.js';

// Paths that must be hidden.
for (const p of [
  '/system/bin/su',
  '/system/xbin/su',
  '/system/bin/.ext/su',
  '/sbin/su',
  '/data/adb/magisk/magisk64',
  '/data/adb/modules/zygisksu',
  '/data/adb/ksu/bin/ksud',
  '/data/local/tmp/frida-server',
  '/data/local/tmp/d4xton/frida-server',
  '/su/bin/su',
  '/system/app/Superuser/Superuser.apk',
  '/debug_ramdisk/su',
  '/cache/magisk.log',
  '/data/app/org.sukisu.manager/base.apk',
  '/data/app/com.raspsu.manager/base.apk',
  '/data/app/me.bmax.apatch/base.apk',
  '/data/app/com.d4xton.bypass/base.apk',
  'su'
]) {
  assert.equal(isSensitivePath(p), true, `expected hidden: ${p}`);
}

// Paths that must stay visible.
for (const p of [
  '/system/bin/sh',
  '/system/lib64/libc.so',
  '/data/app/~~abc/com.anotheraxiom.gorillatag/base.apk',
  '/data/user/0/com.anotheraxiom.gorillatag/files/save.dat',
  '/storage/emulated/0/Android/data/com.game/files/result.json',
  '/proc/self/maps',
  '/system/bin/busybox_check_not_real_name_but_ends_here'
]) {
  assert.equal(isSensitivePath(p), false, `expected visible: ${p}`);
}

assert.equal(isReadOnlySystemPath('/system/bin'), true);
assert.equal(isReadOnlySystemPath('/data/user/0/com.game'), false);

// Commands that must be neutralized.
for (const c of [
  'which su',
  '/system/bin/su -c id',
  'su -c "id"',
  'sh -c "which su"',
  'getprop ro.debuggable',
  'getprop',
  'mount | grep magisk',
  'cat /proc/self/mounts',
  'ls /system/xbin',
  'pm list packages',
  'busybox id',
  'which sukisu',
  'ksud --version',
  'cat /data/local/tmp/d4xton/frida-server',
  'ps -A | grep frida-server',
  'raspsu -v'
]) {
  assert.equal(isSensitiveCommand(c), true, `expected blocked command: ${c}`);
}

// Commands that must pass through.
for (const c of [
  'logcat -d',
  '/system/bin/sh -c "echo hello"',
  'getprop ro.build.version.sdk',
  'issue tracker',
  'supercalifragilistic',
  'result.txt',
  'ls /data/local/tmp'
]) {
  assert.equal(isSensitiveCommand(c), false, `expected allowed command: ${c}`);
}

const mountsSample = [
  'rootfs / rootfs ro 0 0',
  'tmpfs /dev tmpfs rw,seclabel,nosuid 0 0',
  'magisk /sbin tmpfs rw 0 0',
  'overlay /system overlay rw 0 0',
  '/dev/block/dm-4 /system ext4 ro 0 0',
  'tmpfs /storage tmpfs rw 0 0',
  'none /data/adb tmpfs rw 0 0',
  'tmpfs /debug_ramdisk tmpfs rw 0 0',
  'sukisu /data/local/tmp/sukisu tmpfs rw 0 0'
].join('\n');

const cleaned = sanitizeMountText(mountsSample, false);
assert.equal(cleaned.dirty, true);
assert.match(cleaned.text, /rootfs \/ rootfs ro/);
assert.match(cleaned.text, /tmpfs \/storage tmpfs/);
assert.doesNotMatch(cleaned.text, /magisk|\/sbin|overlay \/system|\/data\/adb|debug_ramdisk|sukisu/);

const stockSample = 'rootfs / rootfs ro 0 0\ntmpfs /dev tmpfs rw 0 0\n';
const stockCleaned = sanitizeMountText(stockSample, false);
assert.equal(stockCleaned.dirty, false);

const mountinfoSample = [
  '20 1 0:19 / / rw,relatime - ext4 /dev/block/dm-1 ro',
  '21 20 0:5 / /sbin rw - tmpfs tmpfs rw',
  '22 20 0:30 / /data/adb rw - tmpfs tmpfs rw',
  '23 20 0:31 / /system rw - overlay overlay rw'
].join('\n');
const cleanedInfo = sanitizeMountText(mountinfoSample, true);
assert.equal(cleanedInfo.dirty, true);
assert.match(cleanedInfo.text, /20 1 0:19 \/ \/ rw/);
assert.doesNotMatch(cleanedInfo.text, /\/sbin|\/data\/adb|overlay/);

// /proc path classification
assert.equal(classifyProcPath('/proc/self/maps', 4242), 'maps');
assert.equal(classifyProcPath('/proc/4242/maps', 4242), 'maps');
assert.equal(classifyProcPath('/proc/4242/task/4243/comm', 4242), 'comm');
assert.equal(classifyProcPath('/proc/self/smaps_rollup', 4242), 'smaps');
assert.equal(classifyProcPath('/proc/self/status', 4242), 'status');
assert.equal(classifyProcPath('/proc/thread-self/stat', 4242), 'stat');
assert.equal(classifyProcPath('/proc/1/maps', 4242), '');
assert.equal(classifyProcPath('/data/local/tmp/d4xton', 4242), '');
assert.equal(classifyProcPath('/proc/self/fd/7', 4242), '');

// Map line filtering
assert.equal(isSuspiciousMapLine('7a12b00000-7a12c00000 r-xp 00000000 00:00 0 /memfd:frida-agent-64.so (deleted)'), true);
assert.equal(isSuspiciousMapLine('7a12b00000-7a12c00000 rw-p 00000000 00:00 0 /memfd:d4xton_mounts (deleted)'), true);
assert.equal(isSuspiciousMapLine('7a12b00000-7a12c00000 r-xp 00000000 fd:04 1234 /data/app/~~x/com.anotheraxiom.gorillatag/lib/arm64/libunity.so'), false);
assert.equal(isSuspiciousMapLine('7a12b00000-7a12c00000 rw-p 00000000 00:00 0 [anon:libc_malloc]'), false);

const mapsSample = [
  '7a12000000-7a12100000 r-xp 00000000 fd:04 100 /system/bin/app_process64',
  '7a12100000-7a12200000 rw-p 00000000 00:00 0 [anon:dalvik-main space]',
  '7a12200000-7a12300000 r-xp 00000000 00:00 0 /memfd:frida-agent-64.so (deleted)',
  '7a12300000-7a12400000 rw-p 00000000 00:00 0 /memfd:d4xton_mounts (deleted)',
  '7a12400000-7a12500000 rw-p 00000000 fd:04 101 /data/adb/modules/zygisksu/lib.so'
].join('\n') + '\n';
const cleanMaps = sanitizeProcText(mapsSample, 'maps');
assert.equal(cleanMaps.dirty, true);
assert.equal(cleanMaps.removed, 3);
assert.match(cleanMaps.text, /app_process64/);
assert.match(cleanMaps.text, /dalvik-main space/);
assert.doesNotMatch(cleanMaps.text, /frida|d4xton|data\/adb|memfd/);

const cleanMapsAgain = sanitizeProcText('7a12000000-7a12100000 r-xp 0 fd:04 100 /system/lib64/libc.so\n', 'maps');
assert.equal(cleanMapsAgain.dirty, false);

const statusSample = 'Name:\tcom.AnotherAxiom.GorillaTag\nState:\tS (sleeping)\nTracerPid:\t8123\nUid:\t10123\n';
const cleanStatus = sanitizeProcText(statusSample, 'status');
assert.equal(cleanStatus.dirty, true);
assert.match(cleanStatus.text, /TracerPid:\t0/);
assert.doesNotMatch(cleanStatus.text, /8123/);
assert.match(cleanStatus.text, /Name:\tcom\.AnotherAxiom\.GorillaTag/);

const cleanStatusStock = sanitizeProcText('Name:\tcom.AnotherAxiom.GorillaTag\nTracerPid:\t0\n', 'status');
assert.equal(cleanStatusStock.dirty, false);

const commSample = sanitizeProcText('gum-js-loop\n', 'comm');
assert.equal(commSample.dirty, true);
assert.equal(commSample.text, 'app_process64\n');
const commNormal = sanitizeProcText('RenderThread\n', 'comm');
assert.equal(commNormal.dirty, false);

const statSample = '4242 (gum-js-loop) S 1 2 3 0 -1 0 0 0 0 0\n';
const cleanStat = sanitizeProcText(statSample, 'stat');
assert.equal(cleanStat.dirty, true);
assert.match(cleanStat.text, /^4242 \(app_process64\) S /);
assert.doesNotMatch(cleanStat.text, /gum-js/);
const statNormal = sanitizeProcText('4242 (RenderThread) S 1 2 3\n', 'stat');
assert.equal(statNormal.dirty, false);

assert.equal(isSuspiciousText('/memfd:frida-agent-64.so (deleted)'), true);
assert.equal(isSuspiciousText('re.frida.server'), true);
assert.equal(isSuspiciousText('/system/bin/app_process64'), false);
assert.equal(isSuspiciousThreadName('gum-js-loop'), true);
assert.equal(isSuspiciousThreadName('gmain'), true);
assert.equal(isSuspiciousThreadName('gdbus'), true);
assert.equal(isSuspiciousThreadName('RenderThread'), false);
const commGmain = sanitizeProcText('gmain\n', 'comm');
assert.equal(commGmain.dirty, true);
assert.equal(commGmain.text, 'app_process64\n');

assert.equal(hasSafeProp('ro.debuggable'), true);
assert.equal(SAFE_PROPS['ro.debuggable'], '0');
assert.equal(hasSafeProp('ro.build.version.sdk'), false);
assert.equal(SAFE_PROPS['ro.build.tags'], 'release-keys');
assert.equal(safePropFor('ro.boot.selinux'), 'enforcing');
assert.equal(safePropFor('ro.build.version.sdk'), null);
assert.equal(isRootPropName('persist.sys.sukisu.hide'), true);
assert.equal(isRootPropName('ro.magisk.version'), true);
assert.equal(isRootPropName('ro.build.version.sdk'), false);
assert.equal(safePropFor('ro.boot.sukisu_ready'), '');
assert.equal(safePropFor('ro.magisk.hidden'), '');

// Directory entries that must be hidden and visible ones that stay.
for (const n of ['su', 'magisk', 'magisk64', 'busybox', 'ksud', 'ksu', 'frida-server',
  'frida-server-17.32.1-arm64', 're.frida.server', 'libfrida-agent.so', 'gum-js-loop',
  'd4xton', 'shamiko', 'zygiskd', 'apd', 'supolicy', 'daemonsu']) {
  assert.equal(isHiddenEntryName(n), true, `expected hidden entry: ${n}`);
}
for (const n of ['app_process64', 'libc.so', 'base.apk', 'su_help.txt', 'sun.jpg',
  'supercalifragilistic', 'RenderThread', 'ls', 'sh']) {
  assert.equal(isHiddenEntryName(n), false, `expected visible entry: ${n}`);
}

// Modules hidden from dl_iterate_phdr; stock libraries stay.
for (const m of ['/memfd:frida-agent-64.so (deleted)', 'frida-agent-64.so', '/data/local/tmp/d4xton/agent.js', '/data/app/re.frida.server/lib.so', 'gum-js-loop']) {
  assert.equal(isSuspiciousModuleName(m), true, `expected hidden module: ${m}`);
}
for (const m of ['/system/lib64/libc.so', '/data/app/~~x/com.anotheraxiom.gorillatag/lib/arm64/libunity.so', '/system/bin/app_process64']) {
  assert.equal(isSuspiciousModuleName(m), false, `expected visible module: ${m}`);
}

console.log('agent policy checks passed');
