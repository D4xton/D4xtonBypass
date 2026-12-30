// Pure policy helpers shared by the D4xton's Bypass agent. Kept free of Frida
// globals so the same file can be checked with Node during development.

export const SAFE_PROPS = Object.freeze({
  'ro.build.tags': 'release-keys',
  'ro.build.type': 'user',
  'ro.build.selinux': '1',
  'ro.debuggable': '0',
  'ro.secure': '1',
  'ro.boot.verifiedbootstate': 'green',
  'ro.boot.flash.locked': '1',
  'ro.boot.vbmeta.device_state': 'locked',
  'ro.boot.veritymode': 'enforcing',
  'ro.boot.warranty_bit': '0',
  'ro.warranty_bit': '0',
  'ro.kernel.qemu': '0',
  'ro.crypto.state': 'encrypted',
  'ro.adb.secure': '1',
  'sys.oem_unlock_allowed': '0',
  'service.adb.root': '0',
  'ro.boot.selinux': 'enforcing',
  'ro.bootmode': 'normal',
  'ro.oem_unlock_supported': '0',
  'vendor.boot.verifiedbootstate': 'green',
  'vendor.boot.vbmeta.device_state': 'locked',
  'init.svc.magiskd': '',
  'init.svc.su': '',
  'init.svc.sukisu': '',
  'init.svc.apd': '',
  'init.svc.zygiskd': ''
});

export function hasSafeProp(key) {
  return typeof key === 'string' && Object.prototype.hasOwnProperty.call(SAFE_PROPS, key);
}

// Any property whose name mentions a root tool is reported as empty, so a
// manager that adds its own property cannot reveal itself.
const ROOT_PROP_RE = /magisk|kernelsu|sukisu|raspsu|apatch|susfs|zygisk|riru|lsposed|edxposed|xposed|shamiko|rootcloak|hideroot|hidemyroot|frida|linjector|d4xton|c3ck/i;

export function isRootPropName(key) {
  return typeof key === 'string' && key.length > 0 && ROOT_PROP_RE.test(key);
}

// Returns the value to report for a property, or null when the real value
// should pass through.
export function safePropFor(key) {
  if (typeof key !== 'string' || key.length === 0) return null;
  if (hasSafeProp(key)) return SAFE_PROPS[key];
  if (isRootPropName(key)) return '';
  return null;
}

// Root artifacts. Only paths that look like a root tool, a root binary, a
// root manager path, or this app's own files are hidden. Normal app and game
// paths are left alone.
const PATH_PATTERNS = [
  '(^|/)su(/|$)',
  '(^|/)(busybox|daemonsu|supolicy|supersu|superuser|magisk|magiskinit|magiskpolicy|magiskhide|magisk32|magisk64|magiskboot|magiskd|resetprop|ksud|ksuinit|apd)(/|$)',
  'magisk',
  'kernelsu',
  'sukisu',
  'raspsu',
  'apatch',
  '(^|/)ksu(/|$)',
  'kitsunemask',
  'zygisk',
  'riru',
  'lsposed',
  'edxposed',
  'xposed',
  'shamiko',
  'rootcloak',
  'hideroot',
  'hidemyroot',
  'luckypatcher',
  'lackypatch',
  'frida',
  're\\.frida',
  'linjector',
  'gum-js-loop',
  'd4xton',
  'c3ck',
  '^/data/adb(/|$)',
  '^/data/local/su(/|$)',
  '^/data/local/tmp/d4xton(/|$)',
  '^/data/local/tmp/frida',
  '^/sbin/su$',
  '^/sbin/\\.magisk(/|$)',
  '^/sbin/magisk$',
  '^/debug_ramdisk/(su$|\\.magisk|magisk|ksu|ksud)',
  '^/system/etc/init\\.d(/|$)',
  '^/etc/init\\.d(/|$)',
  '^/system/bin/\\.ext(/|$)',
  '^/system/bin/failsafe(/|$)',
  '^/system/usr/we-need-root(/|$)',
  '^/system/sd/xbin(/|$)',
  '^/cache/\\.disable$',
  '^/cache/magisk',
  '^/cache/su$',
  '^/dev/com\\.koushikdutta'
];

export const ROOT_PATH_RE = new RegExp(PATH_PATTERNS.join('|'), 'i');

// Shell commands that try to locate or query root. Any command matching this
// is replaced with a harmless failure before it can run.
const CMD_PATTERNS = [
  '\\bsu\\b',
  '\\bbusybox\\b',
  'magisk',
  'kernelsu',
  'sukisu',
  'raspsu',
  '\\bksud?\\b',
  '\\bksu\\b',
  'apatch',
  'supersu',
  'superuser',
  'rootbeer',
  '\\bfrida\\b',
  'frida-server',
  'd4xton',
  'linjector',
  '\\bgum-js-loop\\b',
  '\\bwhich\\s+su\\b',
  '\\bcommand\\s+-v\\s+su\\b',
  '\\btype\\s+su\\b',
  "\\bgetprop\\s*($|[|;&])",
  "\\bgetprop\\s+['\"]?(ro\\.(debuggable|secure|build\\.tags|build\\.type|boot\\.|warranty_bit)|sys\\.oem_unlock_allowed|service\\.adb\\.root|vendor\\.boot\\.|init\\.svc\\.(magisk|su|sukisu|apd))",
  '\\bgetenforce\\b',
  '\\bmount\\b',
  '/proc/(self/)?mounts',
  '/proc/self/mountinfo',
  '/proc/1/mounts',
  '/system/xbin',
  '/system/sbin',
  '/su/bin',
  '/data/adb',
  '(^|[\\s;&|])/sbin(/|\\s|$)',
  '/data/local/tmp/(d4xton|frida|re\\.frida|gum)',
  '\\bpm\\s+list\\s+packages\\b',
  '\\bps\\b[^;&|]*\\b(magisk|frida|daemonsu|d4xton|sukisu|raspsu)\\b',
  '\\bcat\\b[^;&|]*(/su\\b|magisk|/data/adb|/proc/mounts)'
];

export const SUSPECT_CMD_RE = new RegExp(CMD_PATTERNS.join('|'), 'i');

const MOUNT_KEYWORD_RE = /magisk|kernelsu|kitsune|sukisu|raspsu|apatch|shamiko|zygisk|riru|lsposed|edxposed|xposed|frida|linjector|gum-js|d4xton|c3ck|daemonsu|supersu|re\.frida/i;
const KSU_SEGMENT_RE = /[/ ._-]ksud?([/ ._-]|$)/i;
const SUSPICIOUS_TEXT_RE = /frida|gum-js|linjector|d4xton|c3ck|re\.frida|frida-agent|frida-gadget/i;
const SUSPICIOUS_THREAD_RE = /frida|gum-js|gum|gmain|gdbus|pool-frida|linjector|d4xton|c3ck/i;
const SYSTEM_LIKE_MP_RE = /^\/(system|system_ext|vendor|product|odm|sbin|su|debug_ramdisk)(\/|$)/;

export function normalizePath(p) {
  if (typeof p !== 'string') return '';
  return p.replace(/\/{2,}/g, '/');
}

export function isSensitivePath(p) {
  if (typeof p !== 'string' || p.length === 0) return false;
  const norm = normalizePath(p);
  return ROOT_PATH_RE.test(norm);
}

export function isReadOnlySystemPath(p) {
  if (typeof p !== 'string' || p.length === 0) return false;
  const norm = normalizePath(p);
  return /^\/(system|system_ext|vendor|product|odm|sbin|etc|apex)(\/|$)|^\/$/.test(norm);
}

export function isSensitiveCommand(cmd) {
  if (typeof cmd !== 'string' || cmd.length === 0) return false;
  return SUSPECT_CMD_RE.test(cmd);
}

// Join shell/argv tokens and normalize whitespace for policy checks.
export function flattenArgv(tokens) {
  const parts = [];
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t !== null && t !== undefined && String(t).length > 0) parts.push(String(t));
  }
  return parts.join(' ').replace(/\s+/g, ' ').trim();
}

export function isSuspiciousText(text) {
  if (typeof text !== 'string' || text.length === 0) return false;
  return SUSPICIOUS_TEXT_RE.test(text);
}

// Directory entry names that reveal a root tool or Frida. Used to filter
// getdents64 results so listing /system/bin or /data/local/tmp never shows them.
const HIDDEN_ENTRY_RE = /(?:^|\.)(?:su|magisk\d*|busybox|daemonsu|supolicy|supersu|superuser|ksu|ksud|ksuinit|apd|frida(?:-server)?|linjector)(?:\..*)?$|magisk|kernelsu|sukisu|raspsu|apatch|susfs|zygisk|shamiko|riru|lsposed|edxposed|xposed|rootcloak|hideroot|hidemyroot|frida|linjector|gum-js|d4xton|c3ck/i;

export function isHiddenEntryName(name) {
  if (typeof name !== 'string' || name.length === 0) return false;
  return HIDDEN_ENTRY_RE.test(name);
}

// Shared-object names that reveal the agent or a hooking runtime.
const SUSPICIOUS_MODULE_RE = /frida|gum-js|linjector|d4xton|c3ck|re\.frida|memfd:/i;

export function isSuspiciousModuleName(name) {
  if (typeof name !== 'string' || name.length === 0) return false;
  return SUSPICIOUS_MODULE_RE.test(name);
}

export function isSuspiciousThreadName(text) {
  if (typeof text !== 'string' || text.length === 0) return false;
  return SUSPICIOUS_THREAD_RE.test(text);
}

export function isSuspiciousMountLine(line, mountinfo) {
  if (typeof line !== 'string' || line.length === 0) return false;
  if (MOUNT_KEYWORD_RE.test(line) || KSU_SEGMENT_RE.test(line)) return true;

  const lower = line.toLowerCase();
  if (lower.indexOf('/data/adb') !== -1) return true;

  let mp = '';
  let fs = '';
  if (mountinfo) {
    const parts = line.split(' ');
    if (parts.length < 7) return false;
    mp = parts[4];
    const sep = line.indexOf(' - ');
    if (sep === -1) return false;
    const right = line.slice(sep + 3).split(' ');
    fs = right.length > 0 ? right[0] : '';
  } else {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 3) return false;
    mp = parts[1];
    fs = parts[2];
  }

  if (SYSTEM_LIKE_MP_RE.test(mp) && fs === 'overlay') return true;
  if ((fs === 'tmpfs' || fs === 'overlay') &&
      (mp === '/sbin' || mp === '/debug_ramdisk' || mp === '/system/xbin' || mp === '/system/bin' || mp === '/su')) {
    return true;
  }
  return false;
}

export function sanitizeMountText(text, mountinfo) {
  if (typeof text !== 'string') return { text: '', dirty: false, removed: 0 };
  const rawLines = text.split('\n');
  const kept = [];
  let removed = 0;
  for (let i = 0; i < rawLines.length; i++) {
    const line = rawLines[i];
    if (line.length === 0) continue;
    if (isSuspiciousMountLine(line, mountinfo)) {
      removed++;
    } else {
      kept.push(line);
    }
  }
  return {
    text: kept.length > 0 ? kept.join('\n') + '\n' : '',
    dirty: removed > 0,
    removed
  };
}

// Returns the sanitizing kind for a /proc path that belongs to this process
// (or one of its threads), or '' when the path should be left alone.
export function classifyProcPath(p, pid) {
  if (typeof p !== 'string' || p.length === 0) return '';
  const norm = normalizePath(p);
  const m = /^\/proc\/(self|thread-self|\d+)(\/.*)?$/.exec(norm);
  if (!m) return '';
  const who = m[1];
  if (who !== 'self' && who !== 'thread-self' && who !== String(pid)) return '';
  let rest = m[2] || '';
  rest = rest.replace(/^\/task\/\d+/, '');
  if (rest === '/mounts') return 'mounts';
  if (rest === '/mountinfo') return 'mountinfo';
  if (rest === '/maps' || rest === '/numa_maps') return 'maps';
  if (rest === '/smaps' || rest === '/smaps_rollup') return 'smaps';
  if (rest === '/status') return 'status';
  if (rest === '/stat') return 'stat';
  if (rest === '/comm') return 'comm';
  return '';
}

// True for a /proc/<pid>/maps or smaps line that reveals Frida, a root manager,
// or one of our own memfd files.
export function isSuspiciousMapLine(line) {
  if (typeof line !== 'string' || line.length === 0) return false;
  if (MOUNT_KEYWORD_RE.test(line)) return true;
  if (/\/data\/adb|\/data\/local\/tmp\/(d4xton|frida)|memfd:.*(frida|gum|d4xton|c3ck)/i.test(line)) return true;
  return false;
}

// In-memory sanitizing for readable /proc text. Never writes to disk.
export function sanitizeProcText(text, kind) {
  if (typeof text !== 'string') return { text: '', dirty: false, removed: 0, replaced: 0 };
  if (kind === 'comm') {
    const trimmed = text.replace(/\r?\n+$/, '');
    if (trimmed.length > 0 && isSuspiciousThreadName(trimmed)) {
      return { text: 'app_process64\n', dirty: true, removed: 0, replaced: 1 };
    }
    return { text: text, dirty: false, removed: 0, replaced: 0 };
  }
  const lines = text.split('\n');
  const kept = [];
  let removed = 0;
  let replaced = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.length === 0) continue;
    if (kind === 'status') {
      if (/^TracerPid:\s*\d+/.test(line)) {
        const next = 'TracerPid:\t0';
        if (line !== next) {
          kept.push(next);
          replaced++;
        } else {
          kept.push(line);
        }
        continue;
      }
      if (/^Name:/.test(line) && isSuspiciousThreadName(line.slice(5))) {
        kept.push('Name:\tapp_process64');
        replaced++;
        continue;
      }
    }
    if (kind === 'stat') {
      const m = /^(\d+\s+\()([^)]*)(\).*)$/.exec(line);
      if (m && isSuspiciousThreadName(m[2])) {
        kept.push(m[1] + 'app_process64' + m[3]);
        replaced++;
        continue;
      }
      kept.push(line);
      continue;
    }
    if ((kind === 'maps' || kind === 'smaps' || kind === 'numa') && isSuspiciousMapLine(line)) {
      removed++;
      continue;
    }
    kept.push(line);
  }
  return {
    text: kept.length > 0 ? kept.join('\n') + '\n' : '',
    dirty: removed > 0 || replaced > 0,
    removed: removed,
    replaced: replaced
  };
}

export function utf8ByteLength(s) {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xD800 && c <= 0xDBFF) { n += 4; i++; }
    else n += 3;
  }
  return n;
}
