import Java from 'frida-java-bridge';
import {
  SAFE_PROPS,
  safePropFor,
  isSensitivePath,
  isReadOnlySystemPath,
  isSensitiveCommand,
  flattenArgv,
  sanitizeMountText,
  sanitizeProcText,
  classifyProcPath,
  isSuspiciousText,
  isSuspiciousThreadName,
  isHiddenEntryName,
  isSuspiciousModuleName,
  utf8ByteLength
} from './policy.js';

'use strict';

// D4xton's Bypass agent. This runs inside the chosen game process only. It never
// writes files, never changes system properties, and never calls su. It only
// makes root-related API calls in this process return "not rooted" answers.

const ENOENT = 2;
const SYS_MEMFD_CREATE = ({ arm64: 279, arm: 385, x64: 319, ia32: 356 })[Process.arch] || -1;

const BLOCKED_EXEC_PATH = '/system/bin/__d4xton_absent__';
const FALSE_COMMAND = 'false';

const stats = {
  nativeHooks: 0,
  javaHooks: 0,
  mountsRedirected: false,
  missing: [],
  failed: []
};

const keepAlive = [];
const hookedNames = new Set();
const hookedAddresses = new Set();
const symbolCache = new Map();

let libcModule = null;

function sendEvent(kind, extra) {
  try {
    send(Object.assign({ kind: kind }, extra || {}));
  } catch (e) {
    // Host is already detached (normal after eternalize).
  }
}

function getLibc() {
  if (libcModule === null) {
    libcModule = Process.findModuleByName('libc.so');
  }
  return libcModule;
}

function sym(name) {
  if (symbolCache.has(name)) return symbolCache.get(name);
  let addr = null;
  try {
    const libc = getLibc();
    if (libc !== null) addr = libc.findExportByName(name);
    if (addr === null) addr = Module.findGlobalExportByName(name);
  } catch (e) {
    addr = null;
  }
  symbolCache.set(name, addr);
  if (addr === null) stats.missing.push(name);
  return addr;
}

function makeNative(name, retType, argTypes) {
  const addr = sym(name);
  if (addr === null) return null;
  try {
    return new NativeFunction(addr, retType, argTypes);
  } catch (e) {
    return null;
  }
}

// Resolve low-level helpers before any hook is installed so they are never
// intercepted by our own hooks.
const rawClose = makeNative('close', 'int', ['int']);
const rawRead = makeNative('read', 'int', ['int', 'pointer', 'ulong']);
const rawWrite = makeNative('write', 'int', ['int', 'pointer', 'ulong']);
const rawLseek = makeNative('lseek', 'int', ['int', 'int', 'int']);
const rawSyscall = makeNative('syscall', 'int', ['long', 'pointer', 'int']);
const rawMalloc = makeNative('malloc', 'pointer', ['ulong']);
const rawFree = makeNative('free', 'void', ['pointer']);
const rawFclose = makeNative('fclose', 'int', ['pointer']);
const rawFdopen = makeNative('fdopen', 'pointer', ['int', 'pointer']);
// Read files with the raw openat syscall so our own open/openat/fopen hooks can never
// recurse into the sanitizer that calls this helper.
const SYS_OPENAT = ({ arm64: 56, arm: 322, x64: 257, ia32: 295 })[Process.arch] || -1;
const SYS_READLINKAT = ({ arm64: 78, arm: 332, x64: 267, ia32: 300 })[Process.arch] || -1;
const rawSyscallOpen = makeNative('syscall', 'int', ['int', 'int', 'pointer', 'int', 'int']);
const rawSyscallReadlink = makeNative('syscall', 'long', ['long', 'int', 'pointer', 'pointer', 'ulong']);

let errnoPointerFn = null;
(function resolveErrno() {
  const addr = sym('__errno');
  if (addr !== null) {
    try {
      errnoPointerFn = new NativeFunction(addr, 'pointer', []);
    } catch (e) {
      errnoPointerFn = null;
    }
  }
})();

function setErrno(value) {
  if (errnoPointerFn === null) return;
  try {
    errnoPointerFn().writeS32(value);
  } catch (e) {
    // Best effort.
  }
}

function readCString(ptrValue) {
  if (ptrValue === null || ptrValue.isNull()) return null;
  try {
    return ptrValue.readUtf8String();
  } catch (e) {
    return null;
  }
}

const blockedExecPtr = Memory.allocUtf8String(BLOCKED_EXEC_PATH);
const falseCommandPtr = Memory.allocUtf8String(FALSE_COMMAND);
const enforcingCommandPtr = Memory.allocUtf8String('echo Enforcing');
const emptyCommandPtr = Memory.allocUtf8String('echo');
const safeThreadNamePtr = Memory.allocUtf8String('app_process64');
keepAlive.push(blockedExecPtr, falseCommandPtr, enforcingCommandPtr, emptyCommandPtr, safeThreadNamePtr);

// ---------------------------------------------------------------------------
// Mount table sanitizing (in memory only)
// ---------------------------------------------------------------------------

function rawReadFile(path) {
  if (SYS_OPENAT < 0 || rawSyscallOpen === null || rawRead === null || rawClose === null) return null;
  let fd = -1;
  try {
    const pathPtr = Memory.allocUtf8String(path);
    fd = rawSyscallOpen(SYS_OPENAT, -100, pathPtr, 0, 0);
    if (fd < 0) return null;
    const buffer = Memory.alloc(65536);
    let text = '';
    for (let i = 0; i < 16; i++) {
      const n = rawRead(fd, buffer, 65536);
      if (n <= 0) break;
      text += buffer.readUtf8String(n);
    }
    return text;
  } catch (e) {
    return null;
  } finally {
    if (fd >= 0) {
      try { rawClose(fd); } catch (e) { /* ignore */ }
    }
  }
}

function rawReadlink(path) {
  if (SYS_READLINKAT < 0 || rawSyscallReadlink === null) return null;
  try {
    const pathPtr = Memory.allocUtf8String(path);
    const buffer = Memory.alloc(512);
    const n = rawSyscallReadlink(SYS_READLINKAT, -100, pathPtr, buffer, 511);
    if (n <= 0) return null;
    return buffer.readUtf8String(Number(n));
  } catch (e) {
    return null;
  }
}

function normalizeAbsolutePath(path) {
  const parts = path.split('/');
  const out = [];
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i];
    if (seg.length === 0 || seg === '.') continue;
    if (seg === '..') {
      if (out.length > 0) out.pop();
    } else {
      out.push(seg);
    }
  }
  return '/' + out.join('/');
}

// Resolve a possibly-relative path against a dirfd using /proc/self/fd, so *at()
// calls such as openat(procfd, "maps") can be checked and sanitized too.
function resolveAtPath(dirfd, path) {
  if (typeof path !== 'string' || path.length === 0) return path;
  const norm = path.replace(/\/{2,}/g, '/');
  if (norm[0] === '/') return norm;
  if (dirfd !== -100 && dirfd < 0) return norm;
  let base = null;
  if (dirfd === -100) {
    base = rawReadlink('/proc/self/cwd');
  } else {
    base = rawReadlink('/proc/self/fd/' + dirfd);
  }
  if (base === null || base.length === 0) return norm;
  return normalizeAbsolutePath(base + '/' + norm);
}

function pathForArg(args, pathIndex, dirfdIndex) {
  const path = readCString(args[pathIndex]);
  if (path === null) return null;
  if (dirfdIndex === undefined || dirfdIndex === null || dirfdIndex < 0) return path;
  let fd = -100;
  try {
    fd = args[dirfdIndex].toInt32();
  } catch (e) {
    fd = -100;
  }
  return resolveAtPath(fd, path);
}

const rawMounts = rawReadFile('/proc/self/mounts');
const rawMountinfo = rawReadFile('/proc/self/mountinfo');
const rawMounts1 = rawReadFile('/proc/1/mounts');
const rawMountinfo1 = rawReadFile('/proc/1/mountinfo');
const mountsResult = rawMounts !== null ? sanitizeMountText(rawMounts, false) : { text: '', dirty: false };
const mountinfoResult = rawMountinfo !== null ? sanitizeMountText(rawMountinfo, true) : { text: '', dirty: false };
const mounts1Result = rawMounts1 !== null ? sanitizeMountText(rawMounts1, false) : { text: '', dirty: false };
const mountinfo1Result = rawMountinfo1 !== null ? sanitizeMountText(rawMountinfo1, true) : { text: '', dirty: false };
const cleanMounts = mountsResult.dirty ? mountsResult.text : null;
const cleanMountinfo = mountinfoResult.dirty ? mountinfoResult.text : null;
const cleanMounts1 = mounts1Result.dirty ? mounts1Result.text : null;
const cleanMountinfo1 = mountinfo1Result.dirty ? mountinfo1Result.text : null;
const mountsDirty = mountsResult.dirty;
const mountinfoDirty = mountinfoResult.dirty;
const mounts1Dirty = mounts1Result.dirty;
const mountinfo1Dirty = mountinfo1Result.dirty;
stats.mountsRedirected = mountsDirty || mountinfoDirty || mounts1Dirty || mountinfo1Dirty;

const memfdNamePtrs = Object.create(null);

function writeAll(fd, buffer, length) {
  if (rawWrite === null) return false;
  let offset = 0;
  let guard = 0;
  while (offset < length && guard < 32) {
    guard++;
    const n = rawWrite(fd, buffer.add(offset), length - offset);
    if (n <= 0) return false;
    offset += n;
  }
  return offset === length;
}

function contentForRedirect(redirect) {
  const kind = redirect.kind;
  if (kind === 'mounts') return cleanMounts;
  if (kind === 'mountinfo') return cleanMountinfo;
  if (kind === 'mounts1') return cleanMounts1;
  if (kind === 'mountinfo1') return cleanMountinfo1;
  const raw = rawReadFile(redirect.path);
  if (raw === null) return null;
  let procKind = 'maps';
  if (kind === 'status') procKind = 'status';
  else if (kind === 'stat') procKind = 'stat';
  else if (kind === 'comm') procKind = 'comm';
  const res = sanitizeProcText(raw, procKind);
  return res.dirty ? res.text : null;
}

function memfdCreate(redirect) {
  if (redirect === null || redirect === undefined) return -1;
  const kind = redirect.kind;
  const content = contentForRedirect(redirect);
  if (content === null) return -1;
  if (SYS_MEMFD_CREATE < 0 || rawSyscall === null || rawClose === null || rawLseek === null) return -1;

  let namePtr = memfdNamePtrs[kind];
  if (!namePtr) {
    namePtr = Memory.allocUtf8String('d4xton_' + kind);
    memfdNamePtrs[kind] = namePtr;
    keepAlive.push(namePtr);
  }

  let fd = -1;
  try {
    fd = rawSyscall(SYS_MEMFD_CREATE, namePtr, 0);
  } catch (e) {
    fd = -1;
  }
  if (fd < 0) return -1;

  try {
    const length = utf8ByteLength(content);
    const buffer = Memory.alloc(length + 1);
    buffer.writeUtf8String(content);
    if (!writeAll(fd, buffer, length)) {
      rawClose(fd);
      return -1;
    }
    if (rawLseek(fd, 0, 0) < 0) {
      rawClose(fd);
      return -1;
    }
    return fd;
  } catch (e) {
    try { rawClose(fd); } catch (e2) { /* ignore */ }
    return -1;
  }
}

function redirectForPath(path) {
  if (typeof path !== 'string' || path.length === 0) return null;
  const norm = path.replace(/\/{2,}/g, '/');
  const pid = Process.id;
  if (norm === '/proc/1/mounts') return mounts1Dirty ? { kind: 'mounts1' } : null;
  if (norm === '/proc/1/mountinfo') return mountinfo1Dirty ? { kind: 'mountinfo1' } : null;
  if (norm === '/proc/mounts') return mountsDirty ? { kind: 'mounts' } : null;
  const procKind = classifyProcPath(norm, pid);
  if (!procKind) return null;
  if (procKind === 'mounts') return mountsDirty ? { kind: 'mounts' } : null;
  if (procKind === 'mountinfo') return mountinfoDirty ? { kind: 'mountinfo' } : null;
  return { kind: procKind, path: norm };
}

// ---------------------------------------------------------------------------
// Native hook helpers
// ---------------------------------------------------------------------------

function addHook(name, callbacks) {
  if (hookedNames.has(name)) return false;
  hookedNames.add(name);
  const addr = sym(name);
  if (addr === null) return false;
  const key = addr.toString();
  if (hookedAddresses.has(key)) return false;
  try {
    Interceptor.attach(addr, callbacks);
    hookedAddresses.add(key);
    stats.nativeHooks++;
    return true;
  } catch (e) {
    stats.failed.push('native:' + name + ': ' + (e && e.message ? e.message : String(e)));
    return false;
  }
}

function hookDenyPath(name, pathIndex, returnKind, dirfdIndex) {
  addHook(name, {
    onEnter(args) {
      this.hide = false;
      try {
        const path = pathForArg(args, pathIndex, dirfdIndex);
        this.hide = path !== null && isSensitivePath(path);
      } catch (e) {
        this.hide = false;
      }
    },
    onLeave(retval) {
      if (!this.hide) return;
      setErrno(ENOENT);
      retval.replace(returnKind === 'ptr' ? ptr(0) : ptr(-1));
    }
  });
}

function hookReadlink(name, pathIndex, bufIndex, dirfdIndex) {
  addHook(name, {
    onEnter(args) {
      this.hide = false;
      this.buf = null;
      this.bufSize = 0;
      try {
        const path = pathForArg(args, pathIndex, dirfdIndex);
        if (path !== null && isSensitivePath(path)) {
          this.hide = true;
          return;
        }
        this.buf = args[bufIndex];
        this.bufSize = parseInt(String(args[bufIndex + 1]), 10);
      } catch (e) {
        this.hide = false;
        this.buf = null;
      }
    },
    onLeave(retval) {
      if (this.hide) {
        setErrno(ENOENT);
        retval.replace(ptr(-1));
        return;
      }
      if (this.buf === null || this.buf.isNull()) return;
      try {
        if (retval.toInt32() <= 0) return;
        const target = readCString(this.buf);
        if (target !== null && isSuspiciousText(target)) {
          const replacement = '/dev/null';
          if (this.bufSize >= replacement.length + 1) {
            this.buf.writeUtf8String(replacement);
            retval.replace(ptr(replacement.length));
          } else {
            setErrno(ENOENT);
            retval.replace(ptr(-1));
          }
        }
      } catch (e) {
        // Leave the call untouched if the buffer cannot be rewritten.
      }
    }
  });
}

function hookOpen(name, pathIndex, dirfdIndex) {
  addHook(name, {
    onEnter(args) {
      this.hide = false;
      this.redirect = null;
      try {
        const path = pathForArg(args, pathIndex, dirfdIndex);
        if (path === null) return;
        if (isSensitivePath(path)) {
          this.hide = true;
        } else {
          this.redirect = redirectForPath(path);
        }
      } catch (e) {
        this.hide = false;
        this.redirect = null;
      }
    },
    onLeave(retval) {
      if (this.hide) {
        const fd = retval.toInt32();
        if (fd >= 0 && rawClose !== null) {
          try { rawClose(fd); } catch (e) { /* ignore */ }
        }
        setErrno(ENOENT);
        retval.replace(ptr(-1));
        return;
      }
      if (this.redirect !== null) {
        const newFd = memfdCreate(this.redirect);
        if (newFd >= 0) {
          const oldFd = retval.toInt32();
          if (oldFd >= 0 && rawClose !== null) {
            try { rawClose(oldFd); } catch (e) { /* ignore */ }
          }
          retval.replace(newFd);
        }
      }
    }
  });
}

function hookFopen(name) {
  addHook(name, {
    onEnter(args) {
      this.hide = false;
      this.redirect = null;
      this.modePtr = args[1];
      try {
        const path = readCString(args[0]);
        if (path === null) return;
        if (isSensitivePath(path)) {
          this.hide = true;
        } else {
          this.redirect = redirectForPath(path);
        }
      } catch (e) {
        this.hide = false;
        this.redirect = null;
      }
    },
    onLeave(retval) {
      if (this.hide) {
        if (!retval.isNull() && rawFclose !== null) {
          try { rawFclose(retval); } catch (e) { /* ignore */ }
        }
        setErrno(ENOENT);
        retval.replace(ptr(0));
        return;
      }
      if (this.redirect !== null && rawFdopen !== null) {
        const fd = memfdCreate(this.redirect);
        if (fd >= 0) {
          let stream = null;
          try {
            stream = rawFdopen(fd, this.modePtr);
          } catch (e) {
            stream = null;
          }
          if (stream !== null && !stream.isNull()) {
            if (!retval.isNull() && rawFclose !== null) {
              try { rawFclose(retval); } catch (e) { /* ignore */ }
            }
            retval.replace(stream);
          } else if (rawClose !== null) {
            try { rawClose(fd); } catch (e) { /* ignore */ }
          }
        }
      }
    }
  });
}

function readArgv(argvPtr, maxCount) {
  const out = [];
  if (argvPtr === null || argvPtr.isNull()) return out;
  try {
    for (let i = 0; i < maxCount; i++) {
      const strPtr = argvPtr.add(i * Process.pointerSize).readPointer();
      if (strPtr.isNull()) break;
      const str = readCString(strPtr);
      if (str === null) break;
      out.push(str);
    }
  } catch (e) {
    // Partial argv is fine.
  }
  return out;
}

function hookExec(name) {
  const hasArgv = name === 'execve' || name === 'execv' || name === 'execvp' || name === 'execvpe';
  addHook(name, {
    onEnter(args) {
      try {
        const path = readCString(args[0]);
        if (path === null) return;
        const tokens = [path];
        if (hasArgv) {
          const argv = readArgv(args[1], 32);
          for (let i = 0; i < argv.length; i++) tokens.push(argv[i]);
        } else {
          const argv0 = readCString(args[1]);
          if (argv0 !== null) tokens.push(argv0);
        }
        const cmd = flattenArgv(tokens);
        if (isSensitiveCommand(cmd) || isSensitivePath(path)) {
          args[0] = blockedExecPtr;
        }
      } catch (e) {
        // Leave the call untouched if arguments cannot be read.
      }
    }
  });
}

function hookPosixSpawn(name) {
  addHook(name, {
    onEnter(args) {
      try {
        const path = readCString(args[0]);
        if (path === null) return;
        const tokens = [path];
        const argv = readArgv(args[3], 32);
        for (let i = 0; i < argv.length; i++) tokens.push(argv[i]);
        const cmd = flattenArgv(tokens);
        if (isSensitiveCommand(cmd) || isSensitivePath(path)) {
          args[0] = blockedExecPtr;
        }
      } catch (e) {
        // Leave untouched.
      }
    }
  });
}

function hookThreadNames() {
  // PR_SET_NAME = 15, PR_GET_NAME = 16.
  addHook('prctl', {
    onEnter(args) {
      this.getNameBuf = null;
      this.rewroteSetName = false;
      try {
        const option = args[0].toInt32();
        if (option === 16) {
          this.getNameBuf = args[1];
        } else if (option === 15) {
          const name = readCString(args[1]);
          if (name !== null && isSuspiciousThreadName(name)) {
            args[1] = safeThreadNamePtr;
            this.rewroteSetName = true;
          }
        }
      } catch (e) {
        this.getNameBuf = null;
      }
    },
    onLeave(retval) {
      if (this.getNameBuf === null || this.getNameBuf.isNull()) return;
      try {
        if (retval.toInt32() !== 0) return;
        const name = readCString(this.getNameBuf);
        if (name !== null && isSuspiciousThreadName(name)) {
          this.getNameBuf.writeUtf8String('app_process64');
        }
      } catch (e) {
        // Leave the thread name untouched if the buffer cannot be rewritten.
      }
    }
  });

  addHook('pthread_setname_np', {
    onEnter(args) {
      try {
        const name = readCString(args[1]);
        if (name !== null && isSuspiciousThreadName(name)) {
          args[1] = safeThreadNamePtr;
        }
      } catch (e) {
        // Leave untouched.
      }
    }
  });

  addHook('pthread_getname_np', {
    onEnter(args) {
      this.nameBuf = null;
      this.nameBufSize = 0;
      try {
        this.nameBuf = args[1];
        this.nameBufSize = parseInt(String(args[2]), 10);
      } catch (e) {
        this.nameBuf = null;
      }
    },
    onLeave(retval) {
      if (this.nameBuf === null || this.nameBuf.isNull()) return;
      try {
        if (retval.toInt32() !== 0) return;
        const name = readCString(this.nameBuf);
        if (name !== null && isSuspiciousThreadName(name)) {
          if (this.nameBufSize >= 14) {
            this.nameBuf.writeUtf8String('app_process64');
          } else {
            retval.replace(ptr(34)); // ERANGE
          }
        }
      } catch (e) {
        // Leave untouched.
      }
    }
  });
}

function setThreadComm(tid) {
  if (SYS_OPENAT < 0 || rawSyscallOpen === null || rawWrite === null || rawClose === null) return;
  let fd = -1;
  try {
    const pathPtr = Memory.allocUtf8String('/proc/self/task/' + tid + '/comm');
    fd = rawSyscallOpen(SYS_OPENAT, -100, pathPtr, 1, 0); // O_WRONLY
    if (fd < 0) return;
    rawWrite(fd, safeThreadNamePtr, 13);
  } catch (e) {
    // Best effort.
  } finally {
    if (fd >= 0) {
      try { rawClose(fd); } catch (e) { /* ignore */ }
    }
  }
}

let threadScrubTimer = null;

function scrubThreadNames() {
  try {
    const threads = Process.enumerateThreads();
    for (let i = 0; i < threads.length; i++) {
      const t = threads[i];
      if (t && typeof t.name === 'string' && isSuspiciousThreadName(t.name)) {
        setThreadComm(t.id);
      }
    }
  } catch (e) {
    // Best effort.
  }
}

function startThreadScrub() {
  scrubThreadNames();
  if (threadScrubTimer === null) {
    try {
      threadScrubTimer = setInterval(scrubThreadNames, 800);
    } catch (e) {
      threadScrubTimer = null;
    }
  }
}

function hookShellCommand(name) {
  addHook(name, {
    onEnter(args) {
      try {
        const cmd = readCString(args[0]);
        if (cmd !== null) {
          const trimmed = cmd.trim();
          if (/^(\/system\/bin\/)?getenforce$/.test(trimmed)) {
            args[0] = enforcingCommandPtr;
          } else if (/^(\/system\/bin\/)?(getprop|id|whoami)$/.test(trimmed)) {
            args[0] = emptyCommandPtr;
          } else if (isSensitiveCommand(cmd)) {
            args[0] = falseCommandPtr;
          }
        }
      } catch (e) {
        // Leave untouched.
      }
    }
  });
}

// ---------------------------------------------------------------------------
// System properties (native)
// ---------------------------------------------------------------------------

const propKeyByPtr = new Map();
const propValuePtrs = Object.create(null);

function getPropValuePtr(name) {
  let valuePtr = propValuePtrs[name];
  if (!valuePtr) {
    const value = safePropFor(name);
    valuePtr = Memory.allocUtf8String(value === null ? '' : value);
    propValuePtrs[name] = valuePtr;
    keepAlive.push(valuePtr);
  }
  return valuePtr;
}

function primePropertyPointers() {
  const findAddr = sym('__system_property_find');
  if (findAddr === null) return;
  try {
    const findFn = new NativeFunction(findAddr, 'pointer', ['pointer']);
    const keys = Object.keys(SAFE_PROPS);
    for (let i = 0; i < keys.length; i++) {
      const keyBuf = Memory.allocUtf8String(keys[i]);
      const info = findFn(keyBuf);
      if (info !== null && !info.isNull()) {
        propKeyByPtr.set(info.toString(), keys[i]);
      }
    }
  } catch (e) {
    // The find hook still learns pointers for future lookups.
  }
}

function hookPropertyGet() {
  addHook('__system_property_get', {
    onEnter(args) {
      this.key = null;
      this.out = null;
      try {
        this.key = readCString(args[0]);
        this.out = args[1];
      } catch (e) {
        this.key = null;
      }
    },
    onLeave(retval) {
      if (this.key === null || this.out === null || this.out.isNull()) return;
      const value = safePropFor(this.key);
      if (value === null) return;
      try {
        this.out.writeUtf8String(value);
        retval.replace(value.length);
      } catch (e) {
        // Leave the real result if the output buffer cannot be written.
      }
    }
  });
}

function hookPropertyFind() {
  addHook('__system_property_find', {
    onEnter(args) {
      this.key = null;
      try { this.key = readCString(args[0]); } catch (e) { this.key = null; }
    },
    onLeave(retval) {
      if (this.key !== null && safePropFor(this.key) !== null && !retval.isNull()) {
        propKeyByPtr.set(retval.toString(), this.key);
      }
    }
  });
}

let propShim = null;

function hookPropertyReadCallback() {
  if (rawMalloc === null || rawFree === null) return;

  if (propShim === null) {
    propShim = new NativeCallback(function (cookie, namePtr, valuePtr, serial) {
      try {
        const origCb = cookie.readPointer();
        const origCookie = cookie.add(Process.pointerSize).readPointer();
        const name = readCString(namePtr);
        let effectiveValue = valuePtr;
        if (name !== null && safePropFor(name) !== null) {
          effectiveValue = getPropValuePtr(name);
        }
        const origFn = new NativeFunction(origCb, 'void', ['pointer', 'pointer', 'pointer', 'uint32']);
        origFn(origCookie, namePtr, effectiveValue, serial);
      } catch (e) {
        // Never let the shim throw into bionic.
      }
    }, 'void', ['pointer', 'pointer', 'pointer', 'uint32']);
    keepAlive.push(propShim);
  }

  addHook('__system_property_read_callback', {
    onEnter(args) {
      this.wrapper = null;
      try {
        const key = propKeyByPtr.get(args[0].toString());
        if (!key || args[1].isNull()) return;
        const wrapper = rawMalloc(Process.pointerSize * 2);
        if (wrapper === null || wrapper.isNull()) return;
        wrapper.writePointer(args[1]);
        wrapper.add(Process.pointerSize).writePointer(args[2]);
        this.wrapper = wrapper;
        args[1] = propShim;
        args[2] = wrapper;
      } catch (e) {
        this.wrapper = null;
      }
    },
    onLeave(retval) {
      if (this.wrapper !== null) {
        try { rawFree(this.wrapper); } catch (e) { /* ignore */ }
      }
    }
  });
}

// ---------------------------------------------------------------------------
// Module list, directory entries and ptrace checks
// ---------------------------------------------------------------------------

let phdrShim = null;

// dl_iterate_phdr: skip the agent and Frida libraries so no module scan can see them.
function hookModuleList() {
  if (rawMalloc === null || rawFree === null) return;
  addHook('dl_iterate_phdr', {
    onEnter(args) {
      this.wrapper = null;
      try {
        if (args[0].isNull()) return;
        if (phdrShim === null) {
          phdrShim = new NativeCallback(function (info, size, data) {
            try {
              const origCb = data.readPointer();
              const origCookie = data.add(Process.pointerSize).readPointer();
              if (!info.isNull()) {
                const namePtr = info.add(Process.pointerSize).readPointer();
                if (!namePtr.isNull()) {
                  const name = namePtr.readUtf8String();
                  if (name !== null && isSuspiciousModuleName(name)) return 0;
                }
              }
              const origFn = new NativeFunction(origCb, 'int', ['pointer', 'ulong', 'pointer']);
              return origFn(info, size, origCookie);
            } catch (e) {
              return 0;
            }
          }, 'int', ['pointer', 'ulong', 'pointer']);
          keepAlive.push(phdrShim);
        }
        const wrapper = rawMalloc(Process.pointerSize * 2);
        if (wrapper === null || wrapper.isNull()) return;
        wrapper.writePointer(args[0]);
        wrapper.add(Process.pointerSize).writePointer(args[1]);
        this.wrapper = wrapper;
        args[0] = phdrShim;
        args[1] = wrapper;
      } catch (e) {
        this.wrapper = null;
      }
    },
    onLeave(retval) {
      if (this.wrapper !== null) {
        try { rawFree(this.wrapper); } catch (e) { /* ignore */ }
      }
    }
  });
}

// ptrace(PTRACE_TRACEME): anti-debug checks get the "not traced" answer.
function hookPtraceCheck() {
  addHook('ptrace', {
    onEnter(args) {
      this.traceme = false;
      try { this.traceme = args[0].toInt32() === 0; } catch (e) { /* ignore */ }
    },
    onLeave(retval) {
      if (this.traceme) {
        try { retval.replace(ptr(0)); } catch (e) { /* ignore */ }
      }
    }
  });
}

// getdents64: remove root-tool and Frida names from directory listings.
function hookDirectoryEntries() {
  addHook('getdents64', {
    onEnter(args) {
      this.buf = args[1];
    },
    onLeave(retval) {
      try {
        const n = retval.toInt32();
        if (n <= 0 || this.buf.isNull()) return;
        const buf = this.buf;
        let out = 0;
        let off = 0;
        while (off + 20 <= n) {
          const reclen = buf.add(off + 16).readU16();
          if (reclen < 20 || off + reclen > n) break;
          const name = buf.add(off + 19).readUtf8String(Math.min(reclen - 19, 255));
          if (name === null || !isHiddenEntryName(name)) {
            if (out !== off) {
              buf.add(out).writeByteArray(buf.add(off).readByteArray(reclen));
            }
            out += reclen;
          }
          off += reclen;
        }
        if (out !== n) retval.replace(ptr(out));
      } catch (e) {
        // Unexpected layout: leave the kernel result untouched.
      }
    }
  });
}

// ---------------------------------------------------------------------------
// RootBeer native library (loaded lazily by apps that use RootBeer)
// ---------------------------------------------------------------------------

const replacedRootBeerExports = new Set();

function hookRootBeerModule(module) {
  try {
    const addr = module.findExportByName('Java_com_scottyab_rootbeer_RootBeerNative_checkForRoot');
    if (addr === null) return;
    const key = addr.toString();
    if (replacedRootBeerExports.has(key)) return;
    const replacement = new NativeCallback(function (env, thiz, paths) {
      return 0;
    }, 'int', ['pointer', 'pointer', 'pointer']);
    keepAlive.push(replacement);
    Interceptor.replace(addr, replacement);
    replacedRootBeerExports.add(key);
  } catch (e) {
    // Not a RootBeer library, or the export could not be replaced.
  }
}

function installModuleObserver() {
  try {
    Process.attachModuleObserver({
      onAdded(module) {
        hookRootBeerModule(module);
      }
    });
  } catch (e) {
    // Java-level RootBeer hooks still apply.
  }
}

// ---------------------------------------------------------------------------
// Java hooks
// ---------------------------------------------------------------------------

const SUSPECT_PACKAGES = new Set([
  // D4xton's Bypass hides itself from package scans in the target process.
  'com.d4xton.bypass',
  'com.d4xton.bypass.debug',
  'com.c3ck.bypass',
  // Frida packages that a root check may look for.
  're.frida.server',
  'com.frida.server',
  // Root managers and superuser apps.
  'com.noshufou.android.su',
  'com.noshufou.android.su.elite',
  'eu.chainfire.supersu',
  'eu.chainfire.supersu.pro',
  'com.koushikdutta.superuser',
  'com.thirdparty.superuser',
  'com.yellowes.su',
  'me.phh.superuser',
  'com.topjohnwu.magisk',
  'com.topjohnwu.magisk.debug',
  'io.github.vvb2060.magisk',
  'io.github.huskydg.magisk',
  'com.kingroot.kinguser',
  'com.kingo.root',
  'com.smedialink.oneclickroot',
  'com.zhiqupk.root.global',
  'com.alephzain.framaroot',
  'me.weishu.kernelsu',
  'me.weishu.kernelsu.next',
  'com.rifsxd.ksunext',
  'com.sukisu.ultra',
  'com.sukisu.nova',
  'com.sukisu.nova.debug',
  'me.sukisu.ultra',
  'org.sukisu.manager',
  'com.raspsu.manager',
  'me.raspsu.manager',
  // Kernel Launcher (root manager / kernel flasher installed on the headset).
  'com.kernel.launcher',
  'com.kernel.launcher.debug',
  // Tweak / root-hiding managers that a strict game may flag.
  't1ramisu.app',
  'com.lumi.singularity',
  'com.rootbeergroup.rootbeer',
  'com.derootify.app',
  'me.bmax.apatch',
  'com.dergoogler.mmrl',
  'com.fox2code.mmm',
  // Hook / cloaking managers.
  'de.robv.android.xposed.installer',
  'org.lsposed.manager',
  'com.solohsu.android.edxp.manager',
  'org.meowcat.edxposed.manager',
  'com.saurik.substrate',
  'com.devadvance.rootcloak',
  'com.devadvance.rootcloakplus',
  'com.amphoras.hidemyroot',
  'com.amphoras.hidemyrootadfree',
  'com.formyhm.hideroot',
  'com.formyhm.hiderootPremium',
  'com.zachspong.temprootremovejb',
  // Apps RootBeer treats as root-related.
  'com.dimonvideo.luckypatcher',
  'com.chelpus.lackypatch',
  'com.chelpus.luckypatcher',
  'com.android.vending.billing.InAppBillingService.LUCK',
  'com.android.vending.billing.InAppBillingService.COIN',
  'com.android.vending.billing.InAppBillingService.LACK',
  'com.android.vending.billing.InAppBillingService.LOCK',
  'com.koushikdutta.rommanager',
  'com.koushikdutta.rommanager.license',
  'com.ramdroid.appquarantine',
  'com.ramdroid.appquarantinepro',
  'com.blackmartalpha',
  'org.blackmart.market',
  'com.allinone.free',
  'com.repodroid.app',
  'org.creeplays.hack',
  'com.baseappfull.fwd',
  'com.zmapp',
  'com.dv.marketmod.installer',
  'org.mobilism.android',
  'com.android.wp.net.log',
  'com.android.camera.update',
  'cc.madkite.freedom',
  'com.xmodgame',
  'com.cih.game_cih',
  'com.charles.lpoqasert',
  'catch_.me_.if_.you_.can_'
]);

function installJavaGroupHooks() {
  let groups = 0;

  function group(label, fn) {
    try {
      fn();
      groups++;
    } catch (e) {
      stats.failed.push('java:' + label + ': ' + (e && e.message ? e.message : String(e)));
    }
  }

  // --- Build fields -------------------------------------------------------
  group('Build', function () {
    const Build = Java.use('android.os.Build');
    try {
      const tags = Build.TAGS.value;
      if (tags !== null && String(tags).indexOf('test-keys') !== -1) {
        Build.TAGS.value = 'release-keys';
      }
    } catch (e) { /* leave alone if the field cannot be changed */ }
    try {
      const fp = Build.FINGERPRINT.value;
      if (fp !== null && String(fp).indexOf('test-keys') !== -1) {
        Build.FINGERPRINT.value = String(fp).replace(/test-keys/g, 'release-keys');
      }
    } catch (e) { /* ignore */ }
    try {
      if (Build.TYPE.value !== null && String(Build.TYPE.value) !== 'user') {
        Build.TYPE.value = 'user';
      }
    } catch (e) { /* ignore */ }
  });

  // --- android.os.SystemProperties ----------------------------------------
  group('SystemProperties', function () {
    const SP = Java.use('android.os.SystemProperties');

    if (SP.get !== undefined) {
      SP.get.overloads.forEach(function (ov) {
        ov.implementation = function () {
          try {
            if (arguments.length > 0 && arguments[0] !== null) {
              const safe = safePropFor(String(arguments[0]));
              if (safe !== null) return safe;
            }
          } catch (e) { /* fall through */ }
          return ov.apply(this, arguments);
        };
      });
    }

    ['getInt', 'getLong', 'getBoolean'].forEach(function (methodName) {
      if (SP[methodName] === undefined) return;
      SP[methodName].overloads.forEach(function (ov) {
        ov.implementation = function () {
          try {
            if (arguments.length > 0 && arguments[0] !== null) {
              const key = String(arguments[0]);
              const value = safePropFor(key);
              if (value !== null) {
                if (methodName === 'getBoolean') {
                  return value === '1' || value === 'true';
                }
                const parsed = parseInt(value, 10);
                if (isNaN(parsed)) {
                  return arguments.length > 1 ? arguments[1] : 0;
                }
                return parsed;
              }
            }
          } catch (e) { /* fall through */ }
          return ov.apply(this, arguments);
        };
      });
    });
  });

  // --- java.io.File -------------------------------------------------------
  group('File', function () {
    const File = Java.use('java.io.File');

    function absolute(file) {
      try { return String(file.getAbsolutePath()); } catch (e) { return ''; }
    }

    function hidden(file) {
      return isSensitivePath(absolute(file));
    }

    File.exists.implementation = function () {
      return hidden(this) ? false : this.exists();
    };
    File.isFile.implementation = function () {
      return hidden(this) ? false : this.isFile();
    };
    File.isDirectory.implementation = function () {
      return hidden(this) ? false : this.isDirectory();
    };
    File.canRead.implementation = function () {
      return hidden(this) ? false : this.canRead();
    };
    File.canExecute.implementation = function () {
      return hidden(this) ? false : this.canExecute();
    };
    File.canWrite.implementation = function () {
      const path = absolute(this);
      if (isSensitivePath(path) || isReadOnlySystemPath(path)) return false;
      return this.canWrite();
    };
    File.length.implementation = function () {
      return hidden(this) ? 0 : this.length();
    };

    if (File.list !== undefined) {
      File.list.overloads.forEach(function (ov) {
        ov.implementation = function () {
          const result = ov.apply(this, arguments);
          if (result === null) return null;
          try {
            const base = absolute(this);
            const kept = [];
            for (let i = 0; i < result.length; i++) {
              const name = String(result[i]);
              const full = base.length > 0 ? base + '/' + name : name;
              if (!isSensitivePath(full) && !isSensitivePath(name)) kept.push(result[i]);
            }
            if (kept.length === result.length) return result;
            return Java.array('java.lang.String', kept);
          } catch (e) {
            return result;
          }
        };
      });
    }

    if (File.listFiles !== undefined) {
      File.listFiles.overloads.forEach(function (ov) {
        ov.implementation = function () {
          const result = ov.apply(this, arguments);
          if (result === null) return null;
          try {
            const kept = [];
            for (let i = 0; i < result.length; i++) {
              if (!hidden(result[i])) kept.push(result[i]);
            }
            if (kept.length === result.length) return result;
            return Java.array('java.io.File', kept);
          } catch (e) {
            return result;
          }
        };
      });
    }
  });

  // --- Runtime.exec / ProcessBuilder --------------------------------------
  group('Process execution', function () {
    const Runtime = Java.use('java.lang.Runtime');
    const ProcessBuilder = Java.use('java.lang.ProcessBuilder');
    const IOException = Java.use('java.io.IOException');

    function flattenJavaArgs(args) {
      const parts = [];
      for (let i = 0; i < args.length; i++) {
        const arg = args[i];
        if (arg === null || arg === undefined) continue;
        if (typeof arg === 'string') {
          parts.push(arg);
          continue;
        }
        try {
          const len = arg.length;
          if (typeof len === 'number') {
            for (let j = 0; j < len; j++) parts.push(String(arg[j]));
          }
        } catch (e) {
          // Non-array object arguments (for example File) carry no command text.
        }
      }
      return flattenArgv(parts);
    }

    function deny() {
      throw IOException.$new('Cannot run program: error=2, No such file or directory');
    }

    Runtime.exec.overloads.forEach(function (ov) {
      ov.implementation = function () {
        if (isSensitiveCommand(flattenJavaArgs(arguments))) deny();
        return ov.apply(this, arguments);
      };
    });

    ProcessBuilder.start.implementation = function () {
      let cmd = '';
      try {
        const list = this.command();
        const parts = [];
        const n = list.size();
        for (let i = 0; i < n; i++) parts.push(String(list.get(i)));
        cmd = flattenArgv(parts);
      } catch (e) {
        cmd = String(this.command());
      }
      if (isSensitiveCommand(cmd)) deny();
      return this.start();
    };
  });

  // --- PackageManager -----------------------------------------------------
  group('PackageManager', function () {
    const APM = Java.use('android.app.ApplicationPackageManager');
    const NameNotFound = Java.use('android.content.pm.PackageManager$NameNotFoundException');
    const ArrayList = Java.use('java.util.ArrayList');

    function isSuspect(name) {
      return name !== null && name !== undefined && SUSPECT_PACKAGES.has(String(name));
    }

    const singleMethods = [
      'getPackageInfo', 'getApplicationInfo', 'getPackageUid', 'getPackageGids',
      'getLaunchIntentForPackage', 'getApplicationEnabledSetting',
      'getReceiverInfo', 'getServiceInfo', 'getProviderInfo', 'resolveContentProvider'
    ];

    singleMethods.forEach(function (methodName) {
      if (APM[methodName] === undefined) return;
      APM[methodName].overloads.forEach(function (ov) {
        if (!ov.argumentTypes || ov.argumentTypes.length === 0) return;
        if (ov.argumentTypes[0].className !== 'java.lang.String') return;
        ov.implementation = function () {
          if (isSuspect(arguments[0])) throw NameNotFound.$new(String(arguments[0]));
          return ov.apply(this, arguments);
        };
      });
    });

    function extractPackage(item, kind) {
      try {
        if (kind === 'app') {
          const info = item.applicationInfo;
          if (info !== null) return String(info.packageName.value);
        } else if (kind === 'resolve') {
          const info = item.activityInfo;
          if (info !== null) return String(info.packageName.value);
        } else {
          return String(item.packageName.value);
        }
      } catch (e) {
        // Fall through to not filtered.
      }
      return null;
    }

    function filterList(methodName, kind) {
      if (APM[methodName] === undefined) return;
      APM[methodName].overloads.forEach(function (ov) {
        ov.implementation = function () {
          const list = ov.apply(this, arguments);
          if (list === null) return null;
          try {
            const out = ArrayList.$new();
            const n = list.size();
            for (let i = 0; i < n; i++) {
              const item = list.get(i);
              const pkg = extractPackage(item, kind);
              if (pkg === null || !SUSPECT_PACKAGES.has(pkg)) out.add(item);
            }
            return out;
          } catch (e) {
            return list;
          }
        };
      });
    }

    filterList('getInstalledPackages', 'pkg');
    filterList('getInstalledApplications', 'app');
    filterList('queryIntentActivities', 'resolve');
    filterList('queryIntentServices', 'resolve');
  });

  // --- ActivityManager: running processes, services and tasks -------------
  group('ActivityManager', function () {
    const AM = Java.use('android.app.ActivityManager');
    const ArrayList = Java.use('java.util.ArrayList');

    function isSuspectRunning(text) {
      if (text === null || text === undefined) return false;
      const value = String(text);
      if (SUSPECT_PACKAGES.has(value)) return true;
      const pkg = value.split('/')[0];
      if (SUSPECT_PACKAGES.has(pkg)) return true;
      return isSuspiciousText(value) || /magisk|kernelsu|sukisu|raspsu|apatch|shamiko|zygisk|ksu/i.test(value);
    }

    function filterList(methodName, readName) {
      if (AM[methodName] === undefined) return;
      AM[methodName].overloads.forEach(function (ov) {
        ov.implementation = function () {
          const list = ov.apply(this, arguments);
          if (list === null) return null;
          try {
            const out = ArrayList.$new();
            const n = list.size();
            let dropped = 0;
            for (let i = 0; i < n; i++) {
              const item = list.get(i);
              let name = null;
              try { name = String(readName(item)); } catch (e) { name = null; }
              if (name === null || !isSuspectRunning(name)) out.add(item);
              else dropped++;
            }
            return dropped === 0 ? list : out;
          } catch (e) {
            return list;
          }
        };
      });
    }

    filterList('getRunningAppProcesses', function (item) { return item.processName.value; });
    filterList('getRunningServices', function (item) {
      return String(item.serviceInfo.packageName.value) + '/' + String(item.serviceInfo.name.value);
    });
    filterList('getRunningTasks', function (item) {
      return String(item.baseActivity.packageName.value) + '/' + String(item.baseActivity.className.value);
    });
  });

  // --- Settings.Global / Settings.Secure ----------------------------------
  group('Settings', function () {
    ['android.provider.Settings$Global', 'android.provider.Settings$Secure'].forEach(function (className) {
      try {
        const SettingsClass = Java.use(className);
        if (SettingsClass.getInt !== undefined) {
          SettingsClass.getInt.overloads.forEach(function (ov) {
            if (ov.argumentTypes.length < 2) return;
            ov.implementation = function () {
              const key = arguments[1] !== null && arguments[1] !== undefined ? String(arguments[1]) : '';
              if (key === 'adb_enabled' || key === 'development_settings_enabled') return 0;
              return ov.apply(this, arguments);
            };
          });
        }
        if (SettingsClass.getString !== undefined) {
          SettingsClass.getString.overloads.forEach(function (ov) {
            if (ov.argumentTypes.length < 2) return;
            ov.implementation = function () {
              const key = arguments[1] !== null && arguments[1] !== undefined ? String(arguments[1]) : '';
              if (key === 'adb_enabled' || key === 'development_settings_enabled') return '0';
              return ov.apply(this, arguments);
            };
          });
        }
      } catch (e) {
        // Settings.Secure / Global differ slightly between OS versions.
      }
    });
  });

  // --- RootBeer library (Java layer) --------------------------------------
  let rootBeerGroups = 0;
  try {
    const RootBeer = Java.use('com.scottyab.rootbeer.RootBeer');
    const falseMethods = [
      'isRooted', 'isRootedWithoutBusyBoxCheck', 'isRootedWithBusyBoxCheck',
      'detectTestKeys', 'detectRootManagementApps', 'detectPotentiallyDangerousApps',
      'detectRootCloakingApps', 'checkForSuBinary', 'checkForMagiskBinary',
      'checkForBusyBoxBinary', 'checkForBinary', 'checkForDangerousProps',
      'checkForRWPaths', 'checkSuExists', 'checkForRootNative'
    ];
    falseMethods.forEach(function (methodName) {
      if (RootBeer[methodName] === undefined) return;
      RootBeer[methodName].overloads.forEach(function (ov) {
        ov.implementation = function () { return false; };
      });
      rootBeerGroups++;
    });
  } catch (e) {
    // RootBeer is optional; most games do not include it.
  }
  try {
    const RootBeerNative = Java.use('com.scottyab.rootbeer.RootBeerNative');
    if (RootBeerNative.checkForRoot !== undefined) {
      RootBeerNative.checkForRoot.overloads.forEach(function (ov) {
        ov.implementation = function () { return 0; };
      });
      rootBeerGroups++;
    }
  } catch (e) {
    // Not present.
  }
  if (rootBeerGroups > 0) groups++;

  // --- Common root-check libraries (libsu, RootTools, libsuperuser) -------
  let rootLibHooks = 0;
  const rootLibTargets = [
    ['com.topjohnwu.superuser.Shell', ['isAppGrantedRoot']],
    ['com.stericson.RootTools.RootTools', ['isRootAvailable', 'isAccessGiven']],
    ['com.stericson.RootShell.RootShell', ['isRootAvailable', 'isAccessGiven']],
    ['eu.chainfire.libsuperuser.Shell', ['available']]
  ];
  rootLibTargets.forEach(function (entry) {
    let Cls = null;
    try { Cls = Java.use(entry[0]); } catch (e) { Cls = null; }
    if (Cls === null) return;
    entry[1].forEach(function (methodName) {
      if (Cls[methodName] === undefined) return;
      try {
        Cls[methodName].overloads.forEach(function (ov) {
          const returnType = ov.returnType ? ov.returnType.className : '';
          ov.implementation = function () {
            try {
              if (returnType === 'java.lang.Boolean') {
                return Java.use('java.lang.Boolean').FALSE.value;
              }
              if (returnType === 'boolean') return false;
            } catch (e) { /* fall through */ }
            return ov.apply(this, arguments);
          };
        });
        rootLibHooks++;
      } catch (e) { /* leave this method alone */ }
    });
  });
  if (rootLibHooks > 0) groups++;

  stats.javaHooks = groups;
  scrubThreadNames();
  sendEvent('ready', { javaHooks: groups, failedCount: stats.failed.length });
}

let javaAttempts = 0;

function startJavaHooks() {
  try {
    if (!Java.available) {
      javaAttempts++;
      if (javaAttempts <= 20) {
        setTimeout(startJavaHooks, 500);
      } else {
        sendEvent('java-unavailable');
      }
      return;
    }
    Java.perform(function () {
      try {
        installJavaGroupHooks();
      } catch (e) {
        sendEvent('java-failed', { message: e && e.message ? e.message : String(e) });
      }
    });
  } catch (e) {
    // Very early in a spawned process the ART VM may not be visible yet.
    javaAttempts++;
    if (javaAttempts <= 20) {
      setTimeout(startJavaHooks, 500);
    } else {
      sendEvent('java-failed', { message: e && e.message ? e.message : String(e) });
    }
  }
}

// ---------------------------------------------------------------------------
// Native hook installation
// ---------------------------------------------------------------------------

function installNativeHooks() {
  primePropertyPointers();

  // File opens (including FORTIFY variants).
  ['open', 'open64', '__open_2'].forEach(function (name) { hookOpen(name, 0, -1); });
  ['openat', 'openat64', '__openat_2'].forEach(function (name) { hookOpen(name, 1, 0); });
  ['fopen', 'fopen64'].forEach(hookFopen);

  // Path probes. The "*at" family has a dirfd in argument 0.
  ['access', 'stat', 'stat64', 'lstat', 'lstat64', '__xstat', '__lxstat',
    'statfs', 'statfs64'].forEach(function (name) {
    hookDenyPath(name, 0, 'int', -1);
  });
  ['faccessat', 'faccessat2', 'fstatat', 'fstatat64', 'newfstatat',
    '__fxstatat', '__fxstatat64', 'statx'].forEach(function (name) {
    hookDenyPath(name, 1, 'int', 0);
  });
  ['opendir', 'realpath'].forEach(function (name) {
    hookDenyPath(name, 0, 'ptr', -1);
  });
  hookReadlink('readlink', 0, 1, -1);
  hookReadlink('readlinkat', 1, 2, 0);

  // Thread names straight from the kernel (PR_SET_NAME/PR_GET_NAME + pthread).
  hookThreadNames();
  startThreadScrub();

  // Root-locating shell commands.
  ['system', 'popen'].forEach(hookShellCommand);
  ['execve', 'execv', 'execvp', 'execvpe', 'execl', 'execlp'].forEach(hookExec);
  ['posix_spawn', 'posix_spawnp'].forEach(hookPosixSpawn);

  // System properties, including libbase's find + read_callback path.
  hookPropertyGet();
  hookPropertyFind();
  hookPropertyReadCallback();

  // Module lists, directory listings and anti-debug checks.
  hookModuleList();
  hookDirectoryEntries();
  hookPtraceCheck();

  installModuleObserver();
}

(function bootstrap() {
  try {
    installNativeHooks();
  } catch (e) {
    stats.failed.push('native:install: ' + (e && e.message ? e.message : String(e)));
  }

  sendEvent('boot', {
    nativeHooks: stats.nativeHooks,
    javaHooks: stats.javaHooks,
    mountsRedirected: stats.mountsRedirected,
    missingCount: stats.missing.length,
    failedCount: stats.failed.length,
    failed: stats.failed.slice(0, 6)
  });

  // The host resumes a spawned app, then sends a "go" message. Touching the
  // Java bridge before resume blocks inside ART while the app is still gated,
  // so wait for "go" (with a safety fallback for other loaders).
  let javaHooksStarted = false;
  function beginJavaHooks() {
    if (javaHooksStarted) return;
    javaHooksStarted = true;
    startJavaHooks();
  }
  recv('go', function () {
    beginJavaHooks();
  });
  setTimeout(beginJavaHooks, 6000);
})();
