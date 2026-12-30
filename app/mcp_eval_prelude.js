// KRW Engine MCP eval_js prelude (JavaScriptCore).
// Native functions installed by app/mcp_eval_js.m:
//   __kre_log(level,message), __kre_sleep(ms)
//   __krw_ready/__krw_base/__krw_slide/__krw_last_error,
//   __krw_read(addrHex,len)/__krw_readInt(addrHex,size),
//   __krw_write(addrHex,hex)/__krw_writeInt(addrHex,value,size)
//   __app_class/__app_classList/__app_sel/__app_nsstr/__app_responds/
//   __app_dlopen/__app_dlsym/__app_msg
//   __sb_class/__sb_sel/__sb_responds/__sb_nsstr/__sb_msg/
//   __sb_callName/__sb_dlopen/__sb_malloc/__sb_free/__sb_write/__sb_read/
//   __sb_readInt/__sb_classList/__sb_nsvalueRect/__sb_makeWindow/
//   __sb_release/__sb_retain/__sb_lastOk/__sb_lastMainOk/__sb_sessionActive
//
// Pointers are exchanged as 0x-prefixed hex strings (64-bit safe); integer
// arguments may be numbers, hex strings or BigInt.
(function (G) {
  'use strict';

  function s(v) {
    return (v === undefined || v === null) ? '' : String(v);
  }

  function trim(v) {
    return s(v).replace(/^\s+|\s+$/g, '');
  }

  function toHex(v) {
    if (typeof v === 'bigint') return '0x' + v.toString(16);
    if (typeof v === 'number') {
      if (!isFinite(v)) return '0x0';
      var n = Math.trunc(v);
      if (n < 0) n = 0;
      if (typeof BigInt === 'function') {
        try { return '0x' + BigInt(n).toString(16); } catch (e) { return '0x0'; }
      }
      return '0x' + n.toString(16);
    }
    if (typeof v === 'string') {
      var t = trim(v);
      if (/^0[xX][0-9a-fA-F]+$/.test(t)) return '0x' + t.slice(2).toLowerCase();
      if (/^[0-9]+$/.test(t)) {
        if (typeof BigInt === 'function') {
          try { return '0x' + BigInt(t).toString(16); } catch (e) {}
        }
        return '0x' + Number(t).toString(16);
      }
      if (/^[0-9a-fA-F]+$/.test(t)) return '0x' + t.toLowerCase();
      return '0x0';
    }
    return '0x0';
  }

  function arg(v) {
    if (typeof v === 'bigint') return '0x' + v.toString(16);
    if (v === undefined || v === null) return 0;
    return v;
  }

  function selArg(v) {
    if (typeof v === 'bigint') return '0x' + v.toString(16);
    if (typeof v === 'number') return '0x' + Math.trunc(v).toString(16);
    if (typeof v === 'string') {
      var t = trim(v);
      if (/^0[xX][0-9a-fA-F]+$/.test(t)) return '0x' + t.slice(2).toLowerCase();
      return v;
    }
    return s(v);
  }

  function bytesToHex(data) {
    if (typeof data === 'string') {
      var t = data.replace(/\s+/g, '');
      if (t.slice(0, 2) === '0x' || t.slice(0, 2) === '0X') t = t.slice(2);
      if (!/^[0-9a-fA-F]*$/.test(t)) throw new Error('invalid hex bytes: non-hex character');
      if ((t.length % 2) !== 0) throw new Error('invalid hex bytes: odd length');
      return t.toLowerCase();
    }
    if (typeof ArrayBuffer !== 'undefined' && data instanceof ArrayBuffer) {
      data = new Uint8Array(data);
    }
    if (typeof ArrayBuffer !== 'undefined' && ArrayBuffer.isView &&
        ArrayBuffer.isView(data)) {
      var u8 = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
      var out = '';
      for (var i = 0; i < u8.length; i++) {
        var h = u8[i].toString(16);
        out += h.length < 2 ? '0' + h : h;
      }
      return out;
    }
    if (Object.prototype.toString.call(data) === '[object Array]') {
      var out2 = '';
      for (var j = 0; j < data.length; j++) {
        var b = Number(data[j]);
        if (!isFinite(b) || b < 0 || b > 255) {
          throw new Error('invalid byte at index ' + j + ': ' + data[j]);
        }
        var h2 = (b & 0xff).toString(16);
        out2 += h2.length < 2 ? '0' + h2 : h2;
      }
      return out2;
    }
    throw new Error('bytes must be a hex string, Array, ArrayBuffer or TypedArray');
  }

  function hexToArray(hex) {
    var t = s(hex).replace(/\s+/g, '');
    if (t.slice(0, 2) === '0x' || t.slice(0, 2) === '0X') t = t.slice(2);
    var out = [];
    for (var i = 0; i + 1 < t.length; i += 2) {
      out.push(parseInt(t.substr(i, 2), 16));
    }
    return out;
  }

  function joinArgs(args) {
    var parts = [];
    for (var i = 0; i < args.length; i++) parts.push(s(args[i]));
    return parts.join(' ');
  }

  G.hex = toHex;
  G.toHex = toHex;
  G.unhex = hexToArray;
  G.bytesToHex = bytesToHex;

  G.log = function () { __kre_log('log', joinArgs(arguments)); };
  G.print = G.log;
  G.console = {
    log: function () { __kre_log('log', joinArgs(arguments)); },
    info: function () { __kre_log('info', joinArgs(arguments)); },
    warn: function () { __kre_log('warn', joinArgs(arguments)); },
    error: function () { __kre_log('error', joinArgs(arguments)); },
    debug: function () { __kre_log('debug', joinArgs(arguments)); }
  };
  G.sleep_ms = function (ms) { return __kre_sleep(Number(ms)); };

  G.krw = {
    ready: function () { return __krw_ready(); },
    base: function () { return __krw_base(); },
    slide: function () { return __krw_slide(); },
    lastError: function () { return __krw_last_error(); },
    info: function () {
      return { ready: __krw_ready(), base: __krw_base(), slide: __krw_slide(),
               lastError: __krw_last_error() };
    },
    read: function (addr, len, opts) {
      var h = __krw_read(toHex(addr), Math.trunc(Number(len)));
      if (opts === 'array' || (opts && opts.array)) return hexToArray(h);
      return h;
    },
    readBytes: function (addr, len) {
      return hexToArray(__krw_read(toHex(addr), Math.trunc(Number(len))));
    },
    read8: function (addr) { return __krw_readInt(toHex(addr), 1); },
    read16: function (addr) { return __krw_readInt(toHex(addr), 2); },
    read32: function (addr) { return __krw_readInt(toHex(addr), 4); },
    read64: function (addr) { return __krw_readInt(toHex(addr), 8); },
    write: function (addr, data) { return __krw_write(toHex(addr), bytesToHex(data)); },
    writeBytes: function (addr, data) { return __krw_write(toHex(addr), bytesToHex(data)); },
    write8: function (addr, val) { return __krw_writeInt(toHex(addr), arg(val), 1); },
    write16: function (addr, val) { return __krw_writeInt(toHex(addr), arg(val), 2); },
    write32: function (addr, val) { return __krw_writeInt(toHex(addr), arg(val), 4); },
    write64: function (addr, val) { return __krw_writeInt(toHex(addr), arg(val), 8); }
  };

  G.app = {
    class: function (name) { return __app_class(s(name)); },
    classList: function (filter) {
      return __app_classList(filter === undefined || filter === null ? '' : s(filter));
    },
    findClasses: function (filter) {
      return __app_classList(filter === undefined || filter === null ? '' : s(filter));
    },
    sel: function (name) { return __app_sel(s(name)); },
    nsstr: function (str) { return __app_nsstr(s(str)); },
    nsstring: function (str) { return __app_nsstr(s(str)); },
    responds: function (obj, sel) { return __app_responds(toHex(obj), s(sel)); },
    dlopen: function (path, flags) {
      return __app_dlopen(s(path), flags === undefined ? 2 : Number(flags));
    },
    dlsym: function (name) { return __app_dlsym(s(name)); },
    msg: function (obj, sel, a1, a2, a3, a4) {
      return __app_msg(toHex(obj), selArg(sel), arg(a1), arg(a2), arg(a3), arg(a4));
    }
  };

  G.sb = {
    class: function (name) { return __sb_class(s(name)); },
    sel: function (name) { return __sb_sel(s(name)); },
    responds: function (obj, sel) { return __sb_responds(toHex(obj), s(sel)); },
    nsstr: function (str) { return __sb_nsstr(s(str)); },
    nsstring: function (str) { return __sb_nsstr(s(str)); },
    msg: function (obj, sel, a0, a1, a2, a3) {
      return __sb_msg(0, toHex(obj), selArg(sel), arg(a0), arg(a1), arg(a2), arg(a3));
    },
    msgMain: function (obj, sel, a0, a1, a2, a3) {
      return __sb_msg(1, toHex(obj), selArg(sel), arg(a0), arg(a1), arg(a2), arg(a3));
    },
    callName: function (name, args, timeout) {
      var list = [];
      if (args) {
        for (var i = 0; i < args.length && i < 8; i++) list.push(arg(args[i]));
      }
      return __sb_callName(s(name), JSON.stringify(list),
                           timeout === undefined ? 5 : Number(timeout));
    },
    dlopen: function (path, flags) {
      return __sb_dlopen(s(path), flags === undefined ? 2 : Number(flags));
    },
    malloc: function (size) { return __sb_malloc(Math.trunc(Number(size))); },
    free: function (addr) { return __sb_free(toHex(addr)); },
    write: function (addr, data) { return __sb_write(toHex(addr), bytesToHex(data)); },
    read: function (addr, len, opts) {
      var h = __sb_read(toHex(addr), Math.trunc(Number(len)));
      if (opts === 'array' || (opts && opts.array)) return hexToArray(h);
      return h;
    },
    readBytes: function (addr, len) {
      return hexToArray(__sb_read(toHex(addr), Math.trunc(Number(len))));
    },
    read8: function (addr) { return __sb_readInt(toHex(addr), 1); },
    read16: function (addr) { return __sb_readInt(toHex(addr), 2); },
    read32: function (addr) { return __sb_readInt(toHex(addr), 4); },
    read64: function (addr) { return __sb_readInt(toHex(addr), 8); },
    classList: function (filter, max) {
      return __sb_classList(filter === undefined || filter === null ? '' : s(filter),
                            max === undefined ? 0 : Math.trunc(Number(max)));
    },
    findClasses: function (filter, max) {
      return __sb_classList(filter === undefined || filter === null ? '' : s(filter),
                            max === undefined ? 0 : Math.trunc(Number(max)));
    },
    nsvalueRect: function (x, y, w, h) {
      return __sb_nsvalueRect(Number(x), Number(y), Number(w), Number(h));
    },
    makeWindow: function (opts) { return __sb_makeWindow(JSON.stringify(opts || {})); },
    release: function (obj) { return __sb_release(toHex(obj)); },
    retain: function (obj) { return __sb_retain(toHex(obj)); },
    lastOk: function () { return __sb_lastOk(); },
    lastMainOk: function () { return __sb_lastMainOk(); },
    sessionActive: function () { return __sb_sessionActive(); }
  };

  G.__kreDescribe = function (v) {
    var t = typeof v;
    if (v === null) return JSON.stringify({ type: 'null', text: 'null' });
    if (t === 'undefined') return JSON.stringify({ type: 'undefined', text: 'undefined' });
    if (t === 'string') return JSON.stringify({ type: 'string', text: v });
    if (t === 'number' || t === 'boolean') {
      return JSON.stringify({ type: t, text: String(v) });
    }
    if (t === 'bigint') return JSON.stringify({ type: 'bigint', text: v.toString() });
    if (t === 'function') return JSON.stringify({ type: 'function', text: String(v) });
    try {
      var j = JSON.stringify(v);
      if (j !== undefined) return JSON.stringify({ type: 'object', text: j, json: true });
    } catch (e) {}
    try {
      return JSON.stringify({ type: 'object', text: String(v) });
    } catch (e2) {
      return JSON.stringify({ type: 'object', text: '[unprintable]' });
    }
  };
})(this);
