/* h5gg_shim.js
 * Injected into H5GG HTML pages served by the app's loopback HTTP server
 * (http://127.0.0.1:<port>/ui/...). Replaces H5GG's native JSExport `h5gg`
 * object with a synchronous XMLHttpRequest bridge to POST /h5gg.
 * The returned values follow the H5GG JavaScript API contract (h5gg.*);
 * h5ggBridge exposes raw calls/status for debugging and the selftest page.
 */
(function () {
  if (window.__h5ggBridgeShim) return;
  window.__h5ggBridgeShim = true;

  var BASE = String(window.__H5GG_BASE__ || location.origin || 'http://127.0.0.1').replace(/\/+$/, '');
  var PAGE = window.__H5GG_PAGE__ || 'unknown';
  window.h5gg_internel_version = 7.9;
  var lastErrorText = '';
  var AUTO = Number(window.__H5GG_AUTO_HIDE__) || 0;
  try {
    if (AUTO > 0) {
      sessionStorage.setItem('__h5gg_auto_hide', String(AUTO));
    } else {
      var storedAuto = Number(sessionStorage.getItem('__h5gg_auto_hide')) || 0;
      if (storedAuto > 0) AUTO = storedAuto;
    }
  } catch (e) {}

  function s(v) { return (v === undefined || v === null) ? '' : String(v); }
  function enc(v) { return encodeURIComponent(s(v)); }
  function beacon(path, query) {
    try {
      var img = new Image();
      img.src = BASE + path + (query ? ('?' + query) : '');
    } catch (e) {}
  }
  function callRaw(cmd, args) {
    try {
      var x = new XMLHttpRequest();
      x.open('POST', BASE + '/h5gg', false);
      x.setRequestHeader('Content-Type', 'application/json');
      x.send(JSON.stringify({ cmd: cmd, args: args || [] }));
      if (x.status < 200 || x.status >= 300) {
        lastErrorText = 'http ' + x.status;
        return null;
      }
      var parsed = JSON.parse(x.responseText);
      return parsed;
    } catch (e) {
      lastErrorText = String(e && e.message ? e.message : e);
      return null;
    }
  }
  function h5(name, args) { return callRaw('h5gg.' + name, args); }
  function getScriptsCatalog() {
    try {
      var x = new XMLHttpRequest();
      x.open('GET', BASE + '/ui/scripts', false);
      x.send();
      if (x.status >= 200 && x.status < 300) {
        return JSON.parse(x.responseText);
      }
      lastErrorText = 'scripts http ' + x.status;
    } catch (e) {
      lastErrorText = String(e && e.message ? e.message : e);
    }
    return null;
  }
  function log(msg) {
    try { callRaw('h5gg.overlayLog', ['[' + PAGE + '] ' + s(msg)]); } catch (e) {}
  }

  // readiness beacon for the app log (proves WebContent JS + shim executed)
  beacon('/ready', 'page=' + enc(PAGE) + '&shim=1');

  // in-page toast instead of blocking native alert dialogs
  function toast(msg) {
    try {
      var el = document.getElementById('__h5gg_toast');
      if (!el) {
        el = document.createElement('div');
        el.id = '__h5gg_toast';
        el.style.cssText = 'position:fixed;left:50%;bottom:24px;transform:translateX(-50%);max-width:82%;padding:8px 12px;border-radius:10px;background:rgba(20,20,24,.92);color:#fff;font:12px -apple-system,Menlo,monospace;z-index:2147483647;white-space:pre-wrap;pointer-events:none;text-align:left;';
        (document.body || document.documentElement).appendChild(el);
      }
      el.textContent = s(msg);
      el.style.display = 'block';
      clearTimeout(el.__h5ggToastTimer);
      el.__h5ggToastTimer = setTimeout(function () { el.style.display = 'none'; }, 2800);
    } catch (e) {}
  }
  window.alert = function (msg) { log('alert: ' + s(msg)); toast(msg); };
  window.confirm = function (msg) { log('confirm: ' + s(msg)); return false; };
  window.prompt = function (msg, def) { log('prompt: ' + s(msg)); return def === undefined ? '' : def; };
  window.addEventListener('error', function (ev) {
    log('js error: ' + s(ev.message) + ' @' + s(ev.filename) + ':' + s(ev.lineno));
  });

  // H5GG window/layout UI functions (page-level CSS/JS implementation; the
  // overlay is display-only in this stage so drag/touch/button are logged
  // no-ops).
  var layoutActions = [];
  var windowVisible = true;
  var windowRect = { x: 0, y: 0, w: 0, h: 0 };
  var dragRect = null;
  function applyRect(x, y, w, h) {
    windowRect = { x: Number(x) || 0, y: Number(y) || 0, w: Number(w) || 0, h: Number(h) || 0 };
    if (!window.__H5GG_PANEL__) return;
    try {
      var b = document.body;
      if (!b) return;
      b.style.position = 'fixed';
      b.style.left = windowRect.x + 'px';
      b.style.top = windowRect.y + 'px';
      b.style.width = windowRect.w + 'px';
      b.style.height = windowRect.h + 'px';
    } catch (e) {}
  }
  function setWindowVisible(visible) {
    windowVisible = !!visible;
    try {
      if (document.body) document.body.style.display = windowVisible ? '' : 'none';
    } catch (e) {}
    log('setWindowVisible(' + windowVisible + ')');
    return windowVisible;
  }
  function setWindowRect(x, y, w, h) {
    applyRect(x, y, w, h);
    if (window.__H5GG_PANEL__) {
      log('setWindowRect(' + windowRect.x + ',' + windowRect.y + ',' + windowRect.w + ',' + windowRect.h + ')');
    }
    return windowRect;
  }
  function setWindowDrag(x, y, w, h) {
    dragRect = { x: x, y: y, w: w, h: h };
    log('setWindowDrag(' + [x, y, w, h].join(',') + ') no-op');
    return dragRect;
  }
  function setWindowTouch(touch) {
    log('setWindowTouch(' + !!touch + ') no-op (touch pass-through display-only stage)');
  }
  function getWindowVisible() { return windowVisible; }
  function setButtonImage(img) {
    log('setButtonImage(' + s(img).slice(0, 80) + ') no-op');
    return false;
  }
  function setButtonAction(fn) {
    window.__h5ggButtonAction = (typeof fn === 'function') ? fn : null;
    log('setButtonAction registered=' + (window.__h5ggButtonAction ? 1 : 0));
    return true;
  }
  function runLayout() {
    for (var i = 0; i < layoutActions.length; i++) {
      try { layoutActions[i](window.innerWidth || 0, window.innerHeight || 0); } catch (e) {
        log('layout callback error: ' + s(e));
      }
    }
  }
  function setLayoutAction(cb) {
    if (typeof cb === 'function') {
      layoutActions.push(cb);
      try { cb(window.innerWidth || 0, window.innerHeight || 0); } catch (e) {
        log('layout callback error: ' + s(e));
      }
      log('setLayoutAction registered (' + (window.innerWidth || 0) + 'x' + (window.innerHeight || 0) + ')');
    } else {
      log('setLayoutAction ignored (not a function)');
    }
  }
  function closeMenu() { return setWindowVisible(false); }

  // Viewport / rotation reporting. Every shim-injected page logs its current
  // innerWidth x innerHeight (and outer/screen/dpr/orientation) to the app as
  // [hudhttp] RESIZE, so rotation after the Duo session stops can be verified
  // from the PC via get_logs / hud_http_status.
  var resizeSeq = 0;
  function viewportInfo() {
    var w = window.innerWidth || 0, h = window.innerHeight || 0;
    var ow = window.outerWidth || w, oh = window.outerHeight || h;
    var sw = (window.screen && window.screen.width) || 0;
    var sh = (window.screen && window.screen.height) || 0;
    var dpr = window.devicePixelRatio || 1;
    return {
      w: w, h: h, ow: ow, oh: oh, sw: sw, sh: sh, dpr: dpr,
      orientation: (w > h) ? 'landscape' : 'portrait'
    };
  }
  function sendResize(reason) {
    try {
      var v = viewportInfo();
      resizeSeq++;
      beacon('/resize', 'page=' + enc(PAGE) + '&w=' + v.w + '&h=' + v.h +
        '&ow=' + v.ow + '&oh=' + v.oh + '&sw=' + v.sw + '&sh=' + v.sh +
        '&dpr=' + enc(v.dpr) + '&orientation=' + v.orientation +
        '&reason=' + enc(reason || 'resize') + '&seq=' + resizeSeq);
    } catch (e) {}
  }
  var resizeTimer = 0;
  function onViewportChange(reason) {
    runLayout();
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(function () { sendResize(reason); }, 150);
  }
  window.addEventListener('resize', function () { onViewportChange('resize'); });
  window.addEventListener('orientationchange', function () {
    setTimeout(function () { onViewportChange('orientationchange'); }, 200);
  });
  sendResize('init');

  // Common auto-hide + tick for every shim-injected page (index/menu/script/
  // selftest/fetched HTML). After AUTO seconds the page clears itself to
  // transparent and reports /hide; ticks are sent every 5 s for diagnostics.
  var tickCount = 0;
  var tickTimer = 0;
  var hiddenByAuto = false;
  var pageStartedAt = Date.now();
  function stopTicks() {
    if (tickTimer) {
      clearInterval(tickTimer);
      tickTimer = 0;
    }
  }
  function autoHide(reason) {
    if (hiddenByAuto) return;
    hiddenByAuto = true;
    stopTicks();
    try {
      callRaw('h5gg.overlayLog', ['auto-hide fired page=' + PAGE + ' auto=' + AUTO + ' reason=' + s(reason || 'auto_hide')]);
    } catch (e) {}
    try {
      if (document.body) {
        document.body.innerHTML = '';
        document.body.style.setProperty('display', 'none', 'important');
        document.body.style.setProperty('background', 'transparent', 'important');
        document.body.style.setProperty('background-color', 'transparent', 'important');
        document.body.style.setProperty('box-shadow', 'none', 'important');
      }
      if (document.documentElement) {
        document.documentElement.style.setProperty('background', 'transparent', 'important');
      }
    } catch (e) {}
    try {
      beacon('/hide', 'page=' + enc(PAGE) + '&reason=' + enc(reason || 'auto_hide') + '&auto=' + AUTO + '&n=' + tickCount);
    } catch (e) {}
  }
  tickTimer = setInterval(function () {
    if (hiddenByAuto) return;
    tickCount++;
    beacon('/tick', 'page=' + enc(PAGE) + '&n=' + tickCount + '&up=' +
      Math.floor((Date.now() - pageStartedAt) / 1000) + '&auto=' + AUTO);
  }, 5000);
  if (AUTO > 0) {
    setTimeout(function () { autoHide('auto_hide'); }, AUTO * 1000);
  }

  var h5gg = {
    require: function (minver) {
      log('h5gg.require(' + s(minver) + ') accepted (version-agnostic shim)');
      return true;
    },
    setFloatTolerance: function (v) { h5('setFloatTolerance', [s(v)]); },
    searchNumber: function (value, type, from, to) {
      h5('searchNumber', [s(value), s(type), s(from), s(to)]);
    },
    searchExact: function (value, type, from, to) {
      h5('searchExact', [s(value), s(type), s(from), s(to)]);
    },
    next: function (value, type) { return h5('next', [s(value), s(type)]); },
    searchNearby: function (value, type, range) {
      h5('searchNearby', [s(value), s(type), s(range)]);
    },
    getValue: function (address, type) {
      var r = h5('getValue', [s(address), s(type)]);
      return (r === null || r === undefined) ? '' : String(r);
    },
    setValue: function (address, value, type) {
      return h5('setValue', [s(address), s(value), s(type)]) === true;
    },
    editAll: function (value, type) {
      var n = Number(h5('editAll', [s(value), s(type)]));
      return isNaN(n) ? 0 : n;
    },
    getResults: function (maxCount, skipCount) {
      var r = h5('getResults', [Number(maxCount) || 0, Number(skipCount) || 0]);
      return (r && r.length) ? r : [];
    },
    getResultsCount: function () {
      var n = Number(h5('getResultsCount', []));
      return isNaN(n) ? 0 : n;
    },
    clearResults: function () { h5('clearResults', []); },
    getRangesList: function (filter) {
      var r = h5('getRangesList', [filter === undefined || filter === null ? '' : s(filter)]);
      return (r && r.length) ? r : [];
    },
    getProcList: function (filter) {
      return h5('getProcList', [filter === undefined || filter === null ? '' : s(filter)]);
    },
    setTargetProc: function (pidOrName) {
      return h5('setTargetProc', [s(pidOrName)]) === true;
    },
    getLocalScripts: function () {
      var cat = getScriptsCatalog();
      var rows = [];
      if (cat && cat.scripts && cat.scripts.length) {
        for (var i = 0; i < cat.scripts.length; i++) {
          var r = cat.scripts[i];
          var path = s(r.url_path || '');
          if (!path) {
            path = (/\.js$/i.test(s(r.name)) ? '/ui/script?name=' : '/ui/menu?name=') + enc(r.name);
          }
          rows.push({
            name: s(r.name),
            path: path,
            url: s(r.url || (BASE + path)),
            source: s(r.source || (r['default'] ? 'default' : 'documents')),
            'default': !!r['default'],
            kind: s(r.kind || (/\.js$/i.test(s(r.name)) ? 'js' : 'html'))
          });
        }
        return rows;
      }
      // Fallback when /ui/scripts is unavailable.
      var fallback = h5('getLocalScripts', []);
      if (fallback && fallback.length) {
        for (var j = 0; j < fallback.length; j++) {
          var f = fallback[j];
          var name = s(f.name);
          var url = s(f.url_path || '');
          if (!url) {
            url = (/\.js$/i.test(name) ? '/ui/script?name=' : '/ui/menu?name=') + enc(name);
          }
          rows.push({
            name: name,
            path: s(f.url_path || url),
            url: BASE + url,
            source: s(f.source || 'documents'),
            'default': !!f['default'],
            kind: s(f.kind || (/\.js$/i.test(name) ? 'js' : 'html'))
          });
        }
        return rows;
      }
      return [];
    },
    pickScriptFile: function (cb, types) {
      log('pickScriptFile requested (unsupported in overlay; use Documents/scripts or MCP h5gg_script_put)');
      if (typeof cb === 'function') { try { cb(''); } catch (e) {} }
    },
    loadPlugin: function () { log('loadPlugin unsupported'); return null; },
    makeTweak: function () {
      return 'H5GG bridge overlay: makeTweak is not supported (external kernel R/W engine; no dylib injection)';
    },
    overlayLog: function (msg) { return h5('overlayLog', [s(msg)]); },
    setWindowVisible: function (v) { return setWindowVisible(v); },
    setWindowRect: function (x, y, w, h) { return setWindowRect(x, y, w, h); },
    setWindowDrag: function (x, y, w, h) { return setWindowDrag(x, y, w, h); },
    setWindowTouch: function (t) { setWindowTouch(t); },
    getWindowVisible: getWindowVisible,
    setButtonImage: setButtonImage,
    setButtonAction: setButtonAction,
    setLayoutAction: setLayoutAction,
    closeMenu: closeMenu,
    hud: {
      enable: function () { log('h5gg.hud is not implemented in this stage'); return false; },
      ready: function () { return false; },
      clear: function () {}, box: function () {}, text: function () {}, line: function () {},
      commit: function () { return false; }, startLoop: function () { return null; },
      stopLoop: function () { return false; },
      getSize: function () { return { width: window.innerWidth, height: window.innerHeight }; }
    }
  };
  window.h5gg = h5gg;
  window.h5ggBridge = {
    call: function (cmd, args) { return callRaw(cmd, args); },
    raw: function (cmd, args) { return callRaw(cmd, args); },
    base: BASE,
    page: PAGE,
    viewport: viewportInfo,
    resize: sendResize,
    hide: autoHide,
    autoHideSeconds: function () { return AUTO; },
    lastError: function () {
      var r = callRaw('krw.lastError', []);
      return (r === null || r === undefined) ? lastErrorText : String(r);
    },
    status: function () { return callRaw('krw.status', []) || {}; },
    scripts: getScriptsCatalog,
    log: log
  };
  window.krw = window.h5ggBridge;
  window.setWindowVisible = setWindowVisible;
  window.setWindowRect = setWindowRect;
  window.setWindowDrag = setWindowDrag;
  window.setWindowTouch = setWindowTouch;
  window.getWindowVisible = getWindowVisible;
  window.setButtonImage = setButtonImage;
  window.setButtonAction = setButtonAction;
  window.setLayoutAction = setLayoutAction;
  window.setFloatButton = function () {};
  window.setFloatWindow = function () {};
  window.closeMenu = closeMenu;

  try {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', function () {
        log('h5gg shim loaded page=' + PAGE + ' url=' + location.href);
        sendResize('domcontentloaded');
      });
    } else {
      log('h5gg shim loaded page=' + PAGE + ' url=' + location.href);
      sendResize('domcontentloaded');
    }
  } catch (e) {}
})();
