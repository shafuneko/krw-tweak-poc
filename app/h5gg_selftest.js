/* h5gg_selftest.js - G2 demo/self-test for the H5GG loopback bridge.
 *
 * Uses only the H5GG-compatible `h5gg.*` API (plus h5ggBridge.status/raw for
 * diagnostics) and reports each step to the app as
 *   GET /selftest?step=<name>&ok=<0|1>&...
 * which the loopback server fsync-logs as `[selftest] STEP ...` so the PC can
 * verify G2 without seeing the device screen.
 *
 * Optional query parameters (passed by MCP h5gg_overlay_start):
 *   proc=<name>     target process name (default: Game, then 荒野探検, then SpringBoard)
 *   pid=<pid>       target pid instead of name lookup
 *   attach_by_name=1  call setTargetProc(name) instead of setTargetProc(pid)
 *   value=<v>&type=I32&low=0x...&high=0x...
 *                   explicit known-value search (skips the auto getValue scan)
 *   tolerance=<f>   h5gg.setFloatTolerance value (default 0)
 *
 * Auto mode: getVmRegions -> pick a writable region -> getValue(region.start)
 * -> searchNumber(value, type, region.start, region.end) -> getResults must
 * contain the same address -> getValue readback must equal it -> clearResults.
 */
(function () {
  var params = {};
  try {
    var search = (location.search || '').replace(/^\?/, '');
    if (search) {
      search.split('&').forEach(function (pair) {
        var kv = pair.split('=');
        var k = decodeURIComponent(kv[0] || '');
        var v = decodeURIComponent((kv[1] || '').replace(/\+/g, ' '));
        if (k) params[k] = v;
      });
    }
  } catch (e) {}
  var BASE = String(window.__H5GG_BASE__ || location.origin || 'http://127.0.0.1').replace(/\/+$/, '');
  var box = document.getElementById('selftest-box');
  var lines = [];
  function show(text) {
    lines.push(String(text));
    if (lines.length > 18) lines.shift();
    if (box) box.textContent = lines.join('\n');
  }
  function enc(v) { return encodeURIComponent(String(v === undefined || v === null ? '' : v)); }
  function beacon(step, ok, extra) {
    try {
      var img = new Image();
      img.src = BASE + '/selftest?step=' + enc(step) + '&ok=' + (ok ? 1 : 0) + (extra ? '&' + extra : '');
    } catch (e) {}
  }
  function ready() {
    try {
      var img = new Image();
      img.src = BASE + '/ready?page=selftest&shim=1';
    } catch (e) {}
  }
  function hex(n) { return '0x' + Number(n).toString(16).toUpperCase(); }
  function sameHex(a, b) { return String(a).toLowerCase() === String(b).toLowerCase(); }
  function lastError() {
    try { return h5ggBridge.lastError(); } catch (e) { return String(e); }
  }
  function isWritable(rg) { return (Number(rg.prot) & 2) !== 0; }
  function finish(ok, step, extra) {
    show('G2 selftest ' + (ok ? 'PASS' : 'FAIL') + (step ? ' (' + step + ')' : ''));
    beacon('done', ok, 'failed_step=' + enc(step || '') + (extra ? '&' + extra : ''));
  }

  function run() {
    ready();
    beacon('begin', true, 'ver=' + enc(window.h5gg_internel_version) + '&href=' + enc(location.href));
    show('G2 selftest begin');
    // 1. require (version-agnostic shim)
    var req = h5gg.require(7.9);
    beacon('require', !!req, 'value=' + enc(window.h5gg_internel_version));
    if (!req) { finish(false, 'require'); return; }

    // 2. getProcList
    var procs = h5gg.getProcList();
    var count = (procs && procs.length) ? procs.length : 0;
    if (!count) {
      beacon('proclist', false, 'count=0&err=' + enc(lastError()));
      finish(false, 'proclist');
      return;
    }
    beacon('proclist', true, 'count=' + count);
    show('procs: ' + count);

    // 3. choose target process
    var wantName = params.proc || 'Game';
    var wantPid = params.pid ? Number(params.pid) : 0;
    var target = null;
    var i;
    if (wantPid > 0) {
      for (i = 0; i < procs.length; i++) {
        if (Number(procs[i].pid) === wantPid) { target = procs[i]; break; }
      }
    } else {
      var candidates = [wantName, 'Game', '荒野探検', 'SpringBoard'];
      for (var ni = 0; ni < candidates.length && !target; ni++) {
        var cand = candidates[ni];
        for (i = 0; i < procs.length; i++) {
          if (procs[i].name === cand) { target = procs[i]; break; }
        }
        if (!target) {
          for (i = 0; i < procs.length; i++) {
            if (String(procs[i].name).toLowerCase() === String(cand).toLowerCase()) {
              target = procs[i]; break;
            }
          }
        }
      }
      if (!target && params.proc) {
        for (i = 0; i < procs.length; i++) {
          if (String(procs[i].name).toLowerCase().indexOf(String(params.proc).toLowerCase()) >= 0) {
            target = procs[i]; break;
          }
        }
      }
    }
    if (!target) {
      var sample = [];
      for (i = 0; i < procs.length && i < 16; i++) sample.push(procs[i].name + ':' + procs[i].pid);
      beacon('target', false, 'want=' + enc(wantName) + '&sample=' + enc(sample.join(',')));
      finish(false, 'target');
      show('target not found: ' + wantName);
      return;
    }
    beacon('target', true, 'pid=' + target.pid + '&name=' + enc(target.name));

    // 4. setTargetProc (pid or name)
    var attachArg = params.attach_by_name ? target.name : String(target.pid);
    var attached = h5gg.setTargetProc(attachArg);
    beacon('attach', !!attached, 'arg=' + enc(attachArg) + '&pid=' + target.pid + '&name=' + enc(target.name) + (attached ? '' : '&err=' + enc(lastError())));
    if (!attached) { finish(false, 'attach'); return; }
    show('attached: ' + target.name + '(' + target.pid + ')');

    // write gate must be closed (read-only default)
    var st = h5ggBridge.status();
    var writeEnabled = !!st.writeEnabled;
    beacon('writegate', !writeEnabled, 'writeEnabled=' + (writeEnabled ? 1 : 0) + '&attachedPid=' + enc(st.attachedPid) + '&attachedName=' + enc(st.attachedName));
    if (writeEnabled) { finish(false, 'writegate'); return; }

    // 5. getRangesList (modules 0 = main, all)
    var mainRanges = h5gg.getRangesList('0');
    var allRanges = h5gg.getRangesList();
    var firstRange = (allRanges && allRanges.length) ? allRanges[0] : null;
    beacon('ranges', !!(allRanges && allRanges.length),
      'all=' + (allRanges ? allRanges.length : 0) +
      '&main=' + (mainRanges ? mainRanges.length : 0) +
      '&first=' + enc(firstRange ? (firstRange.name + '@' + firstRange.start + '-' + firstRange.end) : ''));
    if (allRanges && allRanges.length) show('modules: ' + allRanges.length + ' ' + firstRange.name);

    // 6. determine known value + scan window
    var type = (params.type || 'I32').toUpperCase();
    var autoMode = !(params.value !== undefined && params.value !== '');
    var addr = 0, value = params.value, low = params.low, high = params.high;
    var regions = [];
    if (autoMode) {
      var vres = h5ggBridge.call('h5gg.getVmRegions', []);
      if (vres && vres.length) regions = vres;
      if (!regions.length) {
        beacon('value', false, 'err=no-vm-regions&reason=' + enc(lastError()));
        finish(false, 'value');
        return;
      }
      var chosen = null;
      for (i = 0; i < regions.length; i++) {
        var rg = regions[i];
        if (isWritable(rg) && Number(rg.start) >= 0x1000 && Number(rg.end) - Number(rg.start) >= 4) {
          chosen = rg;
          break;
        }
      }
      if (!chosen) {
        beacon('value', false, 'err=no-writable-region&regions=' + regions.length);
        finish(false, 'value');
        return;
      }
      var tried = 0;
      for (i = 0; i < regions.length && tried < 8; i++) {
        var candRg = regions[i];
        if (!isWritable(candRg)) continue;
        var candAddr = Number(candRg.start);
        if (candAddr < 0x1000 || Number(candRg.end) - candAddr < 4) continue;
        tried++;
        var v = h5gg.getValue(hex(candAddr), type);
        if (v !== '' && v !== null && v !== undefined) {
          chosen = candRg;
          addr = candAddr;
          value = String(v);
          low = candRg.start;
          // Limit the auto scan window to 64 KiB from the region start so the
          // page-table walk stays fast; the known value sits at region start.
          var scanEnd = Math.min(Number(candRg.end), candAddr + 0x10000);
          high = hex(scanEnd);
          break;
        }
      }
      if (value === undefined || value === null || value === '' || addr === 0) {
        beacon('value', false, 'err=read-value-failed&tried=' + tried + '&reason=' + enc(lastError()));
        finish(false, 'value');
        return;
      }
      beacon('value', true, 'addr=' + enc(hex(addr)) + '&type=' + enc(type) + '&value=' + enc(value) + '&low=' + enc(low) + '&high=' + enc(high));
      show('value@' + hex(addr) + ' = ' + String(value) + ' (' + type + ')');
    } else {
      if (!low || !high) {
        var r0 = (mainRanges && mainRanges.length) ? mainRanges[0] : firstRange;
        if (!r0) {
          beacon('search', false, 'err=no-range');
          finish(false, 'search');
          return;
        }
        low = r0.start;
        high = r0.end;
      }
      addr = Number(low);
      beacon('value', true, 'explicit=1&value=' + enc(value) + '&type=' + enc(type) + '&low=' + enc(low) + '&high=' + enc(high));
      show('explicit value=' + String(value) + ' (' + type + ') [' + low + '..' + high + ']');
    }

    // 7. searchNumber / getResultsCount / getResults
    h5gg.clearResults();
    h5gg.setFloatTolerance(params.tolerance !== undefined ? params.tolerance : '0');
    var before = h5gg.getResultsCount();
    h5gg.searchNumber(String(value), type, String(low), String(high));
    var resultCount = h5gg.getResultsCount();
    var searchErr = lastError();
    beacon('search', resultCount > 0,
      'count=' + resultCount + '&before=' + before + '&low=' + enc(low) + '&high=' + enc(high) +
      '&type=' + enc(type) + '&value=' + enc(value) +
      (resultCount > 0 ? '' : '&err=' + enc(searchErr)));
    if (resultCount <= 0) { finish(false, 'search'); return; }
    show('search: ' + resultCount + ' hit(s)');

    var results = h5gg.getResults(10, 0);
    var got = (results && results.length) ? results.length : 0;
    var found = false;
    for (i = 0; i < got; i++) {
      if (sameHex(results[i].address, hex(addr))) { found = true; break; }
    }
    beacon('results', got > 0 && (!autoMode || found),
      'requested=10&got=' + got + '&found=' + (found ? 1 : 0) +
      '&first=' + enc(got > 0 ? (results[0].address + '=' + results[0].value + ':' + results[0].type) : ''));
    if (got <= 0) { finish(false, 'results'); return; }

    // 8. getValue readback (auto mode: must equal the search value)
    var readback = h5gg.getValue(hex(addr), type);
    var match = String(readback) === String(value);
    beacon('readback', autoMode ? match : true,
      'addr=' + enc(hex(addr)) + '&value=' + enc(readback) + '&expected=' + enc(value) + '&auto=' + (autoMode ? 1 : 0));

    // 9. clearResults
    h5gg.clearResults();
    var cleared = h5gg.getResultsCount();
    beacon('clear', cleared === 0, 'count=' + cleared);

    var allOK = !!req && !!attached && !writeEnabled && resultCount > 0 &&
      got > 0 && (!autoMode || found) && (!autoMode || match) && cleared === 0;
    show('found@' + hex(addr) + '=' + found + ' readback=' + match + ' cleared=' + cleared);
    finish(allOK, allOK ? '' : 'verify', 'count=' + resultCount + '&found=' + (found ? 1 : 0));
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', run);
  } else {
    run();
  }
})();
