/* esp_default_core.js - デフォルトESP（サンプル）のメモリ操作コア。
 * H5GG-compatible h5gg.* API のみでプロセス選択/読み取り/サンプル検索を行い、
 * 差し替えやすいように最小限の関数だけを提供します。
 * (window.ESPDefaultCore)
 */
(function () {
  if (window.ESPDefaultCore) return;

  function hex(n) { return '0x' + Number(n).toString(16).toUpperCase(); }

  function listProcesses(filter) {
    try {
      return h5gg.getProcList(filter || '') || [];
    } catch (e) {
      return [];
    }
  }

  function findProcess(name) {
    var list = listProcesses('');
    var want = String(name || '').toLowerCase();
    for (var i = 0; i < list.length; i++) {
      if (String(list[i].name).toLowerCase() === want) return list[i];
    }
    for (var j = 0; j < list.length; j++) {
      if (String(list[j].name).toLowerCase().indexOf(want) >= 0) return list[j];
    }
    return null;
  }

  function attach(nameOrPid) {
    var arg = String(nameOrPid === undefined || nameOrPid === null ? '' : nameOrPid);
    if (!arg) return { ok: false, error: 'missing name or pid' };
    var entry = null;
    if (/^\d+$/.test(arg)) {
      var list = listProcesses('');
      for (var i = 0; i < list.length; i++) {
        if (String(list[i].pid) === arg) { entry = list[i]; break; }
      }
    } else {
      entry = findProcess(arg);
    }
    if (!entry) return { ok: false, error: 'process not found: ' + arg };
    var ok = h5gg.setTargetProc(String(entry.pid));
    return { ok: !!ok, pid: entry.pid, name: entry.name, error: ok ? '' : (h5ggBridge.lastError() || 'setTargetProc failed') };
  }

  function ranges() {
    return h5gg.getRangesList() || [];
  }

  function mainRange() {
    var main = h5gg.getRangesList('0') || [];
    if (main.length) return main[0];
    var all = ranges();
    return all.length ? all[0] : null;
  }

  function readValue(address, type) {
    return h5gg.getValue(hex(address), type || 'I32');
  }

  /* Sample scan: pick the first writable vm region from h5gg.getVmRegions
   * (bridge extension), read its first I32 as known value, searchNumber in
   * that region and verify getResults. Falls back to getRangesList when the
   * extension is unavailable. Returns a short human-readable summary string. */
  function scanSample() {
    var type = 'I32';
    var regions = [];
    try {
      regions = h5ggBridge.call('h5gg.getVmRegions', []) || [];
      if (!Array.isArray(regions)) regions = [];
    } catch (e) { regions = []; }
    var addr = 0, low = '', high = '', value = '';
    if (regions.length) {
      for (var i = 0; i < regions.length && !addr; i++) {
        var rg = regions[i];
        if ((Number(rg.prot) & 2) === 0) continue;
        var a = Number(rg.start);
        if (a < 0x1000 || Number(rg.end) - a < 4) continue;
        var v = readValue(a, type);
        if (v !== '' && v !== null && v !== undefined) {
          addr = a; low = rg.start; value = String(v);
          high = hex(Math.min(Number(rg.end), a + 0x10000));
        }
      }
    }
    if (!addr) {
      var mr = mainRange();
      if (!mr) return 'モジュール範囲を取得できませんでした: ' + (h5ggBridge.lastError() || '');
      low = mr.start; high = mr.end; addr = Number(low);
      var mainEnd = Math.min(Number(mr.end), addr + 0x10000);
      value = readValue(addr, type);
      if (value === '' || value === null || value === undefined) {
        return '読み取りに失敗しました: ' + (h5ggBridge.lastError() || '');
      }
      high = hex(mainEnd);
    }
    h5gg.clearResults();
    h5gg.setFloatTolerance('0');
    h5gg.searchNumber(String(value), type, String(low), String(high));
    var count = h5gg.getResultsCount();
    var results = h5gg.getResults(3, 0);
    var summary = 'スキャン: ' + hex(addr) + ' = ' + value + ' (' + type + ')\n' +
      '範囲: ' + low + ' .. ' + high + '\n' +
      'ヒット: ' + count + (results && results.length ? (' / 先頭 ' + results[0].address + '=' + results[0].value) : '');
    return summary;
  }

  window.ESPDefaultCore = {
    listProcesses: listProcesses,
    findProcess: findProcess,
    attach: attach,
    ranges: ranges,
    mainRange: mainRange,
    readValue: readValue,
    scanSample: scanSample
  };
})();
