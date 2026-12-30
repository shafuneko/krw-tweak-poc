/* h5gg_hud.js - transparent SpringBoard WKWebView HUD served at /ui/hud.html
 * Config globals are injected by the app loopback server:
 *   window.__HUD_BASE__  = "http://127.0.0.1:<port>/"
 *   window.__HUD_AUTO__  = auto-clear seconds (0 = never)
 *   window.__HUD_LIGHT__ = 1 (1 s counter only) or 0 (canvas + RAF)
 * Beacons go to the app's loopback /ready, /tick, /hide and /resize routes.
 */
(function () {
  var BASE = window.__HUD_BASE__ || '/';
  var AUTO = Number(window.__HUD_AUTO__) || 0;
  var LIGHT = Number(window.__HUD_LIGHT__) === 1;
  var BARE = Number(window.__HUD_BARE__) === 1;
  var n = 0, alive = true, start = Date.now(), lastPing = 0;
  var canvas = document.getElementById('h5gg-hud-canvas');
  var x = (canvas && canvas.getContext) ? canvas.getContext('2d') : null;
  var titleEl = document.getElementById('h5gg-hud-title');
  var timeEl = document.getElementById('h5gg-hud-time');
  var hintEl = document.getElementById('h5gg-hud-hint');
  if (BARE) {
    var bareBox = document.getElementById('h5gg-hud-box');
    if (bareBox) bareBox.style.display = 'none';
  }
  function ping(path, extra) {
    try {
      var img = new Image();
      img.src = BASE + path + '?t=' + Date.now() + (extra ? '&' + extra : '');
    } catch (e) {}
  }
  function fit() {
    if (!canvas) return;
    var r = window.devicePixelRatio || 1;
    var w = window.innerWidth || 0, h = window.innerHeight || 0;
    canvas.width = Math.max(1, Math.floor(w * r));
    canvas.height = Math.max(1, Math.floor(h * r));
    canvas.style.width = w + 'px';
    canvas.style.height = h + 'px';
  }
  function notifyResize(reason) {
    try {
      var w = window.innerWidth || 0, h = window.innerHeight || 0;
      var ow = window.outerWidth || w, oh = window.outerHeight || h;
      var sw = (window.screen && window.screen.width) || 0;
      var sh = (window.screen && window.screen.height) || 0;
      var dpr = window.devicePixelRatio || 1;
      var extra = 'page=hud&w=' + w + '&h=' + h + '&ow=' + ow + '&oh=' + oh +
        '&sw=' + sw + '&sh=' + sh + '&dpr=' + encodeURIComponent(String(dpr)) +
        '&orientation=' + (w > h ? 'landscape' : 'portrait') +
        '&reason=' + encodeURIComponent(reason || 'resize');
      ping('resize', extra);
    } catch (e) {}
  }
  var resizeTimer = 0;
  function onViewportChange(reason) {
    fit();
    if (!LIGHT) drawHeavy();
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(function () { notifyResize(reason); }, 150);
  }
  window.addEventListener('resize', function () { onViewportChange('resize'); });
  window.addEventListener('orientationchange', function () {
    setTimeout(function () { onViewportChange('orientationchange'); }, 250);
  });
  if (x) fit();
  function hide() {
    if (!alive) return;
    alive = false;
    clearInterval(iv);
    ping('hide', 'n=' + n + '&light=' + (LIGHT ? 1 : 0));
    document.body.innerHTML = '';
    document.documentElement.style.background = 'transparent';
    document.body.style.background = 'transparent';
  }
  function maybePing() {
    var now = Date.now();
    if (now - lastPing >= 5000) {
      lastPing = now;
      ping('tick', 'n=' + n + '&up=' + Math.floor((now - start) / 1000) + '&light=' + (LIGHT ? 1 : 0));
    }
  }
  function drawHeavy() {
    if (!x || !canvas || BARE) return;
    var r = window.devicePixelRatio || 1;
    x.clearRect(0, 0, canvas.width, canvas.height);
    x.strokeStyle = 'rgba(46,224,138,.75)';
    x.lineWidth = 2 * r;
    x.beginPath();
    x.arc(canvas.width - 44 * r, 150 * r, (14 + Math.sin(n / 10) * 4) * r, 0, Math.PI * 2);
    x.stroke();
  }
  function tick() {
    if (!alive) return;
    n++;
    if (titleEl) titleEl.textContent = (LIGHT ? 'KRW LIGHT #' : 'KRW HUD #') + n;
    if (timeEl) timeEl.textContent = new Date().toLocaleTimeString();
  }
  var iv = setInterval(function () {
    tick();
    if (!LIGHT) {
      maybePing();
      drawHeavy();
    }
  }, 1000);
  if (!LIGHT) {
    (function rafLoop() {
      if (!alive) return;
      maybePing();
      drawHeavy();
      requestAnimationFrame(rafLoop);
    })();
  }
  ping('ready', 'light=' + (LIGHT ? 1 : 0) + '&auto=' + AUTO + '&bare=' + (BARE ? 1 : 0) + '&page=hud');
  notifyResize('init');
  tick();
  if (AUTO > 0) {
    var end = Date.now() + AUTO * 1000;
    setInterval(function () {
      if (!alive || !hintEl) return;
      var left = Math.max(0, Math.ceil((end - Date.now()) / 1000));
      hintEl.textContent = 'auto-clear in ' + left + 's (transparent bg)';
    }, 1000);
    setTimeout(hide, AUTO * 1000);
  }
})();
