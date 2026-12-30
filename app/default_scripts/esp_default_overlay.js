/* esp_default_overlay.js - デフォルトESP（サンプル）の描画オーバーレイ。
 * 透明 canvas に枠/ライン/ラベルを描画します。エンティティは仮データ
 * （画面内をゆっくり動くサンプル）で、window.ESPDefaultOverlay.setEntities()
 * で実データに差し替えられる形にしています。
 * (window.ESPDefaultOverlay)
 */
(function () {
  if (window.ESPDefaultOverlay) return;
  var canvas = null, ctx = null, enabled = true, raf = 0, frame = 0;
  var dpr = window.devicePixelRatio || 1;
  var customEntities = null;

  // Placeholder entities in viewport-relative coordinates (0..1). Replace via
  // setEntities([{x:0.5,y:0.4,hp:100,name:'enemy',distance:42}, ...]).
  var demoEntities = [
    { x: 0.32, y: 0.42, hp: 100, name: '敵A', distance: 36 },
    { x: 0.68, y: 0.58, hp: 72, name: '敵B', distance: 61 },
    { x: 0.52, y: 0.30, hp: 55, name: '敵C', distance: 24 }
  ];

  // viewport helpers: entities use normalized (0..1) coordinates, so drawing
  // scales with the current innerWidth x innerHeight after rotation. Real
  // game-coordinate data can convert with screenToNormalized()/normalizedToScreen().
  function getViewport() {
    var w = window.innerWidth || 0, h = window.innerHeight || 0;
    return { width: w, height: h, dpr: window.devicePixelRatio || 1,
             orientation: (w > h) ? 'landscape' : 'portrait' };
  }
  function screenToNormalized(x, y) {
    var v = getViewport();
    return { x: v.width > 0 ? Number(x) / v.width : 0,
             y: v.height > 0 ? Number(y) / v.height : 0 };
  }
  function normalizedToScreen(nx, ny) {
    var v = getViewport();
    return { x: Number(nx) * v.width, y: Number(ny) * v.height };
  }

  function resize() {
    if (!canvas) canvas = document.getElementById('esp-canvas');
    if (!canvas) return;
    var v = getViewport();
    dpr = v.dpr;
    canvas.width = Math.max(1, Math.floor(v.width * dpr));
    canvas.height = Math.max(1, Math.floor(v.height * dpr));
    canvas.style.width = v.width + 'px';
    canvas.style.height = v.height + 'px';
    ctx = canvas.getContext ? canvas.getContext('2d') : null;
  }

  function currentEntities() {
    if (customEntities) return customEntities;
    var t = frame / 60;
    return demoEntities.map(function (e, i) {
      var bob = Math.sin(t * 0.9 + i * 1.7) * 18;
      return { x: e.x + Math.sin(t * 0.4 + i) * 0.025, y: e.y + Math.cos(t * 0.5 + i) * 0.02,
               hp: e.hp, name: e.name, distance: Math.round(e.distance + bob) };
    });
  }

  function draw() {
    if (!enabled) return;
    if (!ctx) resize();
    if (!ctx) return;
    var vp = getViewport();
    var W = vp.width, H = vp.height;
    if (canvas.width !== Math.max(1, Math.floor(W * vp.dpr)) ||
        canvas.height !== Math.max(1, Math.floor(H * vp.dpr))) {
      resize();
    }
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.save();
    ctx.scale(dpr, dpr);
    var list = currentEntities();
    for (var i = 0; i < list.length; i++) {
      var e = list[i];
      var cx = e.x * W;
      var cy = e.y * H;
      var h = Math.max(42, Math.min(120, 900 / Math.max(8, e.distance)));
      var w = h * 0.48;
      var left = cx - w / 2, top = cy - h / 2;
      // bounding box
      ctx.strokeStyle = 'rgba(80,255,170,0.92)';
      ctx.lineWidth = 1.6;
      ctx.strokeRect(left, top, w, h);
      // head marker
      ctx.beginPath();
      ctx.arc(cx, top + h * 0.16, Math.max(3, w * 0.16), 0, Math.PI * 2);
      ctx.stroke();
      // hp bar
      var hpFrac = Math.max(0, Math.min(1, Number(e.hp || 0) / 100));
      ctx.fillStyle = 'rgba(0,0,0,0.45)';
      ctx.fillRect(left, top - 7, w, 4);
      ctx.fillStyle = hpFrac > 0.5 ? 'rgba(80,255,170,0.95)' : (hpFrac > 0.25 ? 'rgba(255,210,80,0.95)' : 'rgba(255,90,90,0.95)');
      ctx.fillRect(left, top - 7, w * hpFrac, 4);
      // snapshot + label
      ctx.strokeStyle = 'rgba(80,255,170,0.55)';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(cx - w * 0.65, cy);
      ctx.lineTo(cx - w * 0.5, cy);
      ctx.moveTo(cx + w * 0.5, cy);
      ctx.lineTo(cx + w * 0.65, cy);
      ctx.stroke();
      ctx.fillStyle = 'rgba(4,16,12,0.7)';
      var label = String(e.name || 'enemy') + '  ' + String(e.distance || 0) + 'm';
      ctx.font = '11px -apple-system,Menlo,monospace';
      var tw = ctx.measureText(label).width;
      ctx.fillRect(left, top - 24, tw + 8, 15);
      ctx.fillStyle = '#eafff2';
      ctx.fillText(label, left + 4, top - 13);
    }
    ctx.restore();
    frame++;
    raf = requestAnimationFrame(draw);
  }

  function init() {
    resize();
    window.addEventListener('resize', function () { resize(); });
    window.addEventListener('orientationchange', function () {
      setTimeout(function () { resize(); }, 250);
    });
    if (!raf && enabled) raf = requestAnimationFrame(draw);
  }
  function setEnabled(v) {
    enabled = !!v;
    if (enabled && !raf) { resize(); raf = requestAnimationFrame(draw); }
    if (!enabled && raf) { cancelAnimationFrame(raf); raf = 0; if (ctx) ctx.clearRect(0, 0, canvas.width, canvas.height); }
  }
  function setEntities(list) {
    customEntities = Array.isArray(list) ? list : null;
  }
  function count() { return currentEntities().length; }

  window.ESPDefaultOverlay = {
    init: init,
    setEnabled: setEnabled,
    enabled: function () { return enabled; },
    setEntities: setEntities,
    count: count,
    getViewport: getViewport,
    screenToNormalized: screenToNormalized,
    normalizedToScreen: normalizedToScreen
  };
})();
