(() => {
  'use strict';

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const state = {
    window: '30d', category: 'all', incidents: [], hotspots: [], allHotspots: [], map: null,
    mapLoaded: false, mapMarkers: [], selectedHotspot: null, charts: {},
    alertFilter: 'all', adminTab: 'incidents', adminIncidents: [], authMode: 'login',
    authenticated: false, reporterEmail: null, intendedView: 'home', myReports: [],
    map3d: null, map3dLoaded: false, map3dMarkers: [], map3dIncidents: [], map3dHotspots: [], map3dPhotosOnly: false,
  };
  const categoryColors = ['#6689ca', '#8d71cf', '#d49a58', '#75a99a', '#d7767e', '#6fa3bf', '#9b8f78'];
  const INDIA_BOUNDS = [[68.1, 6.4], [97.5, 37.2]];

  function fitIndiaView() {
    if (!state.map) return;
    const compact = window.matchMedia('(max-width: 650px)').matches;
    state.map.fitBounds(INDIA_BOUNDS, { padding: compact ? 26 : 40, maxZoom: 5, duration: 650 });
  }

  function updateMapScale() {
    if (!state.map || !$('#map-scale')) return;
    const canvas = state.map.getCanvas();
    const center = canvas.clientHeight / 2;
    const left = state.map.unproject([canvas.clientWidth / 2 - 50, center]);
    const right = state.map.unproject([canvas.clientWidth / 2 + 50, center]);
    const radians = value => value * Math.PI / 180;
    const lat1 = radians(left.lat), lat2 = radians(right.lat);
    const dLat = lat2 - lat1, dLon = radians(right.lng - left.lng);
    const haversine = Math.sin(dLat / 2) ** 2 + Math.cos(lat1) * Math.cos(lat2) * Math.sin(dLon / 2) ** 2;
    const metersPer100px = 2 * 6371000 * Math.atan2(Math.sqrt(haversine), Math.sqrt(1 - haversine));
    if (!Number.isFinite(metersPer100px) || metersPer100px <= 0) return;
    const magnitude = 10 ** Math.floor(Math.log10(metersPer100px));
    const normalized = metersPer100px / magnitude;
    const nice = normalized >= 5 ? 5 : normalized >= 2 ? 2 : 1;
    const distance = nice * magnitude;
    const bar = $('#map-scale span');
    const label = $('#map-scale small');
    bar.style.width = `${Math.round(100 * distance / metersPer100px)}px`;
    label.textContent = distance >= 1000
      ? `${Number((distance / 1000).toFixed(distance >= 10000 ? 0 : 1))} km`
      : `${Math.round(distance)} m`;
  }

  function esc(value) {
    return String(value ?? '').replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
  }
  function fmtDate(value, withTime = false) {
    if (!value) return '—';
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return '—';
    return new Intl.DateTimeFormat('en-IN', withTime ? { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' } : { day: 'numeric', month: 'short', year: 'numeric' }).format(date);
  }
  function ago(value) {
    const ms = Date.now() - new Date(value).getTime();
    const days = Math.max(0, Math.floor(ms / 86400000));
    if (days === 0) return 'Today';
    if (days === 1) return 'Yesterday';
    if (days < 7) return `${days} days ago`;
    if (days < 30) return `${Math.floor(days / 7)} weeks ago`;
    return fmtDate(value);
  }
  function toast(message) {
    const el = $('#toast');
    el.textContent = message;
    el.classList.add('visible');
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => el.classList.remove('visible'), 3000);
  }
  async function api(url, options = {}) {
    const response = await fetch(url, {
      credentials: 'same-origin',
      headers: { ...(options.body && !(options.body instanceof FormData) ? { 'Content-Type': 'application/json' } : {}), ...(options.headers || {}) },
      ...options,
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
    return data;
  }
  function base64urlToBuffer(value) {
    const normalized = String(value).replace(/-/g, '+').replace(/_/g, '/');
    const binary = atob(normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '='));
    return Uint8Array.from(binary, char => char.charCodeAt(0));
  }
  function bufferToBase64url(value) {
    const bytes = new Uint8Array(value);
    let binary = '';
    for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }
  function decodePasskeyOptions(options) {
    const decoded = { ...options, challenge: base64urlToBuffer(options.challenge) };
    if (options.user) decoded.user = { ...options.user, id: base64urlToBuffer(options.user.id) };
    for (const name of ['allowCredentials', 'excludeCredentials']) {
      if (Array.isArray(options[name])) decoded[name] = options[name].map(item => ({ ...item, id: base64urlToBuffer(item.id) }));
    }
    return decoded;
  }
  function passkeyCredentialJSON(credential, registration = false) {
    const response = credential.response;
    const result = {
      id: credential.id,
      rawId: bufferToBase64url(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment,
      clientExtensionResults: credential.getClientExtensionResults(),
      response: { clientDataJSON: bufferToBase64url(response.clientDataJSON) },
    };
    if (registration) {
      result.response.attestationObject = bufferToBase64url(response.attestationObject);
      if (typeof response.getTransports === 'function') result.response.transports = response.getTransports();
    } else {
      result.response.authenticatorData = bufferToBase64url(response.authenticatorData);
      result.response.signature = bufferToBase64url(response.signature);
      result.response.userHandle = response.userHandle ? bufferToBase64url(response.userHandle) : null;
    }
    return result;
  }
  function passkeySupportMessage() {
    if (window.RIPPLE_DEMO_PREVIEW) return 'Passkeys are available on the published secure site; this preview uses simulated sign-in.';
    if (!window.isSecureContext) return 'Passkeys need the secure HTTPS website. Open the published Ripple link on your phone.';
    if (!window.PublicKeyCredential || !navigator.credentials) return 'This browser does not support passkeys. Try the latest Safari, Chrome, or Edge.';
    return '';
  }
  function passkeyErrorMessage(error) {
    if (error?.name === 'NotAllowedError') return 'Passkey sign-in was cancelled or timed out. You can try again or use email and password.';
    if (error?.name === 'InvalidStateError') return 'This passkey is already linked to the account.';
    return error?.message || 'Passkey could not be completed. Try email and password instead.';
  }
  function showPasskeyMessage(element, message, isError = false) {
    if (!element) return;
    element.textContent = message;
    element.className = `passkey-message${isError ? ' error' : ''}`;
  }
  function view(name) {
    if (name !== 'login' && !state.authenticated) {
      state.intendedView = name;
      name = 'login';
    }
    if (name === 'login' && state.authenticated) name = state.intendedView || 'home';
    const page = $(`#view-${name}`);
    if (!page) return;
    $$('.page').forEach(el => el.classList.toggle('active', el === page));
    $$('.nav-link').forEach(el => el.classList.toggle('active', el.dataset.view === name));
    $$('.map-sidebar [data-view]').forEach(el => el.classList.toggle('active', el.dataset.view === name));
    document.body.classList.toggle('map-fullscreen', name === 'map3d');
    document.body.classList.toggle('auth-screen', name === 'login');
    $$('.authenticated-only').forEach(el => el.classList.toggle('hidden', !state.authenticated));
    $('#menu-toggle').classList.remove('menu-open');
    $('.main-nav').classList.remove('open');
    if (location.hash !== `#${name}`) history.pushState(null, '', `#${name}`);
    window.scrollTo({ top: 0, behavior: 'smooth' });
    if (name === 'map') {
      if (!state.incidents.length) loadMapData();
      setTimeout(() => { if (state.map) state.map.resize(); }, 120);
    }
    if (name === 'map3d') {
      load3DMap();
      setTimeout(() => state.map3d?.resize(), 120);
    }
    if (name === 'report') checkReporterSession();
    if (name === 'myreports') loadMyReports();
    if (name === 'alerts') loadAlerts();
    if (name === 'admin') checkAdminSession();
  }
  $$('[data-view]').forEach(button => button.addEventListener('click', event => {
    event.preventDefault();
    view(button.dataset.view);
  }));
  function closeSettingsMenus() {
    $$('.settings-menu-wrap').forEach(wrap => {
      wrap.querySelector('[data-settings-menu]')?.classList.add('hidden');
      wrap.querySelector('[data-settings-toggle]')?.setAttribute('aria-expanded', 'false');
    });
  }
  $$('[data-settings-toggle]').forEach(button => button.addEventListener('click', event => {
    event.stopPropagation();
    const wrap = button.closest('.settings-menu-wrap');
    const menu = wrap?.querySelector('[data-settings-menu]');
    const wasOpen = menu && !menu.classList.contains('hidden');
    closeSettingsMenus();
    if (menu && !wasOpen) { menu.classList.remove('hidden'); button.setAttribute('aria-expanded', 'true'); }
  }));
  document.addEventListener('click', event => { if (!event.target.closest('.settings-menu-wrap')) closeSettingsMenus(); });
  function applyTheme(theme, save = true) {
    const chosen = theme === 'dark' ? 'dark' : 'light';
    document.body.classList.toggle('theme-dark', chosen === 'dark');
    document.documentElement.dataset.theme = chosen;
    $$('[data-theme-choice]').forEach(button => {
      const selected = button.dataset.themeChoice === chosen;
      button.classList.toggle('selected', selected);
      button.setAttribute('aria-pressed', String(selected));
    });
    if (save) { try { localStorage.setItem('project-ripple-theme', chosen); } catch (_) { /* storage may be unavailable in preview mode */ } }
    closeSettingsMenus();
  }
  $$('[data-theme-choice]').forEach(button => button.addEventListener('click', () => applyTheme(button.dataset.themeChoice)));
  let savedTheme = 'light';
  try { savedTheme = localStorage.getItem('project-ripple-theme') || 'light'; } catch (_) { /* use light theme when storage is unavailable */ }
  applyTheme(savedTheme, false);
  $('#menu-toggle').addEventListener('click', () => $('.main-nav').classList.toggle('open'));
  window.addEventListener('hashchange', () => view(location.hash.slice(1) || 'home'));

  async function loadStats() {
    try {
      const data = await api('/api/stats');
      $('#home-total').textContent = data.total;
      $('#home-hotspots').textContent = data.active_hotspots;
      $('#home-verified').textContent = data.verified;
      $('#stat-total').textContent = data.total;
      $('#stat-verified').textContent = data.verified;
      $('#stat-hotspots').textContent = data.active_hotspots;
      $('#stat-resolved').textContent = data.resolved;
      $('#stat-total-demo').textContent = 'Demonstration records';
      $('#donut-total').textContent = data.total;
      $('#nav-alert-count').textContent = data.active_hotspots;
      renderCharts(data);
      renderRecent(data.recent);
      renderPriority(data.hotspots);
      if (!state.hotspots.length) $('#alert-potential').textContent = data.active_hotspots;
    } catch (error) {
      toast(`Dashboard could not load: ${error.message}`);
    }
  }
  function renderCharts(data) {
    const cats = Object.entries(data.categories || {}).sort((a, b) => b[1] - a[1]);
    const weekly = data.weekly || [];
    if (window.Chart) {
      if (state.charts.weekly) state.charts.weekly.destroy();
      state.charts.weekly = new Chart($('#weekly-chart'), {
        type: 'line',
        data: { labels: weekly.map(x => x.label), datasets: [{ data: weekly.map(x => x.count), borderColor: '#6486c9', backgroundColor: '#6486c91a', fill: true, tension: .36, pointRadius: 3, pointHoverRadius: 5, pointBackgroundColor: '#fff', pointBorderColor: '#6486c9', pointBorderWidth: 2, borderWidth: 2 }] },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { backgroundColor: '#26364c', padding: 10, displayColors: false, callbacks: { label: ctx => `${ctx.parsed.y} reports` } } }, scales: { x: { grid: { display: false }, border: { display: false }, ticks: { color: '#98a3b2', font: { size: 8 } } }, y: { beginAtZero: true, border: { display: false, dash: [3, 4] }, grid: { color: '#edf0f4' }, ticks: { color: '#a3acb7', precision: 0, font: { size: 8 }, padding: 7 } } } },
      });
      if (state.charts.categories) state.charts.categories.destroy();
      state.charts.categories = new Chart($('#category-chart'), {
        type: 'doughnut', data: { labels: cats.map(x => x[0]), datasets: [{ data: cats.map(x => x[1]), backgroundColor: categoryColors, borderColor: '#fff', borderWidth: 3, hoverOffset: 4 }] },
        options: { responsive: true, maintainAspectRatio: false, cutout: '72%', plugins: { legend: { display: false }, tooltip: { backgroundColor: '#26364c', padding: 9 } } },
      });
    }
    $('#category-legend').innerHTML = cats.slice(0, 4).map(([name, count], i) => `<span><i style="background:${categoryColors[i]}"></i>${esc(name)} · ${count}</span>`).join('');
  }
  function statusClass(status) { return String(status || '').toLowerCase().replaceAll(' ', '-'); }
  function renderRecent(items = []) {
    $('#recent-table').innerHTML = items.length ? items.slice(0, 7).map(item => `<tr><td><span class="report-code">${esc(item.report_id)}</span></td><td><span class="table-category"><i style="background:${categoryColors[Math.max(0, Object.keys(item).length % categoryColors.length)]}"></i>${esc(item.category)}</span></td><td>${esc(item.location)}</td><td><span class="severity-pill ${item.severity_label.toLowerCase()}">${esc(item.severity_label)}</span></td><td><span class="status-pill ${statusClass(item.status)}">${esc(item.status)}</span></td></tr>`).join('') : '<tr><td colspan="5">No reports yet.</td></tr>';
  }
  function renderPriority(items = []) {
    $('#priority-list').innerHTML = items.length ? items.slice(0, 5).map((item, i) => `<div class="priority-row"><span class="priority-rank">0${i + 1}</span><span><b>${esc(item.name)}</b><small>${item.report_count} nearby reports · ${esc(Object.keys(item.categories).slice(0, 2).join(', '))}</small></span><span class="priority-score">${item.ripple_score}</span></div>`).join('') : '<div class="alert-empty">No active clusters yet.</div>';
  }

  function useEnglishMapLabels(map) {
    map.getStyle().layers.forEach(layer => {
      if (layer.type !== 'symbol') return;
      const textField = layer.layout?.['text-field'];
      if (!textField || !/name(?::latin|:nonlatin|:en|_en|\bname\b)/i.test(JSON.stringify(textField))) return;
      map.setLayoutProperty(layer.id, 'text-field', [
        'coalesce',
        ['get', 'name_en'],
        ['get', 'name:en'],
        ['get', 'name:latin'],
        '',
      ]);
    });
  }

  function initMap() {
    if (state.map) return;
    if (!window.maplibregl) {
      $('#map-notice').textContent = 'The map library did not load. Check your internet connection and refresh.';
      $('#map-notice').classList.remove('hidden');
      return;
    }
    state.mapLoaded = false;
    state.map = new maplibregl.Map({
      container: 'map',
      style: 'https://tiles.openfreemap.org/styles/liberty',
      center: [82.5, 22.5],
      zoom: 4,
      minZoom: 2,
      maxZoom: 19,
      attributionControl: false,
      cooperativeGestures: false,
    });
    state.map.addControl(new maplibregl.AttributionControl({
      compact: false,
      customAttribution: '<a href="https://openfreemap.org">© OpenFreeMap</a> · © <a href="https://openmaptiles.org">OpenMapTiles</a> · Data from <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>',
    }), 'bottom-right');
    state.map.on('load', () => {
      state.mapLoaded = true;
      useEnglishMapLabels(state.map);
      state.map.addSource('ripple-heat-data', { type: 'geojson', data: { type: 'FeatureCollection', features: [] } });
      const firstLabel = state.map.getStyle().layers.find(layer => layer.type === 'symbol')?.id;
      const heatLayer = {
        id: 'ripple-heat', type: 'heatmap', source: 'ripple-heat-data', maxzoom: 16,
        paint: {
          'heatmap-weight': ['interpolate', ['linear'], ['get', 'severity'], 1, 0.2, 5, 1],
          'heatmap-intensity': ['interpolate', ['linear'], ['zoom'], 2, 0.65, 10, 1.5],
          'heatmap-color': ['interpolate', ['linear'], ['heatmap-density'], 0, 'rgba(128,92,216,0)', 0.25, '#b8a1ee', 0.62, '#edb150', 1, '#e9564c'],
          'heatmap-radius': ['interpolate', ['linear'], ['zoom'], 2, 12, 10, 32],
          'heatmap-opacity': 0.38,
        },
      };
      if (firstLabel) state.map.addLayer(heatLayer, firstLabel);
      else state.map.addLayer(heatLayer);
      $('#map-notice').classList.add('hidden');
      fitIndiaView();
      renderMapLayers();
      updateMapScale();
    });
    state.map.on('moveend', updateMapScale);
    state.map.on('zoomend', updateMapScale);
    state.map.on('mousemove', event => {
      const lat = event.lngLat.lat;
      const lon = ((event.lngLat.lng + 180) % 360 + 360) % 360 - 180;
      $('#map-coordinates').textContent = `${Math.abs(lat).toFixed(4)}° ${lat >= 0 ? 'N' : 'S'}, ${Math.abs(lon).toFixed(4)}° ${lon >= 0 ? 'E' : 'W'}`;
    });
    state.map.on('error', event => {
      if (!state.mapLoaded && event.error) {
        $('#map-notice').textContent = 'Map background could not load. Check your internet connection and refresh.';
        $('#map-notice').classList.remove('hidden');
      }
    });
  }
  function mapQuery() {
    const params = new URLSearchParams({ window: state.window, category: state.category });
    if (state.window === 'custom') {
      params.set('from', $('#date-from').value);
      params.set('to', $('#date-to').value);
    }
    return params.toString();
  }
  async function loadMapData() {
    try {
      initMap();
      const data = await api(`/api/intelligence?${mapQuery()}`);
      state.incidents = data.incidents || [];
      state.hotspots = data.hotspots || [];
      state.selectedHotspot = null;
      $('#hotspot-detail').classList.add('hidden');
      $('#hotspot-list').classList.remove('hidden');
      $('#map-notice').classList.add('hidden');
      $('#map-total').textContent = state.incidents.length;
      $('#map-hotspots').textContent = state.hotspots.length;
      $('#map-verified').textContent = state.incidents.filter(x => x.verified).length;
      $('#map-score').textContent = state.hotspots.length ? Math.round(state.hotspots.reduce((n, h) => n + h.ripple_score, 0) / state.hotspots.length) : '—';
      $('#map-foot-count').textContent = state.incidents.length;
      $('#intel-count').textContent = state.hotspots.length;
      $('#intel-hotspot-count').textContent = state.hotspots.length;
      $('#map-last-updated').textContent = `Updated ${new Intl.DateTimeFormat('en-IN', { hour: 'numeric', minute: '2-digit' }).format(new Date())}`;
      $('#map-result-label').textContent = `${state.window === 'custom' ? 'CUSTOM' : state.window.toUpperCase()} VIEW · INDIA`;
      renderMapLayers();
      renderHotspotList();
      renderMapRecent();
      renderAlerts(state.hotspots);
    } catch (error) {
      $('#map-notice').textContent = `Could not load map intelligence: ${error.message}`;
      $('#map-notice').classList.remove('hidden');
    }
  }
  function makeMapMarker(element, longitude, latitude, title, onClick, anchor = 'bottom') {
    element.setAttribute('role', 'button');
    element.setAttribute('tabindex', '0');
    element.setAttribute('aria-label', title);
    element.title = title;
    const activate = event => { event.preventDefault(); event.stopPropagation(); onClick(); };
    element.addEventListener('click', activate);
    element.addEventListener('keydown', event => {
      if (event.key === 'Enter' || event.key === ' ') activate(event);
    });
    const marker = new maplibregl.Marker({ element, anchor }).setLngLat([longitude, latitude]).addTo(state.map);
    state.mapMarkers.push(marker);
  }
  function renderMapLayers() {
    if (!state.map || !state.mapLoaded) return;
    state.mapMarkers.forEach(marker => marker.remove());
    state.mapMarkers = [];
    const heatData = {
      type: 'FeatureCollection',
      features: state.incidents.map(item => ({
        type: 'Feature',
        geometry: { type: 'Point', coordinates: [item.longitude, item.latitude] },
        properties: { severity: Number(item.severity) || 1 },
      })),
    };
    state.map.getSource('ripple-heat-data')?.setData(heatData);
    state.map.setLayoutProperty('ripple-heat', 'visibility', $('#layer-heat').checked ? 'visible' : 'none');
    if ($('#layer-reports').checked) state.incidents.forEach(item => {
      const cls = item.status === 'Resolved' ? 'sev-resolved' : `sev-${Math.max(1, Math.min(5, item.severity))}`;
      const glyph = item.status === 'Resolved' ? '✓' : item.severity;
      const element = document.createElement('div');
      element.className = `ripple-marker ${cls}`;
      element.innerHTML = `<span>${glyph}</span>`;
      makeMapMarker(element, item.longitude, item.latitude, `${item.category} · ${item.location}`, () => {
        const related = nearestHotspot(item.latitude, item.longitude);
        if (related) selectHotspot(related); else selectIncident(item);
      });
    });
    if ($('#layer-hotspots').checked) state.hotspots.forEach(hotspot => {
      const element = document.createElement('div');
      element.className = `hotspot-marker ${hotspot.priority.toLowerCase()}`;
      element.innerHTML = `<span>${hotspot.report_count}</span>`;
      makeMapMarker(element, hotspot.longitude, hotspot.latitude,
        `${hotspot.name} · ${hotspot.report_count} reports · Ripple Score ${hotspot.ripple_score}`,
        () => selectHotspot(hotspot), 'center');
    });
  }  function nearestHotspot(lat, lon) {
    let best = null, bestDistance = Infinity;
    for (const h of state.hotspots) {
      const dlat = (h.latitude - lat) * 111.1;
      const dlon = (h.longitude - lon) * 111.1 * Math.cos(lat * Math.PI / 180);
      const distance = Math.hypot(dlat, dlon);
      if (distance < bestDistance) { best = h; bestDistance = distance; }
    }
    return bestDistance < .65 ? best : null;
  }
  function renderHotspotList() {
    const list = $('#hotspot-list');
    list.innerHTML = state.hotspots.length ? state.hotspots.map(h => `<article class="hotspot-card ${state.selectedHotspot?.id === h.id ? 'selected' : ''}" data-hotspot-id="${esc(h.id)}"><div class="hotspot-card-top"><span class="hotspot-name"><i class="${h.priority.toLowerCase()}"></i><b>${esc(h.name)}</b></span><span class="score-badge">${h.ripple_score}<small>/100</small></span></div><div class="hotspot-meta"><span>${h.report_count} connected reports · ${Object.keys(h.categories).length} categories</span><span>${ago(h.latest_report)}</span></div><div class="hotspot-card-bottom"><span class="priority-tag ${h.priority.toLowerCase()}">${esc(h.priority.toUpperCase())} PRIORITY</span><span class="verification-tag">${h.verified_count ? '✓ Verified signal' : '◌ Potential hotspot'}</span></div></article>`).join('') : '<div class="alert-empty">No connected clusters in this time window. Try a longer period.</div>';
    $$('.hotspot-card', list).forEach(card => card.addEventListener('click', () => {
      const h = state.hotspots.find(item => item.id === card.dataset.hotspotId);
      if (h) selectHotspot(h);
    }));
  }
  function renderMapRecent() {
    $('#map-recent-list').innerHTML = state.incidents.length ? state.incidents.slice(0, 35).map(item => `<article class="map-recent-item" data-incident-id="${item.id}"><b>${esc(item.title)}</b><small>${esc(item.location)} · ${esc(item.category)} · ${ago(item.occurred_at)}</small></article>`).join('') : '<div class="alert-empty">No reports in this time window.</div>';
    $$('.map-recent-item').forEach(el => el.addEventListener('click', () => {
      const item = state.incidents.find(x => String(x.id) === el.dataset.incidentId);
      if (item) { state.map.flyTo({ center: [item.longitude, item.latitude], zoom: 15, duration: 700 }); selectIncident(item); }
    }));
  }
  function renderMyReports(items = []) {
    state.myReports = items;
    $('#my-reports-count').textContent = `${items.length} ${items.length === 1 ? 'report' : 'reports'}`;
    $('#my-reports-list').innerHTML = items.length ? items.map(item => {
      const photo = reportPhotoUrl(item);
      return `<article class="my-report-card"><div class="my-report-marker">${item.severity}</div><div class="my-report-main"><div class="my-report-top"><span class="my-report-category">${esc(item.category)}</span><span class="status-pill ${statusClass(item.status)}">${esc(item.status)}</span></div><h3>${esc(item.title)}</h3><p>${esc(item.location)} · Reported ${fmtDate(item.created_at, true)}</p><small class="my-report-code">${esc(item.report_id)}</small>${item.resolution_notes ? `<p class="my-report-resolution">Update: ${esc(item.resolution_notes)}</p>` : ''}</div>${photo ? `<img class="my-report-photo" src="${esc(photo)}" alt="Photo attached to ${esc(item.title)}" loading="lazy">` : ''}</article>`;
    }).join('') : '<div class="my-reports-empty"><span>▤</span><h2>No reports yet</h2><p>When you submit an issue, it will appear here with its latest status.</p><button class="button button-dark" data-view="report">Submit your first report <span>→</span></button></div>';
    $$('[data-view]', $('#my-reports-list')).forEach(button => button.addEventListener('click', () => view(button.dataset.view)));
  }
  async function loadMyReports() {
    $('#my-reports-list').innerHTML = '<div class="my-reports-loading">Loading your reports…</div>';
    try {
      const data = await api('/api/my-reports');
      renderMyReports(data.reports || []);
      await refreshPasskeyStatus();
    } catch (error) {
      $('#my-reports-list').innerHTML = `<div class="my-reports-empty"><h2>Could not load your reports</h2><p>${esc(error.message)}</p><button class="button button-outline" id="refresh-my-reports-error">Try again</button></div>`;
      $('#refresh-my-reports-error').addEventListener('click', loadMyReports);
    }
  }
  $('#refresh-my-reports').addEventListener('click', loadMyReports);
  async function refreshPasskeyStatus() {
    const button = $('#add-passkey');
    const status = $('#passkey-setup-message');
    if (!button || !status) return;
    const unsupported = passkeySupportMessage();
    if (unsupported) {
      button.disabled = true;
      showPasskeyMessage(status, unsupported, true);
      return;
    }
    try {
      const data = await api('/api/auth/passkeys');
      button.disabled = false;
      button.textContent = data.count ? 'Add another passkey' : 'Add a passkey';
      showPasskeyMessage(status, data.count
        ? `${data.count} passkey${data.count === 1 ? '' : 's'} linked to this account.`
        : 'No passkey is linked yet. Set one up on this phone or computer.');
    } catch (error) {
      showPasskeyMessage(status, error.message, true);
    }
  }
  async function addPasskey() {
    const button = $('#add-passkey');
    const status = $('#passkey-setup-message');
    const unsupported = passkeySupportMessage();
    if (unsupported) return showPasskeyMessage(status, unsupported, true);
    button.disabled = true;
    button.textContent = 'Waiting for device…';
    showPasskeyMessage(status, 'Follow the secure prompt on your device to add a passkey.');
    try {
      const options = await api('/api/auth/passkeys/register/options', { method: 'POST', body: '{}' });
      const credential = await navigator.credentials.create({ publicKey: decodePasskeyOptions(options) });
      if (!credential) throw new Error('No passkey was returned by this device.');
      await api('/api/auth/passkeys/register/verify', {
        method: 'POST', body: JSON.stringify({ credential: passkeyCredentialJSON(credential, true) }),
      });
      showPasskeyMessage(status, 'Passkey added. You can use it the next time you sign in.');
      await refreshPasskeyStatus();
      toast('Passkey added to your account.');
    } catch (error) {
      showPasskeyMessage(status, passkeyErrorMessage(error), true);
      button.textContent = 'Add a passkey';
    } finally {
      button.disabled = false;
    }
  }
  $('#add-passkey').addEventListener('click', addPasskey);
  function reportPhotoUrl(item) {
    if (item.photo_url) return item.photo_url;
    return item.photo_name ? `/uploads/${encodeURIComponent(item.photo_name)}` : null;
  }
  function visible3DReports() {
    return state.map3dPhotosOnly ? state.map3dIncidents.filter(item => reportPhotoUrl(item)) : state.map3dIncidents;
  }
  function render3DReportList() {
    const items = visible3DReports();
    const withPhotos = state.map3dIncidents.filter(item => reportPhotoUrl(item)).length;
    $('#map3d-count').textContent = items.length;
    $('#map3d-all-count').textContent = state.map3dIncidents.length;
    $('#map3d-photo-count').textContent = withPhotos;
    $('#map3d-report-list').innerHTML = items.length ? [...items].sort((a, b) => b.occurred_at.localeCompare(a.occurred_at)).slice(0, 60).map(item => {
      const photo = reportPhotoUrl(item);
      return `<button type="button" class="map3d-report-card" data-map3d-report="${item.id}"><span class="map3d-report-thumb ${photo ? '' : 'no-photo'}">${photo ? `<img src="${esc(photo)}" alt="" loading="lazy">` : '<i>⌖</i>'}</span><span class="map3d-report-copy"><b>${esc(item.title)}</b><small>${esc(item.location)} · ${esc(item.category)}</small><span class="map3d-report-meta"><i class="map3d-priority ${item.severity >= 5 ? 'critical' : item.severity >= 4 ? 'high' : item.severity >= 3 ? 'medium' : 'low'}"></i>${esc(item.severity_label || 'Report')} · ${esc(item.status)}</span></span><span class="map3d-report-chevron">›</span></button>`;
    }).join('') : '<div class="map3d-empty">No photo reports in this view yet.</div>';
    $$('.map3d-report-card').forEach(button => button.addEventListener('click', () => {
      const item = state.map3dIncidents.find(report => String(report.id) === button.dataset.map3dReport);
      if (item) select3DReport(item);
    }));
    $('#map3d-report-list').querySelectorAll('img').forEach(img => img.addEventListener('error', () => img.closest('.map3d-report-thumb')?.classList.add('image-missing')));
    if (state.map3dLoaded) render3DMarkers();
  }
  function select3DReport(item) {
    const photo = reportPhotoUrl(item);
    const detail = $('#map3d-detail');
    detail.innerHTML = `<button type="button" class="map3d-back" id="map3d-back">← All reports</button>${photo ? `<img class="map3d-evidence" id="map3d-evidence" src="${esc(photo)}" alt="Photo attached to ${esc(item.title)}">` : '<div class="map3d-no-evidence"><span>▧</span><b>No photo attached</b><small>This report has location and status details only.</small></div>'}<div class="map3d-detail-top"><span class="map3d-detail-category">${esc(item.category)}</span><span class="status-pill ${statusClass(item.status)}">${esc(item.status)}</span></div><h3>${esc(item.title)}</h3><p>${esc(item.description)}</p><div class="map3d-detail-facts"><span><small>LOCATION</small><b>${esc(item.location)}</b></span><span><small>SEVERITY</small><b>${esc(item.severity_label || item.severity)}</b></span><span><small>REPORTED</small><b>${fmtDate(item.occurred_at, true)}</b></span><span><small>REPORT ID</small><b>${esc(item.report_id)}</b></span></div><small class="map3d-photo-note">Photos attached to community reports are visible on this public map.</small>`;
    $('#map3d-detail').classList.remove('hidden');
    $('#map3d-report-list').classList.add('hidden');
    $('#map3d-back').addEventListener('click', () => { detail.classList.add('hidden'); $('#map3d-report-list').classList.remove('hidden'); });
    const image = $('#map3d-evidence');
    image?.addEventListener('error', () => image.classList.add('image-missing'));
    state.map3d?.flyTo({ center: [item.longitude, item.latitude], zoom: 16, pitch: 68, bearing: -18, duration: 850 });
  }
  function select3DHotspot(hotspot) {
    $('#map3d-detail').innerHTML = `<button type="button" class="map3d-back" id="map3d-back">← All reports</button><div class="map3d-hotspot-art">⌖</div><span class="map3d-detail-category">EMERGING PATTERN</span><h3>${esc(hotspot.name)}</h3><p>${hotspot.report_count} connected community reports across ${Object.keys(hotspot.categories || {}).length} categories.</p><div class="map3d-detail-facts"><span><small>RIPPLE SCORE</small><b>${hotspot.ripple_score}/100</b></span><span><small>PRIORITY</small><b>${esc(hotspot.priority)}</b></span></div><p class="map3d-photo-note">A hotspot groups nearby reports and needs human review.</p>`;
    $('#map3d-detail').classList.remove('hidden'); $('#map3d-report-list').classList.add('hidden');
    $('#map3d-back').addEventListener('click', () => { $('#map3d-detail').classList.add('hidden'); $('#map3d-report-list').classList.remove('hidden'); });
    state.map3d?.flyTo({ center: [hotspot.longitude, hotspot.latitude], zoom: 15.5, pitch: 68, bearing: -18, duration: 850 });
  }
  function add3DBuildings() {
    const map = state.map3d;
    if (!map || map.getLayer('ripple-building-extrusions')) return;
    if (!map.getSource('ripple-openfreemap')) map.addSource('ripple-openfreemap', { type: 'vector', url: 'https://tiles.openfreemap.org/planet' });
    const labelLayer = (map.getStyle().layers || []).find(layer => layer.type === 'symbol' && layer.layout?.['text-field']);
    map.addLayer({
      id: 'ripple-building-extrusions', source: 'ripple-openfreemap', 'source-layer': 'building', type: 'fill-extrusion', minzoom: 14,
      filter: ['!=', ['get', 'hide_3d'], true],
      paint: {
        'fill-extrusion-color': ['interpolate', ['linear'], ['coalesce', ['get', 'render_height'], 0], 0, '#b9cbe0', 24, '#8daed0', 90, '#5f7fa8'],
        'fill-extrusion-height': ['interpolate', ['linear'], ['zoom'], 14, 0, 16, ['coalesce', ['get', 'render_height'], 8]],
        'fill-extrusion-base': ['coalesce', ['get', 'render_min_height'], 0],
        'fill-extrusion-opacity': 0.82,
      },
    }, labelLayer?.id);
  }
  function render3DMarkers() {
    const map = state.map3d;
    if (!map || !state.map3dLoaded || !window.maplibregl) return;
    state.map3dMarkers.forEach(marker => marker.remove());
    state.map3dMarkers = [];
    visible3DReports().forEach(item => {
      const markerElement = document.createElement('button');
      const severityClass = item.severity >= 5 ? 'critical' : item.severity >= 4 ? 'high' : item.severity >= 3 ? 'medium' : 'low';
      markerElement.type = 'button'; markerElement.className = `map3d-marker ${severityClass}`;
      markerElement.setAttribute('aria-label', `${item.title}, ${item.location}`);
      markerElement.innerHTML = `<span>${item.severity}</span>`;
      markerElement.addEventListener('click', event => { event.stopPropagation(); select3DReport(item); });
      state.map3dMarkers.push(new maplibregl.Marker({ element: markerElement, anchor: 'bottom' }).setLngLat([item.longitude, item.latitude]).addTo(map));
    });
    if (!state.map3dPhotosOnly) state.map3dHotspots.forEach(hotspot => {
      const markerElement = document.createElement('button');
      markerElement.type = 'button'; markerElement.className = 'map3d-hotspot-marker'; markerElement.textContent = hotspot.report_count;
      markerElement.setAttribute('aria-label', `${hotspot.name}, Ripple score ${hotspot.ripple_score}`);
      markerElement.addEventListener('click', event => { event.stopPropagation(); select3DHotspot(hotspot); });
      state.map3dMarkers.push(new maplibregl.Marker({ element: markerElement, anchor: 'center' }).setLngLat([hotspot.longitude, hotspot.latitude]).addTo(map));
    });
  }
  async function load3DMap() {
    try {
      const [reports, intelligence] = await Promise.all([api('/api/incidents?limit=500'), api('/api/intelligence?window=90d')]);
      state.map3dIncidents = reports || [];
      state.map3dHotspots = intelligence.hotspots || [];
      render3DReportList();
    } catch (error) {
      $('#map3d-notice').textContent = `Could not load report locations: ${error.message}`;
      $('#map3d-notice').classList.remove('hidden');
      return;
    }
    if (!window.maplibregl) {
      $('#map3d-notice').textContent = 'The 3D map library did not load. Try the 2D Map Intelligence view.';
      $('#map3d-notice').classList.remove('hidden');
      return;
    }
    $('#map3d-notice').classList.add('hidden');
    if (!state.map3d) {
      state.map3d = new maplibregl.Map({
        container: 'map3d-map', style: 'https://tiles.openfreemap.org/styles/liberty',
        center: [77.5946, 12.9716], zoom: 14.2, pitch: 62, bearing: -18, maxPitch: 75,
        attributionControl: { compact: false },
      });
      state.map3d.addControl(new maplibregl.NavigationControl({ visualizePitch: true }), 'top-left');
      state.map3d.on('error', event => {
        if (!state.map3dLoaded && event.error) {
          $('#map3d-notice').textContent = 'The 3D map background could not load. Check your connection, then refresh.';
          $('#map3d-notice').classList.remove('hidden');
        }
      });
      state.map3d.on('load', () => {
        state.map3dLoaded = true;
        useEnglishMapLabels(state.map3d);
        try { add3DBuildings(); }
        catch (error) {
          console.warn('Ripple 3D buildings unavailable:', error);
          $('#map3d-notice').textContent = 'Building shapes are unavailable right now. Reports and map navigation are still active.';
          $('#map3d-notice').classList.remove('hidden');
        }
        render3DMarkers();
      });
      state.map3d.on('error', event => {
        if (!state.map3dLoaded && event.error) {
          $('#map3d-notice').textContent = '3D map tiles are temporarily unavailable. The report list and photo details remain available.';
          $('#map3d-notice').classList.remove('hidden');
        }
      });
    } else {
      state.map3d.resize();
      render3DMarkers();
    }
  }
  $$('[data-map3d-filter]').forEach(button => button.addEventListener('click', () => {
    state.map3dPhotosOnly = button.dataset.map3dFilter === 'photos';
    $$('[data-map3d-filter]').forEach(item => item.classList.toggle('selected', item === button));
    $('#map3d-detail').classList.add('hidden'); $('#map3d-report-list').classList.remove('hidden');
    render3DReportList();
  }));
  $('#map3d-reset').addEventListener('click', () => state.map3d?.flyTo({ center: [77.5946, 12.9716], zoom: 14.2, pitch: 62, bearing: -18, duration: 1000 }));
  function selectHotspot(h) {
    state.selectedHotspot = h;
    $('#view-map').classList.add('show-intelligence');
    $('#toggle-intelligence').setAttribute('aria-expanded', 'true');
    $('#toggle-intelligence').textContent = '✦ Hide insights';
    renderHotspotList();
    $('#hotspot-list').classList.add('hidden');
    $('#hotspot-detail').classList.remove('hidden');
    const latest = [...h.reports].sort((a, b) => b.occurred_at.localeCompare(a.occurred_at)).slice(0, 5);
    $('#hotspot-detail').innerHTML = `<button class="detail-back" id="detail-back">← Back to hotspot list</button><div class="detail-title"><h4>${esc(h.name)}</h4><span class="priority-tag ${h.priority.toLowerCase()}">${esc(h.priority.toUpperCase())}</span></div><div class="detail-sub">${h.latitude.toFixed(4)}° N, ${h.longitude.toFixed(4)}° E · ${h.report_count} related reports</div><div class="detail-score-row"><div><b>${h.ripple_score}<small>/100</small></b><span>RIPPLE SCORE</span></div><small>${h.verified_count ? `${h.verified_count} report${h.verified_count === 1 ? '' : 's'} verified` : 'Potential hotspot · unverified'}</small></div><div class="detail-stat-grid"><div class="detail-stat"><b>${Object.keys(h.categories).length}</b><small>incident categories</small></div><div class="detail-stat"><b>${ago(h.first_reported)}</b><small>first reported</small></div><div class="detail-stat"><b>${ago(h.latest_report)}</b><small>most recent signal</small></div><div class="detail-stat"><b>${esc(h.review_status)}</b><small>review status</small></div></div><div class="detail-section-title">CONNECTED INCIDENT HISTORY</div>${latest.map(r => `<div class="detail-report"><b>${esc(r.title)}</b><small>${esc(r.category)} · ${fmtDate(r.occurred_at)} · Severity ${r.severity}</small></div>`).join('')}${h.review_note ? `<p class="detail-sub">Review note: ${esc(h.review_note)}</p>` : ''}`;
    $('#detail-back').addEventListener('click', () => {
      $('#hotspot-detail').classList.add('hidden'); $('#hotspot-list').classList.remove('hidden'); state.selectedHotspot = null; renderHotspotList();
    });
    if (state.map) state.map.flyTo({ center: [h.longitude, h.latitude], zoom: Math.max(state.map.getZoom(), 14), duration: 450 });
  }
  function selectIncident(item) {
    $('#view-map').classList.add('show-intelligence');
    $('#toggle-intelligence').setAttribute('aria-expanded', 'true');
    $('#toggle-intelligence').textContent = '✦ Hide insights';
    $('#hotspot-list').classList.add('hidden');
    $('#hotspot-detail').classList.remove('hidden');
    $('#hotspot-detail').innerHTML = `<button class="detail-back" id="detail-back">← Back to hotspot list</button><div class="detail-title"><h4>${esc(item.title)}</h4><span class="severity-pill ${item.severity_label.toLowerCase()}">${esc(item.severity_label)}</span></div><div class="detail-sub">${esc(item.location)} · ${fmtDate(item.occurred_at, true)}</div><div class="detail-section-title">REPORT DETAILS</div><p class="detail-sub">${esc(item.description)}</p><div class="detail-stat-grid"><div class="detail-stat"><b>${esc(item.category)}</b><small>category</small></div><div class="detail-stat"><b>${esc(item.status)}</b><small>current status</small></div><div class="detail-stat"><b>${item.verified ? 'Verified' : 'Pending review'}</b><small>verification</small></div><div class="detail-stat"><b>${esc(item.report_id)}</b><small>report ID</small></div></div>`;
    $('#detail-back').addEventListener('click', () => { $('#hotspot-detail').classList.add('hidden'); $('#hotspot-list').classList.remove('hidden'); });
  }
  $('#map-category').addEventListener('change', () => { state.category = $('#map-category').value; loadMapData(); });
  $('#timeline-buttons').addEventListener('click', event => {
    const button = event.target.closest('[data-window]');
    if (!button) return;
    state.window = button.dataset.window;
    $$('#timeline-buttons button').forEach(el => el.classList.toggle('selected', el === button));
    $('#custom-dates').classList.toggle('hidden', state.window !== 'custom');
    if (state.window !== 'custom') loadMapData();
  });
  $('#apply-dates').addEventListener('click', () => {
    if (!$('#date-from').value || !$('#date-to').value || $('#date-from').value > $('#date-to').value) return toast('Choose a valid date range.');
    loadMapData();
  });
  $('#refresh-map').addEventListener('click', loadMapData);
  $('#toggle-intelligence').addEventListener('click', () => {
    const open = !$('#view-map').classList.contains('show-intelligence');
    $('#view-map').classList.toggle('show-intelligence', open);
    $('#toggle-intelligence').setAttribute('aria-expanded', String(open));
    $('#toggle-intelligence').textContent = open ? '✦ Hide insights' : '✦ Insights';
    if (open) setTimeout(() => state.map?.resize(), 180);
  });
  $('#layer-reports').addEventListener('change', renderMapLayers);
  $('#layer-hotspots').addEventListener('change', renderMapLayers);
  function syncIntensityToggle() {
    const visible = $('#layer-heat').checked;
    $('#toggle-intensity-layer').textContent = visible ? 'Hide intensity layer' : 'Show intensity layer';
    $('#toggle-intensity-layer').setAttribute('aria-pressed', String(visible));
  }
  $('#toggle-intensity-layer').addEventListener('click', () => {
    $('#layer-heat').checked = !$('#layer-heat').checked;
    renderMapLayers(); syncIntensityToggle();
  });
  $('#layer-heat').addEventListener('change', () => { renderMapLayers(); syncIntensityToggle(); });
  $('#fit-map').addEventListener('click', fitIndiaView);
  $('#zoom-in').addEventListener('click', () => state.map?.zoomIn());
  $('#zoom-out').addEventListener('click', () => state.map?.zoomOut());
  $('#locate-me').addEventListener('click', () => locateUser(([lat, lon]) => { state.map?.flyTo({ center: [lon, lat], zoom: 15, duration: 700 }); }));
  $('#map').addEventListener('click', () => {});
  $$('.intel-tabs button').forEach(button => button.addEventListener('click', () => {
    $$('.intel-tabs button').forEach(el => el.classList.toggle('selected', el === button));
    const showHotspots = button.dataset.intelTab === 'hotspots';
    $('#hotspot-list').classList.toggle('hidden', !showHotspots || !$('#hotspot-detail').classList.contains('hidden'));
    $('#hotspot-detail').classList.add('hidden');
    $('#map-recent-list').classList.toggle('hidden', showHotspots);
  }));
  $('#map-search').addEventListener('keydown', async event => {
    if (event.key !== 'Enter') return;
    const q = event.target.value.trim();
    if (!q) return;
    const report = state.incidents.find(x => x.report_id.toLowerCase() === q.toLowerCase());
    if (report) { state.map.flyTo({ center: [report.longitude, report.latitude], zoom: 16, duration: 700 }); selectIncident(report); return; }
    geocode(q).then(results => {
      if (!results.length) return toast('No matching area found.');
      state.map.flyTo({ center: [Number(results[0].lon), Number(results[0].lat)], zoom: 14, duration: 700 });
    }).catch(err => toast(err.message));
  });

  function renderAlerts(hotspots = state.hotspots) {
    state.allHotspots = hotspots;
    const potential = hotspots.filter(h => h.verified_count === 0 && h.review_status !== 'Dismissed').length;
    const verified = hotspots.filter(h => h.verified_count > 0 || h.review_status === 'Verified').length;
    $('#alert-potential').textContent = potential;
    $('#alert-verified').textContent = verified;
    $('#alert-count-all').textContent = hotspots.length;
    $('#admin-hotspot-count').textContent = hotspots.length;
    $('#alert-headline').textContent = hotspots.length ? `${hotspots.length} developing ${hotspots.length === 1 ? 'pattern is' : 'patterns are'} ready for review` : 'No connected patterns in this time window';
    const filtered = hotspots.filter(h => {
      if (state.alertFilter === 'potential') return h.verified_count === 0 && h.review_status !== 'Dismissed';
      if (state.alertFilter === 'verified') return h.verified_count > 0 || h.review_status === 'Verified';
      if (state.alertFilter === 'escalated') return h.review_status === 'Escalated';
      return true;
    });
    $('#alert-grid').innerHTML = filtered.length ? filtered.map(h => `<article class="alert-card"><div class="alert-card-top"><div><h3>${esc(h.name)}</h3><div class="alert-card-location">⌖ ${h.latitude.toFixed(4)}° N, ${h.longitude.toFixed(4)}° E</div></div><span class="alert-score">${h.ripple_score}<small>/100</small></span></div><div class="alert-tag-row"><span class="priority-tag ${h.priority.toLowerCase()}">${esc(h.priority)} priority</span><span class="priority-tag">${esc(h.review_status)}</span><span class="verification-tag">${h.verified_count ? '✓ Verified' : '◌ Potential'}</span></div><div class="alert-facts"><span><b>${h.report_count}</b><small>connected reports</small></span><span><b>${Object.keys(h.categories).length}</b><small>categories</small></span><span><b>${ago(h.latest_report)}</b><small>latest signal</small></span></div><div class="alert-card-actions"><span class="alert-date">First reported ${fmtDate(h.first_reported)}</span><button class="open-map-button" data-open-map="${esc(h.id)}">⌖ View map</button></div></article>`).join('') : '<div class="alert-empty">No hotspots match this filter.</div>';
    $$('[data-open-map]').forEach(button => button.addEventListener('click', () => {
      view('map');
      const h = state.hotspots.find(item => item.id === button.dataset.openMap);
      if (h) setTimeout(() => selectHotspot(h), 350);
    }));
  }
  $('#alert-filters').addEventListener('click', event => {
    const button = event.target.closest('[data-alert-filter]'); if (!button) return;
    state.alertFilter = button.dataset.alertFilter;
    $$('#alert-filters button').forEach(el => el.classList.toggle('selected', el === button));
    renderAlerts(state.allHotspots);
  });
  async function loadAlerts() {
    try {
      const data = await api('/api/intelligence?window=90d&include_dismissed=1');
      renderAlerts(data.hotspots || []);
    } catch (error) { toast(`Early warnings could not load: ${error.message}`); }
  }

  function setLocalDateTime() {
    const now = new Date();
    const local = new Date(now.getTime() - now.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
    $('#report-date').value = local;
    $('#report-date').max = local;
  }
  function setAuthMode(mode) {
    state.authMode = mode;
    $$('[data-auth-mode]').forEach(button => button.classList.toggle('selected', button.dataset.authMode === mode));
    $('#report-auth-submit').innerHTML = `${mode === 'register' ? 'Create account' : 'Sign in'} <span>→</span>`;
    $('#site-auth-submit').innerHTML = `${mode === 'register' ? 'Create account' : 'Sign in'} <span>→</span>`;
    $('#reporter-password').autocomplete = mode === 'register' ? 'new-password' : 'current-password';
    $('#site-auth-password').autocomplete = mode === 'register' ? 'new-password' : 'current-password';
    $('#auth-password-hint').textContent = mode === 'register'
      ? 'Use at least 8 characters. Your password is stored as a secure hash.'
      : 'Your email is your sign-in name. Passwords are stored as secure hashes.';
    $('#site-auth-password-hint').textContent = mode === 'register'
      ? 'Use at least 8 characters. Your password is stored as a secure hash.'
      : 'Your email is your sign-in name.';
    $('#report-auth-message').className = 'form-message hidden';
    $('#site-auth-message').className = 'form-message hidden';
  }
  async function checkReporterSession() {
    try {
      const data = await api('/api/auth/session');
      state.authenticated = Boolean(data.authenticated);
      state.reporterEmail = data.email || null;
      $('#report-auth-form').classList.toggle('hidden', data.authenticated);
      $('#report-signed-in').classList.toggle('hidden', !data.authenticated);
      $('#report-auth').classList.add('hidden');
      $('#site-auth-form').classList.toggle('hidden', data.authenticated);
      $('#site-auth-signed-in').classList.toggle('hidden', !data.authenticated);
      $$('.auth-mode-tabs').forEach(tabs => tabs.classList.toggle('hidden', data.authenticated));
      $('#report-form').classList.toggle('hidden', !data.authenticated);
      if (data.authenticated) {
        $('#reporter-email-label').textContent = data.email;
        $('#site-auth-signed-in-email').textContent = data.email;
      }
      $$('.authenticated-only').forEach(el => el.classList.toggle('hidden', !state.authenticated));
      return state.authenticated;
    } catch (_) {
      state.authenticated = false;
      state.reporterEmail = null;
      $('#report-auth-form').classList.remove('hidden');
      $('#report-signed-in').classList.add('hidden');
      $('#report-auth').classList.add('hidden');
      $('#site-auth-form').classList.remove('hidden');
      $('#site-auth-signed-in').classList.add('hidden');
      $$('.auth-mode-tabs').forEach(tabs => tabs.classList.remove('hidden'));
      $('#report-form').classList.add('hidden');
      $$('.authenticated-only').forEach(el => el.classList.add('hidden'));
      return false;
    }
  }
  $$('.auth-mode-tabs [data-auth-mode]').forEach(button => button.addEventListener('click', () => setAuthMode(button.dataset.authMode)));
  $('#passkey-login').addEventListener('click', async () => {
    const button = $('#passkey-login');
    const status = $('#passkey-login-message');
    const unsupported = passkeySupportMessage();
    if (unsupported) return showPasskeyMessage(status, unsupported, true);
    button.disabled = true;
    button.innerHTML = '<span class="passkey-symbol">◉</span> Waiting for your device…';
    showPasskeyMessage(status, 'Confirm with Face ID, fingerprint, or your device screen lock.');
    try {
      const options = await api('/api/auth/passkeys/login/options', { method: 'POST', body: '{}' });
      const credential = await navigator.credentials.get({ publicKey: decodePasskeyOptions(options) });
      if (!credential) throw new Error('No passkey was returned by this device.');
      await api('/api/auth/passkeys/login/verify', { method: 'POST', body: JSON.stringify(passkeyCredentialJSON(credential)) });
      await checkReporterSession();
      toast('Signed in with your passkey.');
      view(state.intendedView || 'home');
    } catch (error) {
      showPasskeyMessage(status, passkeyErrorMessage(error), true);
    } finally {
      button.disabled = false;
      button.innerHTML = '<span class="passkey-symbol">◉</span> Continue with a passkey';
    }
  });
  $('#site-auth-form').addEventListener('submit', async event => {
    event.preventDefault();
    const message = $('#site-auth-message');
    const button = $('#site-auth-submit');
    message.className = 'form-message hidden';
    button.disabled = true;
    try {
      const endpoint = state.authMode === 'register' ? '/api/auth/register' : '/api/auth/login';
      await api(endpoint, { method: 'POST', body: JSON.stringify({ email: $('#site-auth-email').value.trim(), password: $('#site-auth-password').value }) });
      $('#site-auth-password').value = '';
      await checkReporterSession();
      toast(state.authMode === 'register' ? 'Account created. Welcome to Ripple.' : 'Signed in. Welcome back.');
      view(state.intendedView || 'home');
    } catch (error) {
      message.textContent = error.message;
      message.className = 'form-message error';
    } finally {
      button.disabled = false;
      button.innerHTML = `${state.authMode === 'register' ? 'Create account' : 'Sign in'} <span>→</span>`;
    }
  });
  $('#report-auth-form').addEventListener('submit', async event => {
    event.preventDefault();
    const message = $('#report-auth-message');
    const button = $('#report-auth-submit');
    message.className = 'form-message hidden';
    button.disabled = true;
    try {
      const endpoint = state.authMode === 'register' ? '/api/auth/register' : '/api/auth/login';
      const data = await api(endpoint, { method: 'POST', body: JSON.stringify({ email: $('#reporter-email').value.trim(), password: $('#reporter-password').value }) });
      $('#reporter-password').value = '';
      await checkReporterSession();
      toast(state.authMode === 'register' ? 'Account created. You can now submit a report.' : 'Signed in. You can now submit a report.');
    } catch (error) {
      message.textContent = error.message;
      message.className = 'form-message error';
    } finally {
      button.disabled = false;
      button.innerHTML = `${state.authMode === 'register' ? 'Create account' : 'Sign in'} <span>→</span>`;
    }
  });
  async function signOutReporter() {
    try {
      await api('/api/auth/logout', { method: 'POST', body: '{}' });
      state.authenticated = false;
      state.reporterEmail = null;
      state.intendedView = 'home';
      await checkReporterSession();
      view('login');
      toast('You have signed out.');
    } catch (error) { toast(error.message); }
  }
  $('#report-signout').addEventListener('click', signOutReporter);
  $('#global-signout').addEventListener('click', signOutReporter);
  setAuthMode('login');
  setLocalDateTime();
  $('#report-photo').addEventListener('change', event => {
    const file = event.target.files[0];
    if (!file) { $('#upload-label').textContent = 'Add a photo'; return; }
    if (file.size > 5 * 1024 * 1024 || !['image/jpeg', 'image/png', 'image/webp'].includes(file.type)) {
      event.target.value = ''; $('#upload-label').textContent = 'Add a photo'; toast('Choose a JPEG, PNG or WebP image under 5 MB.'); return;
    }
    $('#upload-label').textContent = file.name;
  });
  $('#report-form').addEventListener('submit', async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const message = $('#report-message');
    const button = $('#submit-report');
    message.className = 'form-message hidden';
    button.disabled = true; button.textContent = 'Submitting…';
    try {
      const result = await api('/api/reports', { method: 'POST', body: new FormData(form) });
      message.innerHTML = `✓ ${esc(result.message)} Your tracking code is <b>${esc(result.report_id)}</b>. <button type="button" id="track-new-report" class="small-link">Track this report →</button>`;
      message.className = 'form-message';
      $('#track-id').value = result.report_id;
      $('#track-new-report').addEventListener('click', () => $('#track-form').requestSubmit());
      form.reset(); setLocalDateTime(); $('#upload-label').textContent = 'Add a photo';
      loadStats(); if ($('#view-map').classList.contains('active')) loadMapData();
    } catch (error) { message.textContent = error.message; message.className = 'form-message error'; }
    finally { button.disabled = false; button.innerHTML = 'Submit report <span>↗</span>'; }
  });
  $('#track-form').addEventListener('submit', async event => {
    event.preventDefault();
    const box = $('#track-result'); box.className = 'track-result'; box.textContent = 'Looking up report…';
    try {
      const item = await api(`/api/track/${encodeURIComponent($('#track-id').value.trim())}`);
      box.className = 'track-result';
      box.innerHTML = `<b>${esc(item.report_id)} · ${esc(item.title)}</b><br>${esc(item.category)} · ${esc(item.location)}<br>Status: <b>${esc(item.status)}</b> · ${item.verified ? 'Verified' : 'Awaiting verification'}${item.resolved_at ? `<br>Resolved ${fmtDate(item.resolved_at)}${item.resolution_notes ? ` · ${esc(item.resolution_notes)}` : ''}` : ''}${item.is_demo ? '<br><em>Simulated demonstration record.</em>' : ''}`;
    } catch (error) { box.className = 'track-result error'; box.textContent = error.message; }
  });

  async function geocode(query) {
    const response = await fetch(`https://nominatim.openstreetmap.org/search?format=jsonv2&limit=5&q=${encodeURIComponent(query)}`, { headers: { Accept: 'application/json' } });
    if (!response.ok) throw new Error('Location search is unavailable right now. You can enter coordinates manually.');
    return response.json();
  }
  $('#geocode-location').addEventListener('click', async () => {
    const query = $('#report-location').value.trim();
    if (!query) return toast('Enter an area or landmark first.');
    const results = $('#geocode-results'); results.innerHTML = '<small class="field-hint">Searching OpenStreetMap…</small>';
    try {
      const items = await geocode(query);
      results.innerHTML = items.length ? items.map((x, i) => `<button type="button" class="geocode-result" data-result="${i}">${esc(x.display_name)}</button>`).join('') : '<small class="field-hint">No results. Enter coordinates manually.</small>';
      $$('.geocode-result', results).forEach(button => button.addEventListener('click', () => {
        const x = items[Number(button.dataset.result)];
        $('#report-location').value = x.display_name.split(',').slice(0, 3).join(',');
        $('#report-lat').value = Number(x.lat).toFixed(6); $('#report-lon').value = Number(x.lon).toFixed(6); results.innerHTML = '';
        toast('Location added.');
      }));
    } catch (error) { results.innerHTML = `<small class="field-hint">${esc(error.message)}</small>`; }
  });
  function locateUser(callback) {
    if (!navigator.geolocation) return toast('Location access is not available in this browser.');
    navigator.geolocation.getCurrentPosition(position => callback([position.coords.latitude, position.coords.longitude]), () => toast('Could not get your location. Check browser permissions.'), { enableHighAccuracy: true, timeout: 10000 });
  }
  $('#locate-report').addEventListener('click', () => locateUser(([lat, lon]) => {
    $('#report-lat').value = lat.toFixed(6); $('#report-lon').value = lon.toFixed(6);
    if (!$('#report-location').value) $('#report-location').value = `Near ${lat.toFixed(4)}, ${lon.toFixed(4)}`;
    toast('Current location added.');
  }));

  async function checkAdminSession() {
    try {
      const data = await api('/api/admin/session');
      $('#admin-login').classList.toggle('hidden', data.authenticated);
      $('#admin-workspace').classList.toggle('hidden', !data.authenticated);
      if (data.authenticated) loadAdminData();
    } catch (_) { /* the login view remains available */ }
  }
  $('#admin-login-form').addEventListener('submit', async event => {
    event.preventDefault();
    const message = $('#admin-login-message'); message.className = 'form-message hidden';
    try {
      await api('/api/admin/login', { method: 'POST', body: JSON.stringify({ password: $('#admin-password').value }) });
      $('#admin-password').value = ''; await checkAdminSession(); toast('Signed in to the operations desk.');
    } catch (error) { message.textContent = error.message; message.className = 'form-message error'; }
  });
  $('#admin-logout').addEventListener('click', async () => {
    try { await api('/api/admin/logout', { method: 'POST', body: '{}' }); await checkAdminSession(); toast('You have signed out.'); }
    catch (error) { toast(error.message); }
  });
  async function loadAdminData() {
    try {
      const [incidents, intelligence, activity] = await Promise.all([
        api('/api/incidents?limit=500'), api('/api/intelligence?window=90d&include_dismissed=1'), api('/api/admin/activity'),
      ]);
      state.adminIncidents = incidents;
      renderAdminIncidents(); renderAdminHotspots(intelligence.hotspots || []); renderActivity(activity);
    } catch (error) { toast(`Admin workspace: ${error.message}`); }
  }
  function renderAdminIncidents() {
    const query = ($('#admin-search')?.value || '').toLowerCase();
    const items = state.adminIncidents.filter(x => `${x.report_id} ${x.title} ${x.location} ${x.category}`.toLowerCase().includes(query));
    $('#admin-incident-count').textContent = `${items.length} records${items.some(x => x.is_demo) ? ' · includes simulated data' : ''}`;
    $('#admin-table').innerHTML = items.map(item => `<tr><td><span class="report-code">${esc(item.report_id)}</span>${item.is_demo ? '<br><small>DEMO</small>' : ''}</td><td>${esc(item.title)}<br><small>${esc(item.category)} · ${fmtDate(item.occurred_at)}</small></td><td>${esc(item.location)}</td><td><span class="severity-pill ${item.severity_label.toLowerCase()}">${esc(item.severity_label)}</span></td><td><select data-status-id="${item.id}" aria-label="Set status for ${esc(item.report_id)}">${['Submitted','Under verification','Verified','Assigned','Resolved','Recurring'].map(s => `<option ${item.status === s ? 'selected' : ''}>${s}</option>`).join('')}</select></td><td><button class="admin-action ${item.verified ? 'verified' : ''}" data-verify-id="${item.id}">${item.verified ? '✓ Verified' : 'Verify'}</button> <button class="admin-action" data-note-id="${item.id}">Action note</button></td></tr>`).join('') || '<tr><td colspan="6">No reports found.</td></tr>';
    $$('[data-status-id]').forEach(select => select.addEventListener('change', async () => {
      const item = state.adminIncidents.find(x => x.id === Number(select.dataset.statusId));
      let resolution_notes = item?.resolution_notes || '';
      if (select.value === 'Resolved' && !resolution_notes) resolution_notes = window.prompt('Record the resolution action taken (optional):') || '';
      try { await api(`/api/admin/incidents/${select.dataset.statusId}`, { method: 'PATCH', body: JSON.stringify({ status: select.value, ...(select.value === 'Resolved' ? { resolution_notes } : {}) }) }); toast('Incident status updated.'); await loadAdminData(); loadStats(); }
      catch (error) { toast(error.message); }
    }));
    $$('[data-verify-id]').forEach(button => button.addEventListener('click', async () => {
      const item = state.adminIncidents.find(x => x.id === Number(button.dataset.verifyId));
      try { await api(`/api/admin/incidents/${button.dataset.verifyId}`, { method: 'PATCH', body: JSON.stringify({ verified: !item.verified, ...(item.verified ? {} : { status: item.status === 'Submitted' ? 'Verified' : item.status }) }) }); toast(item.verified ? 'Verification removed.' : 'Incident verified.'); await loadAdminData(); loadStats(); }
      catch (error) { toast(error.message); }
    }));
    $$('[data-note-id]').forEach(button => button.addEventListener('click', async () => {
      const item = state.adminIncidents.find(x => x.id === Number(button.dataset.noteId));
      const note = window.prompt('Record the action taken or follow-up:', item?.resolution_notes || '');
      if (note === null) return;
      try { await api(`/api/admin/incidents/${button.dataset.noteId}`, { method: 'PATCH', body: JSON.stringify({ resolution_notes: note }) }); toast('Action note saved.'); await loadAdminData(); }
      catch (error) { toast(error.message); }
    }));
  }
  $('#admin-search').addEventListener('input', renderAdminIncidents);
  function renderAdminHotspots(hotspots) {
    $('#admin-hotspot-list').innerHTML = hotspots.length ? hotspots.map(h => `<article class="admin-hotspot"><span><b>${esc(h.name)} · score ${h.ripple_score}</b><small>${h.report_count} reports · ${esc(h.priority)} · ${esc(h.review_status)}</small>${h.review_note ? `<small>Note: ${esc(h.review_note)}</small>` : ''}</span><span class="score-badge">${h.ripple_score}</span><div class="admin-hotspot-actions"><button data-hotspot-action="verify" data-hotspot-id="${esc(h.id)}">Verify hotspot</button><button data-hotspot-action="escalate" data-hotspot-id="${esc(h.id)}">Escalate</button><button data-hotspot-action="dismiss" data-hotspot-id="${esc(h.id)}">Dismiss</button></div></article>`).join('') : '<div class="alert-empty">No hotspots in the last 90 days.</div>';
    $$('[data-hotspot-action]').forEach(button => button.addEventListener('click', async () => {
      const h = hotspots.find(x => x.id === button.dataset.hotspotId);
      const note = window.prompt(`${button.dataset.hotspotAction[0].toUpperCase() + button.dataset.hotspotAction.slice(1)} hotspot ${h?.name}. Add an optional note:`, '') || '';
      try { await api(`/api/admin/hotspots/${button.dataset.hotspotId}`, { method: 'POST', body: JSON.stringify({ action: button.dataset.hotspotAction, note, report_ids: h?.reports.map(r => r.report_id) || [] }) }); toast(`Hotspot ${({ verify: 'verified', dismiss: 'dismissed', escalate: 'escalated' })[button.dataset.hotspotAction]}.`); await loadAdminData(); loadStats(); loadAlerts(); if ($('#view-map').classList.contains('active')) loadMapData(); }
      catch (error) { toast(error.message); }
    }));
  }
  function renderActivity(items) {
    $('#activity-list').innerHTML = items.length ? items.map(x => `<div class="activity-row"><span class="activity-icon">↗</span><span><b>${esc(x.action)} · ${esc(x.item_ref)}</b><small>${esc(x.details)} · ${fmtDate(x.created_at, true)} by ${esc(x.actor)}</small></span></div>`).join('') : '<div class="alert-empty">No administrative actions have been recorded.</div>';
  }
  $$('.admin-tabs button').forEach(button => button.addEventListener('click', () => {
    state.adminTab = button.dataset.adminTab;
    $$('.admin-tabs button').forEach(el => el.classList.toggle('selected', el === button));
    ['incidents','hotspots','activity'].forEach(id => $(`#admin-${id}`).classList.toggle('hidden', id !== state.adminTab));
  }));

  const supportHelp = [
    { terms: ['map', '403', 'blank', 'tile', 'intelligence', 'geography'], answer: 'For Map Intelligence: sign in first, open Map Intelligence again, and press the refresh arrow. If the streets are missing but the controls show, check your internet connection because the map tiles come from OpenStreetMap. Use the India button to return to the full-country view.' },
    { terms: ['3d', 'three dimensional', 'three-dimensional', 'building', 'globe'], answer: 'For the 3D map: refresh once and try again. It needs a current browser with WebGL enabled and an internet connection for map data. If it still will not load, use the 2D Map Intelligence button while you troubleshoot.' },
    { terms: ['login', 'log in', 'sign in', 'password', 'account', 'passkey', 'face id', 'fingerprint'], answer: 'For sign-in: use the email and password you registered with. A new account needs a password of at least 8 characters. Passkeys work after you add one in My Reports and open the published HTTPS link in Safari, Chrome, or Edge.' },
    { terms: ['report', 'submit', 'send', 'upload', 'photo', 'image'], answer: 'For a report that will not submit: check every required field, including latitude and longitude. Photos must be JPEG, PNG, or WebP and no larger than 5 MB. After submitting, find the report and its status in My Reports.' },
    { terms: ['location', 'search', 'address', 'gps', 'current location', 'coordinate'], answer: 'For location search: check your internet connection and try a shorter area or landmark name. If search is unavailable, enter latitude and longitude manually or allow location access in your browser.' },
    { terms: ['theme', 'dark', 'light', 'colour', 'color', 'settings'], answer: 'To change the appearance, open the gear-shaped Settings button and choose Light or Dark. Your choice is saved in this browser.' },
  ];
  function getSupportReply(message) {
    const text = message.toLowerCase();
    const match = supportHelp.find(item => item.terms.some(term => text.includes(term)));
    return match?.answer || 'Try refreshing the page and signing in again. If the issue continues, tell me which page you were on and copy the exact error message. Please do not send your password or other private information here.';
  }
  function addSupportMessage(message, kind) {
    const bubble = document.createElement('div');
    bubble.className = `support-message ${kind}-message`;
    bubble.textContent = message;
    $('#support-chat-log').append(bubble);
    $('#support-chat-log').scrollTop = $('#support-chat-log').scrollHeight;
  }
  function sendSupportMessage(message) {
    const clean = message.trim();
    if (!clean) return;
    addSupportMessage(clean, 'user');
    $('#support-prompts').classList.add('hidden');
    addSupportMessage(getSupportReply(clean), 'assistant');
  }
  function toggleSupportChat(open) {
    $('#support-chat-panel').classList.toggle('hidden', !open);
    $('#support-launcher').setAttribute('aria-expanded', String(open));
    if (open) $('#support-chat-input').focus();
  }
  $('#support-launcher').addEventListener('click', () => toggleSupportChat($('#support-chat-panel').classList.contains('hidden')));
  $('#support-chat-close').addEventListener('click', () => toggleSupportChat(false));
  $('#support-chat-form').addEventListener('submit', event => {
    event.preventDefault();
    sendSupportMessage($('#support-chat-input').value);
    $('#support-chat-input').value = '';
  });
  $('#support-prompts').addEventListener('click', event => {
    const button = event.target.closest('[data-support-prompt]');
    if (button) sendSupportMessage(button.dataset.supportPrompt);
  });

  function initRippleCursor() {
    if (!window.matchMedia('(hover: hover) and (pointer: fine)').matches) return;
    const cursor = $('#ripple-cursor');
    if (!cursor) return;
    const root = document.documentElement;
    const textTargets = 'input:not([type="button"]):not([type="submit"]):not([type="checkbox"]):not([type="radio"]), textarea, [contenteditable="true"]';
    const pointerTargets = 'button, a, [role="button"], select, label[for], summary, .maplibregl-marker, .maplibregl-canvas';
    root.classList.add('ripple-cursor-ready');
    document.addEventListener('pointermove', event => {
      cursor.style.transform = `translate3d(${event.clientX - 2}px, ${event.clientY - 2}px, 0)`;
      root.classList.toggle('ripple-text-entry', Boolean(event.target.closest(textTargets)));
      root.classList.toggle('ripple-pointer-hover', Boolean(event.target.closest(pointerTargets)));
      root.classList.remove('ripple-pointer-away');
    }, { passive: true });
    document.addEventListener('pointerdown', () => root.classList.add('ripple-pointer-press'), { passive: true });
    document.addEventListener('pointerup', () => root.classList.remove('ripple-pointer-press'), { passive: true });
    document.addEventListener('pointerleave', () => root.classList.add('ripple-pointer-away'));
  }

  async function initialize() {
    setLocalDateTime();
    const requested = location.hash.slice(1);
    state.intendedView = requested && requested !== 'login' && $(`#view-${requested}`) ? requested : 'home';
    const authenticated = await checkReporterSession();
    view(authenticated ? state.intendedView : 'login');
    if (authenticated) {
      loadStats();
      loadAlerts();
    }
  }
  initialize();
})();
