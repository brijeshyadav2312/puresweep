/* PureSweep front-end — vanilla JS, no dependencies, no external requests.
   All metadata text from the server is treated as untrusted and inserted with
   textContent / DOM nodes only (never innerHTML). */
(() => {
  'use strict';

  const SVG_NS = 'http://www.w3.org/2000/svg';

  // ------------------------------------------------------------ DOM helpers
  function append(node, children) {
    for (const child of children) {
      if (child === null || child === undefined || child === false || child === '') continue;
      if (Array.isArray(child)) { append(node, child); continue; }
      node.append(child.nodeType ? child : document.createTextNode(String(child)));
    }
  }

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [key, value] of Object.entries(attrs)) {
        if (value === null || value === undefined || value === false) continue;
        if (key === 'class') node.className = value;
        else if (key === 'text') node.textContent = value;
        else if (key === 'dataset') Object.assign(node.dataset, value);
        else if (key.startsWith('on') && typeof value === 'function') node.addEventListener(key.slice(2).toLowerCase(), value);
        else if (value === true) node.setAttribute(key, '');
        else node.setAttribute(key, String(value));
      }
    }
    append(node, children);
    return node;
  }

  function icon(name, cls) {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('class', cls || 'icon');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    const use = document.createElementNS(SVG_NS, 'use');
    use.setAttribute('href', `#i-${name}`);
    svg.append(use);
    return svg;
  }

  function $(id) { return document.getElementById(id); }

  // ------------------------------------------------------------------ state
  const PREFS_KEY = 'puresweep.prefs.v1';
  const DEFAULT_PREFS = {
    theme: 'system',          // system | light | dark
    density: 'detailed',      // detailed | compact
    groupView: false,
    filenamePattern: '{name}.clean.{ext}',
    reportFormat: 'json',     // json | csv | md
    skipCleanInZip: false,
    concurrency: 3,
    watchlist: '',
  };

  function loadPrefs() {
    try {
      const raw = localStorage.getItem(PREFS_KEY);
      if (!raw) return { ...DEFAULT_PREFS };
      const parsed = JSON.parse(raw);
      return {
        theme: ['system', 'light', 'dark'].includes(parsed.theme) ? parsed.theme : 'system',
        density: ['detailed', 'compact'].includes(parsed.density) ? parsed.density : 'detailed',
        groupView: Boolean(parsed.groupView),
        filenamePattern: typeof parsed.filenamePattern === 'string' && parsed.filenamePattern.trim()
          ? parsed.filenamePattern.trim() : DEFAULT_PREFS.filenamePattern,
        reportFormat: ['json', 'csv', 'md'].includes(parsed.reportFormat) ? parsed.reportFormat : 'json',
        skipCleanInZip: Boolean(parsed.skipCleanInZip),
        concurrency: [1, 2, 3, 4, 6].includes(Number(parsed.concurrency)) ? Number(parsed.concurrency) : 3,
        watchlist: typeof parsed.watchlist === 'string' ? parsed.watchlist : '',
      };
    } catch (_) {
      return { ...DEFAULT_PREFS };
    }
  }

  function savePrefs() {
    try { localStorage.setItem(PREFS_KEY, JSON.stringify(state.prefs)); } catch (_) { /* ignore quota */ }
  }

  const state = {
    items: [],
    nextId: 1,
    options: { keep_color_profile: true, keep_orientation: true },
    prefs: loadPrefs(),
    queueFilter: 'all',
    queueSort: 'added',
    activeController: null,
    progress: { active: false, done: 0, total: 0, label: '' },
    busy: false, // a ZIP is being built
    limits: { maxBytes: 512 * 1024 * 1024, maxFiles: 64, maxTotalBytes: 1024 * 1024 * 1024, formats: 11 },
  };

  const dom = {
    studio: $('studio-box'),
    homeView: $('home-view'),
    studioPage: $('studio-page'),
    homeNav: $('home-nav'),
    studioNav: $('studio-nav'),
    backHomeBtn: $('back-home-btn'),
    homeResumeBar: $('home-resume-bar'),
    homeResumeText: $('home-resume-text'),
    resumeStudioBtn: $('resume-studio-btn'),
    openNamingPrefs: $('open-naming-prefs'),
    dropzone: $('dropzone'),
    fileInput: $('file-input'),
    workspace: $('workspace'),
    fileList: $('file-list'),
    summary: $('summary-stats'),
    cleanAll: $('clean-all-btn'),
    cleanAllLabel: $('clean-all-label'),
    clearBtn: $('clear-btn'),
    addBtn: $('add-btn'),
    exportBtn: $('export-btn'),
    optColor: $('opt-color'),
    optOrientation: $('opt-orientation'),
    presetBalanced: $('preset-balanced'),
    presetMax: $('preset-max'),
    namingPreviewInline: $('naming-preview-inline'),
    progressWrap: $('progress-wrap'),
    progressFill: $('progress-fill'),
    progressLabel: $('progress-label'),
    cancelBtn: $('cancel-btn'),
    queueFilters: $('queue-filters'),
    queueSort: $('queue-sort'),
    densityBtn: $('density-btn'),
    selectAllBtn: $('select-all-btn'),
    selectAiBtn: $('select-ai-btn'),
    removeSelectedBtn: $('remove-selected-btn'),
    themeToggle: $('theme-toggle'),
    themeToggleIcon: $('theme-toggle-icon'),
    settingsBtn: $('settings-btn'),
    settingsBackdrop: $('settings-backdrop'),
    settingsDrawer: $('settings-drawer'),
    settingsClose: $('settings-close'),
    prefTheme: $('pref-theme'),
    prefDensity: $('pref-density'),
    prefGroupView: $('pref-group-view'),
    prefPattern: $('pref-pattern'),
    prefPatternPreview: $('pref-pattern-preview'),
    prefReportFmt: $('pref-report-fmt'),
    prefSkipClean: $('pref-skip-clean'),
    prefConcurrency: $('pref-concurrency'),
    prefWatchlist: $('pref-watchlist'),
    prefReset: $('pref-reset'),
    prefDone: $('pref-done'),
    diagMaxBytes: $('diag-max-bytes'),
    diagMaxFiles: $('diag-max-files'),
    diagMaxTotal: $('diag-max-total'),
    diagFormats: $('diag-formats'),
    toasts: $('toasts'),
    limitHint: $('limit-hint'),
    versionLabel: $('version-label'),
    heroChoose: $('hero-choose'),
  };

  // -------------------------------------------------------------- utilities
  function formatBytes(n) {
    if (!Number.isFinite(n) || n < 0) return '—';
    if (n < 1024) return `${Math.round(n)} B`;
    const units = ['KB', 'MB', 'GB', 'TB'];
    let v = n / 1024;
    let i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
    const digits = v >= 100 ? 0 : v >= 10 ? 1 : 2;
    return `${v.toFixed(digits)} ${units[i]}`;
  }

  function plural(n, one, many) { return n === 1 ? one : (many || `${one}s`); }

  function cleanedName(name) {
    const i = name.lastIndexOf('.');
    const stem = i > 0 ? name.slice(0, i) : name;
    const ext = i > 0 ? name.slice(i) : '';
    return /\.clean$/i.test(stem) ? stem + ext : `${stem}.clean${ext}`;
  }

  const FORMAT_BY_EXT = {
    jpg: 'JPEG', jpeg: 'JPEG', jpe: 'JPEG', png: 'PNG', apng: 'PNG', webp: 'WebP', gif: 'GIF',
    mp3: 'MP3', mp2: 'MP2', mp1: 'MP1', aac: 'AAC', adts: 'AAC', flac: 'FLAC',
    ogg: 'Ogg', oga: 'Ogg', opus: 'Opus', wav: 'WAV',
    aif: 'AIFF', aiff: 'AIFF', aifc: 'AIFF-C',
    m4a: 'M4A', m4b: 'M4A', m4p: 'M4A', mp4: 'MP4', m4v: 'MP4', mov: 'MOV',
  };
  const IMAGE_EXT = new Set(['jpg', 'jpeg', 'jpe', 'png', 'apng', 'webp', 'gif']);
  const AUDIO_EXT = new Set(['mp3', 'mp2', 'mp1', 'aac', 'adts', 'flac', 'ogg', 'oga', 'opus', 'wav', 'aif', 'aiff', 'aifc', 'm4a', 'm4b', 'm4p']);
  const VIDEO_EXT = new Set(['mp4', 'm4v', 'mov']);

  function extOf(name) {
    const i = (name || '').lastIndexOf('.');
    return i > 0 ? name.slice(i + 1).toLowerCase() : '';
  }
  function guessFormat(name) {
    const ext = extOf(name);
    return FORMAT_BY_EXT[ext] || (ext ? ext.toUpperCase() : 'File');
  }
  function kindOfInspection(insp) {
    if (!insp) return 'file';
    if (insp.kind === 'audio') return 'audio';
    if (insp.kind === 'image') return 'image';
    if (insp.kind === 'video' || insp.kind === 'media') return (insp.mime || '').startsWith('video/') ? 'video' : 'audio';
    return 'file';
  }
  function guessKind(name, insp) {
    if (insp && insp.supported) return kindOfInspection(insp);
    const ext = extOf(name);
    if (IMAGE_EXT.has(ext)) return 'image';
    if (AUDIO_EXT.has(ext)) return 'audio';
    if (VIDEO_EXT.has(ext)) return 'video';
    return insp ? kindOfInspection(insp) : 'file';
  }
  function kindIcon(kind) {
    return kind === 'image' ? 'image' : kind === 'audio' ? 'audio' : kind === 'video' ? 'video' : 'file';
  }

  // ------------------------------------------------------------------ toasts
  function toast(message, kind, opts) {
    const options = opts || {};
    const tone = kind || 'info';
    const icons = { ok: 'check-circle', error: 'alert', info: 'info' };
    if (!dom.toasts) return;
    while (dom.toasts.children.length >= 4) dom.toasts.firstElementChild.remove();
    const node = el('div', { class: `toast toast-${tone}`, role: tone === 'error' ? 'alert' : 'status' },
      icon(options.icon || icons[tone] || 'info'),
      el('div', { class: 'toast-msg', text: message })
    );
    let timer = null;
    const remove = () => { if (timer) clearTimeout(timer); if (node.isConnected) node.remove(); };
    const close = el('button', { type: 'button', class: 'toast-close', 'aria-label': 'Dismiss notification' }, icon('x'));
    close.addEventListener('click', remove);
    node.append(close);
    dom.toasts.append(node);
    const timeout = options.timeout != null ? options.timeout : (tone === 'error' ? 10000 : 6500);
    timer = setTimeout(remove, timeout);
  }

  // ------------------------------------------------------------ server calls
  async function readError(res) {
    let data = null;
    try { data = await res.json(); } catch (_) { data = null; }
    if (data) {
      if (typeof data.error === 'string' && data.error) return data.error;
      if (typeof data.detail === 'string' && data.detail) return data.detail;
      if (Array.isArray(data.detail) && data.detail.length) {
        return data.detail.map((d) => {
          const loc = Array.isArray(d.loc) ? d.loc.filter((p) => p !== 'body').join('.') : '';
          return `${loc ? `${loc}: ` : ''}${d.msg || 'invalid value'}`;
        }).join('; ');
      }
    }
    if (res.status === 413) return 'The file is larger than this server accepts.';
    return `Request failed (HTTP ${res.status}).`;
  }

  function appendOptions(fd) {
    fd.append('keep_color_profile', state.options.keep_color_profile ? 'true' : 'false');
    fd.append('keep_orientation', state.options.keep_orientation ? 'true' : 'false');
  }

  function filenameFromDisposition(header) {
    if (!header) return '';
    let m = /filename\*\s*=\s*UTF-8''([^;]+)/i.exec(header);
    if (m) {
      try { return decodeURIComponent(m[1].trim().replace(/^"|"$/g, '')); } catch (_) { /* ignore */ }
    }
    m = /filename\s*=\s*"([^"]+)"/i.exec(header) || /filename\s*=\s*([^;]+)/i.exec(header);
    return m ? m[1].trim() : '';
  }

  function formatOutputName(originalName) {
    const pattern = (state.prefs.filenamePattern || DEFAULT_PREFS.filenamePattern).trim();
    const i = (originalName || '').lastIndexOf('.');
    const stem = i > 0 ? originalName.slice(0, i) : (originalName || 'file');
    const ext = i > 0 ? originalName.slice(i + 1) : '';
    const date = new Date().toISOString().slice(0, 10);
    let out = pattern
      .replace(/\{name\}/gi, stem)
      .replace(/\{ext\}/gi, ext)
      .replace(/\{date\}/gi, date);
    out = out.replace(/[\\/:*?"<>|]/g, '_').replace(/\.$/, '').trim();
    if (!out) out = cleanedName(originalName || 'file');
    return out;
  }

  function watchlistTerms() {
    return (state.prefs.watchlist || '')
      .split(/[\n,;]+/)
      .map((s) => s.trim().toLowerCase())
      .filter((s) => s.length >= 2);
  }

  function matchesWatchlist(f) {
    const terms = watchlistTerms();
    if (!terms.length) return [];
    const hay = `${f.name || ''} ${f.detail || ''}`.toLowerCase();
    return terms.filter((t) => hay.includes(t));
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      toast(`Copied ${label || 'to clipboard'}.`, 'ok', { timeout: 2500 });
    } catch (_) {
      toast('Clipboard access was denied by the browser.', 'error', { timeout: 3500 });
    }
  }

  function resolveTheme(pref) {
    if (pref === 'light' || pref === 'dark') return pref;
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  function applyTheme() {
    const resolved = resolveTheme(state.prefs.theme);
    document.documentElement.dataset.theme = resolved;
    if (dom.themeToggleIcon) {
      const use = dom.themeToggleIcon.querySelector('use');
      if (use) use.setAttribute('href', resolved === 'dark' ? '#i-sun' : '#i-moon');
    }
  }

  function applyDensity() {
    const compact = state.prefs.density === 'compact';
    if (dom.studio) dom.studio.classList.toggle('is-compact', compact);
    if (dom.studioPage) dom.studioPage.classList.toggle('is-compact', compact);
    if (dom.densityBtn) dom.densityBtn.textContent = compact ? 'Detailed' : 'Compact';
  }

  function showView(view) {
    const isStudio = view === 'studio';
    if (dom.homeView) dom.homeView.hidden = isStudio;
    if (dom.studioPage) dom.studioPage.hidden = !isStudio;
    if (dom.homeNav) dom.homeNav.hidden = isStudio;
    if (dom.studioNav) dom.studioNav.hidden = !isStudio;
    const targetHash = isStudio ? '#/studio' : '#/';
    if (window.location.hash !== targetHash) {
      history.pushState(null, '', targetHash);
    }
    window.scrollTo({ top: 0, behavior: 'instant' });
  }

  function syncPresetsUi() {
    const balanced = state.options.keep_color_profile && state.options.keep_orientation;
    const maxPriv = !state.options.keep_color_profile && !state.options.keep_orientation;
    if (dom.presetBalanced) {
      dom.presetBalanced.classList.toggle('is-active', balanced);
      dom.presetBalanced.setAttribute('aria-pressed', balanced ? 'true' : 'false');
    }
    if (dom.presetMax) {
      dom.presetMax.classList.toggle('is-active', maxPriv);
      dom.presetMax.setAttribute('aria-pressed', maxPriv ? 'true' : 'false');
    }
    const sample = formatOutputName('photo.jpg');
    if (dom.prefPatternPreview) dom.prefPatternPreview.textContent = sample;
    if (dom.namingPreviewInline) {
      dom.namingPreviewInline.replaceChildren('Output: ', el('code', { text: sample }));
    }
  }

  function syncPrefsControls() {
    if (dom.prefTheme) dom.prefTheme.value = state.prefs.theme;
    if (dom.prefDensity) dom.prefDensity.value = state.prefs.density;
    if (dom.prefGroupView) dom.prefGroupView.checked = state.prefs.groupView;
    if (dom.prefPattern) dom.prefPattern.value = state.prefs.filenamePattern;
    if (dom.prefReportFmt) dom.prefReportFmt.value = state.prefs.reportFormat;
    if (dom.prefSkipClean) dom.prefSkipClean.checked = state.prefs.skipCleanInZip;
    if (dom.prefConcurrency) dom.prefConcurrency.value = String(state.prefs.concurrency);
    if (dom.prefWatchlist) dom.prefWatchlist.value = state.prefs.watchlist;
    if (dom.diagMaxBytes) dom.diagMaxBytes.textContent = formatBytes(state.limits.maxBytes);
    if (dom.diagMaxFiles) dom.diagMaxFiles.textContent = String(state.limits.maxFiles);
    if (dom.diagMaxTotal) dom.diagMaxTotal.textContent = formatBytes(state.limits.maxTotalBytes);
    if (dom.diagFormats) dom.diagFormats.textContent = String(state.limits.formats);
    applyTheme();
    applyDensity();
    syncPresetsUi();
  }

  function readCleanHeaders(res) {
    const h = res.headers;
    const n = (k) => { const raw = h.get(k); const v = raw == null ? NaN : Number(raw); return Number.isFinite(v) ? v : 0; };
    return {
      outputName: filenameFromDisposition(h.get('Content-Disposition')) || h.get('X-PureSweep-Output-Filename') || '',
      format: h.get('X-PureSweep-Format') || '',
      removed: n('X-PureSweep-Removed'),
      ai: n('X-PureSweep-AI-Signals'),
      kept: n('X-PureSweep-Kept'),
      bytesBefore: n('X-PureSweep-Bytes-Before'),
      bytesAfter: n('X-PureSweep-Bytes-After'),
      postRemaining: n('X-PureSweep-Post-Remaining'),
      verified: h.get('X-PureSweep-Verified') === 'true',
      sha256: h.get('X-PureSweep-Sha256') || '',
      sha256Before: h.get('X-PureSweep-Sha256-Before') || '',
      summary: h.get('X-PureSweep-Summary') || '',
      files: n('X-PureSweep-Files'),
    };
  }

  function triggerDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename || 'download.bin';
    a.rel = 'noopener';
    a.hidden = true;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }

  // --------------------------------------------------------------- inspection
  function ensureUi(item) {
    if (!item.ui) item.ui = {};
    if (item.ui.notesOpen === undefined) item.ui.notesOpen = false;
    if (item.ui.findingsSearch === undefined) item.ui.findingsSearch = '';
    if (item.ui.findingsAction === undefined) item.ui.findingsAction = 'all';
    if (item.ui.findingsGroup === undefined) item.ui.findingsGroup = '';
    if (item.ui.groupView === undefined) item.ui.groupView = state.prefs.groupView;
    if (item.ui.expanded === undefined) item.ui.expanded = false;
    if (item.ui.verifyOpen === undefined) item.ui.verifyOpen = false;
    return item.ui;
  }

  function revokeItemThumb(item) {
    if (item && item.thumbUrl) {
      try { URL.revokeObjectURL(item.thumbUrl); } catch (_) { /* ignore */ }
      item.thumbUrl = null;
    }
  }

  async function inspectItem(item, signal) {
    item.status = 'inspecting';
    item.inspection = null;
    item.error = null;
    item.clean = null;
    item.cleanError = null;
    ensureUi(item);
    const fd = new FormData();
    fd.append('file', item.file, item.name);
    appendOptions(fd);
    let res;
    try {
      res = await fetch('/api/inspect', { method: 'POST', body: fd, signal });
    } catch (err) {
      if (err && err.name === 'AbortError') {
        item.status = 'error';
        item.error = 'Inspection cancelled.';
        return;
      }
      item.status = 'error';
      item.error = 'Could not reach the local PureSweep server. Is it still running?';
      return;
    }
    if (!res.ok) {
      item.status = 'error';
      item.error = await readError(res);
      return;
    }
    let data;
    try { data = await res.json(); } catch (_) {
      item.status = 'error';
      item.error = 'The server returned an unexpected response.';
      return;
    }
    const insp = data && data.inspection;
    if (!insp) {
      item.status = 'error';
      item.error = 'The server returned an empty inspection.';
      return;
    }
    if (data.filename) item.name = data.filename;
    item.inspection = insp;
    if (insp.supported) {
      item.status = 'ready';
      item.error = null;
    } else {
      item.status = 'unsupported';
      item.error = insp.error || 'Unsupported file.';
    }
  }

  async function runInspectPool(items, concurrency) {
    if (!items.length) return;
    if (state.activeController) {
      try { state.activeController.abort(); } catch (_) { /* ignore */ }
    }
    const controller = new AbortController();
    state.activeController = controller;
    state.progress = { active: true, done: 0, total: items.length, label: `Inspecting 0 / ${items.length}…` };
    renderProgress();

    let index = 0;
    const limit = Math.min(concurrency || state.prefs.concurrency || 3, items.length);
    const worker = async () => {
      while (index < items.length && !controller.signal.aborted) {
        const item = items[index++];
        try {
          await inspectItem(item, controller.signal);
        } catch (err) {
          item.status = 'error';
          item.error = (err && err.message) || 'Inspection failed unexpectedly.';
        }
        state.progress.done += 1;
        state.progress.label = `Inspecting ${state.progress.done} / ${state.progress.total}…`;
        render();
      }
    };
    await Promise.all(Array.from({ length: limit }, () => worker()));
    if (state.activeController === controller) {
      state.activeController = null;
      state.progress = { active: false, done: 0, total: 0, label: '' };
      renderProgress();
    }
  }

  function retryInspect(item) {
    if (state.busy) return;
    item.status = 'inspecting'; item.inspection = null; item.error = null; item.clean = null; item.cleanError = null;
    render();
    runInspectPool([item], 1);
  }

  // ------------------------------------------------------------ adding files
  function addFiles(fileList) {
    const files = Array.from(fileList || []);
    if (!files.length) return;
    if (state.busy) {
      toast('Hold on — a ZIP is still being built. Try again in a moment.', 'info');
      return;
    }
    const fresh = [];
    let dupes = 0;
    let oversized = 0;
    for (const file of files) {
      const key = `${file.name}::${file.size}::${file.lastModified}`;
      if (state.items.some((i) => i.key === key)) { dupes += 1; continue; }
      if (file.size > state.limits.maxBytes) oversized += 1;
      const isImg = IMAGE_EXT.has(extOf(file.name)) || (file.type || '').startsWith('image/');
      const thumbUrl = isImg ? URL.createObjectURL(file) : null;
      const item = {
        id: state.nextId++,
        key,
        file,
        name: file.name,
        size: file.size,
        thumbUrl,
        selected: false,
        status: 'inspecting',
        inspection: null,
        error: null,
        clean: null,
        cleanError: null,
        ui: {
          notesOpen: false,
          findingsSearch: '',
          findingsAction: 'all',
          findingsGroup: '',
          groupView: state.prefs.groupView,
          expanded: false,
          verifyOpen: false,
        },
      };
      state.items.push(item);
      fresh.push(item);
    }
    if (dupes) toast(`${dupes} duplicate ${plural(dupes, 'file was', 'files were')} already in the list and got ignored.`, 'info');
    if (oversized) toast(`${oversized} ${plural(oversized, 'file exceeds', 'files exceed')} the ${formatBytes(state.limits.maxBytes)} per-file limit and will be reported as too large.`, 'info');
    if (!fresh.length) return;
    render();
    showView('studio');
    runInspectPool(fresh, state.prefs.concurrency);
  }

  function removeItem(id) {
    if (state.busy) return;
    const found = state.items.find((i) => i.id === id);
    if (found) revokeItemThumb(found);
    state.items = state.items.filter((i) => i.id !== id);
    render();
  }

  function clearAll() {
    if (state.busy) return;
    if (!state.items.length) return;
    if (state.activeController) {
      try { state.activeController.abort(); } catch (_) { /* ignore */ }
    }
    for (const item of state.items) revokeItemThumb(item);
    state.items = [];
    render();
    showView('home');
  }

  function removeSelected() {
    if (state.busy) return;
    const selected = state.items.filter((i) => i.selected);
    if (!selected.length) return;
    for (const item of selected) revokeItemThumb(item);
    state.items = state.items.filter((i) => !i.selected);
    render();
    toast(`Removed ${selected.length} selected ${plural(selected.length, 'file')}.`, 'info', { timeout: 3000 });
  }

  // ------------------------------------------------------------ option change
  function onOptionsChange() {
    if (state.busy) return;
    state.options.keep_color_profile = dom.optColor.checked;
    state.options.keep_orientation = dom.optOrientation.checked;
    syncPresetsUi();
    const items = state.items.slice();
    if (!items.length) return;
    for (const item of items) {
      item.status = 'inspecting';
      item.inspection = null;
      item.error = null;
      item.clean = null;
      item.cleanError = null;
      ensureUi(item).findingsGroup = '';
    }
    render();
    runInspectPool(items, state.prefs.concurrency).then(() => {
      if (items.length) toast(`Re-inspected ${items.length} ${plural(items.length, 'file')} with the updated options.`, 'info', { timeout: 4000 });
    });
  }

  function applyPreset(preset) {
    if (state.busy) return;
    if (preset === 'balanced') {
      dom.optColor.checked = true;
      dom.optOrientation.checked = true;
    } else if (preset === 'max') {
      dom.optColor.checked = false;
      dom.optOrientation.checked = false;
    }
    onOptionsChange();
  }

  // ----------------------------------------------------------------- cleaning
  async function cleanItem(item) {
    if (state.busy || !item.inspection || !item.inspection.supported) return;
    if (item.status !== 'ready' && item.status !== 'cleaned') return;
    // Instant re-download from cached blob when already cleaned with the same options.
    if (item.status === 'cleaned' && item.clean && item.clean.blob) {
      const outName = formatOutputName(item.name);
      triggerDownload(item.clean.blob, outName);
      toast(`Downloaded ${outName}.`, 'ok', { timeout: 2500 });
      return;
    }
    item.status = 'cleaning';
    item.cleanError = null;
    render();
    try {
      const fd = new FormData();
      fd.append('file', item.file, item.name);
      appendOptions(fd);
      const res = await fetch('/api/clean', { method: 'POST', body: fd });
      if (!res.ok) {
        item.cleanError = await readError(res);
        item.status = 'ready';
        render();
        toast(item.cleanError, 'error');
        return;
      }
      const meta = readCleanHeaders(res);
      const blob = await res.blob();
      const outName = formatOutputName(item.name) || meta.outputName || cleanedName(item.name);
      triggerDownload(blob, outName);

      // Re-inspect the actual output so the card reflects the verified state.
      let post = null;
      try {
        const fd2 = new FormData();
        fd2.append('file', blob, outName);
        appendOptions(fd2);
        const res2 = await fetch('/api/inspect', { method: 'POST', body: fd2 });
        if (res2.ok) {
          const data2 = await res2.json();
          post = (data2 && data2.inspection) || null;
        }
      } catch (_) { post = null; }

      const bytesBefore = meta.bytesBefore || item.size;
      const bytesAfter = meta.bytesAfter || blob.size;
      item.clean = {
        viaZip: false,
        bytesBefore,
        bytesAfter,
        sha256: meta.sha256,
        sha256Before: meta.sha256Before,
        verified: meta.verified,
        summary: meta.summary,
        post,
        blob,
        outputName: outName,
      };
      item.status = meta.verified ? 'cleaned' : 'ready';
      item.cleanError = meta.verified ? null : 'The server could not verify the cleaned output. Nothing was marked as clean.';
      const saved = Math.max(0, bytesBefore - bytesAfter);
      toast(
        `Cleaned ${outName}: removed ${meta.removed} ${plural(meta.removed, 'item')}` +
        (meta.ai ? ` (${meta.ai} AI ${plural(meta.ai, 'signal')})` : '') +
        (saved ? `, saved ${formatBytes(saved)}` : '') + '.',
        'ok'
      );
    } catch (err) {
      item.status = 'ready';
      item.cleanError = 'Cleaning failed before a download could start. Is the local server still running?';
      toast(item.cleanError, 'error');
    }
    render();
  }

  function batchTargets() {
    const selected = state.items.filter((i) => i.selected && i.inspection && i.inspection.supported && (i.status === 'ready' || i.status === 'cleaned'));
    let pool = selected.length
      ? selected
      : state.items.filter((i) => i.inspection && i.inspection.supported && (i.status === 'ready' || i.status === 'cleaned'));
    if (state.prefs.skipCleanInZip) {
      pool = pool.filter((i) => !i.inspection.already_clean);
    }
    return pool;
  }

  async function cleanAll() {
    if (state.busy) return;
    const pending = state.items.some((i) => i.status === 'inspecting' || i.status === 'cleaning');
    if (pending) return;
    const supported = batchTargets();
    if (!supported.length) {
      toast(state.prefs.skipCleanInZip ? 'No files with removable metadata to include in the ZIP.' : 'No supported files ready to clean.', 'info');
      return;
    }
    if (supported.length > state.limits.maxFiles) {
      toast(`This server accepts at most ${state.limits.maxFiles} files per ZIP. Remove a few or download them one by one.`, 'error');
      return;
    }
    const controller = new AbortController();
    state.activeController = controller;
    state.busy = true;
    state.progress = { active: true, done: 0, total: 1, label: `Building ZIP for ${supported.length} ${plural(supported.length, 'file')}…` };
    render();
    try {
      const fd = new FormData();
      for (const item of supported) fd.append('files', item.file, item.name);
      appendOptions(fd);
      const res = await fetch('/api/clean-zip', { method: 'POST', body: fd, signal: controller.signal });
      if (!res.ok) {
        state.busy = false;
        state.activeController = null;
        state.progress = { active: false, done: 0, total: 0, label: '' };
        render();
        toast(await readError(res), 'error');
        return;
      }
      const meta = readCleanHeaders(res);
      const blob = await res.blob();
      const outName = meta.outputName || 'puresweep-clean.zip';
      triggerDownload(blob, outName);
      for (const item of supported) {
        item.clean = {
          viaZip: true,
          bytesBefore: item.size,
          bytesAfter: null,
          sha256: '',
          sha256Before: '',
          verified: meta.verified,
          summary: '',
          post: null,
          blob: null,
          outputName: outName,
        };
        if (meta.verified) item.status = 'cleaned';
        item.cleanError = null;
      }
      const saved = Math.max(0, meta.bytesBefore - meta.bytesAfter);
      toast(
        `ZIP ready: ${meta.files || supported.length} ${plural(meta.files || supported.length, 'file')}, ` +
        `${meta.removed} ${plural(meta.removed, 'item')} removed` +
        (meta.ai ? ` (${meta.ai} AI ${plural(meta.ai, 'signal')})` : '') +
        (saved ? `, ${formatBytes(saved)} saved` : '') + '.',
        'ok',
        { icon: 'archive', timeout: 8000 }
      );
    } catch (err) {
      if (err && err.name === 'AbortError') {
        toast('ZIP build cancelled.', 'info', { timeout: 3000 });
      } else {
        toast('Could not reach the local PureSweep server. Is it still running?', 'error');
      }
    }
    state.busy = false;
    state.activeController = null;
    state.progress = { active: false, done: 0, total: 0, label: '' };
    render();
  }

  function exportReport() {
    if (!state.items.length) return;
    const fmt = state.prefs.reportFormat || 'json';
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    if (fmt === 'json') {
      const payload = {
        tool: 'PureSweep',
        generated_at: new Date().toISOString(),
        options: state.options,
        files: state.items.map((item) => ({
          name: item.name,
          size: item.size,
          status: item.status,
          inspection: item.inspection,
          clean: item.clean ? {
            bytes_before: item.clean.bytesBefore,
            bytes_after: item.clean.bytesAfter,
            sha256_before: item.clean.sha256Before,
            sha256_after: item.clean.sha256,
            verified: item.clean.verified,
            output_name: item.clean.outputName,
          } : null,
        })),
      };
      triggerDownload(new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' }), `puresweep-report-${stamp}.json`);
    } else if (fmt === 'csv') {
      const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
      const rows = [['Name', 'Format', 'Status', 'Bytes Before', 'Bytes After', 'Removed Items', 'AI Signals', 'Kept Items', 'Verified', 'SHA-256 After']];
      for (const item of state.items) {
        const insp = item.inspection || {};
        const c = item.clean || {};
        rows.push([
          item.name, insp.format || '', item.status, item.size,
          c.bytesAfter ?? '', insp.metadata_count ?? '', insp.ai_count ?? '',
          insp.kept_count ?? '', c.verified ? 'true' : 'false', c.sha256 || '',
        ]);
      }
      const csv = rows.map((r) => r.map(esc).join(',')).join('\r\n');
      triggerDownload(new Blob([csv], { type: 'text/csv;charset=utf-8' }), `puresweep-report-${stamp}.csv`);
    } else {
      const lines = ['# PureSweep Report', '', `Generated: ${new Date().toISOString()}`, ''];
      lines.push('| File | Format | Status | Removable | AI Signals | Kept | Saved |');
      lines.push('| --- | --- | --- | ---: | ---: | ---: | ---: |');
      for (const item of state.items) {
        const insp = item.inspection || {};
        const c = item.clean;
        const saved = c && c.bytesAfter != null ? formatBytes(Math.max(0, c.bytesBefore - c.bytesAfter)) : '—';
        lines.push(`| ${item.name} | ${insp.format || '—'} | ${item.status} | ${insp.metadata_count ?? 0} | ${insp.ai_count ?? 0} | ${insp.kept_count ?? 0} | ${saved} |`);
      }
      triggerDownload(new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8' }), `puresweep-report-${stamp}.md`);
    }
    toast(`Exported ${fmt.toUpperCase()} report.`, 'ok', { timeout: 3000 });
  }

  // ------------------------------------------------------------------ render
  function statusPill(item) {
    const insp = item.inspection;
    switch (item.status) {
      case 'inspecting':
        return el('span', { class: 'pill pill-busy' }, el('span', { class: 'spin-dot' }), 'Inspecting…');
      case 'unsupported':
        return el('span', { class: 'pill pill-danger' }, icon('alert'), 'Unsupported');
      case 'error':
        return el('span', { class: 'pill pill-danger' }, icon('alert'), 'Error');
      case 'cleaning':
        return el('span', { class: 'pill pill-busy' }, el('span', { class: 'spin-dot' }), 'Cleaning…');
      case 'cleaned':
        return el('span', { class: 'pill pill-ok' }, icon('check'), 'Verified clean');
      default:
        if (!insp) return el('span', { class: 'pill pill-muted' }, 'Ready');
        if (insp.ai_count > 0) {
          return el('span', { class: 'pill pill-ai' }, icon('ai'), `${insp.ai_count} AI ${plural(insp.ai_count, 'signal')}`);
        }
        if (insp.metadata_count > 0) {
          return el('span', { class: 'pill pill-ready' }, `${insp.metadata_count} metadata ${plural(insp.metadata_count, 'item')}`);
        }
        return el('span', { class: 'pill pill-ok' }, icon('check'), 'Already clean');
    }
  }

  function metaLine(item) {
    const insp = item.inspection;
    const meta = el('p', { class: 'file-meta' });
    const parts = [];
    if (insp) {
      const kindNote = insp.kind && insp.kind !== 'file' && insp.kind !== 'media' ? ` ${insp.kind}` : '';
      parts.push(`${insp.format}${kindNote}`);
    } else {
      parts.push(guessFormat(item.name));
    }
    parts.push(formatBytes(item.size));
    const sep = () => meta.append(el('span', { class: 'meta-dot', 'aria-hidden': 'true', text: '·' }));
    parts.forEach((part, i) => {
      if (i > 0) sep();
      meta.append(el('span', { text: part }));
    });
    if (item.status === 'cleaned' && item.clean && item.clean.bytesAfter != null) {
      sep();
      meta.append(el('span', { class: 'after', text: `→ ${formatBytes(item.clean.bytesAfter)} after` }));
    }
    return meta;
  }

  const SEVERITY_ORDER = { high: 0, medium: 1, low: 2, protected: 3 };

  function sortFindings(findings) {
    return findings.slice().sort((a, b) => {
      const ak = a.action === 'kept' ? 1 : 0;
      const bk = b.action === 'kept' ? 1 : 0;
      if (ak !== bk) return ak - bk;
      const aa = a.ai_signal && a.action !== 'kept' ? 0 : 1;
      const ba = b.ai_signal && b.action !== 'kept' ? 0 : 1;
      if (aa !== ba) return aa - ba;
      return (SEVERITY_ORDER[a.severity] ?? 2) - (SEVERITY_ORDER[b.severity] ?? 2);
    });
  }

  function findingRow(f) {
    const kept = f.action === 'kept';
    const watchHits = matchesWatchlist(f);
    const isGps = (f.group || '').toLowerCase().includes('gps') || (f.group || '').toLowerCase().includes('location');
    const row = el('li', { class: `finding${kept ? ' finding-kept' : ''}${!kept && f.ai_signal ? ' finding-ai' : ''}` });
    row.append(el('span', { class: `act${kept ? ' act-kept' : ''}`, text: kept ? 'Kept' : 'Removed' }));
    const main = el('div', { class: 'finding-main' });
    const sev = Object.prototype.hasOwnProperty.call(SEVERITY_ORDER, f.severity) ? f.severity : 'low';
    const title = el('div', { class: 'finding-title' },
      el('span', { class: `sev sev-${sev}`, title: `Sensitivity: ${sev}` }),
      el('span', { text: f.name || 'Metadata field' })
    );
    main.append(title);
    if (f.detail) main.append(el('div', { class: 'finding-detail', text: f.detail }));
    const labels = Array.isArray(f.ai_labels) ? f.ai_labels : [];
    if ((!kept && f.ai_signal && labels.length) || watchHits.length) {
      const tags = el('div', { class: 'finding-tags' });
      if (!kept && f.ai_signal) {
        labels.slice(0, 4).forEach((label) => tags.append(el('span', { class: 'tag tag-ai' }, label)));
      }
      if (watchHits.length) {
        tags.append(el('span', { class: 'tag tag-watch', text: `Watchlist: ${watchHits.slice(0, 2).join(', ')}` }));
      }
      main.append(tags);
    }
    if (isGps && f.detail) {
      main.append(el('div', { class: 'finding-actions' },
        el('button', {
          type: 'button',
          class: 'mini-copy-btn',
          onclick: (e) => { e.stopPropagation(); copyText(f.detail, 'location'); },
        }, icon('copy'), 'Copy location')
      ));
    }
    row.append(main);
    return row;
  }

  function cleanedBanner(item) {
    const c = item.clean;
    const ui = ensureUi(item);
    const wrap = el('div', { class: 'cleaned-stack' });
    const banner = el('div', { class: 'cleaned-banner' }, icon('check-circle'));
    const main = el('div', { class: 'cleaned-main' });
    if (c.viaZip) {
      main.append(el('strong', { text: 'Included in your ZIP — verified clean.' }));
      main.append(el('span', { text: 'Every archived file was re-inspected: 0 removable items remain.' }));
    } else {
      main.append(el('strong', { text: 'Verified clean — 0 removable items remain.' }));
      if (c.bytesAfter != null) {
        const saved = c.bytesBefore - c.bytesAfter;
        const pct = c.bytesBefore > 0 ? Math.round((saved / c.bytesBefore) * 100) : 0;
        const stats = saved > 0
          ? `${formatBytes(c.bytesBefore)} → ${formatBytes(c.bytesAfter)} · saved ${formatBytes(saved)} (${pct}%)`
          : `${formatBytes(c.bytesBefore)} → ${formatBytes(c.bytesAfter)} · same size, nothing left to drop`;
        main.append(el('span', { class: 'cleaned-stats', text: stats }));
      }
      if (c.sha256) {
        const row = el('div', { class: 'verify-hash-row' },
          el('code', {
            class: 'cleaned-hash',
            title: `SHA-256 of the cleaned file: ${c.sha256}`,
            text: `sha256 ${c.sha256.slice(0, 16)}…`,
          }),
          el('button', {
            type: 'button',
            class: 'mini-copy-btn',
            onclick: () => copyText(c.sha256, 'cleaned SHA-256'),
          }, icon('copy'), 'Copy'),
          el('button', {
            type: 'button',
            class: 'mini-copy-btn',
            onclick: () => { ui.verifyOpen = !ui.verifyOpen; render(); },
          }, ui.verifyOpen ? 'Hide diff' : 'Verify diff')
        );
        main.append(row);
      }
    }
    banner.append(main);
    wrap.append(banner);

    if (!c.viaZip && ui.verifyOpen) {
      const post = c.post;
      const box = el('div', { class: 'verify-box' },
        el('div', { class: 'verify-grid' },
          el('div', { class: 'verify-cell' }, el('span', { text: 'Bytes before → after' }), el('strong', { text: `${c.bytesBefore.toLocaleString()} → ${c.bytesAfter.toLocaleString()}` })),
          el('div', { class: 'verify-cell' }, el('span', { text: 'Re-inspection status' }), el('strong', { text: post ? `${post.metadata_count} removable · ${post.kept_count} kept` : 'Verified by server' })),
          c.sha256Before ? el('div', { class: 'verify-cell' }, el('span', { text: 'Original SHA-256' }), el('code', { text: c.sha256Before })) : null,
          c.sha256 ? el('div', { class: 'verify-cell' }, el('span', { text: 'Cleaned SHA-256' }), el('code', { text: c.sha256 })) : null
        )
      );
      wrap.append(box);
    }
    return wrap;
  }

  function buildBody(item) {
    const nodes = [];
    const insp = item.inspection;

    if (item.status === 'inspecting' || !insp) {
      if (item.status === 'inspecting') {
        nodes.push(el('div', { class: 'skeleton', 'aria-hidden': 'true' },
          el('div', { class: 'skel skel-line w-55' }),
          el('div', { class: 'skel skel-box' }),
          el('div', { class: 'skel skel-line w-35' })
        ));
      }
      return nodes;
    }

    if (item.status === 'error') {
      nodes.push(el('div', { class: 'callout callout-danger' }, icon('alert'),
        el('div', { class: 'callout-body' },
          el('strong', { text: 'Inspection failed. ' }),
          item.error || 'The server could not inspect this file.',
          el('div', { class: 'ai-labels' },
            el('button', { type: 'button', class: 'link-btn', onclick: () => retryInspect(item) }, icon('retry'), 'Try again')
          )
        )
      ));
      return nodes;
    }

    if (!insp.supported || item.status === 'unsupported') {
      nodes.push(el('div', { class: 'callout callout-danger' }, icon('alert'),
        el('div', { class: 'callout-body' },
          el('strong', { text: 'PureSweep can’t sanitise this file. ' }),
          item.error || insp.error || 'Unsupported file.',
          el('div', { class: 'callout-detail', text: 'Nothing was changed. Native support covers JPEG, PNG/APNG, WebP, GIF, MP3/MP2/MP1, AAC (ADTS), FLAC, Ogg Vorbis/Opus, WAV, AIFF/AIFF-C and M4A/MP4.' })
        )
      ));
      return nodes;
    }

    const cleaned = item.status === 'cleaned';
    const findings = Array.isArray(insp.findings) ? insp.findings : [];

    if (item.status === 'cleaning') {
      nodes.push(el('div', { class: 'callout callout-info' },
        el('span', { class: 'spin-dot' }),
        el('div', { class: 'callout-body', text: 'Removing metadata, recalculating offsets and re-inspecting the output…' })
      ));
    }

    if (cleaned && item.clean) nodes.push(cleanedBanner(item));

    if (item.cleanError) {
      nodes.push(el('div', { class: 'callout callout-danger' }, icon('alert'),
        el('div', { class: 'callout-body' }, el('strong', { text: 'Clean failed. ' }), item.cleanError)
      ));
    }

    if (insp.ai_count > 0) {
      const labels = [];
      for (const f of findings) {
        if (f.action === 'kept' || !f.ai_signal || !Array.isArray(f.ai_labels)) continue;
        for (const label of f.ai_labels) if (!labels.includes(label)) labels.push(label);
      }
      const body = el('div', { class: 'callout-body' },
        el('strong', { text: `${insp.ai_count} AI / provenance ${plural(insp.ai_count, 'signal')} detected` }),
        cleaned ? ' — removed in the cleaned copy. ' : ' — flagged for removal. ',
        el('span', { class: 'callout-detail', text: 'These tags reveal generative-AI origin, prompts, workflows, generator names or signed provenance.' })
      );
      if (labels.length) {
        const wrap = el('div', { class: 'ai-labels' });
        labels.slice(0, 6).forEach((label) => wrap.append(el('span', { class: 'tag tag-ai' }, label)));
        if (labels.length > 6) wrap.append(el('span', { class: 'tag tag-ai' }, `+${labels.length - 6} more`));
        body.append(wrap);
      }
      nodes.push(el('div', { class: 'callout callout-ai' }, icon('ai'), body));
    } else if (insp.metadata_count > 0) {
      const n = insp.metadata_count;
      const k = insp.kept_count;
      nodes.push(el('div', { class: 'callout callout-info' }, icon('info'),
        el('div', { class: 'callout-body' },
          el('strong', { text: `${n} metadata ${plural(n, 'item')} ${cleaned ? 'removed' : 'to remove'}` }),
          cleaned ? '. ' : ' — container tags, identifiers and vendor data. ',
          k > 0 ? `${k} technical ${plural(k, 'item')} kept so the file still renders or plays identically.` : ''
        )
      ));
    } else {
      const k = insp.kept_count;
      nodes.push(el('div', { class: 'callout callout-ok' }, icon('check-circle'),
        el('div', { class: 'callout-body' },
          el('strong', { text: 'No removable metadata found.' }),
          k > 0
            ? ` ${k} technical ${plural(k, 'item stays', 'items stay')} protected by default — you can still download a normalised copy.`
            : ' This file is already clean.'
        )
      ));
    }

    const ui = ensureUi(item);
    const groups = Array.isArray(insp.groups) ? insp.groups : [];
    if (groups.length) {
      const row = el('div', { class: 'group-row', 'aria-label': 'Finding groups' });
      for (const g of groups) {
        const removed = g.removed || 0;
        const kept = g.kept || 0;
        const ai = g.ai || 0;
        const total = removed + kept;
        const keptOnly = removed === 0 && kept > 0;
        const tone = keptOnly ? ' chip-kept' : (ai > 0 ? ' chip-ai' : '');
        const selected = ui.findingsGroup === g.group;
        const title = `${removed} removed, ${kept} kept${ai ? `, ${ai} AI/provenance ${plural(ai, 'signal')}` : ''} — click to filter`;
        row.append(el('button', {
          type: 'button',
          class: `chip${tone}${selected ? ' is-selected' : ''}`,
          'aria-pressed': selected ? 'true' : 'false',
          title,
          onclick: () => {
            ui.findingsGroup = selected ? '' : g.group;
            ui.findingsOpen = true;
            render();
          },
        }, g.group, el('b', { text: `×${total}` })));
      }
      nodes.push(row);
    }

    if (findings.length) {
      const sorted = sortFindings(findings);
      const q = (ui.findingsSearch || '').trim().toLowerCase();
      const filtered = sorted.filter((f) => {
        if (ui.findingsGroup && f.group !== ui.findingsGroup) return false;
        if (ui.findingsAction === 'removed' && f.action === 'kept') return false;
        if (ui.findingsAction === 'kept' && f.action !== 'kept') return false;
        if (ui.findingsAction === 'ai' && (!f.ai_signal || f.action === 'kept')) return false;
        if (q) {
          const hay = `${f.group || ''} ${f.name || ''} ${f.detail || ''} ${(f.ai_labels || []).join(' ')}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
      const removedCount = findings.filter((f) => f.action !== 'kept').length;
      const keptCount = findings.length - removedCount;
      const open = ui.findingsOpen !== undefined ? ui.findingsOpen : sorted.length <= 8;
      const det = el('details', { class: 'details' });
      if (open) det.open = true;
      det.append(el('summary', {},
        icon('chevron', 'icon chev'),
        'Findings',
        el('span', { class: 'count', text: `${filtered.length} shown · ${removedCount} removed · ${keptCount} kept` })
      ));

      const fbar = el('div', { class: 'findings-toolbar' });
      const searchInput = el('input', {
        type: 'search',
        class: 'findings-search',
        placeholder: 'Filter findings…',
        value: ui.findingsSearch || '',
        'aria-label': 'Filter findings',
      });
      searchInput.addEventListener('input', (e) => {
        ui.findingsSearch = e.target.value;
        const listWrap = det.querySelector('.findings-content');
        if (listWrap) listWrap.replaceWith(renderFindingsContent(item, sorted));
      });
      const actionSelect = el('select', { class: 'ui-select', 'aria-label': 'Filter by action' },
        el('option', { value: 'all', text: 'All actions' }),
        el('option', { value: 'removed', text: 'Removed only' }),
        el('option', { value: 'kept', text: 'Kept only' }),
        el('option', { value: 'ai', text: 'AI signals only' })
      );
      actionSelect.value = ui.findingsAction;
      actionSelect.addEventListener('change', (e) => {
        ui.findingsAction = e.target.value;
        render();
      });
      const groupBtn = el('button', {
        type: 'button',
        class: 'btn btn-ghost btn-xs',
        onclick: () => { ui.groupView = !ui.groupView; render(); },
      }, ui.groupView ? 'Flat view' : 'Group view');
      fbar.append(searchInput, actionSelect, groupBtn);
      if (ui.findingsGroup) {
        fbar.append(el('button', {
          type: 'button',
          class: 'btn btn-ghost btn-xs',
          onclick: () => { ui.findingsGroup = ''; render(); },
        }, `Clear: ${ui.findingsGroup} ×`));
      }
      det.append(fbar);
      det.append(renderFindingsContent(item, sorted));
      det.addEventListener('toggle', () => { ui.findingsOpen = det.open; });
      nodes.push(det);
    }

    const notes = Array.isArray(insp.notes) ? insp.notes : [];
    if (notes.length) {
      const det = el('details', { class: 'details' });
      if (item.ui && item.ui.notesOpen) det.open = true;
      det.append(el('summary', {},
        icon('chevron', 'icon chev'),
        'Technical notes',
        el('span', { class: 'count', text: String(notes.length) })
      ));
      const box = el('div', { class: 'notes-text' });
      for (const note of notes) box.append(el('p', { text: note }));
      det.append(box);
      det.addEventListener('toggle', () => { item.ui.notesOpen = det.open; });
      nodes.push(det);
    }

    return nodes;
  }

  function renderFindingsContent(item, sorted) {
    const ui = ensureUi(item);
    const q = (ui.findingsSearch || '').trim().toLowerCase();
    const filtered = sorted.filter((f) => {
      if (ui.findingsGroup && f.group !== ui.findingsGroup) return false;
      if (ui.findingsAction === 'removed' && f.action === 'kept') return false;
      if (ui.findingsAction === 'kept' && f.action !== 'kept') return false;
      if (ui.findingsAction === 'ai' && (!f.ai_signal || f.action === 'kept')) return false;
      if (q) {
        const hay = `${f.group || ''} ${f.name || ''} ${f.detail || ''} ${(f.ai_labels || []).join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    const wrap = el('div', { class: 'findings-content' });
    if (!filtered.length) {
      wrap.append(el('p', { class: 'findings-empty', text: 'No findings match the current filter.' }));
      return wrap;
    }
    if (ui.groupView) {
      const byGroup = new Map();
      for (const f of filtered) {
        const g = f.group || 'Other';
        if (!byGroup.has(g)) byGroup.set(g, []);
        byGroup.get(g).push(f);
      }
      for (const [g, rows] of byGroup.entries()) {
        const gdet = el('details', { class: 'findings-group-block' });
        gdet.open = true;
        gdet.append(el('summary', {}, icon('chevron', 'icon chev'), g, el('span', { class: 'count', text: String(rows.length) })));
        const ul = el('ul', { class: 'findings-list' });
        for (const f of rows) ul.append(findingRow(f));
        gdet.append(ul);
        wrap.append(gdet);
      }
      return wrap;
    }
    const list = el('ul', { class: 'findings-list' });
    for (const f of filtered) list.append(findingRow(f));
    wrap.append(list);
    return wrap;
  }

  function renderCard(item) {
    const insp = item.inspection;
    const ui = ensureUi(item);
    const kind = guessKind(item.name, insp);
    const card = el('article', {
      class: 'file-card',
      dataset: { status: item.status, id: String(item.id), expanded: ui.expanded ? 'true' : 'false' },
      'aria-busy': item.status === 'inspecting' || item.status === 'cleaning' ? 'true' : null,
    });

    const check = el('input', {
      type: 'checkbox',
      class: 'file-select',
      'aria-label': `Select ${item.name}`,
      onchange: (e) => { item.selected = e.target.checked; renderControls(); },
      onclick: (e) => e.stopPropagation(),
    });
    check.checked = Boolean(item.selected);

    const actions = el('div', { class: 'file-actions' });
    const cleanable = !!(insp && insp.supported && (item.status === 'ready' || item.status === 'cleaned' || item.status === 'cleaning'));
    if (cleanable) {
      const cleaning = item.status === 'cleaning';
      const label = cleaning ? 'Cleaning…' : item.status === 'cleaned' ? 'Download again' : 'Clean & download';
      const disabled = state.busy || cleaning;
      const btn = el('button', {
        type: 'button',
        class: 'btn btn-primary btn-sm',
        disabled: disabled ? true : null,
        title: item.status === 'cleaned'
          ? 'Download the verified cleaned file'
          : 'Remove metadata losslessly, verify the output and download it',
        onclick: (e) => { e.stopPropagation(); cleanItem(item); },
      });
      btn.append(cleaning ? el('span', { class: 'spin-dot' }) : icon(item.status === 'cleaned' ? 'download' : 'sweep'));
      btn.append(document.createTextNode(label));
      actions.append(btn);
    }
    const removeBtn = el('button', {
      type: 'button',
      class: 'icon-btn',
      'aria-label': `Remove ${item.name} from the list`,
      title: 'Remove from list',
      disabled: state.busy || item.status === 'cleaning' ? true : null,
      onclick: (e) => { e.stopPropagation(); removeItem(item.id); },
    }, icon('trash'));
    actions.append(removeBtn);

    const title = el('div', { class: 'file-title' },
      el('div', { class: 'file-name-row' },
        el('h3', { class: 'file-name', title: item.name, text: item.name }),
        statusPill(item)
      ),
      metaLine(item)
    );

    const thumbBox = item.thumbUrl
      ? el('div', { class: `file-kind kind-${kind} has-thumb` }, el('img', { src: item.thumbUrl, alt: '', class: 'file-thumb' }))
      : el('div', { class: `file-kind kind-${kind}` }, icon(kindIcon(kind)));

    const head = el('header', {
      class: 'file-head',
      onclick: () => {
        if (state.prefs.density === 'compact') {
          ui.expanded = !ui.expanded;
          card.dataset.expanded = ui.expanded ? 'true' : 'false';
        }
      },
    }, check, thumbBox, title, actions);

    const body = el('div', { class: 'file-body' }, buildBody(item));
    card.append(head, body);
    return card;
  }

  function renderSummary() {
    const stats = dom.summary;
    stats.replaceChildren();
    const items = state.items;
    if (!items.length) return;
    let removed = 0;
    let ai = 0;
    let kept = 0;
    let skipped = 0;
    let pending = 0;
    let supportedCount = 0;
    for (const item of items) {
      const insp = item.inspection;
      if (item.status === 'inspecting') pending += 1;
      if (!insp) continue;
      if (insp.supported) {
        supportedCount += 1;
        removed += insp.metadata_count || 0;
        ai += insp.ai_count || 0;
        kept += insp.kept_count || 0;
      } else if (item.status !== 'inspecting') {
        skipped += 1;
      }
    }
    const sep = () => stats.append(el('span', { class: 'stat-sep', 'aria-hidden': 'true', text: '·' }));
    const total = items.length;
    stats.append(el('span', { class: 'stat' }, el('strong', { text: String(total) }), ` ${plural(total, 'file')}`));
    if (supportedCount > 0) {
      sep();
      stats.append(el('span', { class: 'stat', title: 'Metadata items that will be removed from supported files' },
        el('strong', { text: String(removed) }), ` removable ${plural(removed, 'item')}`));
      if (ai > 0) {
        sep();
        stats.append(el('span', { class: 'stat stat-ai', title: 'Removed items flagged as AI or provenance signals' },
          el('strong', { text: String(ai) }), ` AI ${plural(ai, 'signal')}`));
      }
      if (kept > 0) {
        sep();
        stats.append(el('span', { class: 'stat', title: 'Technical items kept so media renders or plays identically' },
          el('strong', { text: String(kept) }), ' kept'));
      }
    }
    if (skipped > 0) {
      sep();
      stats.append(el('span', { class: 'stat stat-note' }, el('strong', { text: String(skipped) }), ' unsupported'));
    }
    if (pending > 0) {
      sep();
      stats.append(el('span', { class: 'stat stat-note' }, el('span', { class: 'spin-dot' }), 'Inspecting…'));
    } else if (supportedCount > state.limits.maxFiles) {
      sep();
      stats.append(el('span', { class: 'stat stat-note', text: `ZIP limit: ${state.limits.maxFiles} files` }));
    }
  }

  function renderProgress() {
    if (!dom.progressWrap) return;
    const p = state.progress;
    dom.progressWrap.hidden = !p.active;
    if (!p.active) return;
    const pct = p.total > 0 ? Math.min(100, Math.round((p.done / p.total) * 100)) : 0;
    if (dom.progressFill) dom.progressFill.style.width = `${pct}%`;
    if (dom.progressLabel) dom.progressLabel.textContent = p.label || 'Working…';
  }

  function filteredSortedItems() {
    const f = state.queueFilter;
    const list = state.items.filter((item) => {
      const insp = item.inspection;
      if (f === 'all') return true;
      if (f === 'ai') return Boolean(insp && insp.supported && insp.ai_count > 0);
      if (f === 'metadata') return Boolean(insp && insp.supported && insp.metadata_count > 0);
      if (f === 'clean') return Boolean(insp && insp.supported && insp.already_clean);
      if (f === 'cleaned') return item.status === 'cleaned';
      if (f === 'issues') return item.status === 'error' || item.status === 'unsupported' || (insp && !insp.supported);
      return true;
    });
    const sort = state.queueSort;
    if (sort === 'name') list.sort((a, b) => a.name.localeCompare(b.name));
    else if (sort === 'size') list.sort((a, b) => b.size - a.size);
    else if (sort === 'metadata') list.sort((a, b) => ((b.inspection && b.inspection.metadata_count) || 0) - ((a.inspection && a.inspection.metadata_count) || 0));
    else if (sort === 'ai') list.sort((a, b) => ((b.inspection && b.inspection.ai_count) || 0) - ((a.inspection && a.inspection.ai_count) || 0));
    return list;
  }

  function renderControls() {
    const targets = batchTargets();
    const selectedCount = state.items.filter((i) => i.selected).length;
    const pending = state.items.some((i) => i.status === 'inspecting' || i.status === 'cleaning');
    const overLimit = targets.length > state.limits.maxFiles;
    dom.cleanAll.disabled = state.busy || pending || targets.length === 0 || overLimit;
    dom.cleanAll.title = overLimit
      ? `This server accepts at most ${state.limits.maxFiles} files per ZIP — remove some or download them individually.`
      : pending
        ? 'Waiting for inspection to finish…'
        : 'Clean target files into one verified ZIP archive (includes puresweep-report.json)';
    dom.cleanAllLabel.textContent = state.busy
      ? 'Building ZIP…'
      : selectedCount > 0
        ? `Clean ${targets.length} selected as ZIP`
        : targets.length > 0 ? `Clean all ${targets.length} as ZIP` : 'Clean all as ZIP';

    const first = dom.cleanAll.firstElementChild;
    if (first) {
      const isSpin = first.classList.contains('spin-dot');
      if (state.busy && !isSpin) dom.cleanAll.replaceChild(el('span', { class: 'spin-dot' }), first);
      else if (!state.busy && isSpin) dom.cleanAll.replaceChild(icon('archive'), first);
    }

    dom.clearBtn.disabled = state.busy || state.items.length === 0;
    if (dom.exportBtn) dom.exportBtn.disabled = state.items.length === 0;
    dom.addBtn.disabled = state.busy;
    dom.optColor.disabled = state.busy;
    dom.optOrientation.disabled = state.busy;
    if (dom.removeSelectedBtn) {
      dom.removeSelectedBtn.hidden = selectedCount === 0;
      dom.removeSelectedBtn.textContent = `Remove selected (${selectedCount})`;
    }
    if (dom.selectAllBtn) {
      const allSelected = state.items.length > 0 && selectedCount === state.items.length;
      dom.selectAllBtn.textContent = allSelected ? 'Deselect all' : 'Select all';
    }
    if (dom.queueFilters) {
      dom.queueFilters.querySelectorAll('.qf-pill').forEach((btn) => {
        btn.classList.toggle('is-active', btn.dataset.filter === state.queueFilter);
      });
    }
    if (dom.queueSort) dom.queueSort.value = state.queueSort;
    renderProgress();
  }

  function render() {
    const has = state.items.length > 0;
    dom.studio.classList.toggle('has-files', has);
    if (dom.homeResumeBar) {
      dom.homeResumeBar.hidden = !has;
      if (has && dom.homeResumeText) {
        dom.homeResumeText.textContent = `${state.items.length} ${plural(state.items.length, 'file')} loaded in your customization workspace.`;
      }
    }
    dom.dropzone.setAttribute('aria-label', has
      ? 'Add more files: drop them here or press Enter to browse'
      : 'Add files: drop them here or press Enter to browse');
    const visible = filteredSortedItems();
    if (has && !visible.length) {
      dom.fileList.replaceChildren(el('p', { class: 'queue-empty', text: 'No files match this queue filter.' }));
    } else if (!has) {
      dom.fileList.replaceChildren(el('p', { class: 'queue-empty', text: 'No files yet — click "Add files" to upload images or audio.' }));
    } else {
      dom.fileList.replaceChildren(...visible.map(renderCard));
    }
    renderSummary();
    renderControls();
  }

  // -------------------------------------------------------------- drag & drop
  function hasDraggedFiles(event) {
    const dt = event.dataTransfer;
    if (!dt) return false;
    const types = dt.types ? Array.from(dt.types) : [];
    return types.includes('Files');
  }

  let dragDepth = 0;
  function bindDragAndDrop() {
    window.addEventListener('dragover', (e) => { if (hasDraggedFiles(e)) e.preventDefault(); });
    window.addEventListener('drop', (e) => { if (hasDraggedFiles(e)) e.preventDefault(); });

    dom.studio.addEventListener('dragenter', (e) => {
      if (!hasDraggedFiles(e)) return;
      e.preventDefault();
      dragDepth += 1;
      dom.studio.classList.add('is-dragging');
    });
    dom.studio.addEventListener('dragover', (e) => {
      if (!hasDraggedFiles(e)) return;
      e.preventDefault();
      if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
    });
    dom.studio.addEventListener('dragleave', (e) => {
      if (!hasDraggedFiles(e)) return;
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) dom.studio.classList.remove('is-dragging');
    });
    dom.studio.addEventListener('drop', (e) => {
      if (!hasDraggedFiles(e)) return;
      e.preventDefault();
      dragDepth = 0;
      dom.studio.classList.remove('is-dragging');
      const files = e.dataTransfer && e.dataTransfer.files;
      if (files && files.length) addFiles(files);
    });
    // Also allow dropping files directly onto the #/studio customization page!
    if (dom.studioPage) {
      dom.studioPage.addEventListener('dragover', (e) => {
        if (!hasDraggedFiles(e)) return;
        e.preventDefault();
        if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
      });
      dom.studioPage.addEventListener('drop', (e) => {
        if (!hasDraggedFiles(e)) return;
        e.preventDefault();
        const files = e.dataTransfer && e.dataTransfer.files;
        if (files && files.length) addFiles(files);
      });
    }
  }

  function openSettings() {
    if (!dom.settingsDrawer || !dom.settingsBackdrop) return;
    syncPrefsControls();
    dom.settingsBackdrop.hidden = false;
    dom.settingsDrawer.hidden = false;
  }

  function closeSettings() {
    if (!dom.settingsDrawer || !dom.settingsBackdrop) return;
    dom.settingsBackdrop.hidden = true;
    dom.settingsDrawer.hidden = true;
  }

  // -------------------------------------------------------------------- init
  function bindUi() {
    dom.dropzone.addEventListener('click', (e) => {
      if (e.target === dom.fileInput) return;
      dom.fileInput.click();
    });
    dom.dropzone.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        dom.fileInput.click();
      }
    });
    dom.fileInput.addEventListener('change', () => {
      const files = dom.fileInput.files;
      if (files && files.length) addFiles(files);
      dom.fileInput.value = '';
    });
    dom.addBtn.addEventListener('click', () => dom.fileInput.click());
    dom.heroChoose.addEventListener('click', () => {
      dom.fileInput.click();
    });
    if (dom.backHomeBtn) dom.backHomeBtn.addEventListener('click', () => showView('home'));
    if (dom.resumeStudioBtn) dom.resumeStudioBtn.addEventListener('click', () => showView('studio'));
    if (dom.openNamingPrefs) dom.openNamingPrefs.addEventListener('click', openSettings);
    window.addEventListener('popstate', () => {
      const wantStudio = window.location.hash === '#/studio';
      if (dom.homeView) dom.homeView.hidden = wantStudio;
      if (dom.studioPage) dom.studioPage.hidden = !wantStudio;
      if (dom.homeNav) dom.homeNav.hidden = wantStudio;
      if (dom.studioNav) dom.studioNav.hidden = !wantStudio;
      window.scrollTo({ top: 0, behavior: 'instant' });
    });
    if (window.location.hash === '#/studio' && state.items.length > 0) {
      showView('studio');
    }
    dom.clearBtn.addEventListener('click', clearAll);
    dom.cleanAll.addEventListener('click', cleanAll);
    if (dom.exportBtn) dom.exportBtn.addEventListener('click', exportReport);
    dom.optColor.addEventListener('change', onOptionsChange);
    dom.optOrientation.addEventListener('change', onOptionsChange);
    if (dom.presetBalanced) dom.presetBalanced.addEventListener('click', () => applyPreset('balanced'));
    if (dom.presetMax) dom.presetMax.addEventListener('click', () => applyPreset('max'));
    if (dom.cancelBtn) {
      dom.cancelBtn.addEventListener('click', () => {
        if (state.activeController) {
          try { state.activeController.abort(); } catch (_) { /* ignore */ }
        }
      });
    }
    if (dom.queueFilters) {
      dom.queueFilters.addEventListener('click', (e) => {
        const btn = e.target.closest('.qf-pill');
        if (!btn) return;
        state.queueFilter = btn.dataset.filter || 'all';
        render();
      });
    }
    if (dom.queueSort) {
      dom.queueSort.addEventListener('change', (e) => {
        state.queueSort = e.target.value || 'added';
        render();
      });
    }
    if (dom.densityBtn) {
      dom.densityBtn.addEventListener('click', () => {
        state.prefs.density = state.prefs.density === 'compact' ? 'detailed' : 'compact';
        savePrefs();
        syncPrefsControls();
      });
    }
    if (dom.selectAllBtn) {
      dom.selectAllBtn.addEventListener('click', () => {
        const allSel = state.items.length > 0 && state.items.every((i) => i.selected);
        state.items.forEach((i) => { i.selected = !allSel; });
        render();
      });
    }
    if (dom.selectAiBtn) {
      dom.selectAiBtn.addEventListener('click', () => {
        state.items.forEach((i) => { i.selected = Boolean(i.inspection && i.inspection.ai_count > 0); });
        render();
      });
    }
    if (dom.removeSelectedBtn) dom.removeSelectedBtn.addEventListener('click', removeSelected);

    if (dom.themeToggle) {
      dom.themeToggle.addEventListener('click', () => {
        const current = resolveTheme(state.prefs.theme);
        state.prefs.theme = current === 'dark' ? 'light' : 'dark';
        savePrefs();
        syncPrefsControls();
      });
    }
    if (dom.settingsBtn) dom.settingsBtn.addEventListener('click', openSettings);
    if (dom.settingsClose) dom.settingsClose.addEventListener('click', closeSettings);
    if (dom.settingsBackdrop) dom.settingsBackdrop.addEventListener('click', closeSettings);
    if (dom.prefDone) dom.prefDone.addEventListener('click', closeSettings);
    if (dom.prefTheme) dom.prefTheme.addEventListener('change', (e) => { state.prefs.theme = e.target.value; savePrefs(); applyTheme(); });
    if (dom.prefDensity) dom.prefDensity.addEventListener('change', (e) => { state.prefs.density = e.target.value; savePrefs(); applyDensity(); });
    if (dom.prefGroupView) dom.prefGroupView.addEventListener('change', (e) => { state.prefs.groupView = e.target.checked; savePrefs(); state.items.forEach((i) => { ensureUi(i).groupView = state.prefs.groupView; }); render(); });
    if (dom.prefPattern) dom.prefPattern.addEventListener('input', (e) => { state.prefs.filenamePattern = e.target.value || DEFAULT_PREFS.filenamePattern; savePrefs(); syncPresetsUi(); });
    if (dom.prefReportFmt) dom.prefReportFmt.addEventListener('change', (e) => { state.prefs.reportFormat = e.target.value; savePrefs(); });
    if (dom.prefSkipClean) dom.prefSkipClean.addEventListener('change', (e) => { state.prefs.skipCleanInZip = e.target.checked; savePrefs(); renderControls(); });
    if (dom.prefConcurrency) dom.prefConcurrency.addEventListener('change', (e) => { state.prefs.concurrency = Number(e.target.value) || 3; savePrefs(); });
    if (dom.prefWatchlist) dom.prefWatchlist.addEventListener('input', (e) => { state.prefs.watchlist = e.target.value; savePrefs(); render(); });
    if (dom.prefReset) {
      dom.prefReset.addEventListener('click', () => {
        state.prefs = { ...DEFAULT_PREFS };
        savePrefs();
        syncPrefsControls();
        render();
        toast('Preferences reset to defaults.', 'info', { timeout: 3000 });
      });
    }

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        if (dom.settingsDrawer && !dom.settingsDrawer.hidden) closeSettings();
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'o') {
        e.preventDefault();
        dom.fileInput.click();
      } else if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'c') {
        e.preventDefault();
        cleanAll();
      }
    });

    if (window.matchMedia) {
      window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
        if (state.prefs.theme === 'system') applyTheme();
      });
    }

    // Reflect browser-restored checkbox state in our options.
    state.options.keep_color_profile = dom.optColor.checked;
    state.options.keep_orientation = dom.optOrientation.checked;
    syncPrefsControls();
    bindDragAndDrop();
  }

  async function loadHealth() {
    try {
      const [hRes, fRes] = await Promise.all([
        fetch('/api/health', { cache: 'no-store' }),
        fetch('/api/formats', { cache: 'no-store' }),
      ]);
      if (hRes.ok) {
        const data = await hRes.json();
        if (data && data.version && dom.versionLabel) dom.versionLabel.textContent = data.version;
        if (data && Number.isFinite(Number(data.max_bytes))) state.limits.maxBytes = Number(data.max_bytes);
        if (data && Number.isFinite(Number(data.max_files))) state.limits.maxFiles = Number(data.max_files);
        if (data && Number.isFinite(Number(data.formats))) state.limits.formats = Number(data.formats);
      }
      if (fRes.ok) {
        const fd = await fRes.json();
        if (fd && fd.limits && Number.isFinite(Number(fd.limits.max_total_bytes_per_zip))) {
          state.limits.maxTotalBytes = Number(fd.limits.max_total_bytes_per_zip);
        }
      }
      if (dom.limitHint) {
        dom.limitHint.textContent = `Up to ${formatBytes(state.limits.maxBytes)} per file · processed in memory on this computer, never uploaded.`;
      }
      syncPrefsControls();
      render();
    } catch (_) { /* the page still works if the health probe fails */ }
  }

  bindUi();
  render();
  loadHealth();
})();
