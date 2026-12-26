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
  const state = {
    items: [],
    nextId: 1,
    options: { keep_color_profile: true, keep_orientation: true },
    busy: false, // a ZIP is being built
    limits: { maxBytes: 512 * 1024 * 1024, maxFiles: 64 },
  };

  const dom = {
    studio: $('studio-box'),
    dropzone: $('dropzone'),
    fileInput: $('file-input'),
    workspace: $('workspace'),
    fileList: $('file-list'),
    summary: $('summary-stats'),
    cleanAll: $('clean-all-btn'),
    cleanAllLabel: $('clean-all-label'),
    clearBtn: $('clear-btn'),
    addBtn: $('add-btn'),
    optColor: $('opt-color'),
    optOrientation: $('opt-orientation'),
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
  async function inspectItem(item) {
    item.status = 'inspecting';
    item.inspection = null;
    item.error = null;
    item.clean = null;
    item.cleanError = null;
    item.ui = { notesOpen: false };
    const fd = new FormData();
    fd.append('file', item.file, item.name);
    appendOptions(fd);
    let res;
    try {
      res = await fetch('/api/inspect', { method: 'POST', body: fd });
    } catch (_) {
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
    let index = 0;
    const limit = Math.min(concurrency || 3, items.length);
    const worker = async () => {
      while (index < items.length) {
        const item = items[index++];
        try {
          await inspectItem(item);
        } catch (err) {
          item.status = 'error';
          item.error = (err && err.message) || 'Inspection failed unexpectedly.';
        }
        render();
      }
    };
    await Promise.all(Array.from({ length: limit }, () => worker()));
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
      const item = {
        id: state.nextId++,
        key,
        file,
        name: file.name,
        size: file.size,
        status: 'inspecting',
        inspection: null,
        error: null,
        clean: null,
        cleanError: null,
        ui: { notesOpen: false },
      };
      state.items.push(item);
      fresh.push(item);
    }
    if (dupes) toast(`${dupes} duplicate ${plural(dupes, 'file was', 'files were')} already in the list and got ignored.`, 'info');
    if (oversized) toast(`${oversized} ${plural(oversized, 'file exceeds', 'files exceed')} the ${formatBytes(state.limits.maxBytes)} per-file limit and will be reported as too large.`, 'info');
    if (!fresh.length) return;
    render();
    runInspectPool(fresh, 3);
  }

  function removeItem(id) {
    if (state.busy) return;
    state.items = state.items.filter((i) => i.id !== id);
    render();
  }

  function clearAll() {
    if (state.busy) return;
    if (!state.items.length) return;
    state.items = [];
    render();
  }

  // ------------------------------------------------------------ option change
  function onOptionsChange() {
    if (state.busy) return;
    state.options.keep_color_profile = dom.optColor.checked;
    state.options.keep_orientation = dom.optOrientation.checked;
    const items = state.items.slice();
    if (!items.length) return;
    for (const item of items) {
      item.status = 'inspecting';
      item.inspection = null;
      item.error = null;
      item.clean = null;
      item.cleanError = null;
      item.ui = { notesOpen: false };
    }
    render();
    runInspectPool(items, 3).then(() => {
      if (items.length) toast(`Re-inspected ${items.length} ${plural(items.length, 'file')} with the updated options.`, 'info', { timeout: 4000 });
    });
  }

  // ----------------------------------------------------------------- cleaning
  async function cleanItem(item) {
    if (state.busy || !item.inspection || !item.inspection.supported) return;
    if (item.status !== 'ready' && item.status !== 'cleaned') return;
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
      const outName = meta.outputName || cleanedName(item.name);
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
        verified: meta.verified,
        summary: meta.summary,
        post,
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

  async function cleanAll() {
    if (state.busy) return;
    const pending = state.items.some((i) => i.status === 'inspecting' || i.status === 'cleaning');
    if (pending) return;
    const supported = state.items.filter((i) => i.inspection && i.inspection.supported && (i.status === 'ready' || i.status === 'cleaned'));
    if (!supported.length) return;
    if (supported.length > state.limits.maxFiles) {
      toast(`This server accepts at most ${state.limits.maxFiles} files per ZIP. Remove a few or download them one by one.`, 'error');
      return;
    }
    state.busy = true;
    render();
    try {
      const fd = new FormData();
      for (const item of supported) fd.append('files', item.file, item.name);
      appendOptions(fd);
      const res = await fetch('/api/clean-zip', { method: 'POST', body: fd });
      if (!res.ok) {
        state.busy = false;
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
          verified: meta.verified,
          summary: '',
          post: null,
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
    } catch (_) {
      toast('Could not reach the local PureSweep server. Is it still running?', 'error');
    }
    state.busy = false;
    render();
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
    if (!kept && f.ai_signal && labels.length) {
      const tags = el('div', { class: 'finding-tags' });
      labels.slice(0, 4).forEach((label) => tags.append(el('span', { class: 'tag tag-ai' }, label)));
      main.append(tags);
    }
    row.append(main);
    return row;
  }

  function cleanedBanner(item) {
    const c = item.clean;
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
        main.append(el('code', {
          class: 'cleaned-hash',
          title: `SHA-256 of the cleaned file: ${c.sha256}`,
          text: `sha256 ${c.sha256.slice(0, 16)}…`,
        }));
      }
    }
    banner.append(main);
    return banner;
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
        const title = `${removed} removed, ${kept} kept${ai ? `, ${ai} AI/provenance ${plural(ai, 'signal')}` : ''}`;
        row.append(el('span', { class: `chip${tone}`, title }, g.group, el('b', { text: `×${total}` })));
      }
      nodes.push(row);
    }

    if (findings.length) {
      const sorted = sortFindings(findings);
      const removedCount = findings.filter((f) => f.action !== 'kept').length;
      const keptCount = findings.length - removedCount;
      const open = item.ui && item.ui.findingsOpen !== undefined ? item.ui.findingsOpen : sorted.length <= 8;
      const det = el('details', { class: 'details' });
      if (open) det.open = true;
      det.append(el('summary', {},
        icon('chevron', 'icon chev'),
        'Findings',
        el('span', { class: 'count', text: `${removedCount} removed · ${keptCount} kept` })
      ));
      const list = el('ul', { class: 'findings-list' });
      for (const f of sorted) list.append(findingRow(f));
      det.append(list);
      det.addEventListener('toggle', () => { item.ui.findingsOpen = det.open; });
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

  function renderCard(item) {
    const insp = item.inspection;
    const kind = guessKind(item.name, insp);
    const card = el('article', {
      class: 'file-card',
      dataset: { status: item.status, id: String(item.id) },
      'aria-busy': item.status === 'inspecting' || item.status === 'cleaning' ? 'true' : null,
    });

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
          ? 'Run the cleaner again with the current options and download the result'
          : 'Remove metadata losslessly, verify the output and download it',
        onclick: () => cleanItem(item),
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
      onclick: () => removeItem(item.id),
    }, icon('trash'));
    actions.append(removeBtn);

    const title = el('div', { class: 'file-title' },
      el('div', { class: 'file-name-row' },
        el('h3', { class: 'file-name', title: item.name, text: item.name }),
        statusPill(item)
      ),
      metaLine(item)
    );

    const head = el('header', { class: 'file-head' },
      el('div', { class: `file-kind kind-${kind}` }, icon(kindIcon(kind))),
      title,
      actions
    );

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

  function renderControls() {
    const ready = state.items.filter((i) => i.inspection && i.inspection.supported && (i.status === 'ready' || i.status === 'cleaned'));
    const pending = state.items.some((i) => i.status === 'inspecting' || i.status === 'cleaning');
    const overLimit = ready.length > state.limits.maxFiles;
    dom.cleanAll.disabled = state.busy || pending || ready.length === 0 || overLimit;
    dom.cleanAll.title = overLimit
      ? `This server accepts at most ${state.limits.maxFiles} files per ZIP — remove some or download them individually.`
      : pending
        ? 'Waiting for inspection to finish…'
        : 'Clean every supported file into one verified ZIP archive (includes puresweep-report.json)';
    dom.cleanAllLabel.textContent = state.busy
      ? 'Building ZIP…'
      : ready.length > 0 ? `Clean all ${ready.length} as ZIP` : 'Clean all as ZIP';

    const first = dom.cleanAll.firstElementChild;
    if (first) {
      const isSpin = first.classList.contains('spin-dot');
      if (state.busy && !isSpin) dom.cleanAll.replaceChild(el('span', { class: 'spin-dot' }), first);
      else if (!state.busy && isSpin) dom.cleanAll.replaceChild(icon('archive'), first);
    }

    dom.clearBtn.disabled = state.busy || state.items.length === 0;
    dom.addBtn.disabled = state.busy;
    dom.optColor.disabled = state.busy;
    dom.optOrientation.disabled = state.busy;
  }

  function render() {
    const has = state.items.length > 0;
    dom.studio.classList.toggle('has-files', has);
    dom.workspace.hidden = !has;
    dom.dropzone.setAttribute('aria-label', has
      ? 'Add more files: drop them here or press Enter to browse'
      : 'Add files: drop them here or press Enter to browse');
    dom.fileList.replaceChildren(...state.items.map(renderCard));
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
  }

  // -------------------------------------------------------------------- init
  function bindUi() {
    dom.dropzone.addEventListener('click', (e) => {
      // Clicking inside the hidden input itself should not loop.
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
      const studio = $('studio');
      if (studio && typeof studio.scrollIntoView === 'function') {
        studio.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
      dom.fileInput.click();
    });
    dom.clearBtn.addEventListener('click', clearAll);
    dom.cleanAll.addEventListener('click', cleanAll);
    dom.optColor.addEventListener('change', onOptionsChange);
    dom.optOrientation.addEventListener('change', onOptionsChange);
    // Reflect browser-restored checkbox state in our options.
    state.options.keep_color_profile = dom.optColor.checked;
    state.options.keep_orientation = dom.optOrientation.checked;
    bindDragAndDrop();
  }

  async function loadHealth() {
    try {
      const res = await fetch('/api/health', { cache: 'no-store' });
      if (!res.ok) return;
      const data = await res.json();
      if (data && data.version && dom.versionLabel) dom.versionLabel.textContent = data.version;
      if (data && Number.isFinite(Number(data.max_bytes))) state.limits.maxBytes = Number(data.max_bytes);
      if (data && Number.isFinite(Number(data.max_files))) state.limits.maxFiles = Number(data.max_files);
      if (dom.limitHint) {
        dom.limitHint.textContent = `Up to ${formatBytes(state.limits.maxBytes)} per file · processed in memory on this computer, never uploaded.`;
      }
      render();
    } catch (_) { /* the page still works if the health probe fails */ }
  }

  bindUi();
  render();
  loadHealth();
})();
