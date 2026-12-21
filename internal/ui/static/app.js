// TLS herd web UI. Plain browser JavaScript, no build step.
//
// Every page is a server-rendered shell with an empty #view; the renderers
// below fill it from the same-origin JSON API (/api/v1). All dynamic text is
// inserted through DOM APIs (textContent), never innerHTML, so API data
// cannot inject markup. Mutating requests carry the CSRF token read from the
// tlsherd_csrf cookie (double submit, see internal/handler/middleware.go).
'use strict';

(function () {
  const API = '/api/v1';
  const IS_ADMIN = document.body.dataset.role === 'admin';
  const PAGE = document.body.dataset.page;
  const ID = (document.getElementById('app') || {dataset: {}}).dataset.id || '';

  // ---------------------------------------------------------------- core

  function cookie(name) {
    const prefix = name + '=';
    const c = document.cookie.split('; ').find((x) => x.startsWith(prefix));
    return c ? decodeURIComponent(c.slice(prefix.length)) : '';
  }

  class ApiError extends Error {
    constructor(status, body) {
      const e = body && body.error;
      super((e && e.message) || 'HTTP ' + status);
      this.status = status;
      this.code = (e && e.code) || '';
      this.details = e && e.details;
    }
  }

  // api performs a JSON API call. body may be a plain object (sent as JSON) or
  // FormData. It returns the decoded JSON, or null for empty responses.
  async function api(method, path, body, opts) {
    const headers = {Accept: 'application/json'};
    const init = {method, headers, credentials: 'same-origin'};
    if (method !== 'GET' && method !== 'HEAD') {
      headers['X-CSRF-Token'] = cookie('tlsherd_csrf');
    }
    if (body instanceof FormData) {
      init.body = body;
    } else if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    let res;
    try {
      res = await fetch(API + path, init);
    } catch (e) {
      throw new Error('network error: ' + e.message);
    }
    let data = null;
    const text = await res.text();
    if (text) {
      try { data = JSON.parse(text); } catch (e) { data = null; }
    }
    if (!res.ok) {
      if (res.status === 401 && !(opts && opts.noRedirect)) {
        location.href = '/login';
      }
      if (res.status === 403 && data && data.error && data.error.code === 'must_change_password'
          && !(opts && opts.noRedirect) && PAGE !== 'account' && PAGE !== 'login') {
        location.href = '/account';
      }
      throw new ApiError(res.status, data);
    }
    return data;
  }

  function errMsg(e) {
    if (e instanceof ApiError) {
      return e.message + (e.code ? ' (' + e.code + ')' : '');
    }
    return (e && e.message) || String(e);
  }

  // h builds a DOM element. Attributes: class, value, checked, on<event>, others as-is.
  function h(tag, attrs, ...kids) {
    const e = document.createElement(tag);
    let value;
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') e.className = v;
      else if (k === 'value') value = v;
      else if (k === 'checked') e.checked = true;
      else if (k.startsWith('on') && typeof v === 'function') e.addEventListener(k.slice(2), v);
      else e.setAttribute(k, v === true ? '' : v);
    }
    append(e, kids);
    if (value !== undefined) {
      e.value = value;
      // a select whose value matches no option would show nothing
      if (e.tagName === 'SELECT' && e.selectedIndex < 0) e.selectedIndex = 0;
    }
    return e;
  }

  function append(parent, kids) {
    for (const k of kids.flat(Infinity)) {
      if (k === null || k === undefined || k === false) continue;
      parent.append(k instanceof Node ? k : document.createTextNode(String(k)));
    }
  }

  const link = (href, text) => h('a', {href}, text);
  const extLink = (href, text) => h('a', {href, target: '_blank', rel: 'noopener noreferrer'}, text);
  const code = (t) => h('code', null, t);
  const muted = (t) => h('span', {class: 'muted'}, t);
  const badge = (t, kind) => h('span', {class: 'badge' + (kind ? ' ' + kind : '')}, t);
  const btns = (...b) => h('div', {class: 'btns'}, b);

  // httpsEndpointLink builds an external https://host:port/ link for an endpoint.
  function httpsEndpointLink(host, port) {
    const label = host + ':' + port;
    return extLink('https://' + host + ':' + port + '/', label);
  }

  // normalizeEndpointHost appends domainFQDN when host lacks that suffix.
  function normalizeEndpointHost(host, domainFQDN) {
    host = String(host || '').trim().replace(/\.$/, '').toLowerCase();
    domainFQDN = String(domainFQDN || '').trim().replace(/\.$/, '').toLowerCase();
    if (!host) return '';
    if (!domainFQDN) return host;
    if (host === domainFQDN || host.endsWith('.' + domainFQDN)) return host;
    return host + '.' + domainFQDN;
  }

  // matchDomainFromHost finds the longest domain FQDN suffix in host.
  // Returns {domain, hostPart} where hostPart is the label(s) before the domain
  // (or the apex FQDN when host equals the domain).
  function matchDomainFromHost(rawHost, domains) {
    const host = String(rawHost || '').trim().replace(/\.$/, '').toLowerCase();
    if (!host) return null;
    const sorted = (domains || []).slice().sort((a, b) => String(b.fqdn || '').length - String(a.fqdn || '').length);
    for (const d of sorted) {
      const fqdn = String(d.fqdn || '').trim().replace(/\.$/, '').toLowerCase();
      if (!fqdn) continue;
      if (host === fqdn) return {domain: d, hostPart: fqdn};
      if (host.endsWith('.' + fqdn)) {
        const prefix = host.slice(0, -(fqdn.length + 1));
        if (prefix) return {domain: d, hostPart: prefix};
      }
    }
    return null;
  }

  function button(label, onclick, cls) {
    const b = h('button', {type: 'button', class: cls || ''}, label);
    b.addEventListener('click', () => onclick(b));
    return b;
  }

  function toast(msg, kind) {
    const box = document.getElementById('toasts');
    const t = h('div', {class: 'toast ' + (kind || ''), role: kind === 'error' ? 'alert' : 'status'}, msg);
    box.append(t);
    setTimeout(() => t.remove(), kind === 'error' ? 12000 : 5000);
    t.addEventListener('click', () => t.remove());
  }

  // act runs fn with btn disabled, toasts the outcome and reports success.
  async function act(btn, fn, okMsg) {
    if (btn) btn.disabled = true;
    try {
      await fn();
      if (okMsg) toast(okMsg, 'ok');
      return true;
    } catch (e) {
      toast(errMsg(e), 'error');
      return false;
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  // showSecret displays a value that the server reveals only once.
  function showSecret(title, secret, note) {
    const box = document.getElementById('secret');
    box.replaceChildren(h('div', {class: 'secretbox', role: 'alert'},
      h('strong', null, title),
      h('p', null, note),
      h('code', null, secret),
      button('Copy', async () => {
        try { await navigator.clipboard.writeText(secret); toast('Copied', 'ok'); } catch (e) { toast('Copy failed; select the text manually', 'error'); }
      }), ' ',
      button('I saved it, dismiss', () => box.replaceChildren())));
    window.scrollTo({top: 0});
  }

  function fmt(ts) {
    if (!ts) return '—';
    const d = new Date(ts);
    if (isNaN(d)) return String(ts);
    const p = (n) => String(n).padStart(2, '0');
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) +
      ' ' + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
  }

  function daysLeft(ts) {
    return Math.floor((new Date(ts).getTime() - Date.now()) / 86400000);
  }

  function expiryBadge(ts) {
    if (!ts) return muted('—');
    const d = daysLeft(ts);
    const kind = d < 0 ? 'bad' : d < 30 ? 'warn' : 'ok';
    return h('span', null, fmt(ts), ' ', badge(d < 0 ? 'expired' : d + ' d', kind));
  }

  const shortFp = (fp) => (fp || '').slice(0, 12);

  function copyable(text) {
    if (!text) return muted('—');
    return h('span', {class: 'copyable'}, code(text), ' ', button('Copy', async () => {
      try { await navigator.clipboard.writeText(text); toast('Copied', 'ok'); }
      catch (e) { toast('Copy failed; select the text manually', 'error'); }
    }));
  }

  function statusBadge(s) {
    const kind = {active: 'ok', pending: 'warn', accepted: 'ok', rejected: 'bad', blocked_identity: 'bad', offline: 'warn', deleted: 'bad'}[s];
    return badge(s, kind);
  }

  function severityBadge(s) {
    return badge(s, {critical: 'bad', error: 'bad', warning: 'warn', warn: 'warn', info: 'info'}[s]);
  }

  // stat renders a dashboard tile. n may be a number or preformatted string.
  function stat(n, l, kind, href) {
    const box = h('div', {class: 'stat' + (kind ? ' ' + kind : '')},
      h('div', {class: 'n'}, n),
      h('div', {class: 'l'}, l));
    return href ? h('a', {href}, box) : box;
  }

  // ---- typed column sorting (text / number / date / ip); empty values sort last

  function cmpEmpty(a, b) {
    const ae = a == null || a === '';
    const be = b == null || b === '';
    if (ae && be) return 0;
    if (ae) return 1;
    if (be) return -1;
    return null;
  }

  function cmpText(a, b) {
    const e = cmpEmpty(a, b);
    if (e !== null) return e;
    return String(a).localeCompare(String(b), undefined, {sensitivity: 'base', numeric: true});
  }

  function cmpNumber(a, b) {
    const e = cmpEmpty(a, b);
    if (e !== null) return e;
    const an = Number(a), bn = Number(b);
    if (isNaN(an) && isNaN(bn)) return 0;
    if (isNaN(an)) return 1;
    if (isNaN(bn)) return -1;
    return an - bn;
  }

  function cmpDate(a, b) {
    const e = cmpEmpty(a, b);
    if (e !== null) return e;
    const at = new Date(a).getTime(), bt = new Date(b).getTime();
    if (isNaN(at) && isNaN(bt)) return 0;
    if (isNaN(at)) return 1;
    if (isNaN(bt)) return -1;
    return at - bt;
  }

  // parseIPKey returns a comparable string for IPv4/IPv6; null if unparseable.
  function parseIPKey(s) {
    const t = String(s || '').trim();
    if (!t) return null;
    const v4 = t.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (v4) {
      const parts = v4.slice(1).map(Number);
      if (parts.some((n) => n > 255)) return null;
      return '4:' + parts.map((n) => n.toString(16).padStart(2, '0')).join('');
    }
    if (t.includes(':')) {
      // Expand IPv6 (::) into 8 hextets for lexicographic compare.
      let [head, tail] = t.split('::');
      const hp = head ? head.split(':').filter(Boolean) : [];
      const tp = tail ? tail.split(':').filter(Boolean) : [];
      if (hp.length + tp.length > 8) return '6:' + t.toLowerCase();
      const mid = Array(8 - hp.length - tp.length).fill('0');
      const full = hp.concat(mid, tp).map((h) => h.toLowerCase().padStart(4, '0'));
      return '6:' + full.join('');
    }
    return null;
  }

  function cmpIP(a, b) {
    const e = cmpEmpty(a, b);
    if (e !== null) return e;
    const ak = parseIPKey(a), bk = parseIPKey(b);
    if (ak && bk) return ak < bk ? -1 : ak > bk ? 1 : 0;
    if (ak) return -1;
    if (bk) return 1;
    return cmpText(a, b);
  }

  const CMP_BY_TYPE = {text: cmpText, number: cmpNumber, date: cmpDate, ip: cmpIP};

  // sortItems sorts a shallow copy. get(item, key) supplies the sort value; type is text|number|date|ip.
  function sortItems(items, sort, get) {
    if (!sort || !sort.key) return items || [];
    const list = items || [];
    const dir = sort.dir < 0 ? -1 : 1;
    const cmp = CMP_BY_TYPE[sort.type] || cmpText;
    const getter = get || ((row) => row[sort.key]);
    return list.slice().sort((a, b) => cmp(getter(a, sort.key), getter(b, sort.key)) * dir);
  }

  // applySortClick updates sort in place: same key toggles dir; new key starts ascending.
  function applySortClick(sort, key, type) {
    if (sort.key === key) sort.dir = -(sort.dir || 1);
    else {
      sort.key = key;
      sort.dir = 1;
      sort.type = type || 'text';
    }
  }

  // sortableTh builds a clickable header cell. col = {label, key?, type?, sortable?}.
  function sortableTh(col, sort, onSort) {
    if (typeof col === 'string' || col == null) return h('th', null, col || '');
    const label = col.label != null ? col.label : '';
    const canSort = col.sortable !== false && col.key && onSort;
    if (!canSort) return h('th', null, label);
    const active = sort && sort.key === col.key;
    const cls = 'sortable' + (active ? (sort.dir < 0 ? ' sort-desc' : ' sort-asc') : '');
    return h('th', {
      class: cls,
      title: 'Sort by ' + label,
      onclick: () => onSort(col.key, col.type || 'text'),
    }, label, active ? (sort.dir < 0 ? ' ▾' : ' ▴') : '');
  }

  // table: headers may be strings or {label, key, type, sortable}.
  // opts = {sort, onSort(key, type), onRowClick(index)} for clickable headers/rows.
  function table(headers, rows, empty, opts) {
    if (!rows.length) return h('p', {class: 'muted'}, empty || 'Nothing to show.');
    opts = opts || {};
    return h('div', {class: 'tablewrap'}, h('table', null,
      h('thead', null, h('tr', null, headers.map((col) => sortableTh(col, opts.sort, opts.onSort)))),
      h('tbody', null, rows.map((r, i) => {
        const clickable = typeof opts.onRowClick === 'function';
        const tr = h('tr', clickable ? {class: 'row-clickable'} : null, r.map((c) => h('td', null, c)));
        if (clickable) {
          tr.addEventListener('click', (ev) => {
            if (ev.target.closest('a, button, input, select, textarea, label')) return;
            const sel = window.getSelection && window.getSelection();
            if (sel && String(sel).length) return;
            opts.onRowClick(i, r);
          });
        }
        return tr;
      }))));
  }

  const PAGE_SIZE_ALL = 1000;
  const PAGE_SIZE_OPTS = [['25', '25'], ['50', '50'], ['100', '100'], ['all', 'all']];

  function parsePageSize(v, def) {
    if (v === 'all' || Number(v) >= PAGE_SIZE_ALL) return PAGE_SIZE_ALL;
    const n = Number(v);
    return n > 0 ? n : (def || 25);
  }

  function pageSizeSelectValue(limit) {
    return limit >= PAGE_SIZE_ALL ? 'all' : String(limit);
  }

  // pagerBar: "On page" + Prev/Next, right-aligned in the panel header. Call update after load.
  // update(got) for server pages (next off when got < limit); update(got, total) for client slices.
  function pagerBar(state, onChange) {
    const sizeSel = select('on_page', PAGE_SIZE_OPTS, pageSizeSelectValue(state.limit));
    const prev = button('← Prev', () => {
      const step = state.limit >= PAGE_SIZE_ALL ? PAGE_SIZE_ALL : state.limit;
      state.offset = Math.max(0, state.offset - step);
      onChange();
    });
    const next = button('Next →', () => {
      state.offset += state.limit >= PAGE_SIZE_ALL ? PAGE_SIZE_ALL : state.limit;
      onChange();
    });
    sizeSel.addEventListener('change', () => {
      state.limit = parsePageSize(sizeSel.value, 25);
      state.offset = 0;
      onChange();
    });
    const bar = h('div', {class: 'pager'},
      h('label', {class: 'inline'}, 'On page ', sizeSel),
      prev, next);
    return {
      bar,
      update(got, total) {
        prev.disabled = state.offset === 0;
        if (state.limit >= PAGE_SIZE_ALL) {
          next.disabled = true;
        } else if (total != null) {
          next.disabled = state.offset + got >= total;
        } else {
          next.disabled = got < state.limit;
        }
      },
    };
  }

  // pageItems returns the current page of a full in-memory list and clamps offset.
  function pageItems(items, state) {
    const all = items || [];
    if (state.limit >= PAGE_SIZE_ALL) {
      state.offset = 0;
      return all;
    }
    if (!all.length) {
      state.offset = 0;
      return all;
    }
    if (state.offset >= all.length) {
      state.offset = Math.floor((all.length - 1) / state.limit) * state.limit;
    }
    return all.slice(state.offset, state.offset + state.limit);
  }

  // section builds a card; a kid with class "pager" is placed in the header row (right).
  function section(title, ...kids) {
    let headRight = null;
    const body = [];
    for (const k of kids.flat(Infinity)) {
      if (k === null || k === undefined || k === false) continue;
      if (!headRight && k instanceof Element && k.classList.contains('pager')) {
        headRight = k;
        continue;
      }
      body.push(k);
    }
    return h('section', {class: 'card'},
      h('div', {class: 'card-head'}, h('h2', null, title), headRight),
      body);
  }

  // tabbedCard: one card with a tab strip. items = [{id, label, body}].
  // activeId selects the initial tab; onChange(id) fires after a switch.
  function tabbedCard(items, activeId, onChange) {
    const list = (items || []).filter(Boolean);
    let current = list.some((t) => t.id === activeId) ? activeId : (list[0] && list[0].id);
    const buttons = list.map((t) => {
      const b = h('button', {type: 'button', class: 'tab' + (t.id === current ? ' active' : ''), 'data-tab': t.id}, t.label);
      b.addEventListener('click', () => activate(t.id));
      return b;
    });
    const panels = list.map((t) => {
      const p = h('div', {class: 'tab-panel', 'data-tab': t.id, hidden: t.id !== current}, t.body);
      return p;
    });
    function activate(id) {
      if (id === current) return;
      current = id;
      buttons.forEach((b) => b.classList.toggle('active', b.dataset.tab === id));
      panels.forEach((p) => { p.hidden = p.dataset.tab !== id; });
      if (onChange) onChange(id);
    }
    return h('section', {class: 'card tabbed'},
      h('div', {class: 'tabs', role: 'tablist'}, buttons),
      h('div', {class: 'tab-panels'}, panels));
  }

  // previewRestartArgv mirrors agent restartCommand (sample domain for {domain}).
  function previewRestartArgv(type, name, reloadOnly, command, sampleDomain) {
    const fqdn = sampleDomain || 'example.com';
    const cmd = (command || []).map((a) => String(a).split('{domain}').join(fqdn));
    switch (type || 'systemd') {
      case 'systemd':
        if (!name) return null;
        return ['systemctl', reloadOnly ? 'reload' : 'restart', name];
      case 'docker':
        if (!name) return null;
        if (reloadOnly && cmd.length) return ['docker', 'exec', name].concat(cmd);
        return ['docker', 'restart', name];
      case 'exec':
        return cmd.length ? cmd : null;
      default:
        return null;
    }
  }

  function field(label, input, help) {
    return h('label', null, label, input, help ? h('span', {class: 'help'}, help) : null);
  }

  function input(name, value, attrs) {
    return h('input', Object.assign({name, value: value === undefined || value === null ? '' : String(value)}, attrs || {}));
  }

  function select(name, options, value) {
    return h('select', {name, value},
      options.map((o) => (Array.isArray(o) ? h('option', {value: o[0]}, o[1]) : h('option', {value: o}, o))));
  }

  function checkbox(name, label, checked, value) {
    return h('label', {class: 'check'}, h('input', {type: 'checkbox', name, value: value || '', checked: !!checked}), label);
  }

  function json(v) { return JSON.stringify(v, null, 2); }

  // parseHeaderLines turns "Name: value" lines into an object (empty → undefined).
  function parseHeaderLines(text) {
    const out = {};
    String(text || '').split('\n').forEach((line) => {
      const s = line.trim();
      if (!s) return;
      const i = s.indexOf(':');
      if (i <= 0) return;
      const name = s.slice(0, i).trim();
      const value = s.slice(i + 1).trim();
      if (name) out[name] = value;
    });
    return Object.keys(out).length ? out : undefined;
  }

  // certDownloadParts renders cert/chain/key download controls. Missing parts
  // are muted; available parts fetch via XHR so errors toast instead of a JSON page.
  function certDownloadParts(fp, cert) {
    if (!fp) return muted('—');
    const available = {
      cert: true,
      chain: !!(cert && cert.has_chain),
      key: !!(cert && cert.has_key),
    };
    function partLink(part) {
      if (!available[part]) {
        return h('span', {class: 'muted', title: 'No ' + part + ' file stored'}, part);
      }
      return h('a', {
        href: API + '/certificates/' + fp + '/' + part,
        download: fp.slice(0, 12) + '-' + part + '.pem',
        async onclick(ev) {
          ev.preventDefault();
          try {
            const res = await fetch(API + '/certificates/' + fp + '/' + part, {
              credentials: 'same-origin',
              headers: {Accept: 'application/octet-stream'},
            });
            if (!res.ok) {
              let data = null;
              const text = await res.text();
              try { data = JSON.parse(text); } catch (e) { /* pem/plain */ }
              throw new ApiError(res.status, data || {error: {message: text || ('HTTP ' + res.status)}});
            }
            const blob = await res.blob();
            if (!blob.size) {
              toast('No ' + part + ' file on server', 'error');
              return;
            }
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = fp.slice(0, 12) + '-' + part + '.pem';
            document.body.appendChild(a);
            a.click();
            a.remove();
            URL.revokeObjectURL(url);
          } catch (e) {
            toast(errMsg(e), 'error');
          }
        },
      }, part);
    }
    return h('div', {class: 'small'}, partLink('cert'), ' · ', partLink('chain'), ' · ', partLink('key'));
  }

  // loadInto renders an async section; failures show inline instead of breaking the page.
  async function loadInto(container, fn) {
    try {
      container.replaceChildren(await fn());
    } catch (e) {
      container.replaceChildren(h('p', {class: 'error'}, errMsg(e)));
    }
  }

  const slot = () => h('div', null, h('p', {class: 'muted'}, 'Loading…'));

  const serverLabel = (s) => s.label || (s.display_name || (s.last_ip || s.id));

  async function serversById() {
    const list = (await api('GET', '/servers')) || [];
    return {list, map: new Map(list.map((s) => [s.id, s]))};
  }

  // searchableSelect: type-to-filter single picker. The returned node has .value.
  function searchableSelect(opts) {
    opts = opts || {};
    const getOptions = typeof opts.getOptions === 'function'
      ? opts.getOptions
      : () => (opts.options || []).map((o) => Array.isArray(o) ? {value: o[0], label: o[1]} : o);
    let value = opts.value != null ? String(opts.value) : '';
    let disabled = !!opts.disabled;
    let open = false;
    const placeholder = opts.placeholder || 'Search…';
    const inputEl = h('input', {
      type: 'text', class: 'searchable-select-input', autocomplete: 'off',
      placeholder, disabled: disabled || undefined,
    });
    const list = h('div', {class: 'searchable-select-list', hidden: true});
    const node = h('div', {class: 'searchable-select'}, inputEl, list);

    function options() { return getOptions() || []; }
    function labelFor(v) {
      if (v === '' || v == null) return '';
      const hit = options().find((o) => String(o.value) === String(v));
      return hit ? hit.label : String(v);
    }
    function syncInput() { inputEl.value = labelFor(value); }
    function close() { open = false; list.hidden = true; syncInput(); }
    function paint() {
      const q = (inputEl.value || '').toLowerCase().trim();
      const selected = labelFor(value).toLowerCase();
      const filter = q && q !== selected ? q : '';
      list.replaceChildren();
      let n = 0;
      for (const o of options()) {
        const hay = ((o.label || '') + ' ' + String(o.value || '')).toLowerCase();
        if (filter && !hay.includes(filter)) continue;
        const btn = h('button', {
          type: 'button',
          class: 'searchable-select-item' + (String(o.value) === value ? ' active' : ''),
        }, o.label);
        btn.addEventListener('mousedown', (ev) => {
          ev.preventDefault();
          value = o.value == null ? '' : String(o.value);
          close();
          node.dispatchEvent(new Event('change'));
          if (opts.onChange) opts.onChange(value);
        });
        list.append(btn);
        n++;
        if (n >= (opts.max || 80)) break;
      }
      if (!n) list.append(h('div', {class: 'searchable-select-empty'}, options().length ? 'No matches' : 'No items'));
      list.hidden = false;
      open = true;
    }
    inputEl.addEventListener('focus', () => { if (!disabled) paint(); });
    inputEl.addEventListener('input', () => { if (!disabled) paint(); });
    inputEl.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape') { ev.preventDefault(); close(); }
    });
    document.addEventListener('mousedown', (ev) => {
      if (!open) return;
      if (node.contains(ev.target)) return;
      close();
    });
    Object.defineProperty(node, 'value', {
      get() { return value; },
      set(v) { value = v == null ? '' : String(v); syncInput(); },
    });
    Object.defineProperty(node, 'disabled', {
      get() { return disabled; },
      set(d) { disabled = !!d; inputEl.disabled = disabled; if (disabled) close(); },
    });
    syncInput();
    return node;
  }

  // searchableMultiSelect: trigger + searchable checklist + selected list with × remove.
  function searchableMultiSelect(opts) {
    opts = opts || {};
    const options = (opts.options || []).map((o) => ({
      id: String(o.id != null ? o.id : o.value),
      label: o.label || o.name || String(o.id || o.value),
    }));
    const byId = new Map(options.map((o) => [o.id, o]));
    const selected = new Set((opts.selectedIds || []).map(String));
    let query = '';
    let open = false;
    const label = opts.label || 'Items';
    const trigger = h('button', {type: 'button', class: 'searchable-multiselect-trigger'}, '');
    const menu = h('div', {class: 'searchable-multiselect-menu', hidden: true});
    const selectedList = h('ul', {class: 'searchable-multiselect-selected'});
    const wrap = h('div', {class: 'searchable-multiselect-wrap'}, trigger, menu);
    const node = h('div', {class: 'searchable-multiselect'}, wrap, selectedList);

    function emit() { if (opts.onChange) opts.onChange([...selected]); }
    function triggerText() {
      if (!selected.size) return label + ' ▾';
      if (selected.size === 1) {
        const id = [...selected][0];
        return ((byId.get(id) && byId.get(id).label) || id) + ' ▾';
      }
      return selected.size + ' selected ▾';
    }
    function paintTrigger() { trigger.textContent = triggerText(); }
    function paintSelected() {
      selectedList.replaceChildren();
      if (!selected.size) {
        selectedList.append(h('li', {class: 'muted'}, opts.selectedEmptyText || 'None selected'));
        return;
      }
      [...selected].sort((a, b) => {
        const la = String((byId.get(a) && byId.get(a).label) || a).toLowerCase();
        const lb = String((byId.get(b) && byId.get(b).label) || b).toLowerCase();
        return la.localeCompare(lb);
      }).forEach((id) => {
        const name = (byId.get(id) && byId.get(id).label) || id;
        selectedList.append(h('li', null, h('span', null, name),
          button('×', () => { selected.delete(id); paintTrigger(); paintSelected(); if (open) paintMenu(); emit(); })));
      });
    }
    function matching() {
      const q = query.trim().toLowerCase();
      if (!q) return options;
      return options.filter((o) => (o.label + ' ' + o.id).toLowerCase().includes(q));
    }
    function paintMenu() {
      const search = menu.querySelector('.searchable-multiselect-search');
      const list = menu.querySelector('.searchable-multiselect-list');
      if (!list) return;
      list.replaceChildren();
      const matched = matching();
      if (!matched.length) {
        list.append(h('div', {class: 'muted'}, options.length ? 'No matches' : 'No items'));
      } else {
        matched.forEach((o) => {
          const box = h('input', {type: 'checkbox', checked: selected.has(o.id)});
          box.addEventListener('change', () => {
            if (box.checked) selected.add(o.id); else selected.delete(o.id);
            paintTrigger(); paintSelected(); emit();
          });
          list.append(h('label', {class: 'check'}, box, o.label));
        });
      }
      if (search) search.value = query;
    }
    function renderMenu() {
      menu.replaceChildren();
      const search = h('input', {
        type: 'search', class: 'searchable-multiselect-search',
        placeholder: opts.placeholder || 'Search…', autocomplete: 'off', value: query,
      });
      search.addEventListener('click', (ev) => ev.stopPropagation());
      search.addEventListener('input', () => { query = search.value; paintMenu(); });
      const list = h('div', {class: 'searchable-multiselect-list'});
      const actions = h('div', {class: 'searchable-multiselect-actions'},
        button('Select all', () => { matching().forEach((o) => selected.add(o.id)); paintTrigger(); paintSelected(); paintMenu(); emit(); }),
        button('Deselect all', () => { matching().forEach((o) => selected.delete(o.id)); paintTrigger(); paintSelected(); paintMenu(); emit(); }));
      menu.append(search, list, actions);
      paintMenu();
    }
    function setOpen(next) {
      open = next;
      if (open) {
        query = '';
        renderMenu();
        menu.hidden = false;
        setTimeout(() => {
          document.addEventListener('click', onDoc);
          const s = menu.querySelector('.searchable-multiselect-search');
          if (s) s.focus();
        }, 0);
      } else {
        menu.hidden = true;
        document.removeEventListener('click', onDoc);
      }
    }
    function onDoc(ev) { if (!wrap.contains(ev.target)) setOpen(false); }
    trigger.addEventListener('click', (ev) => { ev.stopPropagation(); setOpen(!open); });
    paintTrigger();
    paintSelected();
    return {node, values: () => [...selected], setSelected: (ids) => {
      selected.clear();
      (ids || []).forEach((id) => selected.add(String(id)));
      paintTrigger(); paintSelected(); if (open) paintMenu(); emit();
    }};
  }

  // checkboxList renders groups as a searchable multiselect; values() returns the selected ids.
  function groupPicker(groups, selected, label) {
    return searchableMultiSelect({
      options: (groups || []).map((g) => ({id: g.id, label: g.name || g.fqdn || g.id})),
      selectedIds: selected || [],
      label: label || 'Groups',
      selectedEmptyText: 'None selected',
    });
  }

  // ------------------------------------------------- timezone picker

  const TZ_FALLBACK = [
    'UTC', 'Europe/London', 'Europe/Berlin', 'Europe/Moscow', 'Europe/Istanbul',
    'America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles',
    'Asia/Tokyo', 'Asia/Shanghai', 'Asia/Singapore', 'Australia/Sydney', 'Pacific/Auckland',
  ];

  function listTimeZones() {
    try {
      if (typeof Intl !== 'undefined' && typeof Intl.supportedValuesOf === 'function') {
        return Intl.supportedValuesOf('timeZone');
      }
    } catch (e) { /* ignore */ }
    return TZ_FALLBACK.slice();
  }

  function tzOffsetLabel(name, at) {
    try {
      const parts = new Intl.DateTimeFormat('en-US', {
        timeZone: name, timeZoneName: 'shortOffset',
      }).formatToParts(at || new Date());
      const p = parts.find((x) => x.type === 'timeZoneName');
      let off = (p && p.value) || 'UTC';
      if (off === 'GMT') off = 'UTC+0';
      off = off.replace(/^GMT/, 'UTC');
      return name + ' (' + off + ')';
    } catch (e) {
      return name;
    }
  }

  // liveSearch: text field + filtered dropdown. items = [{value, label, search?}].
  // freeText: value() is the input text (list filters). Otherwise value() is the picked id.
  // Empty allowEmpty selection stays blank; emptyLabel is placeholder + dropdown option only.
  function liveSearch(opts) {
    opts = opts || {};
    let items = (opts.items || []).slice();
    let value = opts.value != null ? String(opts.value) : '';
    const freeText = !!opts.freeText;
    const allowEmpty = !!opts.allowEmpty;
    const emptyLabel = opts.emptyLabel || 'all';
    const max = opts.max || 80;
    // allowEmpty defaults show as placeholder text, not as a filled input value.
    const placeholder = allowEmpty ? emptyLabel : (opts.placeholder || 'Search…');

    function findItem(v) {
      return items.find((it) => String(it.value) === String(v));
    }
    function labelFor(v) {
      if (v === '' || v == null) return '';
      const it = findItem(v);
      return it ? it.label : String(v);
    }
    function syncInput() {
      if (freeText) {
        el.value = value;
        return;
      }
      el.value = labelFor(value); // empty value => blank; placeholder shows default
    }

    const el = h('input', {
      type: 'text', class: 'live-search-input', autocomplete: 'off',
      placeholder, value: '',
    });
    syncInput();
    const list = h('div', {class: 'live-search-list', hidden: true});
    const wrap = h('div', {class: 'live-search' + (opts.wide ? ' wide' : '')}, el, list);

    function matches(it, q) {
      if (!q) return true;
      const hay = ((it.search || '') + ' ' + (it.label || '') + ' ' + String(it.value || '')).toLowerCase();
      return hay.includes(q);
    }

    function pick(v, label) {
      value = v == null ? '' : String(v);
      if (freeText) el.value = value;
      else el.value = value === '' ? '' : label;
      list.hidden = true;
      if (opts.onChange) opts.onChange(value, el.value);
    }

    function render(filterText) {
      const q = (filterText || '').toLowerCase().trim();
      list.replaceChildren();
      let n = 0;
      if (allowEmpty && (!q || emptyLabel.toLowerCase().includes(q) || 'all'.includes(q))) {
        const item = h('button', {
          type: 'button',
          class: 'live-search-item' + (value === '' ? ' active' : ''),
        }, emptyLabel);
        item.addEventListener('mousedown', (ev) => { ev.preventDefault(); pick('', ''); });
        list.append(item);
        n++;
      }
      for (const it of items) {
        if (!matches(it, q)) continue;
        const item = h('button', {
          type: 'button',
          class: 'live-search-item' + (String(it.value) === value ? ' active' : ''),
        }, it.label);
        item.addEventListener('mousedown', (ev) => { ev.preventDefault(); pick(it.value, it.label); });
        list.append(item);
        if (++n >= max) break;
      }
      list.hidden = n === 0;
    }

    el.addEventListener('focus', () => {
      // Select existing text so typing replaces without manual clear.
      el.select();
      render('');
    });
    el.addEventListener('input', () => {
      if (freeText) {
        value = el.value;
        if (opts.onChange) opts.onChange(value, el.value);
      }
      render(el.value);
    });
    el.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        const first = list.querySelector('.live-search-item');
        if (first) first.dispatchEvent(new MouseEvent('mousedown', {bubbles: true}));
        list.hidden = true;
      } else if (ev.key === 'Escape') {
        list.hidden = true;
        syncInput();
      }
    });
    el.addEventListener('blur', () => {
      setTimeout(() => {
        list.hidden = true;
        syncInput();
      }, 150);
    });

    return {
      node: wrap,
      value: () => (freeText ? el.value : value),
      setValue(v) {
        value = v == null ? '' : String(v);
        syncInput();
      },
      setItems(next) {
        items = (next || []).slice();
      },
    };
  }

  // timezonePicker returns {node, value()} with searchable IANA list.
  function timezonePicker(current) {
    const zones = listTimeZones();
    const now = new Date();
    let value = current || 'UTC';
    if (!zones.includes(value)) value = 'UTC';
    const items = zones.map((z) => ({value: z, label: tzOffsetLabel(z, now), search: z}));
    items.sort((a, b) => a.label.localeCompare(b.label));
    return liveSearch({
      items, value, allowEmpty: false, wide: true,
      placeholder: 'Search time zones…',
    });
  }

  // ------------------------------------------------- agent config form

  const DAYS = [[1, 'Mon'], [2, 'Tue'], [3, 'Wed'], [4, 'Thu'], [5, 'Fri'], [6, 'Sat'], [7, 'Sun']];

  const CFG_FIELDS = [
    {group: 'Polling', fields: [
      {p: 'enroll_interval', l: 'Enroll interval', t: 'text', help: 'Time duration, e.g. 1m. Used only while the agent has no API key (pending/rejected): retry POST /agent/enroll.'},
      {p: 'poll_interval', l: 'Poll interval', t: 'text', help: 'Time duration, e.g. 12h. Used after acceptance: how often the agent pulls config and certificates via POST /agent/poll.'},
      {p: 'jitter', l: 'Jitter', t: 'number', help: 'Fraction 0..1 added to intervals.'},
    ]},
    {group: 'Maintenance window', fields: [
      {p: 'maintenance_window.tz', l: 'Time zone', t: 'tz', help: 'IANA time zone.'},
      {p: 'maintenance_window.days', l: 'Days', t: 'days'},
      {p: 'maintenance_window.from', l: 'From', t: 'text', help: 'HH:MM'},
      {p: 'maintenance_window.to', l: 'To', t: 'text', help: 'HH:MM'},
      {p: 'urgent_threshold', l: 'Urgent threshold', t: 'text', help: 'Apply outside the window when the installed certificate expires sooner than this.'},
      {p: 'stage_outside_window', l: 'Stage new certificates outside the window', t: 'bool'},
      {p: 'strict_cert_check', l: 'Validate certificate before install/reload', t: 'bool',
        help: 'When on, the agent refuses expired, not-yet-valid, or critically broken certs (no file update, no restart). Key mismatch always fails.'},
    ]},
    {group: 'Post-install TLS check', fields: [
      {p: 'post_check.enabled', l: 'Enabled', t: 'bool'},
      {p: 'post_check.addr', l: 'Address', t: 'text', help: 'host:port the agent dials after restart.'},
      {p: 'post_check.sni', l: 'SNI', t: 'text'},
    ]},
    {group: 'Backups', fields: [
      {p: 'backups.keep', l: 'Backups to keep', t: 'number'},
    ]},
    {group: 'Timeouts', fields: [
      {p: 'verify.timeout', l: 'Verify timeout', t: 'text', help: 'Time duration, e.g. 30s.'},
      {p: 'restart.timeout', l: 'Reload/restart timeout', t: 'text', help: 'Time duration, e.g. 60s.'},
      {p: 'apply_timeout_offset', l: 'Apply timeout offset', t: 'text', help: 'Whole job deadline = verify timeout + restart timeout + this offset. Default 2m.'},
    ]},
  ];

  function getPath(o, path) {
    return path.split('.').reduce((a, k) => (a === undefined || a === null ? undefined : a[k]), o);
  }

  function setPath(o, path, v) {
    const keys = path.split('.');
    const last = keys.pop();
    let cur = o;
    for (const k of keys) {
      if (typeof cur[k] !== 'object' || cur[k] === null) cur[k] = {};
      cur = cur[k];
    }
    cur[last] = v;
  }

  // configForm renders every agentcfg.Config field. read() returns the edited document.
  function configForm(cfg) {
    const readers = [];
    const form = h('div', null);
    for (const g of CFG_FIELDS) {
      const fs = h('fieldset', null, h('legend', null, g.group));
      for (const f of g.fields) {
        const cur = getPath(cfg, f.p);
        let node;
        let read;
        switch (f.t) {
          case 'bool': {
            const c = h('input', {type: 'checkbox', checked: !!cur});
            node = h('label', {class: 'check'}, c, f.l);
            read = () => c.checked;
            break;
          }
          case 'number': {
            const i = h('input', {type: 'number', step: 'any', value: cur === undefined ? '' : cur});
            node = field(f.l, i, f.help);
            read = () => {
              if (i.value.trim() === '') return 0;
              const n = Number(i.value);
              if (!Number.isFinite(n)) throw new Error(f.l + ' must be a number');
              return n;
            };
            break;
          }
          case 'select': {
            const s = h('select', {value: cur || f.options[0]}, f.options.map((o) => h('option', {value: o}, o)));
            node = field(f.l, s, f.help);
            read = () => s.value;
            break;
          }
          case 'lines': {
            const t = h('textarea', {rows: 3}, '');
            t.value = (cur || []).join('\n');
            node = field(f.l, t, f.help);
            read = () => t.value.split('\n').map((x) => x.trim()).filter(Boolean);
            break;
          }
          case 'days': {
            const sel = new Set(cur || []);
            const boxes = DAYS.map(([n, name]) => [n, h('input', {type: 'checkbox', checked: sel.has(n)}), name]);
            node = h('div', null, h('strong', null, f.l), h('div', null, boxes.map(([, c, name]) => h('label', {class: 'check'}, c, name))));
            read = () => boxes.filter(([, c]) => c.checked).map(([n]) => n);
            break;
          }
          case 'tz': {
            const tz = timezonePicker(cur || 'UTC');
            node = field(f.l, tz.node, f.help);
            read = () => tz.value();
            break;
          }
          default: {
            const i = h('input', {value: cur === undefined || cur === null ? '' : String(cur)});
            node = field(f.l, i, f.help);
            read = () => i.value.trim();
          }
        }
        readers.push([f.p, read]);
        fs.append(node);
      }
      form.append(fs);
    }
    return {
      node: form,
      read() {
        const out = JSON.parse(JSON.stringify(cfg));
        for (const [p, r] of readers) setPath(out, p, r());
        return out;
      },
    };
  }

  // ------------------------------------------------------------- pages

  const pages = {};

  // ---- login

  pages.login = function () {
    const form = document.getElementById('login-form');
    const err = document.getElementById('login-error');
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      err.hidden = true;
      const btn = form.querySelector('button[type=submit]');
      btn.disabled = true;
      try {
        const res = await api('POST', '/auth/login', {login: form.login.value, password: form.password.value}, {noRedirect: true});
        location.href = (res && res.user && res.user.must_change_password) ? '/account' : '/';
      } catch (e) {
        err.textContent = e instanceof ApiError && e.status === 401 ? 'Invalid login or password.' : errMsg(e);
        err.hidden = false;
        btn.disabled = false;
      }
    });
  };

  // ---- dashboard

  pages.dashboard = async function (root) {
    const d = await api('GET', '/dashboard');
    const servers = d.servers || {};
    const open = d.open_events || {};
    const online = servers.active || 0;
    const offline = (servers.offline || 0) + (servers.blocked_identity || 0);
    const critical = (open.critical || 0) + (open.error || 0);
    const warning = open.warning || open.warn || 0;
    // 4×2 inventory / health layout. Identity alerts fold into enrollments
    // (same destination) so the grid stays even.
    const grid = h('div', {class: 'grid dashboard-grid'},
      // row 1
      stat(d.domains, 'Domains', '', '/domains'),
      stat(d.managed_certificates || 0, 'Managed certs', '', '/managed-certificates'),
      stat(online + ' · ' + offline, 'Servers (online · offline)', offline ? 'bad' : '', '/servers'),
      IS_ADMIN ? stat(
        (d.pending_enrollments || 0) + ' · ' + (d.identity_alerts || 0),
        'Enrollments (pending · identity)',
        d.identity_alerts ? 'bad' : (d.pending_enrollments ? 'warn' : ''),
        '/enrollments') : null,
      // row 2
      stat(d.domains_expired, 'Expired', d.domains_expired ? 'bad' : '', '/domains'),
      stat(d.domains_expiring_soon, 'Expiring soon', d.domains_expiring_soon ? 'warn' : '', '/domains'),
      stat((d.endpoints_total || 0) + ' · ' + (d.endpoints_down || 0),
        'Endpoints (total · down)', d.endpoints_down ? 'bad' : '', '/monitor'),
      stat(critical + ' · ' + warning,
        'Open events (critical · warning)',
        critical ? 'bad' : (warning ? 'warn' : ''), '/events'));
    root.replaceChildren(grid);

    const expiring = d.expiring || [];
    const expSort = {key: 'days', dir: 1, type: 'number'};
    const expSlot = h('div', null);
    root.append(section('Expiring certificates', expSlot));
    function paintExpiring() {
      const sorted = sortItems(expiring, expSort, (e, key) => {
        if (key === 'domain') return e.fqdn || '';
        if (key === 'expires') return e.not_after;
        if (key === 'days') return e.days_left;
        return '';
      });
      expSlot.replaceChildren(table([
        {label: 'Domain', key: 'domain', type: 'text'},
        {label: 'Expires', key: 'expires', type: 'date'},
        {label: 'Days left', key: 'days', type: 'number'},
      ], sorted.map((e) => [
        link('/domains/' + e.domain_id, e.fqdn), fmt(e.not_after),
        badge(e.days_left < 0 ? 'expired' : String(e.days_left), e.days_left < 0 ? 'bad' : 'warn'),
      ]), 'No certificates expire soon.', {
        sort: expSort,
        onSort(key, type) { applySortClick(expSort, key, type); paintExpiring(); },
      }));
    }
    paintExpiring();

    if (IS_ADMIN) {
      const s = slot();
      root.append(section('Pending enrollments', s, link('/enrollments', 'Open queue →')));
      loadInto(s, async () => {
        const list = ((await api('GET', '/enrollments?status=pending')) || []).slice(0, 8);
        const sort = {key: 'last_seen', dir: -1, type: 'date'};
        const wrap = h('div', null);
        function paint() {
          const sorted = sortItems(list, sort, (e, key) => {
            if (key === 'ip') return e.remote_ip || '';
            if (key === 'agent') return e.client_name || '';
            if (key === 'reason') return e.reason || '';
            if (key === 'last_seen') return e.last_seen_at;
            return '';
          });
          wrap.replaceChildren(table([
            {label: 'IP', key: 'ip', type: 'ip'},
            {label: 'Agent', key: 'agent', type: 'text'},
            {label: 'Reason', key: 'reason', type: 'text'},
            {label: 'Last seen', key: 'last_seen', type: 'date'},
          ], sorted.map((e) => [e.remote_ip, e.client_name || '', reasonBadge(e.reason), fmt(e.last_seen_at)]),
          'No agents are waiting.', {
            sort,
            onSort(key, type) { applySortClick(sort, key, type); paint(); },
          }));
        }
        paint();
        return wrap;
      });
    }

    const ev = slot();
    root.append(section('Open events', ev, link('/events', 'All events →')));
    loadInto(ev, async () => {
      const list = (await api('GET', '/events?limit=10&unresolved=1')) || [];
      const sort = {key: 'at', dir: -1, type: 'date'};
      const wrap = h('div', null);
      function paint() {
        wrap.replaceChildren(eventsTable(list, () => location.reload(), null, {
          sort,
          onSort(key, type) { applySortClick(sort, key, type); paint(); },
        }));
      }
      paint();
      return wrap;
    });
  };

  const REASONS = {
    first_seen: ['new agent', 'info'],
    identity_ip_changed: ['IP changed', 'bad'],
    identity_key_changed: ['key changed', 'bad'],
    re_enroll_after_delete: ['re-enroll after delete', 'warn'],
  };

  function reasonBadge(r) {
    const x = REASONS[r];
    return x ? badge(x[0], x[1]) : badge(r || '—');
  }

  function notifyStatusBadge(st) {
    if (!st || st === 'none') return muted('—');
    const kind = st === 'sent' ? 'ok' : (st === 'failed' ? 'bad' : (st === 'partial' || st === 'pending' ? 'warn' : ''));
    return badge(st, kind);
  }

  function notifyExpand(e) {
    const rows = e.notifications || [];
    const summary = notifyStatusBadge(e.notify_status);
    if (!rows.length) return summary;
    return h('details', {class: 'notify-details'},
      h('summary', null, summary),
      h('table', {class: 'nested'},
        h('thead', null, h('tr', null, h('th', null, 'Account'), h('th', null, 'Channel'), h('th', null, 'Kind'), h('th', null, 'Status'))),
        h('tbody', null, rows.map((n) => h('tr', null,
          h('td', null, n.account_name),
          h('td', null, code(n.channel)),
          h('td', null, n.kind),
          h('td', null, notifyStatusBadge(n.status), n.last_error ? h('div', {class: 'small muted'}, n.last_error) : null))))));
  }

  function eventsTable(list, onChange, maps, opts) {
    const smap = (maps && maps.servers) || new Map();
    const dmap = (maps && maps.domains) || new Map();
    opts = opts || {};
    const cols = [
      {label: 'When', key: 'at', type: 'date'},
      {label: 'Severity', key: 'severity', type: 'text'},
      {label: 'Type', key: 'type', type: 'text'},
      {label: 'Server', key: 'server', type: 'text'},
      {label: 'Domain', key: 'domain', type: 'text'},
      {label: 'Message', key: 'message', type: 'text'},
      {label: 'Notify', key: 'notify', type: 'text'},
      {label: 'Status', key: 'status', type: 'text'},
      {label: ''},
    ];
    const items = opts.sort && opts.sort.key
      ? sortItems(list, opts.sort, (e, key) => {
        if (key === 'at') return e.at;
        if (key === 'severity') return e.severity || '';
        if (key === 'type') return e.type || '';
        if (key === 'server') {
          const s = e.server_id ? smap.get(e.server_id) : null;
          return s ? serverLabel(s) : (e.server_id || '');
        }
        if (key === 'domain') {
          const d = e.domain_id ? dmap.get(e.domain_id) : null;
          return d ? d.fqdn : (e.domain_id || '');
        }
        if (key === 'message') return e.message || '';
        if (key === 'notify') return e.notify_status || '';
        if (key === 'status') return e.resolved_at || '';
        return '';
      })
      : list;
    return table(cols, items.map((e) => {
      const s = e.server_id ? smap.get(e.server_id) : null;
      const d = e.domain_id ? dmap.get(e.domain_id) : null;
      return [
        fmt(e.at), severityBadge(e.severity), code(e.type),
        s ? link('/servers/' + s.id, serverLabel(s)) : (e.server_id ? code(e.server_id.slice(0, 8)) : muted('—')),
        d ? link('/domains/' + d.id, d.fqdn) : (e.domain_id ? code(e.domain_id.slice(0, 8)) : muted('—')),
        h('div', null, e.message, detailsBlock(e.details)),
        notifyExpand(e),
        e.resolved_at ? badge('resolved ' + fmt(e.resolved_at), 'ok') : badge('open', 'warn'),
        e.resolved_at ? '' : button('Dismiss', async (b) => {
          if (await act(b, () => api('POST', '/events/' + e.id + '/dismiss'), 'Event dismissed')) {
            if (onChange) onChange();
          }
        }),
      ];
    }), 'No events.', {sort: opts.sort, onSort: opts.onSort});
  }

  function detailsBlock(d) {
    if (!d || (typeof d === 'object' && Object.keys(d).length === 0)) return null;
    return h('details', null, h('summary', {class: 'small muted'}, 'details'), h('pre', null, json(d)));
  }

  // ---- enrollments

  pages.enrollments = async function (root) {
    let status = 'pending';
    const state = {limit: 25, offset: 0};
    const sort = {key: 'last_seen', dir: -1, type: 'date'};
    const list = h('div', null);
    let cache = [];
    let serversCache = [];
    const filter = select('status', [['pending', 'Pending'], ['accepted', 'Accepted'], ['rejected', 'Rejected'], ['', 'All']], status);
    filter.addEventListener('change', () => { status = filter.value; state.offset = 0; refresh(); });
    const search = liveSearch({
      freeText: true, placeholder: 'Search IP, agent, keys…',
      onChange() { state.offset = 0; renderList(); },
    });
    const pager = pagerBar(state, () => renderList());
    root.replaceChildren(
      h('div', {class: 'toolbar'},
        h('label', {class: 'inline'}, 'Show ', filter),
        search.node,
        button('Refresh', () => refresh())),
      section('Enrollments', pager.bar, list));

    const cols = [
      {label: 'IP', key: 'ip', type: 'ip'},
      {label: 'Agent', key: 'agent', type: 'text'},
      {label: 'Reason', key: 'reason', type: 'text'},
      {label: 'Keys', key: 'keys', type: 'text'},
      {label: 'Last seen', key: 'last_seen', type: 'date'},
      {label: 'Status', key: 'status', type: 'text'},
      {label: 'Decision'},
    ];

    function matchEnrollment(e, q) {
      if (!q) return true;
      const bits = [
        e.remote_ip, e.client_name, e.reason, e.status,
        e.presented_key_prefix, e.previous_key_prefix, e.id,
      ];
      return bits.some((x) => x && String(x).toLowerCase().includes(q));
    }

    function sortVal(e, key) {
      if (key === 'ip') return e.remote_ip || '';
      if (key === 'agent') return e.client_name || '';
      if (key === 'reason') return e.reason || '';
      if (key === 'keys') return e.presented_key_prefix || e.previous_key_prefix || '';
      if (key === 'last_seen') return e.last_seen_at;
      if (key === 'status') return e.status || '';
      return '';
    }

    function renderList() {
      return loadInto(list, async () => {
        const q = (search.value() || '').toLowerCase().trim();
        let filtered = !q ? cache.slice() : cache.filter((e) => matchEnrollment(e, q));
        filtered = sortItems(filtered, sort, sortVal);
        search.setItems(cache.map((e) => ({
          value: e.id,
          label: (e.client_name || e.remote_ip || e.id) + (e.presented_key_prefix ? ' [' + e.presented_key_prefix + ']' : ''),
          search: [e.remote_ip, e.client_name, e.presented_key_prefix, e.previous_key_prefix].filter(Boolean).join(' '),
        })));
        const page = pageItems(filtered, state);
        pager.update(page.length, filtered.length);
        const rows = page.map((e) => enrollRow(e, serversCache));
        return table(cols, rows,
          status === 'pending' ? 'No agents are waiting for approval.' : 'No enrollments.', {
            sort,
            onSort(key, type) {
              applySortClick(sort, key, type);
              state.offset = 0;
              renderList();
            },
          });
      });
    }

    async function refresh() {
      const [enrolls, servers] = await Promise.all([
        api('GET', '/enrollments' + (status ? '?status=' + encodeURIComponent(status) : '')),
        api('GET', '/servers'),
      ]);
      cache = enrolls || [];
      serversCache = servers || [];
      await renderList();
    }

    function enrollKeys(e, servers) {
      const parts = [];
      if (e.presented_key_prefix) parts.push(h('div', null, 'presented: ', code(e.presented_key_prefix)));
      if (e.previous_key_prefix) parts.push(h('div', null, 'previous: ', code(e.previous_key_prefix)));
      const sid = e.previous_server_id || e.server_id;
      if (sid) {
        const s = (servers || []).find((x) => x.id === sid);
        if (s && s.key_prefix) {
          const dup = s.key_prefix === e.previous_key_prefix || s.key_prefix === e.presented_key_prefix;
          if (!dup) parts.push(h('div', null, 'key: ', code(s.key_prefix)));
        }
      }
      if (!parts.length) return muted(e.status === 'pending' ? 'new' : '—');
      return h('div', {class: 'small'}, parts);
    }

    function enrollRow(e, servers) {
      const pending = e.status === 'pending';
      const keys = enrollKeys(e, servers);
      let decision;
      if (pending) {
        const name = input('display_name', '', {placeholder: 'display name (optional)'});
        const opts = [{value: '', label: '— create new server —'}].concat(servers.map((s) => ({value: s.id, label: serverLabel(s) + (s.key_prefix ? ' [' + s.key_prefix + ']' : '')})));
        const linkSel = searchableSelect({options: opts, value: e.previous_server_id || '', placeholder: 'Link existing server…'});
        const identity = e.reason === 'identity_ip_changed' || e.reason === 'identity_key_changed';
        decision = h('div', null,
          identity ? h('div', {class: 'small error'}, 'Identity change: accept only if you trust this host; it re-binds the existing server.') : null,
          name, linkSel,
          btns(
            button('Accept', async (b) => {
              const body = {};
              if (name.value.trim()) body.display_name = name.value.trim();
              if (linkSel.value) body.link_server_id = linkSel.value;
              if (identity && !confirm('Accept this identity change and re-bind the existing server to ' + e.remote_ip + '?')) return;
              let res;
              if (await act(b, async () => { res = await api('POST', '/enrollments/' + e.id + '/accept', body); }, 'Enrollment accepted')) {
                showSecret('Agent API key (' + res.key_prefix + ')', res.api_key,
                  'Shown once. The agent receives it automatically on its next enroll/poll; keep a copy only if you must configure it by hand.');
                refresh();
              }
            }, 'primary'),
            button('Reject', async (b) => {
              if (!confirm('Reject the enrollment from ' + e.remote_ip + '?')) return;
              if (await act(b, () => api('POST', '/enrollments/' + e.id + '/reject'), 'Enrollment rejected')) refresh();
            }, 'danger')));
      } else {
        decision = h('div', {class: 'small'}, e.decided_at ? fmt(e.decided_at) : '',
          e.server_id ? h('div', null, link('/servers/' + e.server_id, 'server')) : null);
      }
      return [e.remote_ip, e.client_name || '', reasonBadge(e.reason), keys, fmt(e.last_seen_at), statusBadge(e.status), decision];
    }

    await refresh();
  };

  // ---- groups

  pages.groups = async function (root) {
    const state = {limit: 25, offset: 0};
    let groupsCache = [];
    const list = h('div', null);
    const form = h('form', {class: 'row'},
      field('Name', input('name', '', {required: true, maxlength: 128})),
      field('Description', input('description', '')),
      h('button', {type: 'submit', class: 'primary'}, 'Create group'));
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const b = form.querySelector('button');
      if (await act(b, () => api('POST', '/groups', {name: form.elements.name.value, description: form.elements.description.value}), 'Group created')) {
        form.reset();
        refresh();
      }
    });
    const pager = pagerBar(state, () => renderList());
    root.replaceChildren(section('New group', form), section('Groups', pager.bar, list));

    function renderList() {
      const page = pageItems(groupsCache, state);
      pager.update(page.length, groupsCache.length);
      if (!groupsCache.length) {
        list.replaceChildren(h('p', {class: 'muted'}, 'No groups yet.'));
        return;
      }
      list.replaceChildren(h('div', null, page.map(groupItem)));
    }

    async function refresh() {
      groupsCache = (await api('GET', '/groups')) || [];
      renderList();
    }

    function groupItem(g) {
      const body = h('div', null, h('p', {class: 'muted'}, 'Loading…'));
      const d = h('details', {class: 'item'}, h('summary', null, g.name, ' ', g.description ? muted('— ' + g.description) : null), body);
      let loaded = false;
      d.addEventListener('toggle', () => {
        if (!d.open || loaded) return;
        loaded = true;
        loadInto(body, () => groupBody(g, d));
      });
      return d;
    }

    async function groupBody(g, details) {
      const [perms, users] = await Promise.all([api('GET', '/groups/' + g.id + '/permissions'), api('GET', '/users')]);
      const byUser = new Map((perms || []).map((p) => [p.user_id, p]));
      const edit = h('form', {class: 'row'},
        field('Name', input('name', g.name, {required: true})),
        field('Description', input('description', g.description)),
        h('button', {type: 'submit'}, 'Save'),
        button('Delete group', async (b) => {
          if (!confirm('Delete group "' + g.name + '"? Domains must belong to another group first.')) return;
          if (await act(b, () => api('DELETE', '/groups/' + g.id), 'Group deleted')) refresh();
        }, 'danger'));
      edit.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        if (await act(edit.querySelector('button'), () => api('PATCH', '/groups/' + g.id, {name: edit.elements.name.value, description: edit.elements.description.value}), 'Group saved')) refresh();
      });

      const rows = [];
      const matrix = [];
      for (const u of users || []) {
        if (u.role === 'admin' || !u.is_active) continue; // admins implicitly have full access
        const p = byUser.get(u.id) || {};
        const r = checkbox('r', 'read', p.can_read);
        const c = checkbox('c', 'config', p.can_write_config);
        const w = checkbox('w', 'certs', p.can_write_certs);
        const [ri, ci, wi] = [r, c, w].map((x) => x.querySelector('input'));
        // write permissions imply read
        ci.addEventListener('change', () => { if (ci.checked) ri.checked = true; });
        wi.addEventListener('change', () => { if (wi.checked) ri.checked = true; });
        ri.addEventListener('change', () => { if (!ri.checked) { ci.checked = false; wi.checked = false; } });
        matrix.push({id: u.id, ri, ci, wi});
        rows.push([u.login, u.display_name, h('div', null, r, c, w)]);
      }
      const save = button('Save permissions', async (b) => {
        const permissions = matrix.filter((m) => m.ri.checked || m.ci.checked || m.wi.checked)
          .map((m) => ({user_id: m.id, can_read: m.ri.checked, can_write_config: m.ci.checked, can_write_certs: m.wi.checked}));
        await act(b, () => api('PUT', '/groups/' + g.id + '/permissions', {permissions}), 'Permissions saved');
      }, 'primary');
      return h('div', null, edit, h('h3', null, 'Operator permissions'),
        table(['Login', 'Name', 'Permissions'], rows, 'No active operators. Create one on the Users page.'),
        rows.length ? save : null,
        h('p', {class: 'help'}, 'Administrators always have full access. "config" = edit server configs and assignments, "certs" = upload and roll back certificates.'));
    }

    await refresh();
  };

  // ---- domains

  pages.domains = async function (root) {
    const state = {limit: 25, offset: 0};
    const sort = {key: 'fqdn', dir: 1, type: 'text'};
    let expiryFilter = '';
    const list = h('div', null);
    let cache = [];
    const groups = (await api('GET', '/groups')) || [];
    const gname = new Map(groups.map((g) => [g.id, g.name]));
    const expirySel = select('expiry', [
      ['', 'All'], ['ok', 'Ok'], ['soon', 'Expiring soon'], ['expired', 'Expired'],
    ], '');
    expirySel.addEventListener('change', () => { expiryFilter = expirySel.value; state.offset = 0; renderList(); });
    const search = liveSearch({
      freeText: true, placeholder: 'Search domain, groups, notes…',
      onChange() { state.offset = 0; renderList(); },
    });
    const pager = pagerBar(state, () => renderList());
    const picker = groupPicker(groups, []);
    const form = h('form', null,
      h('div', {class: 'row'}, field('FQDN', input('fqdn', '', {required: true, placeholder: 'www.example.com'})), field('Notes', input('notes', ''))),
      h('h3', null, 'Groups (optional)'),
      h('p', {class: 'help'}, 'Groups control operator access only. You can create a domain with no group and assign groups later.'),
      picker.node,
      h('p', null, h('button', {type: 'submit', class: 'primary'}, 'Create domain')));
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      let created;
      const ids = picker.values();
      if (await act(form.querySelector('button'), async () => {
        created = await api('POST', '/domains', {fqdn: form.fqdn.value, notes: form.notes.value, group_ids: ids});
      }, 'Domain created')) location.href = '/domains/' + created.id;
    });
    root.replaceChildren(
      h('div', {class: 'toolbar'},
        h('label', {class: 'inline'}, 'Expires ', expirySel),
        search.node, button('Refresh', () => refresh())),
      section('Domains', pager.bar, list),
      section('New domain', form));

    const cols = [
      {label: 'Domain', key: 'fqdn', type: 'text'},
      {label: 'Version', key: 'version', type: 'number'},
      {label: 'Expires', key: 'expires', type: 'date'},
      {label: 'Groups', key: 'groups', type: 'text'},
      {label: 'Notes', key: 'notes', type: 'text'},
    ];

    function groupsLabel(d) {
      return (d.group_ids || []).map((id) => gname.get(id) || '').filter(Boolean).join(', ');
    }

    function matchDomain(d, q) {
      if (!q) return true;
      return [d.fqdn, d.notes, groupsLabel(d)].some((x) => x && String(x).toLowerCase().includes(q));
    }

    function matchExpiry(d) {
      if (!expiryFilter) return true;
      const c = d.current_certificate;
      if (!c || !c.not_after) return false;
      const left = daysLeft(c.not_after);
      if (expiryFilter === 'expired') return left < 0;
      if (expiryFilter === 'soon') return left >= 0 && left < 30;
      if (expiryFilter === 'ok') return left >= 30;
      return true;
    }

    function sortVal(d, key) {
      if (key === 'fqdn') return d.fqdn;
      if (key === 'version') return d.current_certificate ? d.current_version : null;
      if (key === 'expires') return d.current_certificate && d.current_certificate.not_after;
      if (key === 'groups') return groupsLabel(d);
      if (key === 'notes') return d.notes || '';
      return '';
    }

    function renderList() {
      return loadInto(list, async () => {
        const q = (search.value() || '').toLowerCase().trim();
        let filtered = cache.filter((d) => matchDomain(d, q) && matchExpiry(d));
        filtered = sortItems(filtered, sort, sortVal);
        search.setItems(cache.map((d) => ({
          value: d.id,
          label: d.fqdn,
          search: [d.fqdn, d.notes, groupsLabel(d)].join(' '),
        })));
        const page = pageItems(filtered, state);
        pager.update(page.length, filtered.length);
        const rows = page.map((d) => {
          const c = d.current_certificate;
          return [
            link('/domains/' + d.id, d.fqdn),
            c ? 'v' + d.current_version : muted('no certificate'),
            c ? expiryBadge(c.not_after) : '',
            groupsLabel(d) || badge('no group', 'warn'),
            d.notes || '',
          ];
        });
        return table(cols, rows, 'No domains yet.', {
          sort,
          onSort(key, type) {
            applySortClick(sort, key, type);
            state.offset = 0;
            renderList();
          },
        });
      });
    }

    async function refresh() {
      cache = (await api('GET', '/domains')) || [];
      await renderList();
    }
    await refresh();
  };

  // ---- domain detail

  pages.domain = async function (root) {
    const base = '/domains/' + ID;
    const parts = {head: slot(), upload: slot(), versions: slot(), assign: slot(), related: slot()};
    root.replaceChildren(parts.head, parts.upload, parts.versions, parts.assign, parts.related);

    const reload = () => Promise.all([
      loadInto(parts.head, headSection),
      loadInto(parts.versions, versionsSection),
      loadInto(parts.assign, assignSection),
      loadInto(parts.related, relatedManagedSection),
    ]);

    async function headSection() {
      const [d, groups] = await Promise.all([api('GET', base), api('GET', '/groups')]);
      document.querySelector('#app h1').textContent = d.fqdn;
      const c = d.current_certificate;
      const picker = groupPicker(groups || [], d.group_ids);
      const notes = h('textarea', {rows: 2, name: 'notes'}, '');
      notes.value = d.notes || '';
      const info = h('dl', {class: 'kv'},
        h('dt', null, 'Current version'), h('dd', null, c ? 'v' + d.current_version : 'none'),
        c ? [
          h('dt', null, 'Subject CN'), h('dd', null, c.subject_cn),
          h('dt', null, 'SANs'), h('dd', null, (c.sans || []).join(', ')),
          h('dt', null, 'Issuer'), h('dd', null, c.issuer_cn),
          h('dt', null, 'Valid until'), h('dd', null, expiryBadge(c.not_after)),
          h('dt', null, 'Fingerprint'), h('dd', null, copyable(c.fingerprint_sha256)),
          c.leaf_sha256 ? [h('dt', null, 'Leaf SHA-256'), h('dd', null, copyable(c.leaf_sha256))] : null,
          h('dt', null, 'Key'), h('dd', null, c.key_algo + ' ' + c.key_bits),
        ] : null);
      const save = button('Save notes & groups', async (b) => {
        const ids = picker.values();
        if (!ids.length) { toast('A domain needs at least one group', 'error'); return; }
        if (await act(b, () => api('PATCH', base, {notes: notes.value, group_ids: ids}), 'Domain saved')) reload();
      }, 'primary');
      const del = button('Delete domain', async (b) => {
        if (!confirm('Delete ' + d.fqdn + ' with all its versions and assignments? This cannot be undone.')) return;
        if (await act(b, () => api('DELETE', base), 'Domain deleted')) location.href = '/domains';
      }, 'danger');
      return section(d.fqdn, info, field('Notes', notes), h('h3', null, 'Groups'), picker.node, h('p', null, btns(save, del)));
    }

    // upload form is static: it must survive reloads of the other sections
    (function () {
      const deployAsap = h('input', {type: 'checkbox', name: 'deploy_asap', value: 'true'});
      const form = h('form', null,
        h('div', {class: 'row'},
          field('Certificate (PEM)', h('input', {type: 'file', name: 'cert', required: true, accept: '.pem,.crt,.cer'})),
          field('Private key (PEM)', h('input', {type: 'file', name: 'key', required: true, accept: '.pem,.key'})),
          field('Chain (PEM, optional)', h('input', {type: 'file', name: 'chain', accept: '.pem,.crt,.cer'}))),
        h('p', {class: 'help'}, 'Each file up to 128 KiB, 1 MiB per request. The key must match. Expired, not-yet-valid, or domain-mismatch certificates need explicit confirmation.'),
        h('p', null, h('label', {class: 'check'}, deployAsap, 'Deploy ASAP (critical)')),
        h('p', null, h('button', {type: 'submit', class: 'primary'}, 'Upload new version')));
      form.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const fd = new FormData(form);
        if (!form.chain.files.length) fd.delete('chain');
        const b = form.querySelector('button');
        let res;
        const send = async () => { res = await api('POST', base + '/certificates', fd); };
        b.disabled = true;
        try {
          try {
            await send();
          } catch (e) {
            if (!(e instanceof ApiError) || (e.code !== 'confirmation_required' && e.code !== 'domain_mismatch')) throw e;
            const dt = e.details || {};
            const problems = dt.problems || [];
            let msg;
            if (problems.length) {
              msg = 'This certificate has issues that need confirmation:\n\n' +
                problems.map((p) => '• ' + (p.message || p.code)).join('\n') +
                '\n\nInstall it anyway?';
            } else {
              msg = 'The certificate does not cover ' + (dt.requested_domain || 'this domain') + '.\n' +
                'CN: ' + (dt.uploaded_cn || '—') + '\nSANs: ' + ((dt.uploaded_sans || []).join(', ') || '—') +
                '\n\nInstall it anyway?';
            }
            if (!confirm(msg)) return;
            fd.set('confirm_warnings', 'true');
            fd.set('confirm_domain_mismatch', 'true');
            fd.set('confirm_expired', 'true');
            fd.set('confirm_not_yet_valid', 'true');
            fd.set('confirm_ca_mismatch', 'true');
            await send();
          }
          toast(res.unchanged ? 'Certificate already current; nothing changed' : 'Uploaded version ' + res.domain_certificate.version, 'ok');
          if (res.chain_warning) toast('Chain warning: ' + res.chain_warning, 'error');
          form.reset();
          reload();
        } catch (e) {
          toast(errMsg(e), 'error');
        } finally {
          b.disabled = false;
        }
      });
      parts.upload.replaceChildren(section('Upload certificate', form));
    })();

    async function versionsSection() {
      const vs = (await api('GET', base + '/certificates')) || [];
      const rows = vs.map((v) => {
        const c = v.certificate || {};
        const fp = c.fingerprint_sha256 || '';
        const asapBadge = v.deploy_asap ? [' ', badge('ASAP', 'warn')] : null;
        const asapToggle = v.is_current ? button(v.deploy_asap ? 'Clear ASAP' : 'Mark ASAP', async (b) => {
          if (await act(b, () => api('PATCH', base + '/deploy-asap', {deploy_asap: !v.deploy_asap}), 'Deploy ASAP updated')) reload();
        }) : null;
        const resubmit = v.is_current ? button('Resubmit', async (b) => {
          if (!confirm('Reinstall the current certificate on assigned servers?')) return;
          if (await act(b, () => api('POST', base + '/resubmit'), 'Resubmit queued')) reload();
        }) : null;
        return [
          'v' + v.version,
          v.is_current ? [badge('current', 'ok'), asapBadge] : '',
          h('span', {title: fp}, code(shortFp(fp))),
          c.leaf_sha256 ? h('span', {title: c.leaf_sha256}, code(shortFp(c.leaf_sha256))) : muted('—'),
          c.subject_cn || '',
          expiryBadge(c.not_after),
          h('div', {class: 'small'}, fmt(v.activated_at), v.reason ? h('div', {class: 'muted'}, v.reason) : null),
          certDownloadParts(fp, c),
          v.is_current ? btns(asapToggle, resubmit) : btns(
            button('Roll back', async (b) => {
              const reason = prompt('Reason for rolling back to v' + v.version + ' (optional):', '');
              if (reason === null) return;
              if (await act(b, () => api('POST', base + '/rollback', {version: v.version, reason}), 'Rolled back to v' + v.version)) reload();
            }),
            button('Delete', async (b) => {
              if (!confirm('Delete version v' + v.version + ' from this domain history? The current version cannot be deleted.')) return;
              if (await act(b, () => api('DELETE', base + '/certificates/' + v.version), 'Version deleted')) reload();
            }, 'danger')),
        ];
      });
      return section('Versions', table(['Version', '', 'Fingerprint', 'Leaf SHA-256', 'Subject CN', 'Expires', 'Activated', 'Download', ''], rows, 'No certificate uploaded yet.'),
        h('p', {class: 'help'}, 'Fingerprint is the deployable bundle id for new uploads. Leaf SHA-256 matches openssl x509 -fingerprint -sha256. Same leaf with a new chain is a new version. Resubmit reinstalls the current bytes. Rollback re-activates an older version. Delete removes a non-current version from history (and unused certificate files). Missing chain/key stay inactive.'));
    }

    // domainServerEditor: Add/Edit panel for one domain↔server assignment.
    function domainServerEditor(opts) {
      const initial = opts.initial || {};
      const locked = !!opts.locked;
      const serverOpts = (opts.servers || []).map((s) => [s.id, s.label || serverLabel(s)]);
      const sSel = searchableSelect({
        options: (opts.servers || []).map((s) => ({value: s.id, label: s.label || serverLabel(s)})),
        value: initial.server_id || ((opts.servers || [])[0] && opts.servers[0].id) || '',
        placeholder: 'Search servers…',
        disabled: locked,
      });
      const mode = select('install_mode', [['', 'agent default'], ['symlink', 'symlink'], ['copy', 'copy']], initial.install_mode || '');
      const inputs = {
        cert_path: input('cert_path', initial.cert_path || '', {placeholder: 'leaf only, e.g. {domain}-leaf.crt'}),
        key_path: input('key_path', initial.key_path || '', {placeholder: 'e.g. {domain}.key'}),
        chain_path: input('chain_path', initial.chain_path || '', {placeholder: 'intermediates, e.g. {domain}-chain.pem'}),
        fullchain_path: input('fullchain_path', initial.fullchain_path || '', {placeholder: 'leaf+chain, e.g. {domain}.crt'}),
        combined_path: input('combined_path', initial.combined_path || '', {placeholder: 'leaf+chain+key, e.g. {domain}.pem'}),
      };
      const restart = h('textarea', {name: 'restart_override', rows: 3, placeholder: '{"type":"systemd","name":"nginx","reload_only":true}'}, '');
      if (initial.restart_override) restart.value = json(initial.restart_override);
      const form = h('form', null,
        h('div', {class: 'row'},
          locked
            ? field('Server', h('div', {class: 'mono'}, serverOpts[0] ? serverOpts[0][1] : initial.server_id))
            : field('Server', sSel),
          field('Install mode', mode)),
        h('div', {class: 'row'},
          field('Leaf path', inputs.cert_path),
          field('Key path', inputs.key_path),
          field('Chain path', inputs.chain_path),
          field('Fullchain path', inputs.fullchain_path),
          field('Combined path', inputs.combined_path)),
        h('p', {class: 'help'}, 'Optional per-domain publish paths under cert_root ({domain} ok). Blank = agent local defaults. Nginx: Fullchain={domain}.crt, Key={domain}.key. HAProxy: Combined={domain}.pem.'),
        field('Restart override (JSON, optional)', restart,
          'Optional per-domain override of the agent local restart section. Prefer editing Agent local config on the server page.'),
        h('p', null, btns(
          h('button', {type: 'submit', class: 'primary'}, opts.submitLabel || 'Save'),
          button('Cancel', () => { if (opts.onCancel) opts.onCancel(); }))));
      form.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const serverId = locked ? (initial.server_id || sSel.value) : sSel.value;
        if (!serverId) { toast('Select a server', 'error'); return; }
        const body = {
          install_mode: mode.value,
          cert_path: inputs.cert_path.value.trim(),
          key_path: inputs.key_path.value.trim(),
          chain_path: inputs.chain_path.value.trim(),
          fullchain_path: inputs.fullchain_path.value.trim(),
          combined_path: inputs.combined_path.value.trim(),
        };
        if (restart.value.trim()) {
          try { body.restart_override = JSON.parse(restart.value); }
          catch (e) { toast('Restart override is not valid JSON', 'error'); return; }
        } else {
          body.restart_override = null;
        }
        if (opts.onSave) {
          await opts.onSave(form.querySelector('button[type=submit]'), serverId, body);
        }
      });
      return h('div', {class: 'editor-panel'},
        h('div', {class: 'card-head'}, h('h3', null, opts.title || 'Assignment')),
        form);
    }

    async function assignSection() {
      const [assigns, srv] = await Promise.all([api('GET', base + '/servers'), serversById()]);
      const assigned = assigns || [];
      const assignedIds = new Set(assigned.map((a) => a.server_id));
      const editorHost = h('div', null);

      function closeEditor() { editorHost.replaceChildren(); }

      function openAdd() {
        const available = srv.list
          .filter((s) => !assignedIds.has(s.id))
          .map((s) => ({id: s.id, label: serverLabel(s)}));
        if (!available.length) {
          toast('All servers are already assigned to this domain', 'error');
          return;
        }
        editorHost.replaceChildren(domainServerEditor({
          title: 'Add server',
          submitLabel: 'Add assignment',
          servers: available,
          onCancel: closeEditor,
          onSave: async (btn, serverId, body) => {
            if (await act(btn, () => api('PUT', base + '/servers/' + serverId, body), 'Assignment saved')) reload();
          },
        }));
        editorHost.scrollIntoView({behavior: 'smooth', block: 'nearest'});
      }

      function openEdit(a) {
        const s = srv.map.get(a.server_id);
        editorHost.replaceChildren(domainServerEditor({
          title: 'Edit assignment',
          submitLabel: 'Save changes',
          locked: true,
          servers: [{id: a.server_id, label: s ? serverLabel(s) : a.server_id}],
          initial: a,
          onCancel: closeEditor,
          onSave: async (btn, serverId, body) => {
            if (await act(btn, () => api('PUT', base + '/servers/' + serverId, body), 'Assignment saved')) reload();
          },
        }));
        editorHost.scrollIntoView({behavior: 'smooth', block: 'nearest'});
      }

      const rows = assigned.map((a) => {
        const s = srv.map.get(a.server_id);
        return [
          link('/servers/' + a.server_id, s ? serverLabel(s) : a.server_id),
          a.install_mode || muted('default'),
          a.cert_path || muted('default'), a.key_path || muted('default'),
          a.chain_path || muted('default'), a.fullchain_path || muted('default'),
          a.combined_path || muted('default'),
          a.restart_override ? code(JSON.stringify(a.restart_override)) : muted('none'),
          btns(
            button('Edit', () => openEdit(a)),
            button('Remove', async (b) => {
              if (!confirm('Stop deploying this domain to this server?')) return;
              if (await act(b, () => api('DELETE', base + '/servers/' + a.server_id), 'Assignment removed')) reload();
            }, 'danger')),
        ];
      });

      return section('Servers & paths',
        h('div', {class: 'toolbar'}, button('Add server', openAdd, 'primary')),
        table(['Server', 'Mode', 'Cert', 'Key', 'Chain', 'Fullchain', 'Combined', 'Restart override', ''], rows, 'Not assigned to any server.', {
          onRowClick: (i) => openEdit(assigned[i]),
        }),
        editorHost);
    }

    async function relatedManagedSection() {
      const list = (await api('GET', '/managed-certificates?domain_id=' + encodeURIComponent(ID))) || [];
      const rows = list.map((m) => {
        const c = m.current_certificate;
        return [
          link('/managed-certificates/' + m.id, m.display_name || m.name),
          badge(managedKindLabel(m.kind), m.kind === 'mtls_client' ? 'info' : ''),
          c ? expiryBadge(c.not_after) : muted('no cert'),
          m.has_key ? badge('key', 'ok') : muted('no key'),
        ];
      });
      return section('Related managed certificates',
        h('p', {class: 'help'},
          'At most one CA may be linked (leaf must chain to it). Allowed clients document inbound mTLS identities. Our mTLS clients are outbound credentials.'),
        table(['Certificate', 'Kind', 'Expires', 'Key'], rows, 'No managed certificates linked to this domain.'),
        h('p', null, link('/managed-certificates', 'Manage certificates →')));
    }

    await reload();
  };

  // ---- servers

  // Known open-event types that can appear on a server Problems badge / filter.
  const SERVER_EVENT_PROBLEM_TYPES = [
    'cert_expired', 'cert_expiring_soon', 'cert_key_mismatch', 'cert_chain_invalid',
    'cert_domain_mismatch_confirmed', 'cert_expired_upload_confirmed', 'cert_not_yet_valid_upload_confirmed',
    'cert_upload_rejected', 'cert_rollback_performed', 'cert_ca_mismatch',
    'managed_cert_identity_change_confirmed',
    'agent_enroll_pending', 'agent_accepted', 'agent_rejected', 'agent_identity_mismatch',
    'agent_offline', 'agent_apply_failed', 'agent_verify_failed', 'agent_post_check_mismatch',
    'agent_config_updated', 'endpoint_down', 'endpoint_cert_mismatch', 'domain_ungrouped',
  ];

  const SERVER_PROBLEM_FILTER_OPTS = [
    ['', 'All'],
    ['ok', 'Ok'],
    ['offline', 'offline'],
    ['blocked_identity', 'blocked_identity'],
    ['endpoints_down', 'endpoints down'],
    ['local_config_conflict', 'local config conflict'],
  ].concat(SERVER_EVENT_PROBLEM_TYPES.map((t) => [t, t]));

  // serverProblemKinds returns the problem tokens shown in the Problems column (empty = ok).
  function serverProblemKinds(s) {
    const kinds = [];
    if (s.agent_status === 'offline') kinds.push('offline');
    if (s.agent_status === 'blocked_identity') kinds.push('blocked_identity');
    (s.open_event_types || []).forEach((t) => { if (t) kinds.push(t); });
    if (s.endpoints_unhealthy) kinds.push('endpoints_down');
    if (s.local_config_conflict) kinds.push('local_config_conflict');
    return kinds;
  }

  function serverProblems(s) {
    const kinds = serverProblemKinds(s);
    if (!kinds.length) return muted('ok');
    const crit = s.max_event_severity === 'critical';
    return h('div', null, kinds.map((k, i) => {
      let label = k, kind = 'warn';
      if (k === 'offline' || k === 'blocked_identity') kind = 'bad';
      else if (k === 'endpoints_down') {
        label = s.endpoints_unhealthy + ' endpoint' + (s.endpoints_unhealthy > 1 ? 's' : '') + ' down';
        kind = 'bad';
      } else if (k === 'local_config_conflict') {
        label = 'local config conflict';
      } else {
        kind = crit ? 'bad' : 'warn';
      }
      return [i ? ' ' : null, badge(label, kind)];
    }));
  }

  function serverProblemScore(s) {
    return (s.open_critical || 0) * 100 + (s.open_warning || 0) * 10 + (s.endpoints_unhealthy || 0) +
      (s.agent_status === 'offline' || s.agent_status === 'blocked_identity' ? 50 : 0);
  }

  function endpointIssueBadge(issue) {
    if (!issue || issue === 'disabled') return issue === 'disabled' ? badge('disabled') : muted('ok');
    const kind = {unreachable: 'bad', tls_fail: 'bad', cert_expired: 'bad', cert_expiring: 'warn', not_checked: 'warn'}[issue] || 'warn';
    return badge(issue.replace(/_/g, ' '), kind);
  }

  function endpointsNestedTable(eps, dmap) {
    if (!eps.length) return h('p', {class: 'muted'}, 'No endpoints for this server.');
    return h('table', {class: 'nested'},
      h('thead', null, h('tr', null, h('th', null, 'Endpoint'), h('th', null, 'Domain'), h('th', null, 'Issue'))),
      h('tbody', null, eps.map((ep) => {
        const d = ep.domain_id && dmap ? dmap.get(ep.domain_id) : null;
        return h('tr', null,
          h('td', null, httpsEndpointLink(ep.host, ep.port)),
          h('td', null, d ? link('/domains/' + d.id, d.fqdn) : muted('—')),
          h('td', null, endpointIssueBadge(ep.issue)));
      })));
  }

  pages.servers = async function (root) {
    const state = {limit: 25, offset: 0};
    // Default: problem score desc (key null until user picks a column).
    const sort = {key: '', dir: -1, type: 'number'};
    let agentFilter = '';
    let problemFilter = '';
    let versionFilter = '';
    const list = h('div', null);
    const note = h('p', {class: 'muted'}, '');
    let serversCache = [];
    let byServer = new Map();
    let dmap = new Map();
    const agentSel = select('agent', [
      ['', 'All'], ['active', 'Active'], ['offline', 'Offline'],
    ], '');
    agentSel.addEventListener('change', () => { agentFilter = agentSel.value; state.offset = 0; renderList(); });
    const problemSel = select('problems', SERVER_PROBLEM_FILTER_OPTS, '');
    problemSel.addEventListener('change', () => { problemFilter = problemSel.value; state.offset = 0; renderList(); });
    const versionSel = select('version', [['', 'All']], '');
    versionSel.addEventListener('change', () => { versionFilter = versionSel.value; state.offset = 0; renderList(); });
    const search = liveSearch({
      freeText: true, placeholder: 'Search servers…',
      onChange() { state.offset = 0; renderList(); },
    });
    const pager = pagerBar(state, () => renderList());
    root.replaceChildren(
      h('div', {class: 'toolbar'},
        h('label', {class: 'inline'}, 'Agent ', agentSel),
        h('label', {class: 'inline'}, 'Problems ', problemSel),
        h('label', {class: 'inline'}, 'Version ', versionSel),
        search.node, button('Refresh', () => refresh())),
      section('Servers', pager.bar, note, list));

    const cols = [
      {label: ''},
      {label: 'Server', key: 'server', type: 'text'},
      {label: 'Agent', key: 'agent', type: 'text'},
      {label: 'Version', key: 'version', type: 'text'},
      {label: 'Problems', key: 'problems', type: 'number'},
      {label: 'Last IP', key: 'last_ip', type: 'ip'},
      {label: 'Last seen', key: 'last_seen', type: 'date'},
      {label: 'Domains', key: 'domains', type: 'number'},
      {label: 'Config', key: 'config', type: 'text'},
      {label: 'Endpoints', key: 'endpoints', type: 'number'},
    ];

    function sortVal(s, key) {
      if (key === 'server') return serverLabel(s);
      if (key === 'agent') return s.agent_status || '';
      if (key === 'version') return s.agent_version || '';
      if (key === 'problems') return serverProblemScore(s);
      if (key === 'last_ip') return s.last_ip || '';
      if (key === 'last_seen') return s.last_seen_at;
      if (key === 'domains') return (s.domain_ids || []).length;
      if (key === 'config') return s.uses_custom_config ? 'custom' : 'defaults';
      if (key === 'endpoints') return (byServer.get(s.id) || []).length;
      return '';
    }

    function matchServer(s) {
      if (agentFilter && s.agent_status !== agentFilter) return false;
      if (problemFilter === 'ok') return serverProblemKinds(s).length === 0;
      if (problemFilter) return serverProblemKinds(s).includes(problemFilter);
      if (versionFilter && s.agent_version !== versionFilter) return false;
      return true;
    }

    function renderList() {
      const q = (search.value() || '').toLowerCase().trim();
      let servers = serversCache.filter((s) =>
        (!q || serverLabel(s).toLowerCase().includes(q)) && matchServer(s));
      if (sort.key) {
        servers = sortItems(servers, sort, sortVal);
      } else {
        servers = servers.slice().sort((a, b) =>
          serverProblemScore(b) - serverProblemScore(a) ||
          serverLabel(a).localeCompare(serverLabel(b)));
      }
      search.setItems(serversCache.map((s) => ({
        value: s.id, label: serverLabel(s), search: serverLabel(s),
      })));
      const problemCount = servers.filter((s) => serverProblemKinds(s).length > 0).length;
      note.textContent = !serversCache.length
        ? 'No servers yet. Agents appear on the Enrollments page after their first contact.'
        : (problemCount ? problemCount + ' server(s) with problems' + (sort.key ? '.' : ' (sorted first).')
          : 'No open agent/monitor problems.');

      const page = pageItems(servers, state);
      pager.update(page.length, servers.length);
      if (!servers.length) {
        list.replaceChildren(serversCache.length ? h('p', {class: 'muted'}, 'No servers match the filters.') : null);
        return;
      }
      const onSort = (key, type) => {
        applySortClick(sort, key, type);
        state.offset = 0;
        renderList();
      };
      list.replaceChildren(h('div', {class: 'tablewrap'}, h('table', null,
        h('thead', null, h('tr', null, cols.map((col) => sortableTh(col, sort, onSort)))),
        h('tbody', null, page.flatMap((s) => {
          const related = byServer.get(s.id) || [];
          const toggle = h('button', {type: 'button', class: 'link expand-toggle', 'aria-expanded': 'false'}, related.length ? '▸' : '·');
          const versionCell = s.agent_version
            ? (s.agent_version_outdated ? [s.agent_version, ' ', badge('outdated', 'warn')] : s.agent_version)
            : muted('—');
          const main = h('tr', {class: 'server-row'},
            h('td', null, related.length ? toggle : muted('·')),
            h('td', null, link('/servers/' + s.id, serverLabel(s))),
            h('td', null, statusBadge(s.agent_status)),
            h('td', null, versionCell),
            h('td', null, serverProblems(s)),
            h('td', null, s.last_ip || ''),
            h('td', null, fmt(s.last_seen_at)),
            h('td', null, String((s.domain_ids || []).length)),
            h('td', null, s.uses_custom_config ? badge('custom', 'info') : muted('defaults')),
            h('td', null, related.length ? badge(String(related.length), 'info') : muted('0')));
          const detail = h('tr', {class: 'server-endpoints', hidden: true},
            h('td', {colspan: 10}, endpointsNestedTable(related, dmap)));
          if (related.length) {
            toggle.addEventListener('click', () => {
              const open = detail.hidden;
              detail.hidden = !open;
              toggle.textContent = open ? '▾' : '▸';
              toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
            });
          }
          return [main, detail];
        })))));
    }

    async function refresh() {
      const [listRaw, eps, domains] = await Promise.all([
        api('GET', '/servers'), api('GET', '/monitor/endpoints'), api('GET', '/domains'),
      ]);
      serversCache = listRaw || [];
      dmap = new Map((domains || []).map((d) => [d.id, d]));
      byServer = new Map();
      (eps || []).forEach((ep) => {
        if (!byServer.has(ep.server_id)) byServer.set(ep.server_id, []);
        byServer.get(ep.server_id).push(ep);
      });
      // populate version filter options
      const versions = new Set();
      serversCache.forEach((s) => { if (s.agent_version) versions.add(s.agent_version); });
      const versionOpts = [['', 'All']].concat([...versions].sort().map((v) => [v, v]));
      versionSel.replaceChildren(...versionOpts.map(([val, lab]) => h('option', {value: val}, lab)));
      if (versionFilter && !versions.has(versionFilter)) versionFilter = '';
      versionSel.value = versionFilter;
      renderList();
    }
    await refresh();
  };

  // ---- server detail

  pages.server = async function (root) {
    const base = '/servers/' + ID;
    const tabParam = () => new URLSearchParams(location.search).get('tab') || 'server';
    const parts = {server: slot(), domains: slot(), endpoints: slot(), local: slot(), schedule: slot()};
    root.replaceChildren(tabbedCard([
      {id: 'server', label: 'Server', body: parts.server},
      {id: 'domains', label: 'Domains', body: parts.domains},
      {id: 'endpoints', label: 'Endpoints', body: parts.endpoints},
      {id: 'local', label: 'Agent local config', body: parts.local},
      {id: 'schedule', label: 'Schedule configuration', body: parts.schedule},
    ], tabParam(), (id) => {
      const u = new URL(location.href);
      if (id === 'server') u.searchParams.delete('tab');
      else u.searchParams.set('tab', id);
      history.replaceState(null, '', u.pathname + u.search + u.hash);
    }));
    const reload = () => Promise.all([
      loadInto(parts.server, infoSection),
      loadInto(parts.domains, domainsSection),
      loadInto(parts.endpoints, endpointsSection),
      loadInto(parts.local, localConfigSection),
      loadInto(parts.schedule, configSection),
    ]);

    async function domainsSection() {
      const [s, domains] = await Promise.all([api('GET', base), api('GET', '/domains')]);
      const allDomains = domains || [];
      const dmap = new Map(allDomains.map((d) => [d.id, d]));
      const current = new Set(s.domain_ids || []);
      const assigns = [];
      await Promise.all([...current].map(async (did) => {
        try {
          const list = (await api('GET', '/domains/' + did + '/servers')) || [];
          const hit = list.find((a) => a.server_id === ID);
          if (hit) assigns.push(Object.assign({domain_id: did}, hit));
        } catch (e) { /* ignore unreadable domain */ }
      }));
      const assignByDomain = new Map(assigns.map((a) => [a.domain_id, a]));

      const mappedRows = [...current].map((did) => {
        const d = dmap.get(did);
        const a = assignByDomain.get(did) || {};
        return [
          d ? link('/domains/' + did, d.fqdn) : code(did.slice(0, 8)),
          a.install_mode || muted('default'),
          a.cert_path || muted('default'),
          a.key_path || muted('default'),
          a.fullchain_path || muted('default'),
          a.combined_path || muted('default'),
          d ? link('/domains/' + did, 'Edit paths →') : '',
        ];
      });

      const mapPicker = searchableMultiSelect({
        options: allDomains.map((d) => ({id: d.id, label: d.fqdn})),
        selectedIds: [...current],
        label: 'Domains',
      });
      const apply = button('Apply mapping', async (b) => {
        const selected = new Set(mapPicker.values());
        const add = [...selected].filter((id) => !current.has(id));
        const remove = [...current].filter((id) => !selected.has(id));
        if (!add.length && !remove.length) {
          toast('No mapping changes', 'ok');
          return;
        }
        const labelOf = (id) => (dmap.has(id) ? dmap.get(id).fqdn : id.slice(0, 8));
        const lines = [];
        if (add.length) lines.push('Add:\n' + add.map((id) => '  • ' + labelOf(id)).join('\n'));
        if (remove.length) lines.push('Remove:\n' + remove.map((id) => '  • ' + labelOf(id)).join('\n'));
        if (!confirm('Apply domain mapping changes on this server?\n\n' + lines.join('\n\n'))) return;
        if (await act(b, async () => {
          for (const id of add) {
            await api('PUT', '/domains/' + id + '/servers/' + ID, {});
          }
          for (const id of remove) {
            await api('DELETE', '/domains/' + id + '/servers/' + ID);
          }
        }, 'Domain mapping updated')) reload();
      }, 'primary');

      return h('div', null,
        h('p', {class: 'muted'},
          'Domains deployed to this server. Path and install overrides are edited on the domain page; here you map or unmap domains.'),
        table(['Domain', 'Mode', 'Cert', 'Key', 'Fullchain', 'Combined', ''], mappedRows, 'No domains mapped to this server.'),
        h('h3', null, 'Map domains'),
        allDomains.length ? mapPicker.node : muted('No domains available.'),
        h('p', {class: 'help'}, 'Select domains to deploy here. Apply asks for confirmation. New mappings use agent defaults until you edit paths on the domain.'),
        h('p', null, apply));
    }

    async function endpointsSection() {
      const [eps, domains] = await Promise.all([api('GET', '/monitor/endpoints'), api('GET', '/domains')]);
      const dmap = new Map((domains || []).map((d) => [d.id, d]));
      const mine = (eps || []).filter((ep) => ep.server_id === ID);
      return h('div', null,
        h('p', {class: 'muted'}, mine.length
          ? mine.length + ' endpoint(s). Checks dial this server\'s last IP with the host as SNI.'
          : 'No endpoints linked to this server. Add them on the Monitor page.'),
        endpointsNestedTable(mine, dmap),
        h('p', null, link('/monitor', 'Open Monitor →')));
    }

    async function infoSection() {
      const [s, domains] = await Promise.all([api('GET', base), api('GET', '/domains')]);
      document.querySelector('#app h1').textContent = serverLabel(s);
      const dmap = new Map((domains || []).map((d) => [d.id, d]));
      const versionDisplay = s.agent_version
        ? (s.agent_version_outdated ? [s.agent_version, ' ', badge('outdated', 'warn')] : s.agent_version)
        : '—';
      const info = h('dl', {class: 'kv'},
        h('dt', null, 'ID'), h('dd', null, code(s.id)),
        h('dt', null, 'Status'), h('dd', null, statusBadge(s.agent_status)),
        h('dt', null, 'Version'), h('dd', null, versionDisplay),
        h('dt', null, 'Problems'), h('dd', null, serverProblems(s),
          s.open_events ? h('div', {class: 'small'}, link('/events?unresolved=1&server_id=' + s.id, s.open_events + ' open event(s) →')) : null),
        h('dt', null, 'Key prefix'), h('dd', null, s.key_prefix ? code(s.key_prefix) : '—'),
        h('dt', null, 'Last IP'), h('dd', null, s.last_ip || '—'),
        h('dt', null, 'Last seen'), h('dd', null, fmt(s.last_seen_at)),
        h('dt', null, 'First seen'), h('dd', null, fmt(s.created_at)),
        h('dt', null, 'Domains'), h('dd', null, (s.domain_ids || []).length
          ? (s.domain_ids).map((id) => [link('/domains/' + id, dmap.has(id) ? dmap.get(id).fqdn : id.slice(0, 8)), ' ']) : '—'));
      const name = input('display_name', s.display_name || '', {maxlength: 128, placeholder: s.last_ip || 'display name'});
      const rename = h('form', {class: 'row'}, field('Display name', name), h('button', {type: 'submit'}, 'Save name'));
      rename.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        if (await act(rename.querySelector('button'), () => api('PATCH', base, {display_name: name.value}), 'Name saved')) reload();
      });
      const rotate = button('Rotate agent key', async (b) => {
        if (!confirm('Issue a new agent key? The old key keeps working for 24 hours; the agent picks up the new key on its next poll.')) return;
        let res;
        if (await act(b, async () => { res = await api('POST', base + '/rotate-key'); }, 'Key rotated')) {
          showSecret('New agent key (' + res.key_prefix + ')', res.api_key,
            'Shown once. Delivered to the agent automatically; old keys expire ' + fmt(res.old_keys_expire_at) + '.');
          reload();
        }
      });
      const revoke = button('Revoke all keys', async (b) => {
        if (!confirm('Revoke ALL keys of this server now? The agent will have to re-enroll and be accepted again.')) return;
        if (await act(b, () => api('DELETE', base + '/keys'), 'Keys revoked')) reload();
      }, 'danger');
      const del = button('Delete server', async (b) => {
        if (!confirm('Delete this server? Its assignments are removed and the agent must re-enroll.')) return;
        if (await act(b, () => api('DELETE', base), 'Server deleted')) location.href = '/servers';
      }, 'danger');
      return h('div', null, info, rename, h('h3', null, 'Agent key'), h('p', null, btns(rotate, revoke)), h('p', null, del));
    }

    async function localConfigSection() {
      const view = await api('GET', base + '/local-config');
      const services = (view.services || []).map((s) => [s.id, s.label || s.id]);
      const src = view.pending || view.reported || {service: 'custom', verify: {}, restart: {type: 'systemd'}, install: {}};
      const catalog = new Map((view.services || []).map((s) => [s.id, s]));
      const sampleDomain = 'example.com';
      const banners = [];
      if (view.conflict) {
        banners.push(h('div', {class: 'banner bad'},
          'Local config conflict: agent.local.cfg on the host no longer matches the base hash of this pending edit (' +
          shortFp(view.pending_base_hash || '') + ' → reported ' + shortFp(view.reported_hash || '') +
          '). Review the form (paths included), confirm, and Save for agent pull again to rebase, then restart the agent or wait for the next poll.'));
      } else if (view.pending) {
        banners.push(h('div', {class: 'banner warn'},
          'Pending update revision ' + view.pending_revision + ' (base ' + shortFp(view.pending_base_hash || '') +
          '). The agent will pull it on its next enroll/poll and keep one previous file as agent.local.cfg.prev.'));
      }
      if (view.reported) {
        banners.push(h('p', null, 'Reported service ', badge(view.reported.service || 'custom', 'info'),
          ' · hash ', code(shortFp(view.reported_hash || '')),
          view.reported_updated_at ? ' · ' + fmt(view.reported_updated_at) : ''));
      } else {
        banners.push(h('p', {class: 'muted'}, 'Agent has not reported a local config yet.'));
      }

      const svcSel = select('service', services.length ? services : [['custom', 'Custom']], src.service || 'custom');
      const deploySel = select('start_method', [
        ['systemd', 'systemd'],
        ['docker', 'docker'],
        ['exec', 'Custom command'],
      ], (src.restart && src.restart.type) || 'systemd');
      const verifyCmd = h('textarea', {name: 'verify_command', rows: 3}, (src.verify && src.verify.command || []).join('\n'));
      const verifyTimeout = input('verify_timeout', (src.verify && src.verify.timeout) || '30s');
      const verifyPreview = h('div', {class: 'cmd-preview'});
      const restartName = input('restart_name', (src.restart && src.restart.name) || '');
      const restartTimeout = input('restart_timeout', (src.restart && src.restart.timeout) || '60s');
      const applyOffset = input('apply_timeout_offset', src.apply_timeout_offset || '2m');
      const reloadOnly = h('input', {type: 'checkbox', checked: !!(src.restart && src.restart.reload_only)});
      const restartCmd = h('textarea', {name: 'restart_command', rows: 3}, (src.restart && src.restart.command || []).join('\n'));
      const nameField = field('Unit name', restartName);
      const containerHost = h('div', {class: 'container-name-host'});
      const reloadField = h('label', {class: 'check'}, reloadOnly, 'Reload instead of restart');
      const cmdField = field('Command', restartCmd, 'One argument per line. Supports {domain}.');
      const restartPreview = h('div', {class: 'cmd-preview'});
      const restartFields = h('div', {class: 'restart-fields'}, nameField, field('Timeout', restartTimeout, 'Reload/restart command timeout.'), reloadField, cmdField, restartPreview);
      const installMode = select('install_mode', ['symlink', 'copy'], (src.install && src.install.mode) || 'symlink');
      const certName = input('cert_name', (src.install && src.install.cert_name) || 'cert.pem', {placeholder: 'cert.pem'});
      const keyName = input('key_name', (src.install && src.install.key_name) || 'key.pem', {placeholder: 'key.pem'});
      const chainName = input('chain_name', (src.install && src.install.chain_name) || 'chain.pem', {placeholder: 'chain.pem'});
      const fullchainName = input('fullchain_name', (src.install && src.install.fullchain_name) || 'fullchain.pem', {placeholder: 'fullchain.pem'});
      const combinedName = input('combined_name', (src.install && src.install.combined_name) || 'combined.pem', {placeholder: 'combined.pem'});
      const certRoot = input('cert_root', src.cert_root || '', {placeholder: 'e.g. /cert (overrides TLSHERD_CERT_ROOT)'});
      const certPath = input('cert_path', src.cert_path || '', {placeholder: 'leaf only, e.g. {domain}-leaf.crt'});
      const keyPath = input('key_path', src.key_path || '', {placeholder: 'e.g. {domain}.key'});
      const chainPath = input('chain_path', src.chain_path || '', {placeholder: 'intermediates, e.g. {domain}-chain.pem'});
      const fullchainPath = input('fullchain_path', src.fullchain_path || '', {placeholder: 'leaf+chain, e.g. {domain}.crt'});
      const combinedPath = input('combined_path', src.combined_path || '', {placeholder: 'leaf+chain+key, e.g. {domain}.pem'});
      const strictCert = h('input', {type: 'checkbox', checked: src.strict_cert_check !== false});
      const confirmBox = h('input', {type: 'checkbox'});

      const lines = (t) => t.value.split('\n').map((x) => x.trim()).filter(Boolean);

      // composePreset mirrors agentcfg.ServiceInfo.Preset (web × deploy).
      function composePreset(c, deploy, name) {
        const n = (name || (c && c.default_name) || '').trim();
        const baseVerify = (c && c.verify_command) || (c && c.verify && c.verify.command) || [];
        const reload = (c && c.reload_command) || [];
        const timeout = '30s';
        if (deploy === 'docker') {
          return {
            verify: {command: (n && baseVerify.length) ? ['docker', 'exec', n].concat(baseVerify) : baseVerify.slice(), timeout},
            restart: {type: 'docker', name: n, reload_only: reload.length > 0, command: reload.slice(), timeout: '60s'},
          };
        }
        if (deploy === 'exec') {
          const cmd = reload.length ? reload.slice() : baseVerify.slice();
          return {
            verify: {command: baseVerify.slice(), timeout},
            restart: {type: 'exec', name: '', reload_only: false, command: cmd, timeout: '60s'},
          };
        }
        return {
          verify: {command: baseVerify.slice(), timeout},
          restart: {type: 'systemd', name: n, reload_only: true, command: [], timeout: '60s'},
        };
      }

      function applyPreset(opts) {
        const c = catalog.get(svcSel.value);
        if (!c && svcSel.value !== 'custom') return;
        const deploy = deploySel.value || 'systemd';
        const keepName = opts && opts.keepName ? restartName.value.trim() : '';
        const preset = composePreset(c || {default_name: '', verify_command: [], reload_command: []}, deploy, keepName);
        verifyCmd.value = (preset.verify.command || []).join('\n');
        verifyTimeout.value = preset.verify.timeout || '30s';
        restartName.value = preset.restart.name || '';
        restartTimeout.value = preset.restart.timeout || '60s';
        reloadOnly.checked = !!preset.restart.reload_only;
        restartCmd.value = (preset.restart.command || []).join('\n');
        syncRestartFields();
        syncVerifyPreview();
      }

      function syncRestartFields() {
        const t = deploySel.value || 'systemd';
        const showName = t === 'systemd';
        const showReload = t === 'systemd' || t === 'docker';
        const showCmd = t === 'exec' || (t === 'docker' && reloadOnly.checked);
        nameField.classList.toggle('hidden-field', !showName);
        reloadField.classList.toggle('hidden-field', !showReload);
        cmdField.classList.toggle('hidden-field', !showCmd);
        if (t === 'docker') {
          if (!containerHost.contains(restartName)) {
            containerHost.replaceChildren(field('Container name', restartName, 'Used for docker exec verify and docker restart or reload.'));
          }
          containerHost.hidden = false;
        } else {
          if (containerHost.contains(restartName) || containerHost.childNodes.length) {
            containerHost.replaceChildren();
          }
          containerHost.hidden = true;
          if (t === 'systemd' && !nameField.contains(restartName)) nameField.append(restartName);
        }
        if (t === 'systemd') {
          restartName.placeholder = 'e.g. nginx';
          reloadField.lastChild.textContent = 'Reload instead of restart (systemctl reload)';
        } else if (t === 'docker') {
          restartName.placeholder = 'container name';
          reloadField.lastChild.textContent = 'Reload via docker exec (uses command below)';
        }
        if (cmdField.firstChild && cmdField.firstChild.nodeType === 3) {
          cmdField.firstChild.textContent = t === 'docker' ? 'Exec command (inside container)' : t === 'exec' ? 'Custom command' : 'Command';
        }
        const argv = previewRestartArgv(t, restartName.value.trim(), reloadOnly.checked, lines(restartCmd), sampleDomain);
        restartPreview.replaceChildren(
          h('span', {class: 'label'}, 'Agent will run'),
          argv ? code(argv.join(' ')) : muted(t === 'exec' ? 'Set a custom command' : t === 'docker' && reloadOnly.checked ? 'Set container name and exec command' : 'Set unit / container name'));
      }

      function syncVerifyPreview() {
        let argv = lines(verifyCmd);
        // Match agent WrapVerifyArgv for legacy nginx -t + docker start method.
        if ((deploySel.value || 'systemd') === 'docker') {
          const name = restartName.value.trim();
          if (name && argv.length && argv[0] !== 'docker') {
            argv = ['docker', 'exec', name].concat(argv);
          }
        }
        verifyPreview.replaceChildren(
          h('span', {class: 'label'}, 'Agent will run (pre-start validation)'),
          argv.length ? code(argv.join(' ')) : muted('Disabled (empty command)'));
      }

      function retargetDockerVerify(oldName, newName) {
        const argv = lines(verifyCmd);
        if (argv[0] === 'docker' && argv[1] === 'exec' && argv[2] === oldName && newName) {
          argv[2] = newName;
          verifyCmd.value = argv.join('\n');
        }
      }

      let lastName = restartName.value.trim();
      function onWebOrDeployChange() {
        const webLabel = svcSel.options[svcSel.selectedIndex] ? svcSel.options[svcSel.selectedIndex].textContent : svcSel.value;
        const startLabel = deploySel.options[deploySel.selectedIndex] ? deploySel.options[deploySel.selectedIndex].textContent : deploySel.value;
        if (!confirm('Fill pre-start and restart for ' + webLabel + ' + ' + startLabel + '?')) return;
        applyPreset({keepName: false});
        lastName = restartName.value.trim();
      }
      svcSel.addEventListener('change', onWebOrDeployChange);
      deploySel.addEventListener('change', onWebOrDeployChange);
      restartName.addEventListener('change', () => {
        const n = restartName.value.trim();
        if ((deploySel.value || 'systemd') === 'docker' && lastName && n && lastName !== n) {
          retargetDockerVerify(lastName, n);
        }
        lastName = n;
        syncRestartFields();
        syncVerifyPreview();
      });
      restartName.addEventListener('input', () => { syncRestartFields(); syncVerifyPreview(); });
      [reloadOnly, restartCmd].forEach((el) => {
        el.addEventListener('change', () => { syncRestartFields(); syncVerifyPreview(); });
        el.addEventListener('input', () => { syncRestartFields(); syncVerifyPreview(); });
      });
      [verifyCmd].forEach((el) => {
        el.addEventListener('input', syncVerifyPreview);
        el.addEventListener('change', syncVerifyPreview);
      });
      syncRestartFields();
      syncVerifyPreview();

      function readLocal() {
        const t = deploySel.value || 'systemd';
        const restart = {type: t, name: '', reload_only: false, command: [], timeout: restartTimeout.value.trim() || '60s'};
        if (t === 'systemd') {
          restart.name = restartName.value.trim();
          restart.reload_only = reloadOnly.checked;
        } else if (t === 'docker') {
          restart.name = restartName.value.trim();
          restart.reload_only = reloadOnly.checked;
          if (reloadOnly.checked) restart.command = lines(restartCmd);
        } else {
          restart.command = lines(restartCmd);
        }
        return {
          service: svcSel.value,
          verify: {command: lines(verifyCmd), timeout: verifyTimeout.value.trim() || '30s'},
          restart,
          apply_timeout_offset: applyOffset.value.trim() || '2m',
          install: {
            mode: installMode.value,
            cert_name: certName.value.trim() || 'cert.pem',
            key_name: keyName.value.trim() || 'key.pem',
            chain_name: chainName.value.trim() || 'chain.pem',
            fullchain_name: fullchainName.value.trim() || 'fullchain.pem',
            combined_name: combinedName.value.trim() || 'combined.pem',
            dir_mode: (src.install && src.install.dir_mode) || '0750',
            key_mode: (src.install && src.install.key_mode) || '0600',
            cert_mode: (src.install && src.install.cert_mode) || '0644',
            owner: (src.install && src.install.owner) || '',
            subdir: (src.install && src.install.subdir) || '',
          },
          cert_root: certRoot.value.trim(),
          cert_path: certPath.value.trim(),
          key_path: keyPath.value.trim(),
          chain_path: chainPath.value.trim(),
          fullchain_path: fullchainPath.value.trim(),
          combined_path: combinedPath.value.trim(),
          strict_cert_check: strictCert.checked,
        };
      }

      const save = button('Save for agent pull', async (b) => {
        if (!confirmBox.checked) { toast('Confirm saving the local config first.', 'error'); return; }
        const body = {config: readLocal(), confirm: true};
        if (await act(b, () => api('PUT', base + '/local-config', body), 'Queued; agent pulls on next enroll/poll')) reload();
      }, 'primary');
      const resetAll = button('Reset to web × start-method defaults', async (b) => {
        if (!confirmBox.checked) { toast('Confirm first.', 'error'); return; }
        if (!confirm('Reset pre-start and restart for ' + svcSel.value + ' + ' + deploySel.value + '?')) return;
        applyPreset({keepName: true});
        const body = {config: readLocal(), confirm: true};
        if (await act(b, () => api('PUT', base + '/local-config', body), 'Queued; agent pulls on next enroll/poll')) reload();
      });

      return h('div', null,
        ...banners,
        h('div', {class: 'banner warn'},
          'Agent-priority settings on the host ($TLSHERD_AGENT_DIR/agent.local.cfg, default /var/lib/tlsherd-agent/). Saving queues an update here; the agent pulls it on its next enroll/poll and keeps one previous version as .prev. The server does not push to the agent.'),
        h('fieldset', null, h('legend', null, 'Service'),
          h('div', {class: 'row row-top'},
            field('Web service', svcSel, 'Software that serves TLS (fills verify/reload recipes).'),
            field('Start method', deploySel, 'How the agent signals that software after a cert update (systemd, docker, or a custom command).')),
          h('p', {class: 'help'}, 'Changing either refills pre-start validation and restart for that combination (e.g. nginx + docker → docker exec … nginx -t).'),
          containerHost),
        h('fieldset', null, h('legend', null, 'Pre-start (validation)'),
          field('Command', verifyCmd, 'One argument per line. Empty disables the check. Runs after files are switched, before restart.'),
          field('Timeout', verifyTimeout, 'Independent of the reload/restart timeout.'),
          verifyPreview),
        h('fieldset', null, h('legend', null, 'Restart'), restartFields),
        field('Apply timeout offset', applyOffset, 'Whole job deadline = verify timeout + restart timeout + this offset (default 2m).'),
        h('fieldset', null, h('legend', null, 'Install & paths'),
          field('Install mode', installMode),
          h('div', null,
            h('span', {class: 'field-group-title'}, 'Filenames in versions/current'),
            h('div', {class: 'row'},
              field('Leaf (cert)', certName),
              field('Key', keyName),
              field('Chain', chainName),
              field('Fullchain', fullchainName),
              field('Combined', combinedName)),
            h('span', {class: 'help'}, 'Names inside <fqdn>/versions/<fp>/ and current/. Fullchain is leaf+intermediates (nginx). Combined is leaf+intermediates+key (HAProxy crt).')),
          field('Cert root (working directory)', certRoot, 'Where the agent stores <fqdn>/versions and publishes extra paths. Default: TLSHERD_CERT_ROOT (/etc/tls).'),
          h('div', null,
            h('span', {class: 'field-group-title'}, 'Extra publish paths'),
            h('div', {class: 'row'},
              field('Leaf path', certPath),
              field('Key path', keyPath),
              field('Chain path', chainPath),
              field('Fullchain path', fullchainPath),
              field('Combined path', combinedPath)),
            h('span', {class: 'help'},
              'Optional symlinks/copies under cert_root (templates may use {domain}). Nginx: Fullchain={domain}.crt + Key={domain}.key. HAProxy: Combined={domain}.pem. Leave blank to only use <fqdn>/current/.')),
          h('label', {class: 'check'}, strictCert, 'Validate certificate before install/reload (overrides server schedule when set)')),
        h('p', null, h('label', {class: 'check'}, confirmBox, 'I confirm queuing this local config for the agent to pull')),
        h('p', null, btns(save, resetAll)));
    }

    async function configSection() {
      const eff = await api('GET', base + '/effective-config');
      const form = configForm(eff.config);
      const confirmBox = h('input', {type: 'checkbox', id: 'cfg-confirm'});
      const needConfirm = () => {
        if (confirmBox.checked) return true;
        toast('Tick the confirmation box first: this replaces the server configuration.', 'error');
        return false;
      };
      const save = button('Save schedule config', async (b) => {
        if (!needConfirm()) return;
        let cfg;
        try { cfg = form.read(); } catch (e) { toast(errMsg(e), 'error'); return; }
        if (await act(b, () => api('PUT', base + '/config', {config: cfg, confirm: true}), 'Config saved')) reload();
      }, 'primary');
      const force = button('Force from defaults', async (b) => {
        if (!needConfirm()) return;
        if (!confirm('Replace this server\'s schedule config with a copy of the current agent defaults?')) return;
        if (await act(b, () => api('PUT', base + '/config', {force_from_defaults: true, confirm: true}), 'Config reset from defaults')) reload();
      });
      return h('div', null,
        h('p', null, eff.uses_custom_config ? badge('custom config', 'info') : badge('using defaults', 'ok'),
          ' version ', eff.config_version, ' · hash ', code(shortFp(eff.config_hash))),
        h('p', {class: 'muted'}, 'Poll intervals, maintenance window, backups and post-check. Service verify/restart live under Agent local config.'),
        form.node,
        h('p', null, h('label', {class: 'check'}, confirmBox, 'I confirm that I am replacing this server\'s schedule configuration')),
        h('p', null, btns(save, force)),
        h('details', null, h('summary', null, 'Effective schedule preview'), h('pre', null, json(eff.config))));
    }

    await reload();
  };

  // ---- managed certificates

  const MANAGED_KINDS = [
    ['ca', 'CA (trust anchor)'],
    ['allowed_client', 'Allowed client (inbound mTLS)'],
    ['mtls_client', 'Our mTLS client (outbound)'],
  ];
  function managedKindLabel(k) {
    return (MANAGED_KINDS.find((x) => x[0] === k) || [k, k])[1];
  }

  async function uploadManagedPEM(id, form, confirmFlags) {
    const fd = new FormData(form);
    if (!form.chain || !form.chain.files.length) fd.delete('chain');
    if (!form.key || !form.key.files.length) fd.delete('key');
    (confirmFlags || []).forEach((f) => fd.set(f, 'true'));
    return api('POST', '/managed-certificates/' + id + '/certificates', fd);
  }

  pages['managed-certs'] = async function (root) {
    const state = {limit: 25, offset: 0};
    const sort = {key: 'name', dir: 1, type: 'text'};
    const list = h('div', null);
    let cache = [];
    const kindFilter = select('kind', [['', 'all kinds']].concat(MANAGED_KINDS), '');
    const search = liveSearch({
      freeText: true, placeholder: 'Search name…',
      onChange() { state.offset = 0; renderList(); },
    });
    const pager = pagerBar(state, () => renderList());
    kindFilter.addEventListener('change', () => { state.offset = 0; refresh(); });

    const parts = [
      h('div', {class: 'toolbar'},
        h('label', {class: 'inline'}, 'Kind ', kindFilter),
        search.node,
        button('Refresh', () => refresh())),
      section('Managed certificates', pager.bar, list),
    ];
    if (IS_ADMIN) {
      const name = input('name', '', {required: true, pattern: '[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?', placeholder: 'partner-api-ca'});
      const display = input('display_name', '', {placeholder: 'Partner API CA'});
      const kind = select('kind', MANAGED_KINDS, 'ca');
      const notes = h('textarea', {name: 'notes', rows: 2}, '');
      const createForm = h('form', null,
        h('div', {class: 'row row-top'},
          field('Name (slug)', name, 'Path-safe slug; used as agent install dir for mtls_client.'),
          field('Display name', display),
          field('Kind', kind)),
        field('Notes', notes),
        h('p', null, h('button', {type: 'submit', class: 'primary'}, 'Create')));
      createForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        let created;
        if (await act(createForm.querySelector('button'), async () => {
          created = await api('POST', '/managed-certificates', {
            name: name.value.trim(), display_name: display.value.trim(),
            kind: kind.value, notes: notes.value,
          });
        }, 'Created')) location.href = '/managed-certificates/' + created.id;
      });
      parts.push(section('New managed certificate',
        h('p', {class: 'help'}, 'CA and allowed client are cert-only (partner trust / inbound mTLS). Our mTLS client needs a private key and can be deployed by agents. Link domains on the certificate page.'),
        createForm));
    } else {
      parts.push(h('p', {class: 'help'}, 'Showing managed certificates linked to domains you can access. Ask an administrator to create or link new ones.'));
    }
    root.replaceChildren(...parts);

    const cols = [
      {label: 'Certificate', key: 'name', type: 'text'},
      {label: 'Slug', key: 'slug', type: 'text'},
      {label: 'Kind', key: 'kind', type: 'text'},
      {label: 'Domains', key: 'domains', type: 'number'},
      {label: 'Expires', key: 'expires', type: 'date'},
      {label: 'Key', key: 'key', type: 'text'},
      {label: 'Servers', key: 'servers', type: 'number'},
    ];

    function sortVal(m, key) {
      if (key === 'name') return m.display_name || m.name || '';
      if (key === 'slug') return m.name || '';
      if (key === 'kind') return m.kind || '';
      if (key === 'domains') return (m.domains || []).length;
      if (key === 'expires') return m.current_certificate && m.current_certificate.not_after;
      if (key === 'key') return m.has_key ? 'key' : '';
      if (key === 'servers') return (m.server_ids || []).length;
      return '';
    }

    function renderList() {
      return loadInto(list, async () => {
        const q = (search.value() || '').toLowerCase().trim();
        let filtered = cache.filter((m) => {
          if (q && !(m.name + ' ' + (m.display_name || '') + ' ' + (m.notes || '')).toLowerCase().includes(q)) return false;
          return true;
        });
        filtered = sortItems(filtered, sort, sortVal);
        search.setItems(cache.map((m) => ({value: m.id, label: m.display_name || m.name, search: m.name + ' ' + (m.display_name || '')})));
        const page = pageItems(filtered, state);
        pager.update(page.length, filtered.length);
        const rows = page.map((m) => {
          const c = m.current_certificate;
          return [
            link('/managed-certificates/' + m.id, m.display_name || m.name),
            code(m.name),
            badge(managedKindLabel(m.kind), m.kind === 'mtls_client' ? 'info' : ''),
            (m.domains && m.domains.length)
              ? h('div', null, m.domains.map((d, i) => [i ? ', ' : null, link('/domains/' + d.id, d.fqdn)]))
              : muted('—'),
            c ? expiryBadge(c.not_after) : muted('no cert'),
            m.has_key ? badge('key', 'ok') : muted('no key'),
            String((m.server_ids || []).length),
          ];
        });
        return table(cols, rows, 'No managed certificates yet.', {
          sort,
          onSort(key, type) {
            applySortClick(sort, key, type);
            state.offset = 0;
            renderList();
          },
        });
      });
    }

    async function refresh() {
      const q = kindFilter.value ? '?kind=' + encodeURIComponent(kindFilter.value) : '';
      cache = (await api('GET', '/managed-certificates' + q)) || [];
      await renderList();
    }
    await refresh();
  };

  pages['managed-cert'] = async function (root) {
    const base = '/managed-certificates/' + ID;
    const head = slot();
    const upload = slot();
    const versions = slot();
    const assign = slot();
    root.replaceChildren(head, upload, versions, assign);

    const reload = () => Promise.all([
      loadInto(head, headSection),
      loadInto(versions, versionsSection),
      loadInto(assign, assignSection),
    ]);

    async function headSection() {
      const [m, domains] = await Promise.all([api('GET', base), api('GET', '/domains')]);
      document.querySelector('#app h1').textContent = m.display_name || m.name;
      const c = m.current_certificate;
      const display = input('display_name', m.display_name || '');
      const notes = h('textarea', {name: 'notes', rows: 2}, '');
      notes.value = m.notes || '';
      const picker = groupPicker((domains || []).map((d) => ({id: d.id, name: d.fqdn})), m.domain_ids || [], 'Domains');
      const info = h('dl', {class: 'kv'},
        h('dt', null, 'Slug'), h('dd', null, code(m.name)),
        h('dt', null, 'Kind'), h('dd', null, badge(managedKindLabel(m.kind), m.kind === 'mtls_client' ? 'info' : '')),
        h('dt', null, 'Key'), h('dd', null, m.has_key ? badge('present', 'ok') : muted('none')),
        h('dt', null, 'Current'), h('dd', null, c ? ['v' + m.current_version, ' · ', expiryBadge(c.not_after), ' · ', code(shortFp(c.fingerprint_sha256))] : muted('no certificate')),
        c ? [h('dt', null, 'Fingerprint'), h('dd', null, copyable(c.fingerprint_sha256)),
          c.leaf_sha256 ? [h('dt', null, 'Leaf SHA-256'), h('dd', null, copyable(c.leaf_sha256))] : null,
          h('dt', null, 'Subject'), h('dd', null, c.subject_cn || '—'),
          h('dt', null, 'Issuer'), h('dd', null, c.issuer_cn || '—')] : null);
      const save = button('Save', async (b) => {
        const body = {
          display_name: display.value,
          notes: notes.value,
          domain_ids: picker.values(),
        };
        const send = (extra) => api('PATCH', base, Object.assign({}, body, extra || {}));
        if (await act(b, async () => {
          try {
            await send();
          } catch (e) {
            if (!(e instanceof ApiError) || e.code !== 'confirmation_required') throw e;
            const problems = (e.details && e.details.problems) || [];
            const msg = 'CA does not match the domain certificate:\n\n' +
              problems.map((p) => '• ' + (p.message || p.code)).join('\n') +
              '\n\nLink anyway?';
            if (!confirm(msg)) throw e;
            await send({confirm_ca_mismatch: true});
          }
        }, 'Saved')) reload();
      }, 'primary');
      const del = button('Delete', async (b) => {
        if (!confirm('Delete managed certificate ' + m.name + '?')) return;
        if (await act(b, () => api('DELETE', base), 'Deleted')) location.href = '/managed-certificates';
      }, 'danger');
      const domainHelp = m.kind === 'ca'
        ? 'One CA per domain. A CA may cover many FQDNs. Linking checks that each domain’s current leaf is signed by this CA.'
        : 'Optional organizational link to one or more domains.';
      return section(m.display_name || m.name, info,
        field('Display name', display),
        h('h3', null, 'Linked domains'),
        h('p', {class: 'help'}, domainHelp),
        picker.node,
        field('Notes', notes),
        h('p', null, btns(save, del)));
    }

    (function () {
      const needsKey = true; // UI always shows key; server enforces by kind
      const deployAsap = h('input', {type: 'checkbox', name: 'deploy_asap', value: 'true'});
      const form = h('form', null,
        h('div', {class: 'row row-top'},
          field('Certificate (PEM)', h('input', {type: 'file', name: 'cert', required: true, accept: '.pem,.crt,.cer'})),
          field('Private key (PEM)', h('input', {type: 'file', name: 'key', accept: '.pem,.key'}), 'Required for mtls_client; omit for CA / allowed client.'),
          field('Chain (PEM, optional)', h('input', {type: 'file', name: 'chain', accept: '.pem,.crt,.cer'}))),
        field('Reason', input('reason', '', {placeholder: 'optional'})),
        h('p', null, h('label', {class: 'check'}, deployAsap, 'Deploy ASAP (critical)')),
        h('p', null, h('button', {type: 'submit', class: 'primary'}, 'Upload / replace')));
      form.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const b = form.querySelector('button');
        b.disabled = true;
        try {
          const send = (flags) => uploadManagedPEM(ID, form, flags);
          let res;
          try {
            res = await send([]);
          } catch (e) {
            if (!(e instanceof ApiError) || e.code !== 'confirmation_required') throw e;
            const problems = (e.details && e.details.problems) || [];
            const msg = 'This certificate needs confirmation:\n\n' +
              problems.map((p) => '• ' + (p.message || p.code)).join('\n') +
              '\n\nSave anyway?';
            if (!confirm(msg)) return;
            res = await send(['confirm_warnings', 'confirm_identity_change', 'confirm_expired', 'confirm_not_yet_valid']);
          }
          toast(res.unchanged ? 'Already current' : 'Uploaded version ' + (res.version && res.version.version), 'ok');
          form.reset();
          reload();
        } catch (e) {
          toast(errMsg(e), 'error');
        } finally {
          b.disabled = false;
        }
      });
      void needsKey;
      upload.replaceChildren(section('Upload certificate', form));
    })();

    async function versionsSection() {
      const vs = (await api('GET', base + '/versions')) || [];
      const rows = vs.map((v) => {
        const c = v.certificate || {};
        const fp = c.fingerprint_sha256 || '';
        const asapBadge = v.deploy_asap ? [' ', badge('ASAP', 'warn')] : null;
        const asapToggle = v.is_current ? button(v.deploy_asap ? 'Clear ASAP' : 'Mark ASAP', async (b) => {
          if (await act(b, () => api('PATCH', base + '/deploy-asap', {deploy_asap: !v.deploy_asap}), 'Deploy ASAP updated')) reload();
        }) : null;
        const resubmit = v.is_current ? button('Resubmit', async (b) => {
          if (!confirm('Reinstall the current certificate on assigned servers?')) return;
          if (await act(b, () => api('POST', base + '/resubmit'), 'Resubmit queued')) reload();
        }) : null;
        return [
          'v' + v.version,
          v.is_current ? [badge('current', 'ok'), asapBadge] : '',
          h('span', {title: fp}, code(shortFp(fp))),
          c.leaf_sha256 ? h('span', {title: c.leaf_sha256}, code(shortFp(c.leaf_sha256))) : muted('—'),
          c.subject_cn || '',
          expiryBadge(c.not_after),
          h('div', {class: 'small'}, fmt(v.activated_at), v.reason ? h('div', {class: 'muted'}, v.reason) : null),
          certDownloadParts(fp, c),
          v.is_current ? btns(asapToggle, resubmit) : '',
        ];
      });
      return section('Versions',
        table(['Version', '', 'Fingerprint', 'Leaf SHA-256', 'Subject', 'Expires', 'Activated', 'Download', ''], rows, 'No certificate uploaded yet.'),
        h('p', {class: 'help'}, 'Fingerprint is the deployable bundle id for new uploads. Leaf SHA-256 matches openssl x509 -fingerprint -sha256. Resubmit reinstalls the current bytes. Missing chain/key stay inactive. Key download is administrators only.'));
    }

    async function assignSection() {
      const m = await api('GET', base);
      if (m.kind !== 'mtls_client') {
        return section('Servers', h('p', {class: 'muted'}, 'Server deployment is only available for our outbound mTLS client certificates.'));
      }
      const [assigns, srv] = await Promise.all([api('GET', base + '/servers'), serversById()]);
      const assigned = assigns || [];
      const assignedIds = new Set(assigned.map((a) => a.server_id));
      const editorHost = h('div', null);

      function closeEditor() { editorHost.replaceChildren(); }

      function openEditor(a) {
        const locked = !!a;
        const available = locked
          ? [{id: a.server_id, label: serverLabel(srv.map.get(a.server_id) || {id: a.server_id})}]
          : srv.list.filter((s) => !assignedIds.has(s.id)).map((s) => ({id: s.id, label: serverLabel(s)}));
        if (!available.length) { toast('No servers available', 'error'); return; }
        const initial = a || {};
        const sSel = searchableSelect({
          options: available.map((s) => ({value: s.id, label: s.label})),
          value: initial.server_id || available[0].id,
          placeholder: 'Search servers…',
          disabled: locked,
        });
        const mode = select('install_mode', [['', 'agent default'], ['symlink', 'symlink'], ['copy', 'copy']], initial.install_mode || '');
        const inputs = {
          cert_path: input('cert_path', initial.cert_path || '', {placeholder: 'leaf only, e.g. {domain}-leaf.crt'}),
          key_path: input('key_path', initial.key_path || '', {placeholder: 'e.g. {domain}.key'}),
          chain_path: input('chain_path', initial.chain_path || '', {placeholder: 'intermediates, e.g. {domain}-chain.pem'}),
          fullchain_path: input('fullchain_path', initial.fullchain_path || '', {placeholder: 'leaf+chain, e.g. {domain}.crt'}),
          combined_path: input('combined_path', initial.combined_path || '', {placeholder: 'leaf+chain+key, e.g. {domain}.pem'}),
        };
        const form = h('form', null,
          h('div', {class: 'row'}, field('Server', locked ? h('div', null, available[0].label) : sSel), field('Install mode', mode)),
          h('div', {class: 'row'},
            field('Leaf path', inputs.cert_path), field('Key path', inputs.key_path),
            field('Chain path', inputs.chain_path), field('Fullchain path', inputs.fullchain_path),
            field('Combined path', inputs.combined_path)),
          h('p', {class: 'help'}, 'Optional publish paths under cert_root ({domain} ok). Blank = agent local defaults.'),
          h('p', null, btns(
            h('button', {type: 'submit', class: 'primary'}, locked ? 'Save' : 'Add'),
            button('Cancel', closeEditor))));
        form.addEventListener('submit', async (ev) => {
          ev.preventDefault();
          const sid = locked ? a.server_id : sSel.value;
          const body = {
            install_mode: mode.value,
            cert_path: inputs.cert_path.value.trim(),
            key_path: inputs.key_path.value.trim(),
            chain_path: inputs.chain_path.value.trim(),
            fullchain_path: inputs.fullchain_path.value.trim(),
            combined_path: inputs.combined_path.value.trim(),
          };
          if (await act(form.querySelector('button[type=submit]'),
            () => api('PUT', base + '/servers/' + sid, body), 'Assignment saved')) reload();
        });
        editorHost.replaceChildren(h('div', {class: 'editor-panel'},
          h('div', {class: 'card-head'}, h('h3', null, locked ? 'Edit assignment' : 'Add server')), form));
      }

      const rows = assigned.map((a) => {
        const s = srv.map.get(a.server_id);
        return [
          link('/servers/' + a.server_id, s ? serverLabel(s) : a.server_id),
          a.install_mode || muted('default'),
          a.cert_path || muted('default'), a.key_path || muted('default'),
          a.fullchain_path || muted('default'), a.combined_path || muted('default'),
          btns(
            button('Edit', () => openEditor(a)),
            button('Remove', async (b) => {
              if (!confirm('Stop deploying this client cert to the server?')) return;
              if (await act(b, () => api('DELETE', base + '/servers/' + a.server_id), 'Removed')) reload();
            }, 'danger')),
        ];
      });
      return section('Servers',
        h('div', {class: 'toolbar'}, button('Add server', () => openEditor(null), 'primary')),
        table(['Server', 'Mode', 'Cert', 'Key', 'Fullchain', 'Combined', ''], rows, 'Not assigned to any server.', {
          onRowClick: (i) => openEditor(assigned[i]),
        }),
        editorHost);
    }

    await reload();
  };

  // ---- monitor settings

  pages['monitor-settings'] = async function (root) {
    const cur = await api('GET', '/settings/monitor');
    const interval = input('interval', cur.interval || '5m', {placeholder: '5m'});
    const timeout = input('timeout', cur.timeout || '10s', {placeholder: '10s'});
    const soon = input('expiring_soon', cur.expiring_soon || '720h', {placeholder: '720h'});
    const form = h('form', null,
      h('p', {class: 'help'}, 'Global monitor defaults. Individual endpoints may override the check interval.'),
      h('div', {class: 'row'},
        field('Check interval', interval, 'How often enabled endpoints are probed (30s–24h).'),
        field('Probe timeout', timeout, 'Per-probe dial/handshake timeout (1s–2m, ≤ interval).'),
        field('Expiring soon', soon, 'Warn when a certificate expires within this window (1h–365d).')),
      h('p', null, h('button', {type: 'submit', class: 'primary'}, 'Save')));
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (await act(form.querySelector('button'), () => api('PUT', '/settings/monitor', {
        interval: interval.value.trim(),
        timeout: timeout.value.trim(),
        expiring_soon: soon.value.trim(),
      }), 'Monitor settings saved')) location.reload();
    });
    root.replaceChildren(section('Monitor settings', form));
  };

  // ---- general settings (admin)

  pages['general-settings'] = async function (root) {
    if (!IS_ADMIN) { root.replaceChildren(h('p', {class: 'error'}, 'Admin only')); return; }
    const cur = await api('GET', '/settings/general');
    const allowIpChange = h('input', {type: 'checkbox', checked: !!cur.allow_ip_change});
    const sessionIdle = input('session_idle_timeout', cur.session_idle_timeout || '12h', {placeholder: '12h'});
    const sessionMax = input('session_max_duration', cur.session_max_duration || '24h', {placeholder: '24h'});
    const defaultTheme = select('default_theme', [['light', 'Light'], ['dark', 'Dark']], cur.default_theme || 'light');
    const minAgent = input('min_agent_version', cur.min_agent_version || '', {placeholder: 'e.g. v1.2.0'});
    const passMinLen = input('password_min_length', String(cur.password_min_length || 8), {type: 'number', min: '8', max: '128'});
    const form = h('form', {class: 'stack'},
      h('p', {class: 'help'}, 'Installation-wide settings. Per-user theme still overrides on Account.'),
      h('label', {class: 'check'}, allowIpChange, 'Allow IP change (auto-accept known agent key from a new IP)'),
      field('Session idle timeout', sessionIdle, 'Inactive sessions expire after this period (e.g. 12h).'),
      field('Session max duration', sessionMax, 'Absolute lifetime from login (e.g. 24h); must be ≥ idle timeout.'),
      field('Default theme', defaultTheme, 'Theme for new users.'),
      field('Min agent version', minAgent, 'Warn when an agent reports below this (empty = disabled).'),
      field('Password min length', passMinLen, 'Minimum password length (8–128).'),
      h('p', null, h('button', {type: 'submit', class: 'primary'}, 'Save')));
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (await act(form.querySelector('button'), () => api('PUT', '/settings/general', {
        allow_ip_change: allowIpChange.checked,
        session_idle_timeout: sessionIdle.value.trim(),
        session_max_duration: sessionMax.value.trim(),
        default_theme: defaultTheme.value,
        min_agent_version: minAgent.value.trim(),
        password_min_length: Number(passMinLen.value) || 8,
      }), 'General settings saved')) location.reload();
    });
    root.replaceChildren(section('General settings', form));
  };

  // ---- agent defaults

  pages.defaults = async function (root) {
    const d = await api('GET', '/settings/agent-defaults');
    const form = configForm(d.config);
    const save = button('Save defaults', async (b) => {
      let cfg;
      try { cfg = form.read(); } catch (e) { toast(errMsg(e), 'error'); return; }
      if (!confirm('Update the agent defaults? Agents without a custom schedule will pull them on their next poll.')) return;
      if (await act(b, () => api('PUT', '/settings/agent-defaults', {config: cfg}), 'Defaults saved')) location.reload();
    }, 'primary');
    root.replaceChildren(section('Agent defaults',
      h('p', null, 'version ', d.config_version, ' · hash ', code(shortFp(d.config_hash)), ' · updated ', fmt(d.updated_at)),
      h('p', {class: 'muted'}, 'Schedule defaults (poll/window/backups/post-check). Agents pull this document; the server does not push. Per-agent service verify/restart are under Servers → Agent local config.'),
      form.node, h('p', null, save)));
  };

  // ---- events

  pages.events = async function (root) {
    const params = new URLSearchParams(location.search);
    const state = {
      type: params.get('type') || '',
      severity: params.get('severity') || '',
      unresolved: params.get('unresolved') !== '0' && params.get('unresolved') !== 'false',
      limit: parsePageSize(params.get('limit') || '25', 25),
      offset: Number(params.get('offset') || 0) || 0,
      server_id: params.get('server_id') || '',
      domain_id: params.get('domain_id') || '',
    };
    const sort = {key: 'at', dir: -1, type: 'date'};
    let eventsCache = [];
    const tableSlot = h('div', null);
    const [srv, domains] = await Promise.all([serversById(), api('GET', '/domains')]);
    const dmap = new Map((domains || []).map((d) => [d.id, d]));
    const types = ['cert_expired', 'cert_expiring_soon', 'cert_key_mismatch', 'cert_chain_invalid', 'cert_domain_mismatch_confirmed',
      'cert_expired_upload_confirmed', 'cert_not_yet_valid_upload_confirmed',
      'cert_upload_rejected', 'cert_rollback_performed', 'cert_ca_mismatch', 'managed_cert_identity_change_confirmed',
      'agent_enroll_pending', 'agent_accepted', 'agent_rejected', 'agent_identity_mismatch',
      'agent_offline', 'agent_apply_failed', 'agent_verify_failed', 'agent_post_check_mismatch', 'agent_config_updated',
      'agent_version_outdated',
      'endpoint_down', 'endpoint_cert_mismatch', 'domain_ungrouped',
      'notification.sent', 'notification.failed', 'notification.skipped'];
    const typeSel = liveSearch({
      allowEmpty: true, emptyLabel: 'all types', value: state.type, placeholder: 'Type…',
      items: types.map((t) => ({value: t, label: t})),
    });
    const severitySel = liveSearch({
      allowEmpty: true, emptyLabel: 'all severities', value: state.severity, placeholder: 'Severity…',
      items: [
        {value: 'info', label: 'info'},
        {value: 'warning', label: 'warning'},
        {value: 'critical', label: 'critical'},
      ],
    });
    const serverSel = searchableSelect({
      options: [{value: '', label: 'all servers'}].concat(srv.list.map((s) => ({value: s.id, label: serverLabel(s)}))),
      value: state.server_id || '', placeholder: 'Server…',
    });
    const domainSel = searchableSelect({
      options: [{value: '', label: 'all domains'}].concat((domains || []).map((d) => ({value: d.id, label: d.fqdn}))),
      value: state.domain_id || '', placeholder: 'Domain…',
    });
    const unres = h('input', {type: 'checkbox', checked: state.unresolved});
    const applyFilters = () => {
      state.type = typeSel.value();
      state.severity = severitySel.value();
      state.unresolved = unres.checked;
      state.server_id = serverSel.value;
      state.domain_id = domainSel.value;
      state.offset = 0;
      refresh();
    };
    const filterBar = h('div', {class: 'toolbar'},
      h('label', {class: 'inline'}, 'Type ', typeSel.node),
      h('label', {class: 'inline'}, 'Severity ', severitySel.node),
      h('label', {class: 'inline'}, 'Server ', serverSel),
      h('label', {class: 'inline'}, 'Domain ', domainSel),
      h('label', {class: 'check'}, unres, 'open only'),
      button('Filter', applyFilters, 'primary'),
      button('Refresh', () => refresh()));

    const pager = pagerBar(state, () => refresh());
    root.replaceChildren(filterBar, section('Events', pager.bar, tableSlot));

    function renderEvents() {
      return loadInto(tableSlot, async () => {
        pager.update(eventsCache.length);
        return eventsTable(eventsCache, refresh, {servers: srv.map, domains: dmap}, {
          sort,
          onSort(key, type) {
            applySortClick(sort, key, type);
            renderEvents();
          },
        });
      });
    }

    async function refresh() {
      const q = new URLSearchParams({limit: state.limit, offset: state.offset});
      if (state.type) q.set('type', state.type);
      if (state.severity) q.set('severity', state.severity);
      if (state.unresolved) q.set('unresolved', '1');
      if (state.server_id) q.set('server_id', state.server_id);
      if (state.domain_id) q.set('domain_id', state.domain_id);
      eventsCache = (await api('GET', '/events?' + q)) || [];
      await renderEvents();
    }

    if (IS_ADMIN) {
      const auditState = {
        limit: 25, offset: 0,
        actor: '', action: '',
      };
      const auditSort = {key: 'at', dir: -1, type: 'date'};
      let auditCache = [];
      const auditTable = h('div', null);
      const auditActions = [
        'auth.login', 'auth.login_failed', 'user.create', 'user.update', 'user.delete', 'user.password_reset',
        'user.password_change', 'user.preferences', 'user.bootstrap',
        'enrollment.accept', 'enrollment.reject',
        'server.update', 'server.delete', 'server.rotate_key', 'server.revoke_keys',
        'server.config_update', 'server.local_config_update',
        'domain.create', 'domain.update', 'domain.delete', 'domain_server.upsert', 'domain_server.remove',
        'certificate.upload', 'certificate.rollback', 'certificate.key_download', 'certificate.version_delete', 'certificate.delete',
        'endpoint.create', 'endpoint.update', 'endpoint.delete',
        'event.dismiss', 'group.create', 'group.update', 'group.delete', 'group.permissions_set',
        'agent_defaults.update', 'notifications.settings_update',
        'notifications.account_create', 'notifications.account_update', 'notifications.account_delete',
      ];
      let users = [];
      try { users = (await api('GET', '/users')) || []; } catch (e) { users = []; }
      const actorSel = liveSearch({
        freeText: true, placeholder: 'Actor (login or name)…',
        items: users.map((u) => ({
          value: u.login,
          label: (u.display_name ? u.display_name + ' (' + u.login + ')' : u.login),
          search: [u.login, u.display_name, u.id].filter(Boolean).join(' '),
        })),
      });
      const actionSel = liveSearch({
        freeText: true, placeholder: 'Action…',
        items: auditActions.map((a) => ({value: a, label: a})),
      });
      const auditFilterBar = h('div', {class: 'toolbar'},
        h('label', {class: 'inline'}, 'Actor ', actorSel.node),
        h('label', {class: 'inline'}, 'Action ', actionSel.node),
        button('Filter', () => {
          auditState.actor = (actorSel.value() || '').trim();
          auditState.action = (actionSel.value() || '').trim();
          auditState.offset = 0;
          refreshAudit();
        }, 'primary'),
        button('Refresh', () => refreshAudit()));
      const auditPager = pagerBar(auditState, () => refreshAudit());
      root.append(auditFilterBar, section('Audit log (admin)', auditPager.bar, auditTable));

      function entityCell(a) {
        const label = a.entity_label || '';
        if (label) {
          return h('div', null,
            h('div', null, a.entity_type + ' · ' + label),
            h('div', {class: 'small muted'}, a.entity_id));
        }
        return h('div', null, a.entity_type + ' ' + a.entity_id);
      }

      const auditCols = [
        {label: 'When', key: 'at', type: 'date'},
        {label: 'Actor', key: 'actor', type: 'text'},
        {label: 'Action', key: 'action', type: 'text'},
        {label: 'Entity', key: 'entity', type: 'text'},
        {label: 'Details'},
      ];

      function renderAudit() {
        return loadInto(auditTable, async () => {
          auditPager.update(auditCache.length);
          const sorted = sortItems(auditCache, auditSort, (a, key) => {
            if (key === 'at') return a.at;
            if (key === 'actor') return a.actor_display_name || a.actor_login || a.actor_user_id || '';
            if (key === 'action') return a.action || '';
            if (key === 'entity') return (a.entity_type || '') + ' ' + (a.entity_label || a.entity_id || '');
            return '';
          });
          return table(auditCols, sorted.map((a) => {
            const actor = a.actor_display_name || a.actor_login
              || (a.actor_user_id ? code(a.actor_user_id.slice(0, 8)) : muted('system'));
            return [fmt(a.at), actor, code(a.action), entityCell(a), detailsBlock(a.details)];
          }), 'Audit log is empty.', {
            sort: auditSort,
            onSort(key, type) {
              applySortClick(auditSort, key, type);
              renderAudit();
            },
          });
        });
      }

      async function refreshAudit() {
        const q = new URLSearchParams({limit: auditState.limit, offset: auditState.offset});
        if (auditState.actor) q.set('actor', auditState.actor);
        if (auditState.action) q.set('action', auditState.action);
        auditCache = (await api('GET', '/audit?' + q)) || [];
        await renderAudit();
      }
      await refreshAudit();
    }
    await refresh();
  };

  // ---- users

  pages.users = async function (root) {
    const state = {limit: 25, offset: 0};
    const sort = {key: 'login', dir: 1, type: 'text'};
    let usersCache = [];
    const list = h('div', null);
    const pager = pagerBar(state, () => renderList());
    const form = h('form', null,
      h('div', {class: 'row'},
        field('Login', input('login', '', {required: true, autocomplete: 'off'})),
        field('Display name', input('display_name', '')),
        field('Role', select('role', ['operator', 'admin'], 'operator')),
        field('Password', input('password', '', {type: 'password', required: true, minlength: 8, autocomplete: 'new-password', placeholder: 'min. 8 characters'}))),
      h('p', null, h('button', {type: 'submit', class: 'primary'}, 'Create user')));
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const body = {login: form.login.value.trim(), display_name: form.display_name.value, password: form.password.value, role: form.role.value};
      if (await act(form.querySelector('button'), () => api('POST', '/users', body), 'User created')) { form.reset(); refresh(); }
    });
    root.replaceChildren(section('New user', form), section('Users', pager.bar, list));

    const cols = [
      {label: 'Login', key: 'login', type: 'text'},
      {label: 'Name', key: 'name', type: 'text'},
      {label: 'Role', key: 'role', type: 'text'},
      {label: 'State', key: 'state', type: 'text'},
      {label: 'Last login', key: 'last_login', type: 'date'},
      {label: ''},
    ];

    function renderList() {
      return loadInto(list, async () => {
        const sorted = sortItems(usersCache, sort, (u, key) => {
          if (key === 'login') return u.login || '';
          if (key === 'name') return u.display_name || '';
          if (key === 'role') return u.role || '';
          if (key === 'state') return u.is_active ? 'active' : 'disabled';
          if (key === 'last_login') return u.last_login_at;
          return '';
        });
        const page = pageItems(sorted, state);
        pager.update(page.length, sorted.length);
        const meLogin = (document.body.dataset.login || '').toLowerCase();
        const rows = page.map((u) => {
          const role = select('role', ['operator', 'admin'], u.role);
          role.addEventListener('change', async () => {
            if (!(await act(role, () => api('PATCH', '/users/' + u.id, {role: role.value}), 'Role updated'))) role.value = u.role;
            refresh();
          });
          const isSelf = (u.login || '').toLowerCase() === meLogin;
          return [
            u.login, u.display_name, role,
            u.is_active ? badge('active', 'ok') : badge('disabled', 'bad'),
            fmt(u.last_login_at),
            btns(
              button('Rename', async (b) => {
                const n = prompt('Display name for ' + u.login + ':', u.display_name);
                if (n === null) return;
                if (await act(b, () => api('PATCH', '/users/' + u.id, {display_name: n}), 'Saved')) refresh();
              }),
              button(u.is_active ? 'Disable' : 'Enable', async (b) => {
                if (await act(b, () => api('PATCH', '/users/' + u.id, {is_active: !u.is_active}), 'Saved')) refresh();
              }),
              button(isSelf ? 'Change password' : 'Set password', () => {
                if (isSelf) {
                  location.href = '/account';
                  return;
                }
                location.href = '/account?set=' + encodeURIComponent(u.id);
              }),
              button('Delete', async (b) => {
                if (!confirm('Delete user ' + u.login + '?')) return;
                if (await act(b, () => api('DELETE', '/users/' + u.id), 'User deleted')) refresh();
              }, 'danger')),
          ];
        });
        return table(cols, rows, 'No users.', {
          sort,
          onSort(key, type) {
            applySortClick(sort, key, type);
            state.offset = 0;
            renderList();
          },
        });
      });
    }

    async function refresh() {
      usersCache = (await api('GET', '/users')) || [];
      await renderList();
    }
    await refresh();
  };

  // ---- monitor

  pages.monitor = async function (root) {
    const state = {limit: 25, offset: 0};
    const sort = {key: 'endpoint', dir: 1, type: 'text'};
    const summary = h('div', null);
    const filterBar = h('div', {class: 'toolbar'});
    const list = h('div', null);
    const results = h('div', null);
    const resultsSection = section('Results', results);
    resultsSection.hidden = true;
    const formSlot = h('div', null);
    const dnsSlot = h('div', {class: 'dns-rows'});
    const editHost = h('div', null);
    const pager = pagerBar(state, () => refresh(false));
    root.replaceChildren(summary, filterBar, section('Endpoints', pager.bar, list), editHost, resultsSection,
      section('New endpoint', formSlot, dnsSlot));

    const [srv, domains, mtlsClients] = await Promise.all([
      serversById(), api('GET', '/domains'),
      api('GET', '/managed-certificates?kind=mtls_client').catch(() => []),
    ]);
    const dmap = new Map((domains || []).map((d) => [d.id, d]));
    const domainOpts = (domains || []).map((d) => [d.id, d.fqdn]);
    const serverOpts = srv.list.map((s) => [s.id, serverLabel(s)]);
    const mtlsOpts = [['', '— none —']].concat((mtlsClients || []).map((m) => [m.id, m.display_name || m.name]));
    let endpointsCache = [];

    const filterServer = searchableSelect({
      options: [{value: '', label: 'all servers'}].concat(srv.list.map((s) => ({value: s.id, label: serverLabel(s)}))),
      value: '', placeholder: 'Server…',
    });
    const filterDomain = searchableSelect({
      options: [{value: '', label: 'all domains'}].concat((domains || []).map((d) => ({value: d.id, label: d.fqdn}))),
      value: '', placeholder: 'Domain…',
    });
    const search = liveSearch({
      freeText: true, placeholder: 'Search URL, server…',
      onChange() { state.offset = 0; refresh(false); },
    });
    const issueFilter = liveSearch({
      allowEmpty: true, emptyLabel: 'all issues', value: '',
      placeholder: 'Issue…',
      items: [
        {value: 'ok', label: 'ok'},
        {value: 'unhealthy', label: 'unhealthy (any)'},
        {value: 'unreachable', label: 'unreachable'},
        {value: 'tls_fail', label: 'tls fail'},
        {value: 'cert_expired', label: 'cert expired'},
        {value: 'cert_expiring', label: 'cert expiring'},
        {value: 'not_checked', label: 'not checked'},
        {value: 'disabled', label: 'disabled'},
      ],
      onChange() { state.offset = 0; refresh(false); },
    });
    filterBar.replaceChildren(
      search.node,
      issueFilter.node,
      h('label', {class: 'inline'}, 'Server ', filterServer),
      h('label', {class: 'inline'}, 'Domain ', filterDomain),
      button('Refresh', () => refresh(true)));
    [filterServer, filterDomain].forEach((x) => x.addEventListener('change', () => { state.offset = 0; refresh(false); }));

    function makeEndpointRow(prefill) {
      const sSel = searchableSelect({
        options: [{value: '', label: '— select —'}].concat(srv.list.map((s) => ({value: s.id, label: serverLabel(s)}))),
        value: (prefill && prefill.server_id) || '', placeholder: 'Search servers…',
      });
      const dSel = searchableSelect({
        options: [{value: '', label: '— select —'}].concat((domains || []).map((d) => ({value: d.id, label: d.fqdn}))),
        value: (prefill && prefill.domain_id) || '', placeholder: 'Search domains…',
      });
      const host = input('host', (prefill && prefill.host) || '', {required: true, placeholder: 'www or www.example.com'});
      const port = input('port', String((prefill && prefill.port) || 443), {type: 'number', min: 1, max: 65535, required: true});
      const interval = input('check_interval', (prefill && prefill.check_interval) || '', {placeholder: 'default (global)'});
      const dial = input('dial_addr', (prefill && prefill.dial_addr) || '', {placeholder: 'agent last IP (default)'});
      const clientSel = searchableSelect({
        options: [{value: '', label: '— none —'}].concat((mtlsClients || []).map((m) => ({value: m.id, label: m.display_name || m.name}))),
        value: (prefill && prefill.client_cert_id) || '', placeholder: 'Client cert…',
      });
      const addBtn = h('button', {type: 'button', class: 'primary'}, 'Add endpoint');
      const dnsBtn = h('button', {type: 'button'}, 'DNS check');
      const row = h('div', {class: 'endpoint-add-row'},
        h('div', {class: 'row row-top'},
          field('Server', sSel), field('Host', host), field('Domain', dSel), field('Port', port)),
        h('div', {class: 'row row-top'},
          field('Check interval', interval, 'Optional Go duration override, e.g. 1m.'),
          field('Dial address', dial, 'Optional host/IP instead of agent last IP (partner targets).'),
          field('mTLS client cert', clientSel, 'Our outbound client cert to present.')),
        h('div', {class: 'btns endpoint-add-actions'}, addBtn, dnsBtn));

      // ensureDomainSelected auto-fills domain from host suffix when unset.
      function ensureDomainSelected() {
        if (dSel.value) return true;
        const hit = matchDomainFromHost(host.value, domains || []);
        if (!hit) {
          toast('Select a domain', 'error');
          return false;
        }
        dSel.value = hit.domain.id;
        host.value = hit.hostPart;
        toast('Domain detected: ' + hit.domain.fqdn, 'ok');
        return true;
      }

      function resolvedHost() {
        const d = dmap.get(dSel.value);
        return normalizeEndpointHost(host.value, d ? d.fqdn : '');
      }

      function buildBody() {
        if (!sSel.value) { toast('Select a server', 'error'); return null; }
        if (!ensureDomainSelected()) return null;
        const fqdn = resolvedHost();
        if (!fqdn) { toast('Enter a host', 'error'); return null; }
        const p = Number(port.value) || 443;
        const dup = endpointsCache.some((ep) =>
          ep.server_id === sSel.value &&
          ep.domain_id === dSel.value &&
          String(ep.host || '').toLowerCase() === fqdn &&
          Number(ep.port) === p &&
          !(prefill && prefill.id && ep.id === prefill.id));
        if (dup) {
          toast('Endpoint already exists for this server, host, domain, and port', 'error');
          return null;
        }
        const body = {
          server_id: sSel.value, domain_id: dSel.value, host: fqdn,
          port: p, enabled: true,
          check_interval: interval.value.trim(),
          dial_addr: dial.value.trim(),
        };
        if (clientSel.value) body.client_cert_id = clientSel.value;
        return body;
      }

      async function addOne(silent) {
        const body = buildBody();
        if (!body) return false;
        if (silent) {
          await api('POST', '/monitor/endpoints', body);
          return true;
        }
        return act(addBtn, () => api('POST', '/monitor/endpoints', body), 'Endpoint added');
      }

      addBtn.addEventListener('click', async () => {
        if (await addOne(false)) refresh();
      });
      dnsBtn.addEventListener('click', async () => {
        if (!ensureDomainSelected()) return;
        const fqdn = resolvedHost();
        if (!fqdn) { toast('Enter a host', 'error'); return; }
        let res;
        if (!(await act(dnsBtn, async () => { res = await api('POST', '/monitor/dns-check', {host: fqdn}); }, 'DNS resolved'))) return;
        renderDNSRows(res, {domain_id: dSel.value, host: fqdn, port: Number(port.value) || 443});
      });
      return {row, sSel, dSel, host, port, addOne, addBtn};
    }

    const primary = makeEndpointRow();
    formSlot.append(primary.row);

    function renderDNSRows(res, base) {
      dnsSlot.replaceChildren();
      const records = (res && res.records) || [];
      if (!records.length) {
        dnsSlot.append(h('p', {class: 'muted'}, 'No A records for ' + (res.host || base.host)));
        return;
      }
      const matched = records.filter((r) => r.server_id);
      const unmatched = records.filter((r) => !r.server_id);
      const rowControls = [];

      if (matched.length) {
        const addAll = button('Add all', async (b) => {
          let ok = 0;
          const done = await act(b, async () => {
            for (const ctrl of rowControls) {
              try {
                if (await ctrl.addOne(true)) ok++;
              } catch (e) {
                toast(errMsg(e), 'error');
              }
            }
            if (!ok) throw new Error('No endpoints added');
          }, 'Added ' + matched.length + ' endpoint(s)');
          if (done) { dnsSlot.replaceChildren(); refresh(); }
        }, 'primary');
        dnsSlot.append(h('div', {class: 'toolbar'},
          h('span', {class: 'muted'}, matched.length + ' matching server(s) for ', code(res.host || base.host)),
          addAll));
      }

      for (const r of matched) {
        const ctrl = makeEndpointRow({
          server_id: r.server_id, domain_id: base.domain_id, host: base.host, port: base.port,
        });
        // DNS-suggested rows only need Add (no nested DNS check).
        const actions = ctrl.row.querySelector('.endpoint-add-actions');
        if (actions && actions.children[1]) actions.children[1].remove();
        rowControls.push(ctrl);
        dnsSlot.append(h('div', {class: 'dns-match'},
          h('div', {class: 'small muted'}, 'A ' + r.ip + (r.server_label ? ' · ' + r.server_label : '')),
          ctrl.row));
      }
      for (const r of unmatched) {
        dnsSlot.append(h('div', {class: 'row dns-ignored'},
          field('Server IP', input('ip', r.ip, {disabled: true})),
          h('span', {class: 'muted'}, 'not present on system (ignored)')));
      }
    }

    function issueBadge(issue) {
      if (!issue || issue === 'disabled') return issue === 'disabled' ? badge('disabled') : muted('ok');
      const kind = {unreachable: 'bad', tls_fail: 'bad', cert_expired: 'bad', cert_expiring: 'warn', not_checked: 'warn'}[issue] || 'warn';
      return badge(issue.replace(/_/g, ' '), kind);
    }

    async function showResults(ep) {
      resultsSection.hidden = false;
      resultsSection.querySelector('h2').textContent = 'Results: ' + ep.host + ':' + ep.port;
      await loadInto(results, async () => {
        const rs = (await api('GET', '/monitor/endpoints/' + ep.id + '/results?limit=50')) || [];
        return resultTable(rs);
      });
      resultsSection.scrollIntoView({behavior: 'smooth'});
    }

    function resultTable(rs) {
      const sortR = {key: 'checked', dir: -1, type: 'date'};
      const cols = [
        {label: 'Checked', key: 'checked', type: 'date'},
        {label: 'IP', key: 'ip', type: 'ip'},
        {label: 'Reachable', key: 'reachable', type: 'text'},
        {label: 'TLS', key: 'tls', type: 'text'},
        {label: 'Fingerprint', key: 'fp', type: 'text'},
        {label: 'Expires', key: 'expires', type: 'date'},
        {label: 'Issuer', key: 'issuer', type: 'text'},
        {label: 'Latency', key: 'latency', type: 'number'},
        {label: 'Error', key: 'error', type: 'text'},
      ];
      const wrap = h('div', null);
      function paint() {
        const sorted = sortItems(rs, sortR, (r, key) => {
          if (key === 'checked') return r.checked_at;
          if (key === 'ip') return r.connected_ip || '';
          if (key === 'reachable') return r.reachable ? 'yes' : 'no';
          if (key === 'tls') return r.tls_ok ? 'ok' : 'fail';
          if (key === 'fp') return r.peer_fingerprint || '';
          if (key === 'expires') return r.peer_not_after;
          if (key === 'issuer') return r.issuer || '';
          if (key === 'latency') return r.latency_ms;
          if (key === 'error') return r.error || '';
          return '';
        });
        wrap.replaceChildren(table(cols, sorted.map((r) => [
          fmt(r.checked_at), r.connected_ip || muted('—'),
          r.reachable ? badge('yes', 'ok') : badge('no', 'bad'), r.tls_ok ? badge('ok', 'ok') : badge('fail', 'bad'),
          r.peer_fingerprint ? code(shortFp(r.peer_fingerprint)) : '', r.peer_not_after ? expiryBadge(r.peer_not_after) : '',
          r.issuer || '', r.latency_ms === null || r.latency_ms === undefined ? '' : r.latency_ms + ' ms', r.error || '',
        ]), 'No results yet.', {
          sort: sortR,
          onSort(key, type) {
            applySortClick(sortR, key, type);
            paint();
          },
        }));
      }
      paint();
      return wrap;
    }

    async function refresh(refetch) {
      if (refetch !== false) {
        endpointsCache = (await api('GET', '/monitor/endpoints')) || [];
      }
      const eps = endpointsCache;
      const fs = filterServer.value;
      const fd = filterDomain.value;
      const q = (search.value() || '').toLowerCase().trim();
      const issue = issueFilter.value();
      search.setItems(eps.map((ep) => {
        const s = srv.map.get(ep.server_id);
        const url = ep.host + ':' + ep.port;
        return {
          value: ep.id,
          label: url + (s ? ' · ' + serverLabel(s) : ''),
          search: url + ' ' + (s ? serverLabel(s) : ''),
        };
      }));
      let filtered = eps.filter((ep) => {
        if (fs && ep.server_id !== fs) return false;
        if (fd && ep.domain_id !== fd) return false;
        if (issue === 'ok') {
          if (ep.issue) return false;
        } else if (issue === 'unhealthy') {
          if (ep.healthy || ep.issue === 'disabled') return false;
        } else if (issue && ep.issue !== issue) {
          return false;
        }
        if (q) {
          const s = srv.map.get(ep.server_id);
          const hay = [ep.host, String(ep.port), s ? serverLabel(s) : ''].join(' ').toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
      filtered = sortItems(filtered, sort, (ep, key) => {
        if (key === 'endpoint') return ep.host + ':' + ep.port;
        if (key === 'server') {
          const s = srv.map.get(ep.server_id);
          return s ? serverLabel(s) : '';
        }
        if (key === 'domain') {
          const d = ep.domain_id ? dmap.get(ep.domain_id) : null;
          return d ? d.fqdn : '';
        }
        if (key === 'issue') return ep.issue || 'ok';
        if (key === 'latest') return ep.latest && ep.latest.checked_at;
        return '';
      });
      const counts = {total: filtered.length, unhealthy: 0, unreachable: 0, tls_fail: 0, cert_expired: 0, cert_expiring: 0, not_checked: 0};
      filtered.forEach((ep) => {
        if (!ep.healthy && ep.issue !== 'disabled') {
          counts.unhealthy++;
          if (counts[ep.issue] !== undefined) counts[ep.issue]++;
        }
      });
      summary.replaceChildren(section('Summary',
        h('div', {class: 'grid'},
          stat(counts.total, 'Endpoints', '', null),
          stat(counts.unhealthy, 'Unhealthy', counts.unhealthy ? 'bad' : '', null),
          stat(counts.unreachable, 'Unreachable', counts.unreachable ? 'bad' : '', null),
          stat(counts.tls_fail, 'TLS fail', counts.tls_fail ? 'bad' : '', null),
          stat(counts.cert_expired + counts.cert_expiring, 'Cert expiry', (counts.cert_expired || counts.cert_expiring) ? 'warn' : '', null),
          stat(counts.not_checked, 'Not checked', counts.not_checked ? 'warn' : '', null))));

      const cols = [
        {label: 'Endpoint', key: 'endpoint', type: 'text'},
        {label: 'Server', key: 'server', type: 'text'},
        {label: 'Domain', key: 'domain', type: 'text'},
        {label: 'Issue', key: 'issue', type: 'text'},
        {label: 'Latest', key: 'latest', type: 'date'},
        {label: ''},
      ];
      await loadInto(list, async () => {
        const page = pageItems(filtered, state);
        pager.update(page.length, filtered.length);
        const rows = page.map((ep) => {
          const s = srv.map.get(ep.server_id);
          const d = ep.domain_id ? dmap.get(ep.domain_id) : null;
          const l = ep.latest;
          return [
            httpsEndpointLink(ep.host, ep.port),
            s ? link('/servers/' + s.id, serverLabel(s)) : '',
            d ? link('/domains/' + d.id, d.fqdn) : muted('—'),
            issueBadge(ep.issue),
            l ? h('div', null,
              l.peer_not_after ? expiryBadge(l.peer_not_after) : '',
              l.peer_fingerprint ? h('div', {class: 'small'}, code(shortFp(l.peer_fingerprint))) : null,
              h('div', {class: 'small muted'},
                l.connected_ip ? l.connected_ip + ' · ' : '',
                fmt(l.checked_at), l.error ? ' · ' + l.error : '',
                l.latency_ms != null ? ' · ' + l.latency_ms + ' ms' : ''))
              : muted('—'),
            btns(
              button('Edit', () => openEdit(ep)),
              button('Check now', async (b) => {
                if (await act(b, () => api('POST', '/monitor/endpoints/' + ep.id + '/check'), 'Check finished')) refresh();
              }),
              button('Results', () => showResults(ep)),
              button(ep.enabled ? 'Disable' : 'Enable', async (b) => {
                if (await act(b, () => api('PATCH', '/monitor/endpoints/' + ep.id, {enabled: !ep.enabled}), 'Saved')) refresh();
              }),
              button('Delete', async (b) => {
                if (!confirm('Delete endpoint ' + ep.host + ':' + ep.port + '?')) return;
                if (await act(b, () => api('DELETE', '/monitor/endpoints/' + ep.id), 'Endpoint deleted')) refresh();
              }, 'danger')),
          ];
        });
        return table(cols, rows, 'No endpoints. Add one below.', {
          sort,
          onSort(key, type) {
            applySortClick(sort, key, type);
            state.offset = 0;
            refresh(false);
          },
          onRowClick: (i) => openEdit(page[i]),
        });
      });
    }

    function openEdit(ep) {
      const host = input('host', ep.host || '');
      const port = input('port', String(ep.port || 443), {type: 'number', min: 1, max: 65535});
      const interval = input('check_interval', ep.check_interval || '', {placeholder: 'default (global)'});
      const dial = input('dial_addr', ep.dial_addr || '', {placeholder: 'agent last IP (default)'});
      const clientSel = searchableSelect({
        options: mtlsOpts.map((o) => Array.isArray(o) ? {value: o[0], label: o[1]} : o),
        value: ep.client_cert_id || '', placeholder: 'Client cert…',
      });
      const enabled = h('input', {type: 'checkbox', checked: !!ep.enabled});
      const form = h('form', null,
        h('div', {class: 'row'},
          field('Host', host), field('Port', port),
          h('label', {class: 'check'}, enabled, 'enabled')),
        h('div', {class: 'row'},
          field('Check interval', interval),
          field('Dial address', dial),
          field('mTLS client cert', clientSel)),
        h('p', null, btns(
          h('button', {type: 'submit', class: 'primary'}, 'Save'),
          button('Cancel', () => editHost.replaceChildren()))));
      form.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const body = {
          host: host.value.trim(),
          port: Number(port.value) || 443,
          enabled: enabled.checked,
          check_interval: interval.value.trim(),
          dial_addr: dial.value.trim(),
          client_cert_id: clientSel.value ? clientSel.value : null,
        };
        if (await act(form.querySelector('button[type=submit]'),
          () => api('PATCH', '/monitor/endpoints/' + ep.id, body), 'Endpoint saved')) {
          editHost.replaceChildren();
          refresh();
        }
      });
      editHost.replaceChildren(h('div', {class: 'editor-panel'},
        h('div', {class: 'card-head'}, h('h3', null, 'Edit ' + ep.host + ':' + ep.port)),
        form));
      editHost.scrollIntoView({behavior: 'smooth', block: 'nearest'});
    }

    await refresh();
  };

  // ---- account

  pages.account = async function (root) {
    const me = await api('GET', '/auth/me');
    const self = me.user;
    const force = !!self.must_change_password;
    const setId = force ? '' : (new URLSearchParams(location.search).get('set') || '');
    let u = self;
    let adminSet = false;
    if (setId && setId !== self.id) {
      if (!IS_ADMIN) {
        toast('Administrators only', 'error');
        location.href = '/account';
        return;
      }
      try {
        u = await api('GET', '/users/' + setId);
        adminSet = true;
      } catch (e) {
        toast(errMsg(e), 'error');
        location.href = '/users';
        return;
      }
    }

    const kids = [];
    if (force) {
      kids.push(h('div', {class: 'banner warn'},
        'You must set a new password before using TLS herd. You will be signed out afterwards.'));
    } else if (adminSet) {
      kids.push(h('div', {class: 'banner warn'},
        'Setting a new password for ' + u.login + '. Their existing sessions will end.'));
    }
    const fields = [];
    if (!force && !adminSet) {
      fields.push(field('Current password', input('old_password', '', {type: 'password', required: true, autocomplete: 'current-password'})));
    }
    fields.push(
      field('New password', input('new_password', '', {type: 'password', required: true, minlength: 8, autocomplete: 'new-password'}), 'At least 8 characters.'),
      field('Confirm new password', input('new_password_confirm', '', {type: 'password', required: true, minlength: 8, autocomplete: 'new-password'})));
    fields.push(h('p', null,
      h('button', {type: 'submit', class: 'primary'}, adminSet || force ? 'Set password' : 'Change password'),
      adminSet ? [' ', h('a', {href: '/users', class: 'btn'}, 'Back to users')] : null));
    const form = h('form', null, ...fields);
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (form.new_password.value !== form.new_password_confirm.value) {
        toast('New passwords do not match.', 'error');
        return;
      }
      if (adminSet) {
        if (await act(form.querySelector('button'), () => api('POST', '/users/' + u.id + '/reset-password', {password: form.new_password.value}),
          'Password set; existing sessions ended')) {
          setTimeout(() => { location.href = '/users'; }, 800);
        }
        return;
      }
      const body = {new_password: form.new_password.value};
      if (!force) body.old_password = form.old_password.value;
      if (await act(form.querySelector('button'), () => api('POST', '/auth/password', body), 'Password changed')) {
        setTimeout(() => { location.href = '/login'; }, 800);
      }
    });
    const kv = [
      h('dt', null, 'Login'), h('dd', null, u.login),
    ];
    if (adminSet) {
      kv.push(h('dt', null, 'Name'), h('dd', null, u.display_name || '—'));
    }
    kv.push(
      h('dt', null, 'Role'), h('dd', null, badge(u.role)),
      h('dt', null, 'Last login'), h('dd', null, fmt(u.last_login_at)));
    const profileBits = [h('dl', {class: 'kv'}, ...kv)];
    if (!adminSet) {
      const nameIn = input('display_name', u.display_name || '', {required: true, maxlength: 128});
      const nameForm = h('form', {class: 'row'},
        field('Display name', nameIn),
        h('button', {type: 'submit', class: 'primary'}, 'Save name'));
      nameForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const name = nameIn.value.trim();
        if (!name) {
          toast('Display name must not be empty.', 'error');
          return;
        }
        await act(nameForm.querySelector('button'), async () => {
          const saved = await api('PATCH', '/users/' + u.id, {display_name: name});
          const link = document.getElementById('account-link');
          if (link && saved && saved.display_name) {
            link.textContent = saved.display_name;
            link.title = (saved.login || u.login) + ' (' + (saved.role || u.role) + ')';
          }
          u.display_name = saved.display_name;
        }, 'Name saved');
      });
      profileBits.push(nameForm);
    }
    kids.push(
      section('Profile', ...profileBits),
      section(force || adminSet ? 'Set a new password' : 'Change password', form));
    root.replaceChildren(...kids);
  };

  // ---- notification settings (admin)

  pages['notify-settings'] = async function (root) {
    if (!IS_ADMIN) { root.replaceChildren(h('p', {class: 'error'}, 'Admin only')); return; }
    const cfg = await api('GET', '/settings/notifications') || {};
    const smtp = cfg.smtp || {};
    const tg = cfg.telegram || {};
    const worker = cfg.worker || {};
    const host = h('input', {value: smtp.host || ''});
    const port = h('input', {type: 'number', value: smtp.port || 587});
    const user = h('input', {value: smtp.username || ''});
    const pass = h('input', {type: 'password', value: smtp.password || '', placeholder: 'unchanged if blank'});
    const from = h('input', {value: smtp.from || ''});
    const tls = select('tls', [['starttls', 'STARTTLS'], ['tls', 'TLS'], ['none', 'None']], smtp.tls || 'starttls');
    const bot = h('input', {type: 'password', value: tg.bot_token || '', placeholder: 'unchanged if blank'});
    const interval = h('input', {value: worker.interval || '15s'});
    const batch = h('input', {type: 'number', value: worker.batch || 50});
    const maxA = h('input', {type: 'number', value: worker.max_attempts || 8});

    const testChannel = select('ch', [['email', 'Email'], ['telegram', 'Telegram'], ['webhook', 'Webhook']], 'email');
    const testFields = h('div', {class: 'row row-top'});
    const testAddress = h('input', {placeholder: 'recipient@example.com'});
    const testChatID = h('input', {placeholder: 'telegram chat id'});
    const testURL = h('input', {placeholder: 'https://hooks.example/…'});
    const testMethod = select('method',
      [['POST', 'POST'], ['PUT', 'PUT'], ['PATCH', 'PATCH'], ['GET', 'GET']], 'POST');
    const testHeaders = h('textarea', {rows: 3, placeholder: 'Authorization: Bearer …\nX-Custom: value'});
    const testSecret = h('input', {placeholder: 'HMAC secret (optional)'});

    function syncTestFields() {
      const ch = testChannel.value;
      if (ch === 'email') {
        testFields.replaceChildren(field('Address', testAddress));
      } else if (ch === 'telegram') {
        testFields.replaceChildren(field('Chat ID', testChatID));
      } else {
        testFields.replaceChildren(
          field('URL', testURL),
          field('Method', testMethod),
          field('Headers', testHeaders, 'One Header: value per line'),
          field('Secret', testSecret, 'HMAC-SHA256 as X-Tlsherd-Signature'));
      }
    }
    testChannel.addEventListener('change', syncTestFields);
    syncTestFields();

    const saveBtn = button('Save', async (b) => {
      await act(b, () => api('PUT', '/settings/notifications', {
        smtp: {host: host.value.trim(), port: Number(port.value) || 587, username: user.value.trim(),
          password: pass.value, from: from.value.trim(), tls: tls.value},
        telegram: {bot_token: bot.value},
        worker: {interval: interval.value.trim() || '15s', batch: Number(batch.value) || 50,
          max_attempts: Number(maxA.value) || 8},
      }), 'Settings saved');
    }, 'primary');

    root.replaceChildren(
      section('SMTP', h('div', {class: 'row'},
        field('Host', host), field('Port', port), field('Username', user),
        field('Password', pass), field('From', from), field('TLS', tls))),
      section('Telegram', field('Bot token', bot)),
      section('Webhook',
        h('p', {class: 'help'},
          'Webhook destinations are configured per account: URL, HTTP method, optional headers, ',
          'and optional HMAC secret (', code('X-Tlsherd-Signature'), '). Add them under ',
          link('/notification-accounts', 'Notification accounts'),
          '. Delivery outcomes appear on ', link('/events', 'Events'),
          ' as ', code('notification.sent'), ' / ', code('notification.failed'),
          ' / ', code('notification.skipped'), '.')),
      section('Worker',
        h('div', {class: 'row'},
          field('Interval', interval), field('Batch', batch), field('Max attempts', maxA)),
        h('p', {class: 'stack-gap'}, saveBtn)),
      section('Send test',
        h('div', {class: 'row'}, field('Channel', testChannel)),
        h('div', {class: 'stack-gap'}, testFields),
        h('p', {class: 'stack-gap'}, button('Send test', async (b) => {
          const ch = testChannel.value;
          let config = {};
          if (ch === 'email') config = {address: testAddress.value.trim()};
          else if (ch === 'telegram') config = {chat_id: testChatID.value.trim()};
          else {
            config = {
              url: testURL.value.trim(),
              method: testMethod.value,
              headers: parseHeaderLines(testHeaders.value),
              secret: testSecret.value.trim(),
            };
          }
          await act(b, () => api('POST', '/settings/notifications/test', {channel: ch, config}), 'Test sent');
        }))),
      h('p', {class: 'muted'}, 'Manage recipients under ', link('/notification-accounts', 'Notification accounts'), '.'));
  };

  // ---- notification accounts (admin)

  pages['notify-accounts'] = async function (root) {
    if (!IS_ADMIN) { root.replaceChildren(h('p', {class: 'error'}, 'Admin only')); return; }
    const state = {limit: 25, offset: 0};
    const sort = {key: 'name', dir: 1, type: 'text'};
    let accountsCache = [];
    const list = h('div', null);
    const pager = pagerBar(state, () => renderList());
    root.replaceChildren(
      h('div', {class: 'toolbar'},
        button('New account', () => { location.href = '/notification-accounts/new'; }, 'primary'),
        button('Refresh', () => refresh()),
        link('/settings/notifications', 'Channel settings →')),
      section('Notification accounts', pager.bar, list));
    const cols = [
      {label: 'Name', key: 'name', type: 'text'},
      {label: 'Enabled', key: 'enabled', type: 'text'},
      {label: 'Allow all', key: 'allow_all', type: 'text'},
      {label: 'Managed', key: 'managed', type: 'text'},
      {label: 'Types', key: 'types', type: 'number'},
      {label: 'Timezone', key: 'timezone', type: 'text'},
      {label: ''},
    ];
    function renderList() {
      const sorted = sortItems(accountsCache, sort, (a, key) => {
          if (key === 'name') return a.name || '';
          if (key === 'enabled') return a.enabled ? 'yes' : 'no';
          if (key === 'allow_all') return a.allow_all ? 'all' : String((a.scopes || []).length);
          if (key === 'managed') return a.include_managed ? 'yes' : 'no';
          if (key === 'types') return (a.event_types || []).length;
          if (key === 'timezone') return a.timezone || 'UTC';
          return '';
        });
      const page = pageItems(sorted, state);
      pager.update(page.length, sorted.length);
      list.replaceChildren(table(cols, page.map((a) => [
          link('/notification-accounts/' + a.id, a.name),
          a.enabled ? badge('yes', 'ok') : badge('no', 'bad'),
          a.allow_all ? badge('all') : muted((a.scopes || []).length + ' scopes'),
          a.include_managed ? badge('yes', 'ok') : muted('no'),
          muted((a.event_types || []).length + ' types'),
          code(a.timezone || 'UTC'),
          button('Delete', async (b) => {
            if (!confirm('Delete notification account “' + a.name + '”?')) return;
            if (await act(b, () => api('DELETE', '/notification-accounts/' + a.id), 'Deleted')) refresh();
          }, 'danger'),
        ]), 'No notification accounts yet.', {
          sort,
          onSort(key, type) { applySortClick(sort, key, type); state.offset = 0; renderList(); },
        }));
    }
    async function refresh() {
      accountsCache = (await api('GET', '/notification-accounts')) || [];
      renderList();
    }
    await refresh();
  };

  pages['notify-account-new'] = async function (root) {
    return pages['notify-account'](root);
  };

  pages['notify-account'] = async function (root) {
    if (!IS_ADMIN) { root.replaceChildren(h('p', {class: 'error'}, 'Admin only')); return; }
    const isNew = PAGE === 'notify-account-new' || !ID || ID === 'new';
    const [typesMeta, domains, groups, servers, managedCerts] = await Promise.all([
      api('GET', '/notification-event-types'),
      api('GET', '/domains'),
      api('GET', '/groups'),
      api('GET', '/servers'),
      api('GET', '/managed-certificates').catch(() => []),
    ]);
    let acc = {
      name: '', enabled: true, allow_all: false, include_managed: false,
      event_types: (typesMeta && typesMeta.defaults) || [],
      timezone: 'UTC', window_days: [1, 2, 3, 4, 5, 6, 7],
      window_from: '00:00', window_to: '24:00', scopes: [],
    };
    let dests = [];
    if (!isNew) {
      acc = await api('GET', '/notification-accounts/' + ID);
      dests = (await api('GET', '/notification-accounts/' + ID + '/destinations')) || [];
    }

    const name = h('input', {value: acc.name || ''});
    const enabled = h('input', {type: 'checkbox', checked: !!acc.enabled});
    const allowAll = h('input', {type: 'checkbox', checked: !!acc.allow_all});
    const includeManaged = h('input', {type: 'checkbox', checked: !!acc.include_managed});
    const tz = timezonePicker(acc.timezone || 'UTC');
    const from = h('input', {value: acc.window_from || '00:00'});
    const to = h('input', {value: acc.window_to || '24:00'});
    const dayPicker = searchableMultiSelect({
      options: DAYS.map(([n, lab]) => ({id: String(n), label: lab})),
      selectedIds: (acc.window_days || []).map(String),
      label: 'Working days',
    });
    const allTypes = (typesMeta && typesMeta.types) || [];
    const typePicker = searchableMultiSelect({
      options: allTypes.map((t) => ({id: t, label: t})),
      selectedIds: acc.event_types || [],
      label: 'Event types',
    });
    const scopeSel = new Set((acc.scopes || []).map((s) => s.kind + ':' + s.target_id));
    const selectedOf = (kind, items) => items.filter((it) => scopeSel.has(kind + ':' + it.id)).map((it) => it.id);
    const domainItems = (domains || []).map((d) => ({id: d.id, label: d.fqdn}));
    const groupItems = (groups || []).map((g) => ({id: g.id, label: g.name}));
    const serverItems = (servers || []).map((s) => ({id: s.id, label: s.display_name || s.id}));
    const managedItems = (managedCerts || []).map((m) => ({id: m.id, label: (m.display_name || m.name) + ' (' + m.kind + ')'}));
    const domainScopes = searchableMultiSelect({options: domainItems, selectedIds: selectedOf('domain', domainItems), label: 'Domains'});
    const groupScopes = searchableMultiSelect({options: groupItems, selectedIds: selectedOf('group', groupItems), label: 'Groups'});
    const serverScopes = searchableMultiSelect({options: serverItems, selectedIds: selectedOf('server', serverItems), label: 'Servers'});
    const managedScopes = searchableMultiSelect({options: managedItems, selectedIds: selectedOf('managed_cert', managedItems), label: 'Managed certificates'});

    const destBox = h('div', null);

    function destSummary(d) {
      const cfg = d.config || {};
      if (d.channel === 'email') return cfg.address || '';
      if (d.channel === 'telegram') return cfg.chat_id || '';
      const method = (cfg.method || 'POST').toUpperCase();
      let s = method + ' ' + (cfg.url || '');
      const n = cfg.headers ? Object.keys(cfg.headers).length : 0;
      if (n) s += ' · ' + n + ' header' + (n === 1 ? '' : 's');
      if (cfg.secret) s += ' · signed';
      return s;
    }

    function renderDests() {
      destBox.replaceChildren(
        table(['Channel', 'Config', 'Enabled', ''],
          dests.map((d) => {
            return [
              code(d.channel), muted(destSummary(d)),
              d.enabled ? badge('yes', 'ok') : badge('no'),
              isNew ? '' : button('Remove', async (b) => {
                if (await act(b, () => api('DELETE', '/notification-accounts/' + ID + '/destinations/' + d.id), 'Removed')) {
                  dests = dests.filter((x) => x.id !== d.id);
                  renderDests();
                }
              }, 'danger'),
            ];
          }), 'No destinations yet.'),
        isNew ? muted('Save the account first, then add destinations.') : addDestForm());
    }

    function addDestForm() {
      const ch = select('ch', [['email', 'Email'], ['telegram', 'Telegram'], ['webhook', 'Webhook']], 'email');
      const fields = h('div', {class: 'row row-top'});
      const address = h('input', {placeholder: 'recipient@example.com'});
      const chatID = h('input', {placeholder: 'telegram chat id'});
      const url = h('input', {placeholder: 'https://hooks.example/…'});
      const method = select('method',
        [['POST', 'POST'], ['PUT', 'PUT'], ['PATCH', 'PATCH'], ['GET', 'GET']], 'POST');
      const headers = h('textarea', {rows: 3, placeholder: 'Authorization: Bearer …\nX-Custom: value'});
      const secret = h('input', {placeholder: 'HMAC secret (optional)'});

      function syncFields() {
        const channel = ch.value;
        if (channel === 'email') {
          fields.replaceChildren(field('Address', address));
        } else if (channel === 'telegram') {
          fields.replaceChildren(field('Chat ID', chatID));
        } else {
          fields.replaceChildren(
            field('URL', url),
            field('Method', method),
            field('Headers', headers, 'One Header: value per line'),
            field('Secret', secret, 'HMAC-SHA256 as X-Tlsherd-Signature'));
        }
      }
      ch.addEventListener('change', syncFields);
      syncFields();

      return h('div', null,
        h('div', {class: 'row'}, field('Channel', ch)),
        h('div', {class: 'stack-gap'}, fields),
        h('p', {class: 'stack-gap'}, button('Add destination', async (b) => {
          const channel = ch.value;
          let config = {};
          if (channel === 'email') config = {address: address.value.trim()};
          else if (channel === 'telegram') config = {chat_id: chatID.value.trim()};
          else {
            config = {
              url: url.value.trim(),
              method: method.value,
              headers: parseHeaderLines(headers.value),
              secret: secret.value.trim(),
            };
          }
          let created = null;
          if (await act(b, async () => {
            created = await api('POST', '/notification-accounts/' + ID + '/destinations',
              {channel, config, enabled: true});
          }, 'Destination added')) {
            dests.push(created);
            address.value = '';
            chatID.value = '';
            url.value = '';
            method.value = 'POST';
            headers.value = '';
            secret.value = '';
            renderDests();
          }
        }, 'primary')));
    }

    renderDests();

    async function save(b) {
      const body = {
        name: name.value.trim(),
        enabled: enabled.checked,
        allow_all: allowAll.checked,
        include_managed: includeManaged.checked,
        event_types: typePicker.values(),
        timezone: tz.value(),
        window_days: dayPicker.values().map(Number),
        window_from: from.value.trim() || '00:00',
        window_to: to.value.trim() || '24:00',
        scopes: []
          .concat(domainScopes.values().map((id) => ({kind: 'domain', target_id: id})))
          .concat(groupScopes.values().map((id) => ({kind: 'group', target_id: id})))
          .concat(serverScopes.values().map((id) => ({kind: 'server', target_id: id})))
          .concat(managedScopes.values().map((id) => ({kind: 'managed_cert', target_id: id}))),
      };
      if (isNew) {
        let created = null;
        if (await act(b, async () => {
          created = await api('POST', '/notification-accounts', body);
        }, 'Account created')) {
          if (created && created.id) location.href = '/notification-accounts/' + created.id;
        }
      } else {
        if (await act(b, () => api('PUT', '/notification-accounts/' + ID, body), 'Saved')) {
          location.reload();
        }
      }
    }

    root.replaceChildren(
      h('p', null, link('/notification-accounts', '← All accounts')),
      section(isNew ? 'New notification account' : 'Edit notification account',
        h('div', null,
          field('Name', name),
          h('label', {class: 'check'}, enabled, 'Enabled'),
          h('label', {class: 'check'}, allowAll, 'Allow all (still filtered by event type)'),
          h('label', {class: 'check'}, includeManaged, 'Include managed certificates'),
          h('p', {class: 'help'},
            'Managed cert events need this flag. With Allow all: every managed cert. Otherwise: explicit managed-cert scopes, or domain/group scopes that cover a linked domain.'),
          field('Timezone', tz.node),
          h('div', null, h('strong', null, 'Working days'), dayPicker.node),
          h('div', {class: 'row'}, field('From', from), field('To', to)),
          h('div', null, h('strong', null, 'Event types'), typePicker.node),
          h('div', null, h('strong', null, 'Scopes'),
            h('p', {class: 'muted small'}, 'Ignored when Allow all is on (except managed still needs Include managed).'),
            h('h3', null, 'Domains'), domainScopes.node,
            h('h3', null, 'Groups'), groupScopes.node,
            h('h3', null, 'Servers'), serverScopes.node,
            h('h3', null, 'Managed certificates'), managedItems.length ? managedScopes.node : muted('No managed certificates.')),
          btns(button('Save', save, 'primary'),
            isNew ? null : button('Delete', async (b) => {
              if (!confirm('Delete this account?')) return;
              if (await act(b, () => api('DELETE', '/notification-accounts/' + ID), 'Deleted')) {
                location.href = '/notification-accounts';
              }
            }, 'danger')))),
      section('Destinations', destBox));
  };

  // -------------------------------------------------------------- theme

  function currentTheme() {
    const t = document.documentElement.getAttribute('data-theme');
    return t === 'dark' ? 'dark' : 'light';
  }

  function syncThemeToggle() {
    const btn = document.getElementById('theme-toggle');
    if (!btn) return;
    const dark = currentTheme() === 'dark';
    btn.classList.toggle('is-dark', dark);
    btn.setAttribute('aria-pressed', dark ? 'true' : 'false');
    btn.title = dark ? 'Switch to light theme' : 'Switch to dark theme';
    btn.setAttribute('aria-label', btn.title);
  }

  async function setTheme(theme, opts) {
    const next = theme === 'dark' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', next);
    syncThemeToggle();
    if (opts && opts.persist && document.body.dataset.themeUser) {
      await api('PATCH', '/auth/me', {theme: next});
    }
  }

  function initTheme() {
    syncThemeToggle();
    const btn = document.getElementById('theme-toggle');
    if (!btn) return;
    btn.addEventListener('click', async () => {
      if (btn.disabled) return;
      const next = currentTheme() === 'dark' ? 'light' : 'dark';
      btn.disabled = true;
      try {
        await setTheme(next, {persist: true});
      } catch (e) {
        toast(errMsg(e), 'error');
        syncThemeToggle();
      } finally {
        btn.disabled = false;
      }
    });
  }

  // -------------------------------------------------------------- nav

  const NAV_COLLAPSE_KEY = 'tlsherd.nav.collapsed';

  function initNav() {
    const sidebar = document.getElementById('sidebar');
    if (!sidebar) return;

    const collapseBtn = document.getElementById('nav-collapse');
    const menuBtn = document.getElementById('nav-menu');
    const backdrop = document.getElementById('nav-backdrop');

    function collapsedPref() {
      const v = localStorage.getItem(NAV_COLLAPSE_KEY);
      if (v === null) return true; // first visit: collapsed
      return v === '1';
    }
    function apply() {
      const isCollapsed = collapsedPref();
      document.body.classList.toggle('nav-collapsed', isCollapsed);
      if (collapseBtn) {
        collapseBtn.setAttribute('aria-label', isCollapsed ? 'Expand sidebar' : 'Collapse sidebar');
        collapseBtn.title = isCollapsed ? 'Expand' : 'Collapse';
      }
    }
    function setOpen(open) {
      document.body.classList.toggle('nav-open', open);
      if (menuBtn) menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      if (backdrop) backdrop.hidden = !open;
    }

    apply();
    setOpen(false);

    if (collapseBtn) {
      collapseBtn.addEventListener('click', () => {
        localStorage.setItem(NAV_COLLAPSE_KEY, collapsedPref() ? '0' : '1');
        apply();
      });
    }
    if (menuBtn) {
      menuBtn.addEventListener('click', () => {
        setOpen(!document.body.classList.contains('nav-open'));
      });
    }
    if (backdrop) {
      backdrop.addEventListener('click', () => setOpen(false));
    }
    document.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape') setOpen(false);
    });
    sidebar.querySelectorAll('a.nav-link').forEach((a) => {
      a.addEventListener('click', () => setOpen(false));
    });
  }

  // -------------------------------------------------------------- boot

  document.body.addEventListener('htmx:configRequest', (ev) => {
    ev.detail.headers['X-CSRF-Token'] = cookie('tlsherd_csrf');
  });
  document.body.addEventListener('htmx:afterRequest', (ev) => {
    if (ev.detail.elt && ev.detail.elt.id === 'logout') location.href = '/login';
  });

  async function boot() {
    initTheme();
    initNav();
    const run = pages[PAGE];
    if (!run) return;
    const root = document.getElementById('view');
    try {
      await run(root);
    } catch (e) {
      if (root) root.replaceChildren(h('p', {class: 'error'}, errMsg(e)));
    }
  }

  boot();
})();
