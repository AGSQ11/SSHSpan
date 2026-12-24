/**
 * sftp-list.js - the rows of a file list.
 * ---------------------------------------------------------------------------
 * One list (sftpListCreate), which both panes use: it sorts and draws the
 * entries it is given, keeps the selection and the current row, and turns keys
 * and clicks into calls of the pane that owns it. It calls no backend and knows
 * no tab: what opening, renaming or deleting an entry means is the pane's
 * (sftp.js). Above it, the windowed drawing of long lists, and sftpPlacer.
 *
 * Loaded dynamically by app.js just before sftp.js.
 */

'use strict';

// ─── windowed rendering ─────────────────────────────────────────────────────
//
// Below the threshold, just render every row - simplest, and correct for the
// overwhelming common case. Above it, keep only the scrolled window of rows
// (plus a buffer) mounted, framed by up to two spacer <tr>s that hold the
// scrollbar's total height. Row height is measured off the first real row
// actually rendered (font/zoom-dependent) rather than assumed, with a fallback
// constant for the very first paint. No absolute positioning, no library -
// just two spacers.

const SFTP_VIRTUALIZE_THRESHOLD = 300;
const SFTP_ROW_BUFFER = 8;
const SFTP_DEFAULT_ROW_H = 31;
/// How far the row height may be off, in px, before it is corrected. WebKitGTK's
/// rows are 33: two off the default, which adds up over a long folder.
const SFTP_ROW_H_SLACK = 0.5;

/// Where a list is scrolled to, and a way back there once its rows have been
/// replaced. Inside a size container (.sftp-pane and those around it, for the
/// container queries in styles.css) WebKitGTK lays the box out empty first,
/// which scrolls it to its top left: a refresh lost the place, and a long
/// folder, drawn again on every scroll, could not be scrolled at all.
function sftpHoldScroll(wrap) {
  const top = wrap.scrollTop;
  const left = wrap.scrollLeft;
  return () => {
    if (wrap.scrollTop !== top) wrap.scrollTop = top;
    if (wrap.scrollLeft !== left) wrap.scrollLeft = left;
  };
}

/// Render `entries` into `tbody`. `buildRowFn(entry, index)` builds one <tr>;
/// `colCount` sizes the spacer rows' single spanning <td>; `onDrawn`, when
/// given, runs each time rows were drawn - on a scroll too.
function sftpRenderRows(tbody, entries, buildRowFn, colCount, onDrawn) {
  const wrap = tbody.closest('.sftp-tablewrap');
  if (entries.length <= SFTP_VIRTUALIZE_THRESHOLD) {
    sftpTeardownWindow(tbody);
    const restoreScroll = sftpHoldScroll(wrap);
    tbody.innerHTML = '';
    const frag = document.createDocumentFragment();
    entries.forEach((e, i) => frag.appendChild(buildRowFn(e, i)));
    tbody.appendChild(frag);
    restoreScroll();
    if (onDrawn) onDrawn();
    return;
  }
  let win = tbody._sftpWin;
  if (!win) {
    win = tbody._sftpWin = { rowH: SFTP_DEFAULT_ROW_H };
    win.onScroll = () => sftpReflowWindow(tbody);
    wrap.addEventListener('scroll', win.onScroll);
    if (typeof ResizeObserver !== 'undefined') {
      win.ro = new ResizeObserver(() => sftpReflowWindow(tbody));
      win.ro.observe(wrap);
    }
  }
  win.entries = entries;
  win.buildRowFn = buildRowFn;
  win.colCount = colCount;
  win.onDrawn = onDrawn;
  win.lastRange = null; // force a full rebuild of the visible slice
  sftpReflowWindow(tbody);
}

function sftpTeardownWindow(tbody) {
  const win = tbody._sftpWin;
  if (!win) return;
  const wrap = tbody.closest('.sftp-tablewrap');
  if (wrap && win.onScroll) wrap.removeEventListener('scroll', win.onScroll);
  if (win.ro) win.ro.disconnect();
  tbody._sftpWin = null;
}

function sftpMakeSpacerRow(heightPx, colCount) {
  const tr = document.createElement('tr');
  tr.className = 'sftp-winspacer';
  tr.style.height = heightPx + 'px';
  const td = document.createElement('td');
  td.colSpan = colCount || 1;
  tr.appendChild(td);
  return tr;
}

/// `measured`: called again with the row height just measured.
function sftpReflowWindow(tbody, measured) {
  const win = tbody._sftpWin;
  const wrap = tbody.closest('.sftp-tablewrap');
  if (!win || !wrap) return;
  const entries = win.entries;
  const total = entries.length;
  const viewportH = wrap.clientHeight || 400;
  let start = Math.floor(wrap.scrollTop / win.rowH) - SFTP_ROW_BUFFER;
  let end = Math.ceil((wrap.scrollTop + viewportH) / win.rowH) + SFTP_ROW_BUFFER;
  start = Math.max(0, start);
  end = Math.min(total, Math.max(start, end));
  if (win.lastRange && win.lastRange.start === start && win.lastRange.end === end) return;
  win.lastRange = { start, end };

  const restoreScroll = sftpHoldScroll(wrap);
  tbody.innerHTML = '';
  const topH = start * win.rowH;
  const bottomH = (total - end) * win.rowH;
  if (topH > 0) tbody.appendChild(sftpMakeSpacerRow(topH, win.colCount));
  const frag = document.createDocumentFragment();
  for (let i = start; i < end; i++) frag.appendChild(win.buildRowFn(entries[i], i));
  tbody.appendChild(frag);
  // Re-measure on EVERY reflow, not just the first: a UI-scale change alters
  // row heights while the cached win.rowH kept the old pixel math (jumpy
  // scrollbar, blank stretches) until the panel was rebuilt. Only a real
  // deviation re-runs the windowing with the corrected height, once.
  const first = measured ? null : tbody.querySelector('tr.sftp-entry');
  if (first) {
    const h = first.getBoundingClientRect().height;
    if (h > 4 && Math.abs(h - win.rowH) > SFTP_ROW_H_SLACK) {
      win.rowH = h;
      win.lastRange = null;
      restoreScroll();
      sftpReflowWindow(tbody, true);
      return;
    }
  }
  if (bottomH > 0) tbody.appendChild(sftpMakeSpacerRow(bottomH, win.colCount));
  restoreScroll();
  if (win.onDrawn) win.onDrawn();
}

/// The one row of a list with nothing to show: why it is blank. It is no
/// .sftp-entry, so it is not selected, counted, dragged or a stop for the
/// keyboard, and a right click or a drop on it is one on the empty area.
function sftpAddEmptyRow(tbody, text, colCount) {
  const tr = document.createElement('tr');
  tr.className = 'sftp-emptyrow';
  const td = document.createElement('td');
  td.colSpan = colCount;
  // Centred in the pane, not in a table that may be wider (styles.css).
  const span = document.createElement('span');
  span.textContent = text;
  td.appendChild(span);
  tr.appendChild(td);
  tbody.appendChild(tr);
}

/// Make `place`, which scrolls `wrap` for a folder just opened, wait if it has
/// to. A list that is not on screen (its tab is behind another) cannot be
/// scrolled: that is done when it is.
function sftpPlacer(wrap, place) {
  let unplaced = false;
  const run = () => {
    unplaced = !wrap.clientHeight;
    if (!unplaced) place();
  };
  new ResizeObserver(() => { if (unplaced) run(); }).observe(wrap);
  return run;
}

// ─── the list ───────────────────────────────────────────────────────────────

/// The first row of a folder that has a parent: the way up. A thing of its
/// own, not an entry named "..", so nothing on the disk or the server can pass
/// for it, and what works on entries never meets it.
const SFTP_UP_ROW = Object.freeze({ up: true });

const sftpNameCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'accent' });

/// Names as people order them: image2 before image10, without regard to case.
/// Two that differ in nothing else still have one order.
///
/// The Collator is slow for numbers: it doubled the time to open 20,000 files.
/// So two names that first differ inside a number are compared by it here. Not
/// next to a character other than printable ASCII: it may be a digit as well.
function sftpCompareNames(a, b) {
  const digit = (s, i) => { const c = s.charCodeAt(i); return c > 47 && c < 58; };
  const odd = (s, i) => { const c = s.charCodeAt(i); return c < 32 || c > 126; }; // not past the end: NaN
  let at = 0;
  while (at < a.length && a[at] === b[at]) at++;
  let from = at, endA = at, endB = at;
  while (digit(a, from - 1)) from--;
  while (digit(a, endA)) endA++;
  while (digit(b, endB)) endB++;
  if (endA > from && endB > from && Math.max(endA, endB) > at && !odd(a, from - 1) && !odd(a, endA) && !odd(b, endB)) {
    if (endA === endB) return a.charCodeAt(at) - b.charCodeAt(at);
    if (a[from] !== '0' && b[from] !== '0') return endA - endB; // the longer number is the larger
  }
  return sftpNameCollator.compare(a, b) || (a < b ? -1 : a > b ? 1 : 0);
}

/// Make a list. It draws into `wrap`, which the pane places; the pane gives
/// `tbody` its id before the first entries (the rows' ids are made from it).
///
///   o.label          what assistive tools call it
///   o.columns        [{ key, label, cell(entry) -> <td>, compare(a, b),
///                    className }]; "name" comes first and needs no compare
///   o.sort           { key, desc }, shared with the pane: the order
///   o.withFolders(e) whether an entry sorts with the folders
///   o.selected       a Set, shared with the pane: the names selected
///   o.hasUp()        whether the folder has a parent, and so a ".." row
///   o.emptyText()    what a list with no entry says
///   o.rowClass(e), o.rowTitle(e)   a class and a tooltip for a row, or ''
///   o.onKey(ev)             optional: a key the pane has a use for, ahead of
///                           the list's own; true when it took it
///   o.onOpen(entries, chosen)   Enter or a double-click: what it is about, and
///                           whether the user chose it, by a selection or a
///                           click, or the keyboard is merely on it
///   o.onUp()                the way up: ".." opened, Backspace, Alt+Up
///   o.onMenu(x, y, entry)   the menu, of an entry or (null) of the folder
///   o.onRename(entry), o.onDelete(entries)   F2, Delete
///   o.onChange()            the selection changed
///   o.covered()             whether a dialog is open: keys are not the list's
///
/// The box that scrolls is the list's one Tab stop and holds the focus itself;
/// aria-activedescendant names the row the keyboard is on (the current row). So
/// a redraw, which replaces the rows, cannot lose the focus, and nothing here
/// ever has to take it.
function sftpListCreate(o) {
  const wrap = document.createElement('div');
  wrap.className = 'sftp-tablewrap';
  wrap.tabIndex = 0;
  wrap.setAttribute('role', 'grid');
  wrap.setAttribute('aria-label', o.label);
  wrap.setAttribute('aria-multiselectable', 'true');
  const table = document.createElement('table');
  table.className = 'sftp-table';
  // The grid is the box around it, so the table and its parts say what they
  // are in the grid.
  table.setAttribute('role', 'rowgroup');
  const thead = document.createElement('thead');
  const tbody = document.createElement('tbody');
  for (const part of [thead, tbody]) part.setAttribute('role', 'none');
  const headRow = document.createElement('tr');
  headRow.setAttribute('role', 'row');
  for (const c of o.columns) {
    const th = document.createElement('th');
    th.setAttribute('role', 'columnheader');
    th.dataset.sort = c.key;
    th.textContent = c.label;
    if (c.className) th.className = c.className;
    headRow.appendChild(th);
  }
  thead.appendChild(headRow);
  table.append(thead, tbody);
  wrap.appendChild(table);

  const { selected, sort } = o;
  let entries = []; // as the pane gave them
  let rows = [];    // as drawn: '..' first, then the entries in order
  let current = -1; // the index in `rows` of the current row
  let anchor = -1;  // ...and of the row a Shift range starts from
  let found = false; // whether typing put the keyboard there (toFirst), not the user
  let left = null;  // the row the keyboard was on before it was on none
  let ranks = new Map(); // name -> its place in the order of names

  /// What tells a row from the others, also after a refresh has replaced them.
  const keyOf = (row) => (row === SFTP_UP_ROW ? row : row.name);
  const entryAt = (i) => (rows[i] && rows[i] !== SFTP_UP_ROW ? rows[i] : null);
  const picked = () => rows.filter((r) => r !== SFTP_UP_ROW && selected.has(r.name));
  /// What Delete is about: the selection, or the current row when there is none.
  const chosen = () => (selected.size ? picked() : entryAt(current) ? [entryAt(current)] : []);
  /// What Enter is about: the selection, or a folder or link the keyboard is on.
  /// Not a file: the row it is on may have come there by itself, in the place
  /// of one that is gone, and a file nobody chose must not be sent. A selection
  /// made before typing found another row does not count either.
  const bySelection = () => selected.size > 0 && (!found || selected.has((entryAt(current) || {}).name));
  const opened = () => (bySelection() ? picked() : [entryAt(current)].filter((e) => e && (e.isDir || e.isLink)));

  // ── drawing ──
  function buildRow(row, i) {
    const tr = document.createElement('tr');
    tr._at = i;
    tr.id = tbody.id + '-' + i;
    tr.setAttribute('role', 'row');
    tr.setAttribute('aria-rowindex', String(i + 2)); // 1 is the header
    if (row === SFTP_UP_ROW) {
      tr.className = 'sftp-up';
      tr.title = 'Parent folder';
      tr.setAttribute('aria-label', 'Parent folder');
      const name = document.createElement('span');
      name.className = 'sftp-namewrap';
      name.append(sftpEntryIcon(true, false), '..');
      const td = document.createElement('td');
      td.colSpan = o.columns.length;
      td.appendChild(name);
      tr.appendChild(td);
    } else {
      tr.className = 'sftp-entry ' + (row.isDir ? 'sftp-dir' : 'sftp-file');
      const extra = o.rowClass(row);
      if (extra) tr.classList.add(extra);
      const title = o.rowTitle(row);
      if (title) tr.title = title;
      tr.dataset.isdir = row.isDir ? '1' : '0';
      tr.dataset.islink = row.isLink ? '1' : '0';
      tr.dataset.name = row.name;
      for (const c of o.columns) tr.appendChild(c.cell(row));
    }
    for (const td of tr.children) td.setAttribute('role', 'gridcell');
    return tr;
  }

  /// Show on the rows that are drawn which are selected and which is current.
  function paint() {
    let now = null;
    for (const tr of tbody.children) {
      if (tr._at === undefined) continue; // a spacer, the text of an empty list
      const entry = entryAt(tr._at);
      if (entry) {
        tr.classList.toggle('selected', selected.has(entry.name));
        tr.setAttribute('aria-selected', String(selected.has(entry.name)));
      }
      tr.classList.toggle('sftp-cur', tr._at === current);
      if (tr._at === current) now = tr;
    }
    if (now) wrap.setAttribute('aria-activedescendant', now.id);
    else wrap.removeAttribute('aria-activedescendant');
  }

  /// The selection changed, not the current row.
  function changed() {
    found = false;
    paint();
    o.onChange();
  }
  /// The current row changed, or something was done to it.
  function moved() {
    reveal(current);
    changed();
  }

  /// Put the entries in order. Descending is ascending the other way round, so
  /// the folders, first in one, are last in the other; ".." stays first. The
  /// order of the names is kept: most draws are of names there were before.
  function arrange() {
    if (entries.some((e) => !ranks.has(e.name))) {
      ranks = new Map(entries.map((e) => e.name).sort(sftpCompareNames).map((name, i) => [name, i]));
    }
    const col = o.columns.find((c) => c.key === sort.key);
    const dir = sort.desc ? -1 : 1;
    const sorted = entries.map((e) => ({ e, folder: !!o.withFolders(e), rank: ranks.get(e.name) }))
      .sort((a, b) => dir * (
        (b.folder - a.folder) || (col.compare ? col.compare(a.e, b.e) : 0) || a.rank - b.rank))
      .map((x) => x.e);
    rows = o.hasUp() ? [SFTP_UP_ROW, ...sorted] : sorted;
  }

  function paintHead() {
    for (const th of headRow.children) {
      const on = th.dataset.sort === sort.key;
      th.classList.toggle('sorted', on);
      th.classList.toggle('desc', on && sort.desc);
      if (on) th.setAttribute('aria-sort', sort.desc ? 'descending' : 'ascending');
      else th.removeAttribute('aria-sort');
    }
  }

  function draw() {
    wrap.setAttribute('aria-rowcount', String(rows.length + 1));
    sftpRenderRows(tbody, rows, buildRow, o.columns.length, paint);
    if (!entries.length) sftpAddEmptyRow(tbody, o.emptyText(), o.columns.length);
    o.onChange();
  }

  // ── the current row in view ──
  const rowDrawn = (i) => [...tbody.children].find((tr) => tr._at === i) || null;
  /// The header stays put over the top of the box, so rows show below it.
  const headHeight = () => thead.getBoundingClientRect().height;
  /// How far the drawn row `tr` is out of view: negative above, positive below.
  function outOfView(tr) {
    const r = tr.getBoundingClientRect();
    const top = wrap.getBoundingClientRect().top + wrap.clientTop;
    const above = r.top - (top + headHeight());
    return above < 0 ? above : Math.max(0, r.bottom - (top + wrap.clientHeight));
  }
  /// Within a pixel: a webview may scroll to whole ones only.
  const inView = (i) => { const tr = rowDrawn(i); return !!tr && Math.abs(outOfView(tr)) < 1; };
  function reveal(i) {
    const win = tbody._sftpWin;
    if (win && !rowDrawn(i)) { // bring its part of a long list up first
      const top = i * win.rowH;
      wrap.scrollTop = top < wrap.scrollTop ? top : top + win.rowH + headHeight() - wrap.clientHeight;
      sftpReflowWindow(tbody);
    }
    const tr = rowDrawn(i);
    const off = tr ? outOfView(tr) : 0;
    if (!off) return;
    wrap.scrollTop += off;
    if (win) sftpReflowWindow(tbody);
  }

  // ── selecting and moving ──
  function selectOnly(i) {
    selected.clear();
    if (entryAt(i)) selected.add(entryAt(i).name);
    current = anchor = i;
  }
  function toggle(i) {
    current = i;
    const entry = entryAt(i);
    if (!entry) return;
    anchor = i;
    if (!selected.delete(entry.name)) selected.add(entry.name);
  }
  /// Select from the start of the range to row `i`, along with the rest of the
  /// selection when `add`. ".." ends no range, unless it is the start as well:
  /// the entry below it does.
  function extendTo(i, add) {
    current = rows[i] === SFTP_UP_ROW && rows.length > 1 && i !== anchor ? i + 1 : i;
    if (!add) selected.clear();
    for (let k = Math.min(anchor, current); k <= Math.max(anchor, current); k++) {
      if (entryAt(k)) selected.add(entryAt(k).name);
    }
  }
  function selectAll() {
    for (const e of entries) selected.add(e.name);
    changed();
  }

  // ── keys ──
  /// One screen of rows, less the one that stays in view.
  const page = () => {
    const tr = tbody.firstElementChild;
    const h = (tbody._sftpWin && tbody._sftpWin.rowH) || (tr && tr.getBoundingClientRect().height) || SFTP_DEFAULT_ROW_H;
    return Math.max(1, Math.floor((wrap.clientHeight - headHeight()) / h) - 1);
  };
  function move(to, extend, keep) {
    if (!rows.length) return;
    const i = Math.max(0, Math.min(rows.length - 1, to));
    if (extend) {
      if (anchor < 0) anchor = current;
      extendTo(i, keep);
    } else if (keep) current = i;
    else selectOnly(i);
    moved();
  }
  /// The menu of row `i`. A row that is not selected becomes the selection, so
  /// the menu acts on what it was opened on.
  function menuFor(i, x, y) {
    const entry = entryAt(i);
    if (i >= 0) {
      if (entry && !selected.has(entry.name)) selectOnly(i);
      current = i;
      moved();
    }
    o.onMenu(x, y, entry);
  }
  /// Do what a key means here; false for one the list has no use for.
  function useKey(ev) {
    const mod = ev.ctrlKey || ev.metaKey;
    const to = {
      ArrowUp: () => current - 1, ArrowDown: () => current + 1, Home: () => 0, End: () => rows.length - 1,
      PageUp: () => current - page(), PageDown: () => current + page(),
    }[ev.key];
    if (to && !ev.altKey) { move(to(), ev.shiftKey, mod); return true; }
    if (mod && !ev.altKey && !ev.shiftKey) {
      if (ev.key === ' ') { toggle(current); moved(); return true; }
      if (ev.key.toLowerCase() === 'a') { selectAll(); return true; }
    }
    if (mod) return false;
    if (ev.key === 'ContextMenu' || (ev.key === 'F10' && ev.shiftKey)) {
      reveal(current);
      const row = (rowDrawn(current) || wrap).getBoundingClientRect();
      // From the list's edge: a row scrolled sideways begins outside it.
      menuFor(current, wrap.getBoundingClientRect().left + 12, row.top + 12);
      return true;
    }
    if (ev.shiftKey) return false;
    const act = ev.altKey ? { ArrowUp: o.onUp }[ev.key] : {
      Enter: () => { if (rows[current] === SFTP_UP_ROW) o.onUp(); else if (opened().length) o.onOpen(opened(), bySelection()); },
      Backspace: o.onUp,
      F2: () => { if (entryAt(current)) o.onRename(entryAt(current)); },
      Delete: () => { if (chosen().length) o.onDelete(chosen()); },
    }[ev.key];
    if (!act) return false;
    // A key held down counts once: Enter opened a folder, then its "..".
    if (!ev.repeat) act();
    return true;
  }
  wrap.addEventListener('keydown', (ev) => {
    // Typed ahead of a dialog that has yet to take the focus: not for the list.
    if (o.covered() || !((o.onKey && o.onKey(ev)) || useKey(ev))) return;
    ev.preventDefault();
    ev.stopPropagation(); // the page has uses of its own for keys (Escape, Ctrl+A)
  });

  // ── mouse ──
  /// The index of the row under the pointer, -1 beside them.
  const rowUnder = (ev) => {
    const tr = ev.target.closest('tbody tr');
    return tr && tr._at !== undefined ? tr._at : -1;
  };
  // A double-click is about its first click: the row that was clicked, which
  // may have been scrolled into view from under the pointer or moved by a
  // refresh, and the selection it was part of, which that click put out. There
  // is none when that click was not on a row of this folder: on a header, or on
  // a menu or a dialog over the list, which take the focus when they open.
  let first = null; // that click: { key, before }, the row and the names selected
  const firstClick = (ev) => {
    const row = rows[rowUnder(ev)];
    return row ? { key: keyOf(row), before: new Set(selected) } : null;
  };
  const rowOf = (click) => rows.findIndex((row) => keyOf(row) === click.key);
  wrap.addEventListener('blur', () => { first = null; });
  wrap.addEventListener('click', (ev) => {
    const th = ev.target.closest('th');
    if (th) { first = null; sortBy(th.dataset.sort); return; }
    if (ev.detail < 2 || ev.detail % 2) first = firstClick(ev); // else the second of a pair
    const i = first ? rowOf(first) : rowUnder(ev);
    if (i < 0) { selected.clear(); changed(); return; }
    if (ev.ctrlKey || ev.metaKey) toggle(i);
    else if (ev.shiftKey && anchor >= 0) extendTo(i, true);
    else selectOnly(i);
    moved();
  });
  wrap.addEventListener('dblclick', (ev) => {
    const click = ev.detail ? first : firstClick(ev); // no count: not from a mouse
    first = null;
    const row = click && rows[rowOf(click)];
    if (row === SFTP_UP_ROW) o.onUp();
    if (!row || row === SFTP_UP_ROW) return;
    if (click.before.has(row.name)) {
      for (const e of entries) if (click.before.has(e.name)) selected.add(e.name);
      changed();
    }
    o.onOpen(selected.has(row.name) ? picked() : [row], true);
  });
  wrap.addEventListener('contextmenu', (ev) => {
    ev.preventDefault(); // no webview menu anywhere in the list
    menuFor(rowUnder(ev), ev.clientX, ev.clientY);
  });

  // ── sorting ──
  function sortBy(key) {
    if (key === sort.key) sort.desc = !sort.desc; // another column keeps the direction
    else sort.key = key;
    paintHead();
    const on = rows[current];
    const from = rows[anchor];
    arrange();
    current = rows.indexOf(on);
    anchor = rows.indexOf(from);
    draw();
    reveal(current);
  }

  // ── what the pane calls ──
  /// Show the entries of the folder listed before, read again, or others of
  /// them. The current row, the start of a range, the selection and the scroll
  /// position stay; a current row that is gone passes to the next one that is
  /// not, and is brought into view only if it was in view. True when the
  /// keyboard was on no row (toFirst): it is back on the one it was on before.
  function update(next) {
    const none = !!left && current < 0;
    const seen = none || inView(current);
    const from = rows[anchor];
    left = rows[current] || left;
    const was = none ? [left] : rows;
    entries = next;
    arrange();
    const at = new Map(rows.map((row, i) => [keyOf(row), i]));
    for (const n of [...selected]) if (!at.has(n)) selected.delete(n);
    // The current row, then those below it, then those above it, nearest first.
    // If all are gone the first entry: nobody chose the way up.
    const kept = (row) => at.has(keyOf(row));
    const here = Math.max(0, current);
    const on = was.slice(here).find(kept) || was.slice(0, here).reverse().find((row) => row !== SFTP_UP_ROW && kept(row));
    current = on ? at.get(keyOf(on)) : was.length && entries.length ? rows.length - entries.length : 0;
    anchor = from && at.has(keyOf(from)) ? at.get(keyOf(from)) : -1;
    draw();
    if (seen) reveal(current);
    return none;
  }

  /// Show the entries of another folder: nothing is selected, and the current
  /// row is the entry called `on`, or the first one.
  function open(next, on) {
    selected.clear();
    first = null;
    entries = next;
    arrange();
    anchor = -1;
    current = Math.max(0, rows.findIndex((r) => r !== SFTP_UP_ROW && r.name === on));
    draw();
    place();
  }

  /// Put the keyboard on the first entry, not on "..", or on no row when there
  /// is none: nobody chose the way up. For entries the user finds by typing.
  /// Nothing is selected by it.
  function toFirst() {
    current = entries.length ? rows.length - entries.length : -1;
    anchor = -1;
    found = true;
    place();
    paint();
  }

  /// Scroll a folder just opened to its top, then to its current row.
  const place = sftpPlacer(wrap, () => {
    wrap.scrollTop = 0;
    reveal(current);
  });

  paintHead();
  return { wrap, tbody, open, update, toFirst, selectAll };
}
