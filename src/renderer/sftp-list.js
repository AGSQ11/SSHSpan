/**
 * sftp-list.js - the rows of a file list.
 * ---------------------------------------------------------------------------
 * One list (sftpListCreate), which both panes and the search use: it sorts, filters and draws
 * the entries it is given, keeps the selection and the current row, and turns
 * keys and clicks into calls of the pane that owns it. It calls no backend and
 * knows no tab: what opening, renaming or deleting an entry means is the pane's
 * (sftp.js). Above it, the windowed drawing of long lists and sftpSelecting,
 * which the list of transfers uses too, and sftpPlacer; below it, two lists that
 * are compared (sftpListsBeside) and the folder tree (sftpTreeCreate).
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
const SFTP_DEFAULT_ROW_H = 23;
/// How far the row height may be off, in px, before it is corrected: a pixel
/// adds up over a long folder.
const SFTP_ROW_H_SLACK = 0.5;

/// The narrowest and the widest column, in px. Name has a least width of its own.
const SFTP_COLUMN_MIN = 40;
const SFTP_COLUMN_MAX = 5000;
/// How much room there is at least to edit a name, in px, in a list that is not narrower.
const SFTP_EDIT_MIN = 160;
/// What is left for Name and a scroll bar, in px, where one more column is shown.
const SFTP_NAME_ROOM = 185;
/// How near to the border of a title the mouse is on it, and how far it goes before a
/// press there is a drag, in px: a hand moves a little in a double-click.
const SFTP_BORDER_REACH = 4;
const SFTP_BORDER_DRAG = 3;
/// Two presses on a border within this time are a double-click. The webviews do not agree
/// on the event for it, once the first press may have been the start of a drag.
const SFTP_DOUBLE_PRESS_MS = 500;
/// The columns of a list that the user has not changed (sftpListCreate, o.layout).
const sftpDefaultColumns = () => ({ order: [], shown: {}, width: {}, rest: 0 });

/// Where a list is scrolled to, and a way back there once its rows have been
/// replaced. Inside a size container (.sftp-pane and those around it, for the
/// container queries in styles.css) WebKitGTK lays the box out empty first,
/// which scrolls it to its top left: a refresh lost the place, and a long
/// folder, drawn again on every scroll, could not be scrolled at all. With `top`
/// the way goes there.
function sftpHoldScroll(wrap, top = wrap.scrollTop) {
  const left = wrap.scrollLeft;
  return () => {
    if (wrap.scrollTop !== top) wrap.scrollTop = top;
    if (wrap.scrollLeft !== left) wrap.scrollLeft = left;
  };
}

/// The box in which the rows of `tbody` scroll: the one around the table.
const sftpScrollBox = (tbody) => tbody.parentElement.parentElement;

/// Render `entries` into `tbody`. `buildRowFn(entry, index)` builds one <tr>;
/// `onDrawn`, when given, runs each time rows were drawn - on a scroll too.
///
///   o.most        up to how many rows are all drawn
///   o.put(rows)   makes them the rows of `tbody`: for a list that must keep the elements
///                 which are there already
///   o.top         where the list is to be scrolled to, if it is to be elsewhere
function sftpRenderRows(tbody, entries, buildRowFn, onDrawn, o = {}) {
  const { most = SFTP_VIRTUALIZE_THRESHOLD, put = (rows) => tbody.replaceChildren(...rows), top } = o;
  const wrap = sftpScrollBox(tbody);
  if (entries.length <= most) {
    sftpTeardownWindow(tbody);
    const restoreScroll = sftpHoldScroll(wrap, top);
    put(entries.map((e, i) => buildRowFn(e, i)));
    restoreScroll();
    if (onDrawn) onDrawn();
    return;
  }
  let win = tbody._sftpWin;
  if (!win) {
    win = tbody._sftpWin = { rowH: SFTP_DEFAULT_ROW_H, above: sftpMakeSpacerRow(), below: sftpMakeSpacerRow() };
    win.onScroll = () => sftpReflowWindow(tbody);
    wrap.addEventListener('scroll', win.onScroll);
    if (typeof ResizeObserver !== 'undefined') {
      win.ro = new ResizeObserver(() => sftpReflowWindow(tbody));
      win.ro.observe(wrap);
    }
  }
  Object.assign(win, { entries, buildRowFn, onDrawn, put, top });
  win.lastRange = null; // force a full rebuild of the visible slice
  sftpReflowWindow(tbody);
}

function sftpTeardownWindow(tbody) {
  const win = tbody._sftpWin;
  if (!win) return;
  const wrap = sftpScrollBox(tbody);
  if (wrap && win.onScroll) wrap.removeEventListener('scroll', win.onScroll);
  if (win.ro) win.ro.disconnect();
  tbody._sftpWin = null;
}

/// One cell and no colspan: the table's layout is fixed, and a cell that spans
/// columns that are not shown brings them back, empty.
function sftpMakeSpacerRow() {
  const tr = document.createElement('tr');
  tr.className = 'sftp-winspacer';
  tr.appendChild(document.createElement('td'));
  return tr;
}

/// `measured`: called again with the row height just measured.
function sftpReflowWindow(tbody, measured) {
  const win = tbody._sftpWin;
  const wrap = sftpScrollBox(tbody);
  if (!win || !wrap) return;
  const entries = win.entries;
  const total = entries.length;
  const viewportH = wrap.clientHeight || 400;
  // Not beyond the end of a list that has become shorter.
  const top = Math.min(win.top ?? wrap.scrollTop, Math.max(0, total * win.rowH - viewportH));
  let start = Math.floor(top / win.rowH) - SFTP_ROW_BUFFER;
  let end = Math.ceil((top + viewportH) / win.rowH) + SFTP_ROW_BUFFER;
  start = Math.max(0, start);
  end = Math.min(total, Math.max(start, end));
  if (win.lastRange && win.lastRange.start === start && win.lastRange.end === end) return;
  win.lastRange = { start, end };

  const restoreScroll = sftpHoldScroll(wrap, win.top);
  const spacer = (tr, count) => {
    const height = count * win.rowH + 'px';
    if (tr.style.height !== height) tr.style.height = height;
    return count ? [tr] : [];
  };
  const rows = entries.slice(start, end).map((e, k) => win.buildRowFn(e, start + k));
  win.put([...spacer(win.above, start), ...rows, ...spacer(win.below, total - end)]);
  // Re-measure on EVERY reflow, not just the first: a UI-scale change alters
  // row heights while the cached win.rowH kept the old pixel math (jumpy
  // scrollbar, blank stretches) until the panel was rebuilt. Only a real
  // deviation re-runs the windowing with the corrected height, once.
  const first = measured ? null : tbody.querySelector('tr.sftp-entry, tr.sftp-node, tr.sftp-blank, tr.sftp-queueitem');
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
  restoreScroll();
  win.top = undefined;
  if (win.onDrawn) win.onDrawn();
}

/// The one row of a list with nothing to show: why it is blank. It is no
/// .sftp-entry, so it is not selected, counted, dragged or a stop for the
/// keyboard, and a right click or a drop on it is one on the empty area.
function sftpAddEmptyRow(tbody, text) {
  const tr = document.createElement('tr');
  tr.className = 'sftp-emptyrow';
  const td = document.createElement('td');
  // Centred in the pane, across the columns (styles.css).
  const span = document.createElement('span');
  span.textContent = text;
  td.appendChild(span);
  tr.appendChild(td);
  tbody.appendChild(tr);
}

/// Make `place`, which scrolls `wrap` or asks what is in view there, wait if it
/// has to. A list that is not on screen (its tab is behind another) has no
/// place: that is done when it is.
function sftpPlacer(wrap, place) {
  let unplaced = false;
  const run = () => {
    unplaced = !wrap.clientHeight;
    if (!unplaced) place();
  };
  new ResizeObserver(() => { if (unplaced) run(); }).observe(wrap);
  return run;
}

/// The rows of `tbody` (sftpRenderRows) by their index, which each has as `_at`: which are
/// in view, and bringing one there. Its first `headHeight()` px are covered.
function sftpRowsInView(tbody, headHeight = () => 0) {
  const wrap = sftpScrollBox(tbody);
  const rowDrawn = (i) => [...tbody.children].find((tr) => tr._at === i) || null;
  /// How far the drawn row `tr` is out of view: negative above, positive below.
  function outOfView(tr) {
    const r = tr.getBoundingClientRect();
    const top = wrap.getBoundingClientRect().top + wrap.clientTop;
    const above = r.top - (top + headHeight());
    return above < 0 ? above : Math.max(0, r.bottom - (top + wrap.clientHeight));
  }
  return {
    rowDrawn,
    /// Within a pixel: a webview may scroll to whole ones only. A long list that
    /// was not on screen has yet to draw the rows it is scrolled to.
    inView(i) {
      if (tbody._sftpWin) sftpReflowWindow(tbody);
      const tr = rowDrawn(i);
      return !!tr && Math.abs(outOfView(tr)) < 1;
    },
    reveal(i) {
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
    },
    /// One screen of rows, less the one that stays in view.
    page() {
      const tr = tbody.firstElementChild;
      const h = (tbody._sftpWin && tbody._sftpWin.rowH) || (tr && tr.getBoundingClientRect().height) || SFTP_DEFAULT_ROW_H;
      return Math.max(1, Math.floor((wrap.clientHeight - headHeight()) / h) - 1);
    },
  };
}

/// A drag that rests in the outer pixels of a list scrolls it after so many beats (DRAG_BEAT_MS),
/// one row a beat at first and one more after every so many. Fewer pixels than half a row: one
/// can still rest on the first and the last row and drop there.
const SFTP_EDGE_PX = 8;
const SFTP_EDGE_WAIT = 3;
const SFTP_EDGE_FASTER = 10;

/// Scroll the list or the tree `wrap`, called at each beat of a drag that is at the height `y`,
/// when that is at its upper or lower edge or beyond. `edge`: an object of the drag, empty at
/// first. The wait is for a drag that begins there, or goes on to another list.
function sftpScrollAtEdge(edge, wrap, y) {
  const top = wrap.getBoundingClientRect().top + wrap.clientTop + (wrap.querySelector('thead')?.offsetHeight || 0);
  const bottom = wrap.getBoundingClientRect().top + wrap.clientTop + wrap.clientHeight;
  const tbody = wrap.querySelector('tbody');
  const row = tbody._sftpWin?.rowH || SFTP_DEFAULT_ROW_H;
  const zone = Math.min(SFTP_EDGE_PX, (bottom - top) / 8);
  const way = y < top + zone ? -1 : y > bottom - zone ? 1 : 0;
  if (edge.wrap !== wrap || edge.way !== way) Object.assign(edge, { wrap, way, beats: 0 });
  if (!way || edge.beats++ < SFTP_EDGE_WAIT) return;
  const rows = 1 + Math.floor((edge.beats - SFTP_EDGE_WAIT) / SFTP_EDGE_FASTER);
  wrap.scrollTop += way * Math.min(rows * row, bottom - top);
  wrap.dispatchEvent(new Event('scroll')); // now, not with the next frame: the rows, and the list beside it
}

// ─── selecting ──────────────────────────────────────────────────────────────

/// Selecting rows with the mouse and the keyboard, the same in every list.
///
///   o.selected   a Set, shared with the list: the keys of the rows selected
///   o.count()    how many rows there are
///   o.keyAt(i)   the key of row i; undefined for one that cannot be selected
///   o.blank(i)   whether the keyboard passes over row i; only for a list that has such rows
///   o.all()      the keys that Ctrl+A selects
///   o.page()     how many rows PageDown goes on
///   o.moved()    the current row changed, or something was done to it
///   o.changed()  the selection changed, not the current row
///
/// It knows rows by their index. A list whose rows move corrects both of its own.
function sftpSelecting(o) {
  /// The first row from `i` on, up (-1) or down (1), that is not blank, or else the nearest one
  /// the other way.
  const pass = (i, by) => {
    const next = (step) => { let k = i; while (o.blank?.(k)) k += step; return k; };
    const to = next(by);
    return to >= 0 && to < o.count() ? to : next(-by);
  };
  const s = {
    current: -1, // the row the keyboard is on
    anchor: -1,  // the row a Shift range starts from
    only(i) {
      o.selected.clear();
      if (o.keyAt(i) !== undefined) o.selected.add(o.keyAt(i));
      s.current = s.anchor = i;
    },
    toggle(i) {
      s.current = i;
      const key = o.keyAt(i);
      if (key === undefined) return;
      s.anchor = i;
      if (!o.selected.delete(key)) o.selected.add(key);
    },
    /// Select from the start of the range to row `i`, along with the rest of the
    /// selection when `add`. A row that cannot be selected ends no range, unless it
    /// is the start as well: the one below it does.
    extendTo(i, add) {
      s.current = o.keyAt(i) === undefined && o.count() > 1 && i !== s.anchor ? pass(i + 1, 1) : i;
      if (!add) o.selected.clear();
      for (let k = Math.min(s.anchor, s.current); k <= Math.max(s.anchor, s.current); k++) {
        if (o.keyAt(k) !== undefined) o.selected.add(o.keyAt(k));
      }
    },
    all() {
      for (const key of o.all()) o.selected.add(key);
      o.changed();
    },
    move(to, extend, keep) {
      const i = pass(Math.max(0, Math.min(o.count() - 1, to)), to < s.current ? -1 : 1);
      if (extend) {
        if (s.anchor < 0) s.anchor = s.current;
        s.extendTo(i, keep);
      } else if (keep) s.current = i;
      else s.only(i);
      o.moved();
    },
    click(i, ev) {
      const mod = ev.ctrlKey || ev.metaKey;
      if (ev.shiftKey && s.anchor >= 0) s.extendTo(i, mod);
      else if (mod) s.toggle(i);
      else s.only(i);
      o.moved();
    },
    /// The menu of row `i` opens. A row that is not selected becomes the selection,
    /// so the menu acts on what it was opened on.
    menu(i) {
      if (!o.selected.has(o.keyAt(i)) && o.keyAt(i) !== undefined) s.only(i);
      s.current = i;
      o.moved();
    },
    /// Do what a key means here; false for one that selects nothing and goes nowhere, or is for
    /// the tabs of the app.
    key(ev) {
      if (ev.altKey || tabKey(ev)) return false;
      const mod = ev.ctrlKey || ev.metaKey;
      const to = {
        ArrowUp: () => s.current - 1, ArrowDown: () => s.current + 1, Home: () => 0, End: () => o.count() - 1,
        PageUp: () => s.current - o.page(), PageDown: () => s.current + o.page(),
      }[ev.key];
      if (to) { if (o.count()) s.move(to(), ev.shiftKey, mod); }
      else if (!mod || ev.shiftKey) return false;
      else if (ev.key === ' ') { s.toggle(s.current); o.moved(); }
      else if (ev.key.toLowerCase() === 'a') s.all();
      else return false;
      return true;
    },
  };
  return s;
}

// ─── the list ───────────────────────────────────────────────────────────────

/// The first row of a folder that has a parent: the way up. A thing of its
/// own, not an entry named "..", so nothing on the disk or the server can pass
/// for it, and what works on entries never meets it.
const SFTP_UP_ROW = Object.freeze({ up: true });

/// A blank row, beside a name that only the other list has (sftpListsBeside). Like the empty
/// area below the rows it is not selected, counted, dragged or a stop for the keyboard.
const SFTP_BLANK_ROW = Object.freeze({ blank: true });
const sftpIsEntry = (row) => row !== undefined && row !== SFTP_UP_ROW && row !== SFTP_BLANK_ROW;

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

/// A name or a text to look for in names, in the form in which the two are
/// compared: without regard to case, or to whether an accent is a character of
/// its own (Macs store some names so).
const sftpFold = (text) => text.normalize('NFC').toLowerCase();

/// Select in `input` the part of a file name before its last dot.
function sftpSelectStem(input) {
  const dot = input.value.lastIndexOf('.');
  input.setSelectionRange(0, dot > 0 ? dot : input.value.length);
}

/// Typed characters within this time are one text.
const SFTP_TYPED_MS = 1000;

/// The character that a key press types, or '' when it is another key or a
/// shortcut. AltGr types characters: Windows may report it as Ctrl+Alt, which
/// types neither a plain letter nor a digit. On a Mac Option does.
function sftpTypedChar(ev) {
  if ([...ev.key].length !== 1 || ev.metaKey) return '';
  if (!ev.ctrlKey && !ev.altKey) return ev.key;
  const mac = /^Mac/.test(navigator.platform);
  const altGr = mac ? !ev.ctrlKey : ev.ctrlKey && ev.altKey && !/[a-z0-9 ]/i.test(ev.key);
  return altGr ? ev.key : '';
}

/// Typing to a name, in a list and in a tree. `name(i)` is the name of row `i`, '' for
/// one that has none.
///
///   o.count()   how many rows there are
///   o.current() the row the keyboard is on
///   o.go(i)     go to another
function sftpTyping({ count, current, name, go }) {
  let typed = '';   // the text typed last, folded, and when
  let typedAt = 0;
  let stepping = false; // whether its one letter steps through the names
  return {
    /// The next character begins a text.
    stop() { typed = ''; },
    /// Go to the next name that begins with what was typed, from the current row
    /// on and round. The same letter again steps through its names, unless one
    /// begins with it twice. No match changes nothing. False for a Space that no
    /// text is running for.
    type(char, at) {
      if (at - typedAt >= SFTP_TYPED_MS) typed = '';
      if (char === ' ' && !typed) return false;
      typedAt = at;
      const ch = sftpFold(char);
      const find = (text, from) => {
        for (let k = 0; k < count(); k++) {
          const i = (from + k) % count();
          if (name(i) && sftpFold(name(i)).startsWith(text)) return i;
        }
        return -1;
      };
      const here = Math.max(0, current());
      const again = !!typed && !typed.replaceAll(ch, '');
      // Folded again: the accent of a letter may have been typed after it.
      const text = sftpFold(typed + ch);
      let to = again && stepping ? -1 : find(text, here);
      stepping = again && to < 0;
      if (stepping) to = find(ch, here + 1);
      typed = stepping ? ch : text;
      if (to >= 0) go(to);
      return true;
    },
  };
}

/// Make a list. It draws into `wrap` and has its filter bar in `bar`, which the
/// pane places, the bar below the list. The pane gives `tbody` its id before
/// the first entries (the rows' ids are made from it).
///
///   o.label          what assistive tools call it
///   o.columns        [{ key, label, width, spare, cell(entry) -> <td>, className, of the
///                    title and of each cell, and to sort by it compare(a, b) or
///                    text(entry) }]; "name" comes first and needs neither. The width is
///                    in px, for Name the least one. A `spare` column is shown where there
///                    is room for it, the one with the lowest number first
///   o.layout         what the user changed of the columns (sftpDefaultColumns): { order }
///                    of their keys, [] for that of o.columns; { shown }, by key true or
///                    false for one that was ticked or unticked; { width }, px by key; and
///                    { rest }, the px left at the right of them, below 0 for those that
///                    are out of view there
///   o.onLayout()     the user changed it
///   o.sort           { key, desc }, shared with the pane: the order
///   o.onSort()       the user chose another one
///   o.withFolders(e) whether an entry sorts with the folders
///   o.nameOf(e)      its name for the user, in a list where `name`, which tells an entry from the
///                    others, is something else
///   o.selected       a Set, shared with the pane: the names selected
///   o.inUse()        whether it is the one of the two lists that was used last
///   o.hasUp()        whether the folder has a parent, and so a ".." row
///   o.emptyText()    what a list that was given no entry says
///   o.rowTitle(e)    a tooltip for a row, or ''
///   o.onOpen(entries, chosen)   Enter or a double-click: what it is about, and
///                           whether the user chose it, by a selection or a
///                           click, or the keyboard is merely on it
///   o.opensFiles            whether that takes a file too when nobody chose it: it sends nothing
///   o.onSend(entries)       Alt+Down: send the selection
///   o.onUp()                the way up: ".." opened, Backspace, Alt+Up, Alt+Left
///   o.onMenu(x, y, entry)   the menu, of an entry or (null) of the folder
///   o.onRename(entry), o.onDelete(entries)   F2 (the pane calls `edit`), Delete
///   o.onDrag(ev, entry)     a press that can become a drag of the entry, or of the selection
///   o.onChange()            the selection changed
///   o.onFilter()            the filter bar opened, closed or changed what is shown
///   o.covered()             whether a dialog is open: keys are not the list's
///
/// The box that scrolls is the list's one Tab stop and holds the focus itself;
/// aria-activedescendant names the row the keyboard is on (the current row), or after
/// F8 the column title. So a redraw, which replaces the rows, cannot lose the focus, and
/// nothing here ever has to take it.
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
  const titles = new Map(o.columns.map((c) => {
    const th = document.createElement('th');
    th.setAttribute('role', 'columnheader');
    th.setAttribute('aria-keyshortcuts', 'Shift+ArrowLeft Shift+ArrowRight');
    th.dataset.sort = c.key;
    th.textContent = c.label;
    if (c.className) th.className = c.className;
    return [c.key, th];
  }));
  thead.appendChild(headRow);
  table.append(thead, tbody);
  wrap.appendChild(table);

  const { selected, sort, nameOf = (e) => e.name } = o;
  let shown = [];     // the columns on the screen, in order: Name first
  let onTitle = null; // the one whose title the keyboard is on; null when it is on a row
  let all = [];     // as the pane gave them
  let sorted = [];  // the same in order
  let entries = []; // those the filter bar lets through
  let rows = [];    // as drawn: '..' first, then the entries, and blank ones among them
  let beside = null; // what gives it its rows while it is compared (sftpListsBeside)
  let facing = [];   // the rows of the other list then, line by line
  let passed = false; // the row the user was on is hidden as identical: nobody chose the current one
  let left = null;  // the row the keyboard was on before it was on none
  let ranks = new Map(); // name -> its place in the order of names

  /// What tells a row from the others, also after a refresh has replaced them.
  const keyOf = (row) => (sftpIsEntry(row) ? row.name : row);
  const entryAt = (i) => (sftpIsEntry(rows[i]) ? rows[i] : null);
  const picked = () => entries.filter((e) => selected.has(e.name));
  const firstEntry = () => rows.findIndex(sftpIsEntry);
  const firstRow = () => Math.max(0, rows.findIndex((row) => row !== SFTP_BLANK_ROW));
  /// What the entry of row `i` is beside that of the other list, or '' (sftpListsBeside).
  const kindAt = (i) => (beside && entryAt(i) ? beside.kind(rows[i], sftpIsEntry(facing[i]) ? facing[i] : null) : '');
  /// What Delete is about: the selection, or the current row when there is none.
  const chosen = () => (selected.size ? picked() : entryAt(sel.current) && !passed ? [entryAt(sel.current)] : []);
  /// What Enter is about: the selection, or a folder or link the keyboard is on.
  /// Not a file: the row it is on may have come there by itself, in the place
  /// of one that is gone, and a file nobody chose must not be sent.
  const folderHere = () => [entryAt(sel.current)].filter((e) => e && (e.isDir || e.isLink || o.opensFiles));
  const opened = () => (selected.size ? picked() : folderHere());

  // ── drawing ──
  function buildRow(row, i) {
    const tr = document.createElement('tr');
    tr._line = i;
    if (row === SFTP_BLANK_ROW) { // without _at a click on it is one beside the rows
      tr.className = 'sftp-blank';
      tr.setAttribute('aria-hidden', 'true');
      tr.appendChild(document.createElement('td'));
      return tr;
    }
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
      const dots = document.createElement('span');
      dots.className = 'sftp-name';
      dots.textContent = '..';
      name.append(sftpEntryIcon(true, false), dots);
      for (const c of shown) tr.appendChild(document.createElement('td'));
      tr.firstChild.appendChild(name);
    } else {
      tr.className = 'sftp-entry ' + (row.isDir ? 'sftp-dir' : 'sftp-file');
      const title = o.rowTitle(row);
      if (title) tr.title = title;
      tr.dataset.isdir = row.isDir ? '1' : '0';
      tr.dataset.islink = row.isLink ? '1' : '0';
      tr.dataset.name = row.name;
      for (const c of shown) tr.appendChild(c.cell(row));
      const kind = kindAt(i);
      if (SFTP_MARKS[kind]) {
        const mark = document.createElement('span');
        mark.className = 'sftp-mark';
        mark.setAttribute('role', 'img');
        [mark.textContent, mark.title] = SFTP_MARKS[kind];
        mark.setAttribute('aria-label', mark.title);
        tr.classList.add('sftp-cmp-' + kind);
        tr.querySelector('.sftp-namewrap').appendChild(mark);
      }
    }
    shown.forEach((c, k) => {
      const td = tr.children[k];
      td.setAttribute('role', 'gridcell');
      if (c.className) td.className = c.className;
    });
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
      const on = tr._at === sel.current && !onTitle;
      tr.classList.toggle('sftp-cur', on);
      if (on) now = tr;
    }
    for (const c of shown) {
      const th = titles.get(c.key);
      th.id = `${tbody.id}-${c.key}`;
      th.classList.toggle('sftp-cur', c === onTitle);
      if (c === onTitle) now = th;
    }
    if (now) wrap.setAttribute('aria-activedescendant', now.id);
    else wrap.removeAttribute('aria-activedescendant');
    placeEdit();
  }

  /// The selection changed, not the current row.
  function changed() {
    onTitle = null;
    paint();
    o.onChange();
  }
  /// The current row changed, or something was done to it.
  function moved() {
    passed = false;
    reveal(sel.current);
    changed();
  }

  /// Put the entries in order. Descending is ascending the other way round, so
  /// the folders, first in one, are last in the other; ".." stays first. The
  /// order of the names is kept: most draws are of names there were before.
  function arrange() {
    if (beside) { beside.lineUp(list); return; }
    if (all.some((e) => !ranks.has(e.name))) {
      ranks = new Map([...all].sort((a, b) => sftpCompareNames(nameOf(a), nameOf(b)) || sftpCompareNames(a.name, b.name)).map((e, i) => [e.name, i]));
    }
    const { compare, text } = o.columns.find((c) => c.key === sort.key);
    const dir = sort.desc ? -1 : 1;
    sorted = all.map((e) => ({ e, folder: !!o.withFolders(e), rank: ranks.get(e.name), text: text && text(e) }))
      .sort((a, b) => dir * (
        (b.folder - a.folder) || (compare ? compare(a.e, b.e) : a.text < b.text ? -1 : a.text > b.text ? 1 : 0) || a.rank - b.rank))
      .map((x) => x.e);
    narrow();
  }
  /// Take the entries that the filter bar lets through: all of them while its
  /// box is empty, as it is when it is closed. ".." is no entry and stays.
  function narrow() {
    if (beside) { beside.lineUp(list); return; }
    const lets = letsThrough();
    const kept = lets ? sorted.filter((e) => lets(e.name)) : sorted;
    take(o.hasUp() ? [SFTP_UP_ROW, ...kept] : kept);
  }
  /// Whether the filter bar lets a name through; null while it lets all.
  function letsThrough() {
    const text = sftpFold(box.value);
    return text ? (name) => sftpFold(name).includes(text) !== invert.checked : null;
  }
  /// These are the rows from now on, and `others` those of the other list.
  function take(next, others = []) {
    rows = next;
    facing = others;
    entries = rows.filter(sftpIsEntry);
    const shows = `${entries.length} of ${all.length}`;
    if (count.textContent !== shows) count.textContent = shows; // said once by a screen reader
  }

  function paintHead() {
    const { key, desc } = beside ? { key: 'name' } : sort;
    for (const th of titles.values()) { // of a hidden column too: it can come back
      const on = th.dataset.sort === key;
      th.classList.toggle('sorted', on);
      th.classList.toggle('desc', on && !!desc);
      if (on) th.setAttribute('aria-sort', desc ? 'descending' : 'ascending');
      else th.removeAttribute('aria-sort');
    }
  }

  function draw() {
    drawRows();
    o.onChange();
  }
  function drawRows() {
    wrap.setAttribute('aria-rowcount', String(rows.length + 1));
    sftpRenderRows(tbody, rows, buildRow, paint);
    if (!entries.length) {
      const lets = letsThrough();
      const filtered = lets && !all.some((e) => lets(e.name));
      sftpAddEmptyRow(tbody, !all.length ? o.emptyText()
        : filtered ? `${invert.checked ? 'Every' : 'No'} name contains "${box.value}".` : beside.noneText);
    }
  }

  // ── the columns ──
  // What the user ticked is shown and what the user unticked is not, whatever the width of
  // the list. Each of the other spare ones is there from a width of the list on, and
  // nothing else changes that: no column comes or goes because of what is done with another
  // one. The one that the list is sorted by stays too, for its title tells the order. Only
  // the columns that are shown are built.
  //
  // Name takes what the others leave. When the user changes a width all the others stay as
  // they are, Name too, so that the border goes with the mouse. After that some room is left
  // at the right, or some is missing there (`rest`), and stays so. When the list gets
  // narrower what is left goes first, when it gets wider what is missing, and then Name
  // shrinks or grows.
  const roomFor = new Map(); // a spare column: from which width of the list on it is shown
  let room = SFTP_NAME_ROOM;
  for (const c of o.columns) if (!c.spare && c.key !== 'name') room += c.width;
  for (const c of o.columns.filter((k) => k.spare).sort((a, b) => a.spare - b.spare)) roomFor.set(c, room += c.width);
  const inOrder = () => [...new Set(['name', ...o.layout.order, ...titles.keys()])].map((key) => o.columns.find((c) => c.key === key));
  const widthOf = (c) => Math.max(c.key === 'name' ? c.width : SFTP_COLUMN_MIN, Math.min(SFTP_COLUMN_MAX, o.layout.width[c.key] ?? c.width));
  const titleWidth = (c) => titles.get(c.key).getBoundingClientRect().width;

  /// Put the titles as they are to be now. Says whether other columns are shown.
  function placeColumns() {
    const width = wrap.offsetWidth; // with the scroll bar: a long folder has the same columns
    if (!width && shown.length) return false; // not on the screen: when it is there again
    const next = inOrder().filter((c) => o.layout.shown[c.key] ?? (!c.spare || width >= roomFor.get(c) || c.key === sort.key));
    const other = next.length !== shown.length || next.some((c, i) => c !== shown[i]);
    if (other) {
      shown = next;
      headRow.replaceChildren(...shown.map((c) => titles.get(c.key)));
      if (onTitle && !shown.includes(onTitle)) onTitle = shown[0];
    }
    sizeColumns();
    return other;
  }
  /// How wide the list is inside, in whole px. Not clientWidth, which can be rounded up: a
  /// table that is wider by a part of a pixel brings both scroll bars, for them Name gets
  /// narrower, they go, and it all begins again.
  const roomNow = () => Math.floor(wrap.getBoundingClientRect().width - (wrap.offsetWidth - wrap.clientWidth));
  let nameNow = 0; // how wide Name is, in whole px
  function sizeColumns() {
    const { width, rest } = o.layout;
    const sized = width.name !== undefined;
    const [name, ...others] = shown;
    const taken = others.reduce((sum, c) => sum + widthOf(c), 0);
    const free = roomNow() - taken;
    const left = sized ? Math.max(Math.min(rest, 0), Math.min(Math.max(rest, 0), free - widthOf(name))) : 0;
    nameNow = Math.max(name.width, free - left);
    for (const c of others) titles.get(c.key).style.width = widthOf(c) + 'px';
    titles.get('name').style.width = sized ? nameNow + 'px' : '';
    table.classList.toggle('sized', sized);
    table.style.minWidth = taken + (sized ? nameNow : name.width) + 'px';
    placeEdit();
  }
  /// The columns, or the room for them, have changed.
  function relayout() {
    if (placeColumns() && tbody.firstChild) drawRows();
  }
  new ResizeObserver(relayout).observe(wrap);

  function setWidth(c, px) {
    const { width } = o.layout;
    width.name = nameNow;
    width[c.key] = Math.round(px);
    width[c.key] = widthOf(c); // within the limits
    o.layout.rest = roomNow() - shown.reduce((sum, k) => sum + widthOf(k), 0);
    sizeColumns();
    o.onLayout();
  }
  /// As wide as its title and its widest text among the rows that are drawn.
  function fitWidth(c) {
    const restoreScroll = sftpHoldScroll(wrap);
    table.classList.add('measured');
    const px = Math.ceil(titleWidth(c));
    table.classList.remove('measured');
    setWidth(c, px);
    restoreScroll();
  }
  /// One place to the left (-1) or to the right (1), among those that are shown.
  function moveColumn(c, by) {
    const order = inOrder().filter((k) => k !== c);
    order.splice(order.indexOf(shown[shown.indexOf(c) + by]) + (by > 0 ? 1 : 0), 0, c);
    o.layout.order = order.map((k) => k.key);
    relayout();
    o.onLayout();
  }
  /// The menu of the columns, at a place { x, y } or an element; with what is for one of
  /// them when it was opened on its title.
  function columnMenu(where, c) {
    const at = shown.indexOf(c);
    openMenu(where, [
      ...inOrder().map((k) => ({
        label: k.label, checked: shown.includes(k), disabled: k.key === 'name',
        onSelect: () => { o.layout.shown[k.key] = !shown.includes(k); relayout(); o.onLayout(); },
      })),
      'sep',
      ...(c ? [
        { label: `Move ${c.label} left`, icon: 'arrow-left', disabled: at < 2, onSelect: () => moveColumn(c, -1) },
        { label: `Move ${c.label} right`, icon: 'arrow-right', disabled: at < 1 || at === shown.length - 1, onSelect: () => moveColumn(c, 1) },
        { label: `Fit ${c.label} to its content`, icon: 'blank', onSelect: () => fitWidth(c) },
        'sep',
      ] : []),
      { label: 'Default columns', icon: 'rotate-ccw', disabled: JSON.stringify(o.layout) === JSON.stringify(sftpDefaultColumns()),
        onSelect: () => { Object.assign(o.layout, sftpDefaultColumns()); relayout(); o.onLayout(); } },
    ], { alignRight: where instanceof Element, label: `Columns: ${o.label}` });
  }

  /// The column whose right border is at `x`, within reach of the mouse.
  const borderAt = (x) => shown.find((c) => Math.abs(titles.get(c.key).getBoundingClientRect().right - x) <= SFTP_BORDER_REACH);
  let border = null;  // the column whose border the last press was on
  let pressed = null; // that press, { c, at }, as long as it can be the first of a double-click
  wrap.addEventListener('pointerdown', (ev) => {
    const before = pressed;
    pressed = null;
    border = (ev.button === 0 && !ev.ctrlKey && ev.target.closest('thead') && borderAt(ev.clientX)) || null;
    if (!border) return;
    const c = border;
    if (before && before.c === c && ev.timeStamp - before.at < SFTP_DOUBLE_PRESS_MS) {
      ev.preventDefault();
      fitWidth(c);
      return;
    }
    pressed = { c, at: ev.timeStamp };
    const [from, was, end] = [ev.clientX, titleWidth(c), wrap.scrollLeft + roomNow()];
    sftpFollowPointer(headRow, ev, (e) => {
      if (pressed && Math.abs(e.clientX - from) < SFTP_BORDER_DRAG) return;
      pressed = null;
      setWidth(c, was + e.clientX - from);
      // Scrolled to its right end the list would follow a column that gets narrower, and the
      // border would not go with the mouse. So it keeps its width until the button is up.
      if (parseFloat(table.style.minWidth) < end) table.style.minWidth = end + 'px';
    });
    headRow.addEventListener('lostpointercapture', sizeColumns, { once: true });
  });
  const tellTitles = (onBorder) => {
    headRow.classList.toggle('on-border', onBorder);
    headRow.title = onBorder ? 'Drag to change the width, double-click to fit the content' : 'Click to sort, right-click to choose and move columns';
  };
  thead.addEventListener('pointermove', (ev) => tellTitles(!!borderAt(ev.clientX)));
  tellTitles(false);

  /// Go to a title with the keyboard (F8), or with null back to the rows.
  function goToTitle(c) {
    onTitle = c;
    paint();
    if (c) titles.get(c.key).scrollIntoView({ block: 'nearest', inline: 'nearest' });
  }
  /// Do what a key means on a title; false for one that is for the rows.
  function titleKey(ev, c) {
    if (ev.altKey || ev.ctrlKey || ev.metaKey) return false;
    const at = shown.indexOf(c);
    const to = { ArrowLeft: at - 1, ArrowRight: at + 1, Home: 0, End: shown.length - 1 }[ev.key];
    if (ev.key === 'ContextMenu' || (ev.key === 'F10' && ev.shiftKey)) {
      const r = titles.get(c.key).getBoundingClientRect();
      columnMenu({ x: r.left + 12, y: r.bottom }, c);
      goToTitle(c); // the menu took the focus, and gives it back
    } else if (ev.shiftKey && ['ArrowLeft', 'ArrowRight'].includes(ev.key)) {
      setWidth(c, titleWidth(c) + (ev.key === 'ArrowLeft' ? -10 : 10));
      goToTitle(c); // its border stays in view
      says.textContent = `${c.label}: ${o.layout.width[c.key]} pixels wide`;
    } else if (ev.shiftKey) return false;
    else if (to !== undefined) goToTitle(shown[to] || c);
    else if (ev.key === 'Enter' || ev.key === ' ') { if (!ev.repeat) sortBy(c.key); }
    else if (ev.key === 'ArrowDown' || ev.key === 'Escape') goToTitle(null);
    else if (ev.key !== 'ArrowUp') return false;
    return true;
  }
  /// What a screen reader is told of a width.
  const says = document.createElement('div');
  says.className = 'sftp-live';
  says.setAttribute('role', 'status');

  // The header stays put over the top of the box, so rows show below it.
  const { rowDrawn, inView, reveal, page } = sftpRowsInView(tbody, () => thead.getBoundingClientRect().height);

  // ── selecting and moving ──
  const sel = sftpSelecting({
    selected,
    count: () => rows.length,
    keyAt: (i) => entryAt(i)?.name, // of ".." none: it is no entry
    blank: (i) => rows[i] === SFTP_BLANK_ROW,
    all: () => entries.map((e) => e.name),
    page,
    moved: () => moved(),
    changed: () => changed(),
  });

  /// Select the entry `name` alone and bring it into view, with the keyboard on it; false when
  /// the list does not show it.
  function select(name) {
    const i = rows.findIndex((row) => row.name === name);
    if (i >= 0) sel.move(i);
    return i >= 0;
  }

  // ── a name that is edited in its row ──
  // The input lies over the name, in the box that scrolls, and is no part of the row: what draws
  // the rows again, a listing, an order or a scroll, does not touch it. It goes with its row.
  let edit = null; // { name, box, input, saving, end }
  let cutOff = -Infinity; // when an edit ended by itself, or the last key that was typed on after it
  /// Whether an event is the input's. A press elsewhere has ended the edit, unless it was on a title.
  const inEdit = (ev) => !!edit && (edit.saving ? edit.box.contains(ev.target) : !thead.contains(ev.target));
  /// Whether a press only scrolls, sorts or resizes: on a scroll bar or a title of the list, or on
  /// a border between two parts of the page.
  const onFrame = (ev) => {
    const r = wrap.getBoundingClientRect();
    return thead.contains(ev.target) || !!ev.target.closest('[role="separator"]')
      || (ev.target === wrap && (ev.clientX >= r.left + wrap.clientWidth || ev.clientY >= r.top + wrap.clientHeight));
  };
  wrap.addEventListener('mousedown', (ev) => {
    cutOff = -Infinity;
    if (edit && onFrame(ev)) ev.preventDefault(); // the input keeps the focus
  });
  function placeEdit() {
    if (!edit) return;
    const { box, input } = edit;
    const i = rows.findIndex((row) => row.name === edit.name);
    if (i < 0) {
      if (!edit.saving && edit.end()) cutOff = performance.now(); // it is gone, not renamed
      return;
    }
    const tr = rowDrawn(i);
    box.style.top = (tr ? tr.offsetTop : thead.offsetHeight + i * tbody._sftpWin.rowH) + 'px';
    if (!tr) return;
    const left = tr.querySelector('.sftp-name').offsetLeft - 5; // so that the text stays where it was
    const ends = [...tr.children].map((td) => td.offsetLeft + td.offsetWidth);
    box.style.setProperty('--left', left + 'px');
    box.style.width = ends[0] - left + 'px';
    // Where that is not enough, over whole cells: a part of a text beside it looks broken.
    const end = Math.max(left + SFTP_EDIT_MIN, ends[0] + input.scrollWidth - input.clientWidth);
    box.style.width = (ends.find((x) => x >= end) ?? end) - left + 'px';
  }
  /// Whether a name is edited, also while its rename waits for the answer, or what is typed on after
  /// an edit that has ended by itself.
  const editing = () => !!edit || performance.now() - cutOff < SFTP_TYPED_MS;
  /// Edit the name of `entry` in its row; false when it is not in the list. Enter saves, and so does
  /// going elsewhere in the app; Escape does not, nor does a window or a dialog that comes to the
  /// front.
  ///
  ///   refuse(name)   why the entry cannot have that name, or ''
  ///   rename(name)   called once, with a new name; resolves to whether the entry has it
  function startEdit(entry, refuse, rename) {
    const was = entry.name; // an earlier rename that finishes now changes it
    if (!rows.some((row) => row.name === was)) return false;
    edit?.end();
    select(was);
    wrap.scrollLeft = 0;
    const input = document.createElement('input');
    input.type = 'text';
    input.value = was;
    input.spellcheck = false;
    input.autocomplete = 'off';
    input.setAttribute('aria-label', `New name of ${was}`);
    const box = document.createElement('div');
    box.className = 'sftp-edit';
    box.setAttribute('role', 'row'); // all that a grid can have in it
    const cell = document.createElement('div');
    cell.setAttribute('role', 'gridcell');
    cell.appendChild(input);
    box.appendChild(cell);
    wrap.appendChild(box);
    const goes = ['pointerdown', 'focusin'];
    const leave = (ev) => {
      if (box.contains(ev.target) || onFrame(ev) || o.covered() || ev.target.closest('#toast')) return;
      if (wrap.offsetParent) save(false, ev.type === 'pointerdown');
      else mine.end(); // the tab was closed, or something else is on the screen
    };
    const mine = edit = {
      name: was, box, input, saving: false,
      /// Says whether the input had the focus, which the list gets then.
      end() {
        for (const type of goes) document.removeEventListener(type, leave, true);
        if (edit !== mine) return false;
        edit = null;
        const focused = document.activeElement === input;
        box.remove();
        if (focused) wrap.focus({ preventScroll: true });
        return focused;
      },
    };
    /// `stay`: with a name that is refused the user goes on in the input. `pressed`: a button of
    /// the mouse is down. Its click comes first: the new name can move the row that it is for.
    async function save(stay, pressed) {
      const name = input.value;
      if (mine.saving) return;
      if (name === was || !name.trim()) { mine.end(); return; }
      const why = refuse(name);
      if (why) {
        toast(why, 'err');
        if (stay) input.setAttribute('aria-invalid', 'true');
        else mine.end();
        return;
      }
      mine.saving = input.readOnly = true;
      if (pressed) {
        await new Promise((go) => {
          const ups = ['pointerup', 'pointercancel'];
          const up = () => {
            for (const type of ups) document.removeEventListener(type, up, true);
            setTimeout(go);
          };
          for (const type of ups) document.addEventListener(type, up, true);
        });
        if (!wrap.isConnected) { mine.end(); return; } // it closed the tab
      }
      const done = await rename(name);
      if (mine.end() && done) select(name);
    }
    for (const type of goes) document.addEventListener(type, leave, true);
    input.addEventListener('input', () => {
      input.removeAttribute('aria-invalid');
      placeEdit();
    });
    input.addEventListener('keydown', (ev) => {
      // The Enter that ends a composition is no Enter. WebKit tells it by its code alone.
      if (ev.isComposing || ev.keyCode === 229) return;
      if (ev.key === 'Tab' && mine.saving) return; // the user need not wait in it
      const tabs = tabKey(ev)?.go; // Ctrl+Tab: the name is saved, and another tab comes
      if (ev.key === 'Enter' || ev.key === 'Tab' || tabs) { if (!ev.repeat) save(true); }
      else if (ev.key !== 'Escape') return;
      else if (!mine.saving) mine.end();
      if (tabs) return;
      ev.preventDefault();
      ev.stopPropagation();
    });
    placeEdit();
    input.focus({ preventScroll: true });
    if (entry.isDir) input.select();
    else sftpSelectStem(input);
    return true;
  }

  // ── keys ──
  function menuFor(i, x, y) {
    if (edit && entryAt(i)?.name === edit.name) return; // it is about to have another name
    if (i >= 0) sel.menu(i);
    o.onMenu(x, y, entryAt(i));
  }
  /// Do what a key means here; false for one the list has no use for.
  function useKey(ev) {
    if (ev.key === 'Escape') {
      if (ev.repeat) return true; // held, it closes only what it was pressed for
      if (bar.hidden) return false;
      closeBar();
      return true;
    }
    if (sel.key(ev)) return true;
    if (ev.ctrlKey || ev.metaKey) return false;
    if (ev.key === 'ContextMenu' || (ev.key === 'F10' && ev.shiftKey)) {
      reveal(sel.current);
      const row = (rowDrawn(sel.current) || wrap).getBoundingClientRect();
      // From the list's edge: a row scrolled sideways begins outside it.
      menuFor(sel.current, wrap.getBoundingClientRect().left + 12, row.top + 12);
      return true;
    }
    if (ev.shiftKey) return false;
    const enter = (what, chosen) => { if (rows[sel.current] === SFTP_UP_ROW) o.onUp(); else if (what.length) o.onOpen(what, chosen); };
    const act = ev.altKey ? {
      ArrowUp: o.onUp,
      ArrowLeft: o.onUp,
      ArrowRight: () => enter(folderHere(), false),
      ArrowDown: () => { if (selected.size) o.onSend(picked()); },
    }[ev.key] : {
      Enter: () => enter(opened(), selected.size > 0),
      Backspace: o.onUp,
      F8: () => goToTitle(shown[0]),
      F2: () => {
        if (passed) cutOff = performance.now(); // the name that is typed now is for no other file
        else if (entryAt(sel.current)) o.onRename(entryAt(sel.current));
      },
      Delete: () => { if (chosen().length) o.onDelete(chosen()); },
    }[ev.key];
    if (!act) return false;
    // A key held down counts once: Enter opened a folder, then its "..".
    if (!ev.repeat) act();
    return true;
  }
  const typing = sftpTyping({
    count: () => rows.length,
    current: () => sel.current,
    name: (i) => (entryAt(i) ? nameOf(entryAt(i)) : ''),
    go: (i) => { sel.move(i); wrap.scrollLeft = 0; }, // a name was looked for
  });
  wrap.addEventListener('keydown', (ev) => {
    // Typed ahead of a dialog that has yet to take the focus: not for the list.
    if (o.covered() || inEdit(ev)) return;
    // The rest of a name whose input is gone would select a file and send it. Until a pause.
    if (performance.now() - cutOff < SFTP_TYPED_MS) {
      cutOff = performance.now();
      ev.preventDefault();
      ev.stopPropagation();
      return;
    }
    const char = sftpTypedChar(ev);
    const title = onTitle;
    // On a title Rename, Delete and Backspace do nothing. A key that goes to a row does.
    if (!(onTitle && titleKey(ev, onTitle)) && (!char || !typing.type(char, ev.timeStamp))) {
      if (!(onTitle ? sel.key(ev) : useKey(ev))) return;
      typing.stop();
    }
    if (title && !onTitle) wrap.scrollLeft = 0; // back on a row, whose name is there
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
  wrap.addEventListener('blur', () => {
    first = null;
    if (onTitle) goToTitle(null);
  });
  wrap.addEventListener('click', (ev) => {
    if (inEdit(ev)) return;
    typing.stop();
    if (onTitle) goToTitle(null);
    if (border && ev.detail) { first = null; return; } // of the press on a border
    if (ev.target.closest('thead')) {
      first = null;
      const th = ev.target.closest('th'); // none in what is left at the right of the titles
      if (th) sortBy(th.dataset.sort);
      return;
    }
    if (ev.detail < 2 || ev.detail % 2) first = firstClick(ev); // else the second of a pair
    const i = first ? rowOf(first) : rowUnder(ev);
    if (i >= 0) sel.click(i, ev);
    // With one of these keys the user adds to the selection, and has missed a row.
    else if (!ev.ctrlKey && !ev.metaKey && !ev.shiftKey) { selected.clear(); changed(); }
  });
  wrap.addEventListener('dblclick', (ev) => {
    if (inEdit(ev) || (border && ev.detail)) return;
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
    if (inEdit(ev)) return;
    ev.preventDefault(); // no webview menu anywhere in the list
    const th = ev.target.closest('th');
    if (ev.target.closest('thead')) { columnMenu({ x: ev.clientX, y: ev.clientY }, shown.find((c) => titles.get(c.key) === th)); return; }
    menuFor(rowUnder(ev), ev.clientX, ev.clientY);
  });

  // ── dragging across the rows ──
  // An entry is taken along by its sign and its name, or by all of its row once it is selected.
  // A drag from anywhere else in the list selects the rows that it goes across, with Ctrl in
  // addition to those that were selected. Until it is some pixels on and at another row it is a click.
  let sweep = null; // while one goes on: { had, what was selected; adds; edge; from, to }
  /// The row at the height `y`, beside the rows the nearest one, and below the last its number + 1.
  function rowAt(y) {
    const top = wrap.getBoundingClientRect().top + wrap.clientTop;
    const at = Math.max(top + thead.offsetHeight, Math.min(y, top + wrap.clientHeight - 1));
    return [...tbody.children].find((tr) => tr._line !== undefined && tr.getBoundingClientRect().bottom > at)?._line ?? rows.length;
  }
  function selectAcross(y) {
    let to = Math.min(rowAt(y), rows.length - 1);
    if (sel.anchor < 0) sel.anchor = to; // the row it began at is gone
    while (rows[to] === SFTP_BLANK_ROW && to !== sel.anchor) to += Math.sign(sel.anchor - to); // or the next name would be in it
    if (to === sweep.to && sel.anchor === sweep.from) return;
    [sweep.from, sweep.to] = [sel.anchor, to];
    selected.clear();
    if (sweep.adds) for (const e of entries) if (sweep.had.has(e.name)) selected.add(e.name);
    sel.extendTo(to, true);
    passed = false;
    changed();
  }
  wrap.addEventListener('pointerdown', (ev) => {
    if (ev.button || ev.pointerType === 'touch' || ev.shiftKey || ev.altKey || inEdit(ev) || onFrame(ev) || !entries.length) return;
    const adds = ev.ctrlKey || ev.metaKey;
    const entry = entryAt(rowUnder(ev));
    const onName = entry && ev.clientX <= ev.target.closest('tr').querySelector('.sftp-name').getBoundingClientRect().right;
    if (entry && !adds && (onName || selected.has(entry.name))) {
      if (entry.name !== edit?.name) o.onDrag(ev, entry); // else it is about to have another name
      return;
    }
    const from = rowAt(ev.clientY);
    beginPointerDrag(ev, {
      begins: (x, y) => Math.hypot(x - ev.clientX, y - ev.clientY) >= POINTER_DRAG_THRESHOLD_PX && rowAt(y) !== from,
      onStart: () => {
        sweep = { had: new Set(selected), adds, edge: {} };
        sel.anchor = Math.min(from, rows.length - 1);
        typing.stop();
      },
      over: (x, y, beat) => {
        if (!sweep || !wrap.clientHeight) return; // another folder is open, or the list went off the screen
        if (beat) sftpScrollAtEdge(sweep.edge, wrap, y);
        selectAcross(y);
      },
      drop: () => {},
      cleanup: (cancelled) => {
        if (cancelled && sweep) {
          selected.clear();
          for (const e of entries) if (sweep.had.has(e.name)) selected.add(e.name);
          changed();
        }
        sweep = null;
      },
    });
  });

  // Dragged off the rows, WebKit marks the text of the whole screen.
  wrap.addEventListener('selectstart', (ev) => { if (!edit?.box.contains(ev.target)) ev.preventDefault(); });

  // ── the filter bar ──
  // It takes room under the list and covers no row. What it lets through is all
  // there is for the keys and the clicks: a row that is not shown is not
  // selected. It stays, with its text, when another folder opens.
  const bar = document.createElement('div');
  bar.className = 'sftp-filterbar';
  bar.hidden = true;
  bar.setAttribute('role', 'group');
  bar.setAttribute('aria-label', `Filter: ${o.label}`);
  const box = document.createElement('input');
  box.type = 'text';
  box.placeholder = 'Show names that contain...';
  box.setAttribute('aria-label', `Filter: ${o.label}`);
  box.spellcheck = false;
  box.autocomplete = 'off';
  const invert = document.createElement('input');
  invert.type = 'checkbox';
  const invertLabel = document.createElement('label');
  invertLabel.title = 'Show the names that do not contain the text';
  invertLabel.append(invert, 'Invert');
  const count = document.createElement('span');
  count.className = 'sftp-filtercount';
  count.setAttribute('role', 'status');
  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'icon-btn';
  closeBtn.title = 'Close the filter (Escape)';
  closeBtn.setAttribute('aria-label', 'Close the filter');
  closeBtn.innerHTML = ico('x');
  bar.append(box, invertLabel, count, closeBtn);

  /// The text or Invert changed. `top`: show the rows from the first one on.
  function refilter(top) {
    const held = hold();
    narrow();
    settle(held, top);
    o.onFilter();
  }
  function closeBar() {
    bar.hidden = true;
    box.value = '';
    invert.checked = false;
    refilter(false);
    reveal(sel.current);
    wrap.focus();
  }
  /// Open the bar, or go back to it, with its text selected.
  function openBar() {
    bar.hidden = false;
    box.focus();
    box.select();
    o.onFilter();
  }
  box.addEventListener('input', () => refilter(true));
  invert.addEventListener('change', () => refilter(true));
  closeBtn.addEventListener('click', closeBar);
  bar.addEventListener('keydown', (ev) => {
    if (ev.isComposing) return;
    const find = (ev.ctrlKey || ev.metaKey) && !ev.altKey && !ev.shiftKey && chordLetter(ev) === 'f';
    if (ev.key === 'Escape') { if (!ev.repeat) closeBar(); }
    else if (find) openBar();
    else if (ev.target === box && ['Enter', 'ArrowDown'].includes(ev.key)) {
      // To the list, on the first match, as an arrow key goes to a row. Not
      // with the Enter that chose "Filter..." in a menu and is still held.
      if (!ev.repeat) {
        wrap.focus();
        sel.only(firstEntry());
        moved();
      }
    } else return;
    ev.preventDefault();
    ev.stopPropagation();
  });

  // ── sorting ──
  function sortBy(key) {
    if (beside) {
      toast('Compared lists are in the order of their names. Switch Compare off to sort them another way.', 'info');
      return;
    }
    if (key === sort.key) sort.desc = !sort.desc; // another column keeps the direction
    else sort.key = key;
    paintHead();
    placeColumns();
    const on = rows[sel.current];
    const from = rows[sel.anchor];
    arrange();
    sel.current = rows.indexOf(on);
    sel.anchor = rows.indexOf(from);
    draw();
    reveal(sel.current);
    o.onSort();
  }

  // ── what the pane calls ──
  /// What outlasts a change of the rows, taken before it (settle).
  const hold = () => {
    const none = !!left && sel.current < 0; // the filter had no match
    const held = { seen: none || inView(sel.current), from: rows[sel.anchor], over: facing[sel.anchor], was: none ? [left] : rows };
    left = rows[sel.current] || left;
    return held;
  };
  /// Draw the changed rows. The current row, the start of a range, the
  /// selection and the scroll position stay (`top`: scroll to the first row
  /// instead). A current row that is gone passes to the next one that is not,
  /// and is brought into view only if it was in view.
  function settle({ seen, from, over, was }, top) {
    const at = new Map(rows.map((row, i) => [keyOf(row), i]));
    for (const n of [...selected]) if (!at.has(n)) selected.delete(n);
    // The current row, then those below it, then those above it, nearest first.
    // If all are gone the first entry: nobody chose the way up. For the same
    // reason it is none when the filter has no match, until it has one again.
    const kept = (row) => row !== SFTP_BLANK_ROW && at.has(keyOf(row));
    const here = Math.max(0, sel.current);
    const on = was.slice(here).find(kept) || was.slice(0, here).reverse().find((row) => row !== SFTP_UP_ROW && kept(row));
    if (beside?.hidden.has(was[here]?.name)) passed = true;
    if (!entries.length && all.length) sel.current = -1;
    else sel.current = on ? at.get(keyOf(on)) : was.length && entries.length ? firstEntry() : firstRow();
    // Blank rows are all alike: one is known by the name that it stands beside.
    sel.anchor = from === SFTP_BLANK_ROW ? facing.findIndex((row) => keyOf(row) === keyOf(over))
      : from && at.has(keyOf(from)) ? at.get(keyOf(from)) : -1;
    if (top) wrap.scrollTop = 0;
    draw();
    // Two compared lists scroll as one, so only the one in use brings its row into view.
    if (seen && !top && (!beside || o.inUse())) reveal(sel.current);
    beside?.scrolled();
  }

  /// Show the entries of the folder listed before, read again, or others of
  /// them (settle).
  function update(next) {
    const held = hold();
    all = next;
    arrange();
    settle(held);
  }

  /// Show the entries of another folder: nothing is selected, and the current
  /// row is the entry called `on`, or the first one.
  function open(next, on) {
    if (edit?.end()) cutOff = performance.now();
    sweep = null;
    passed = false;
    selected.clear();
    first = onTitle = null;
    all = next;
    arrange();
    sel.anchor = -1;
    const at = rows.findIndex((r) => r.name === on);
    sel.current = at < 0 ? firstRow() : at;
    draw();
    place();
  }

  /// Scroll a folder just opened to its top left, then to its current row.
  const place = sftpPlacer(wrap, () => {
    wrap.scrollTop = wrap.scrollLeft = 0;
    reveal(sel.current);
  });

  placeColumns();
  paintHead();
  const list = {
    wrap, bar, says, tbody, open, update, picked, select, edit: startEdit, editing, openBar, closeBar, selectAll: sel.all, relayout,
    /// The entries that are shown.
    shown: () => entries,
    /// The menu of the columns, not of one of them, from a button.
    openColumns: (at) => columnMenu(at),
    /// How many of the entries shown are what beside the other list, by kind, how many files are
    /// left out as `hidden`, being the same, and how many names only the other list has, as
    /// `missing`; null while the lists are not compared.
    kinds() {
      if (!beside) return null;
      const n = { hidden: beside.hidden.size };
      for (const i of rows.keys()) {
        const kind = kindAt(i);
        if (kind) n[kind] = (n[kind] || 0) + 1;
      }
      n.missing = facing.filter((e, i) => sftpIsEntry(e) && !sftpIsEntry(rows[i])).length;
      return n;
    },
    /// Select what has a mark, but not what is older than in the other list. The keyboard goes to
    /// the first of them: on ".." Enter would go up, and not send them.
    selectMarked() {
      selected.clear();
      const marked = [...rows.keys()].filter((i) => SFTP_MARKS[kindAt(i)] && kindAt(i) !== 'older');
      for (const i of marked) selected.add(rows[i].name);
      if (!marked.length) { changed(); return; }
      sel.current = sel.anchor = marked[0];
      moved();
    },

    // For sftpListsBeside.
    take, letsThrough, inUse: o.inUse, hasUp: o.hasUp,
    all: () => all,
    editedName: () => edit?.name,
    /// The name that is just being replaced: the user has left the input.
    renaming: () => (edit?.saving ? edit.name : undefined),
    /// The other list has changed, and these rows with it.
    follow(next, others) {
      const held = hold();
      take(next, others);
      settle(held);
    },
    /// `by` gives the list its rows from the next change on; null: it does so itself again.
    setBeside(by) { beside = by; paintHead(); },
  };
  return list;
}

// ─── two lists that are compared ────────────────────────────────────────────

/// What a file is beside the one of the same name in the other list: its sign, and the word.
/// One that is the same has none.
const SFTP_MARKS = {
  only: ['+', 'only here'],
  newer: ['>', 'newer'],
  older: ['<', 'older'],
  diff: ['\u2260', 'different'],
};

/// Two lists that can be compared. While they are, both have the same lines: names that are
/// equal, letter for letter, stand on one, and beside a name that a list does not have it has a
/// blank row. Folders and links come first, and all is in the order of the names. The two scroll
/// as one. What the filter bar of one leaves out is left out of both, or it would seem to be
/// missing there. The function that is returned compares them from now on, or (null) no more:
///
///   on.kind(e, other)   what the entry `e` of one list is beside `other` of the other one, null
///                       for none: a key of SFTP_MARKS, 'same', or '' when it cannot be told
///   on.hideSame         leave out what is the same
function sftpListsBeside(...lists) {
  let on = null;
  let order = new Map(); // name -> its place in the order of the names of both
  const lastTop = new Map(); // list -> where it was scrolled to, the last time

  /// Scroll the two to one place, after a scroll event and after the rows of a list were drawn:
  /// where the one is that has moved since the last time (of both the one in use), else where the
  /// one is that is further down, for the other had no rows there. The event alone tells nothing:
  /// WebKit sends one for a list that was only drawn again.
  function scrolled() {
    if (!on) return;
    const top = (list) => list.wrap.scrollTop;
    const moved = lists.filter((list) => top(list) !== lastTop.get(list));
    const lead = moved.find((list) => list.inUse()) || moved[0] || (top(lists[0]) > top(lists[1]) ? lists[0] : lists[1]);
    const other = lists.find((list) => list !== lead);
    if (top(other) !== top(lead)) {
      other.wrap.scrollTop = top(lead);
      sftpReflowWindow(other.tbody);
    }
    for (const list of lists) lastTop.set(list, top(list));
  }
  /// The lower one of the two, such as one with its filter bar open, can be scrolled further. So
  /// the other one gets the difference below its rows, and both end at the same line.
  function level() {
    const heights = lists.map((list) => list.wrap.clientHeight);
    lists.forEach((list, side) => {
      list.tbody.parentElement.style.marginBottom = on ? Math.max(0, heights[side] - heights[1 - side]) + 'px' : '';
    });
  }
  for (const list of lists) {
    list.wrap.addEventListener('scroll', scrolled);
    new ResizeObserver(level).observe(list.wrap);
  }

  // What each list knows of the two. `hidden`: the names that are left out, as the same.
  // `noneText`: what a list says of which no entry is left.
  const beside = { lineUp, scrolled, kind: (e, other) => on.kind(e, other), hidden: new Set(), noneText: '' };

  /// Give both lists their rows. The one that changes, `from`, is about to draw its own.
  function lineUp(from) {
    const filters = lists.map((list) => list.letsThrough()).filter(Boolean);
    const lines = new Map();
    lists.forEach((list, side) => {
      for (const e of list.all()) {
        if (!filters.every((lets) => lets(e.name))) continue;
        let line = lines.get(e.name);
        if (!line || line.pair[side]) { // a server can say a name twice
          lines.set(line ? e : e.name, line = { name: e.name, pair: [], first: false });
        }
        line.pair[side] = e;
        if (e.isDir || e.isLink) line.first = true;
      }
    });
    // A file that was just sent is the same now. While its name is edited its row stays.
    const edited = lists.map((list) => list.editedName());
    beside.hidden = new Set();
    const shown = [...lines.values()].filter(({ name, pair: [a, b] }) => {
      if (!on.hideSame || !a || !b || on.kind(a, b) !== 'same' || edited.includes(name)) return true;
      beside.hidden.add(name);
      return false;
    });
    beside.noneText = !beside.hidden.size ? 'The filter of the other list leaves out every name here.'
      : `No differences ${filters.length ? 'among the names that the filter shows' : 'here'}. Identical files are hidden.`;
    if (shown.some((line) => !order.has(line.name))) {
      order = new Map([...new Set(shown.map((line) => line.name))].sort(sftpCompareNames).map((name, i) => [name, i]));
    }
    shown.sort((a, b) => b.first - a.first || order.get(a.name) - order.get(b.name));
    const ups = lists.map((list) => (list.hasUp() ? SFTP_UP_ROW : null));
    if (ups.some(Boolean)) shown.unshift({ pair: ups });
    const rows = lists.map((_, side) => {
      const own = shown.map(({ pair }) => pair[side] || SFTP_BLANK_ROW);
      // A list with no entry says why, and has no blank rows.
      return own.some(sftpIsEntry) ? own : own.filter((row) => row === SFTP_UP_ROW);
    });
    lists.forEach((list, side) => (list === from ? list.take : list.follow)(rows[side], rows[1 - side]));
  }

  return (next) => {
    if (on?.kind === next?.kind && on?.hideSame === next?.hideSame) return;
    on = next;
    for (const list of lists) list.setBeside(on && beside);
    lists[0].update(lists[0].all()); // lines up both
    if (!on) lists[1].update(lists[1].all());
    level();
    lastTop.clear();
    scrolled();
  };
}

// ─── the folder tree ────────────────────────────────────────────────────────

/// What a tree knows of a folder that it has not read yet.
const SFTP_UNREAD_FOLDER = Object.freeze({ names: Object.freeze([]), read: false, open: false });

/// Make the tree of the folders of one side, which its pane places above the list. It
/// draws into `wrap`, which the pane gives its id. It reads nothing by itself: the pane
/// hands on what the list reads (show), and only a folder that the user expands is asked
/// for. A folder that was not read yet is pale. Of such a folder on the way to the one in
/// the list only that way shows, until it is opened or expanded.
///
///   o.label          what assistive tools call it
///   o.key(path)      a path as the side compares paths, its parts with "/" between them
///   o.keyIn(key, name)   the same of a folder in the one with that key
///   o.above(path)    the folders above one, nearest first, up to the root
///   o.join(dir, name), o.name(path)   the path of a folder in another, and its name there
///   o.listed(name)   whether a folder with this name is shown (the Hidden switch, the names to
///                    leave out)
///   o.read(path)     the names of the folders in one: a promise, of null when it failed
///   o.onOpen(path)   the user chose a folder: a click, Enter
///   o.onMenu(x, y, path)
///   o.onKey(key, path)   F2 or Delete
///   o.onDrag(ev, path)   a press that can become a drag of the folder
///   o.covered()      whether a dialog is open: keys are not the tree's
///
/// Like a list it is one Tab stop and holds the focus itself, and the arrow keys only move:
/// `cursor` is the row the keyboard is on, `here` the folder that the list shows.
function sftpTreeCreate(o) {
  const wrap = document.createElement('div');
  wrap.className = 'sftp-tree';
  wrap.tabIndex = 0;
  wrap.setAttribute('role', 'tree');
  wrap.setAttribute('aria-label', o.label);
  const table = document.createElement('table');
  table.className = 'sftp-table';
  const tbody = document.createElement('tbody');
  for (const part of [table, tbody]) part.setAttribute('role', 'none');
  table.appendChild(tbody);
  wrap.appendChild(table);

  const folders = new Map(); // by key: { names, of the folders in it; sorted; read; open; busy, being read; old, changed since }
  const came = new Set(); // the folders into which files were transferred, until newFolders
  const sought = new Set(); // by key: what newFolders asked for and no listing has: links
  let roots = [];
  let here = null;
  let herePath = null; // the same as a path
  let stale = false;   // whether it has changed since the list read it
  let way = new Map(); // by key, it (with '') and the folders above it: the name in each that leads to it
  let rows = [];       // as drawn: { path, key, name, depth, folder, kids: how many show }
  let deepest = 1;     // the largest depth among them
  let shown = -1;      // the row of `here`, or of the closed folder that it is in
  let at = -1;         // the row the keyboard is on...
  let cursor = null;   // ...and its key
  let unfolded = null; // the key of the folder just expanded, until its rows are in view
  const { rowDrawn, reveal, page } = sftpRowsInView(tbody);

  const folderAt = (key) => {
    if (!folders.has(key)) folders.set(key, { ...SFTP_UNREAD_FOLDER, names: [] });
    return folders.get(key);
  };
  const isOpen = (row) => row.folder.open && row.kids > 0;
  /// Whether it has folders, as far as is known.
  const hasMore = (row) => row.kids > 0 || !row.folder.read;

  // ── drawing ──
  function collect() {
    rows = [];
    deepest = 1;
    const add = (path, key, name, depth) => {
      deepest = Math.max(deepest, depth);
      const folder = folders.get(key) || SFTP_UNREAD_FOLDER;
      if (folder.open && !folder.sorted) {
        folder.names.sort(sftpCompareNames);
        folder.sorted = true;
      }
      const names = folder.names.filter(o.listed);
      // The way to the folder in the list is always there, through a link or a hidden folder too.
      const via = way.get(key);
      if (via && !names.some((n) => o.keyIn(key, n) === o.keyIn(key, via))) {
        names.push(via);
        names.sort(sftpCompareNames);
      }
      rows.push({ path, key, name, depth, folder, kids: names.length });
      if (folder.open) for (const n of names) add(o.join(path, n), o.keyIn(key, n), n, depth + 1);
    };
    for (const root of roots) add(root, o.key(root), root.replace(/(.)[\\/]$/, '$1'), 0); // "C:", but "/"
  }
  function buildRow(row, i) {
    const tr = document.createElement('tr');
    tr._at = i;
    tr.id = wrap.id + '-' + i;
    tr.className = 'sftp-node';
    tr.dataset.path = row.path; // for a drop on it (sftp.js)
    tr.setAttribute('role', 'treeitem');
    tr.setAttribute('aria-level', String(row.depth + 1));
    const td = sftpNameCell({ name: row.name, isDir: true }, false);
    td.setAttribute('role', 'none');
    td.style.setProperty('--depth', row.depth);
    const arrow = document.createElement('span');
    arrow.className = 'sftp-arrow';
    if (hasMore(row)) {
      arrow.innerHTML = ico('chevron-right');
      tr.setAttribute('aria-expanded', String(isOpen(row)));
    }
    tr.classList.toggle('open', isOpen(row));
    tr.classList.toggle('unread', !row.folder.read);
    tr.classList.toggle('busy', !!row.folder.busy);
    td.firstChild.prepend(arrow);
    tr.appendChild(td);
    return tr;
  }
  /// Show on the rows that are drawn which one the list shows, and which the keyboard is on.
  function paint() {
    for (const tr of tbody.children) {
      if (tr._at === undefined) continue; // a spacer
      const is = tr._at === shown;
      tr.classList.toggle('here', is);
      tr.setAttribute('aria-selected', String(is));
      tr.classList.toggle('sftp-cur', tr._at === at);
    }
    if (rowDrawn(at)) wrap.setAttribute('aria-activedescendant', wrap.id + '-' + at);
    else wrap.removeAttribute('aria-activedescendant');
  }
  let toReveal = false; // the row of the keyboard, with the next drawing
  /// Draw it, or when it is on the screen again.
  const draw = sftpPlacer(wrap, () => {
    collect();
    shown = rows.findLastIndex((r) => way.has(r.key));
    const was = at;
    at = rows.findIndex((r) => r.key === cursor);
    if (at < 0) { // that folder went: the row in its place
      at = Math.min(Math.max(was, 0), rows.length - 1);
      cursor = rows[at]?.key ?? null;
    }
    table.style.setProperty('--deepest', deepest);
    sftpRenderRows(tbody, rows, buildRow, paint);
    if (!toReveal || at < 0) return;
    toReveal = false;
    if (cursor === unfolded) { // the rows below it too, as far as there is room
      let last = at;
      while (last < at + page() && rows[last + 1]?.depth > rows[at].depth) last++;
      reveal(last);
      if (rows[at].folder.read) unfolded = null;
    }
    reveal(at);
  });
  /// Put the keyboard on a folder, and bring it into view.
  function drawAt(key) {
    if (key !== unfolded) unfolded = null;
    cursor = key;
    toReveal = true;
    draw();
  }

  // ── what is known of the folders ──
  /// The folders in `path` are `names`.
  function fill(path, names) {
    const key = o.key(path);
    const folder = folderAt(key);
    const is = new Set(names.map((n) => o.keyIn(key, n)));
    for (const k of is) sought.delete(k);
    for (const k of folder.names.map((n) => o.keyIn(key, n))) if (!is.has(k) && !way.has(k)) forget(k);
    Object.assign(folder, { names, sorted: false, read: true });
  }
  /// Forget a folder and all below it.
  function forget(key) {
    if (!folders.has(key)) return; // a file, of which there can be many
    const below = key.endsWith('/') ? key : key + '/';
    for (const k of [...folders.keys()]) if (k === key || k.startsWith(below)) folders.delete(k);
  }
  /// Ask for the folders in one, and once more when it has changed meanwhile.
  async function read({ path, key }) {
    const folder = folderAt(key);
    if (folder.busy) return;
    folder.busy = true;
    draw();
    const there = () => folders.get(key) === folder; // it can go meanwhile, or get another name
    let names;
    do {
      folder.old = false;
      names = await o.read(path);
    } while (folder.old && there() && key !== here);
    folder.busy = false;
    if (there() && key !== here) { // the list has read that one itself
      if (names) fill(path, names);
      else folder.read = false;
    }
    if (unfolded === key) drawAt(key);
    else draw();
  }
  /// What is in the folder `path` has changed. The one in the list is read by the list, or
  /// here if the user leaves it before that (show). One that is open on the screen is read
  /// here, any other when it is expanded.
  function changed(path) {
    const key = o.key(path);
    const folder = folders.get(key);
    if (folder?.busy) folder.old = true;
    if (key === here) stale = true;
    if (!folder || folder.busy || key === here) return;
    const row = wrap.clientHeight && rows.find((r) => r.key === key);
    if (row && isOpen(row)) { read(row); return; }
    folder.read = false;
    draw();
  }
  /// `known`: the list is reading it.
  function expand(row, known) {
    folderAt(row.key).open = true;
    unfolded = row.key;
    drawAt(row.key);
    if (!known && row.key !== here) read(row);
  }
  function close(row) {
    row.folder.open = false;
    drawAt(row.key);
  }

  // ── keys and mouse ──
  function go(i) {
    at = Math.max(0, Math.min(rows.length - 1, i));
    cursor = rows[at].key;
    unfolded = null;
    paint();
    reveal(at);
  }
  function openRow(row) {
    go(rows.indexOf(row));
    o.onOpen(row.path);
  }
  const typing = sftpTyping({ count: () => rows.length, current: () => at, name: (i) => rows[i].name, go });
  /// Do what a key means here; false for one the tree has no use for.
  function useKey(ev, row) {
    if (ev.key === 'ContextMenu' || (ev.key === 'F10' && ev.shiftKey)) {
      reveal(at);
      const r = rowDrawn(at).getBoundingClientRect();
      o.onMenu(wrap.getBoundingClientRect().left + 12, r.top + 12, row.path);
      return true;
    }
    if (ev.ctrlKey || ev.metaKey || ev.altKey || ev.shiftKey) return false;
    const once = (fn) => () => { if (!ev.repeat) fn(); }; // a held key counts once
    const act = {
      ArrowUp: () => go(at - 1), ArrowDown: () => go(at + 1), Home: () => go(0), End: () => go(rows.length - 1),
      PageUp: () => go(at - page()), PageDown: () => go(at + page()),
      ArrowRight: () => { if (isOpen(row)) go(at + 1); else if (hasMore(row)) expand(row); },
      ArrowLeft: () => {
        if (isOpen(row)) close(row);
        else if (row.depth) go(rows.findLastIndex((r, i) => i < at && r.depth < row.depth));
      },
      Enter: once(() => openRow(row)),
      F2: once(() => o.onKey(ev.key, row.path)),
      Delete: once(() => o.onKey(ev.key, row.path)),
    }[ev.key === ' ' ? 'Enter' : ev.key];
    if (act) act();
    return !!act;
  }
  wrap.addEventListener('keydown', (ev) => {
    if (o.covered() || !rows[at]) return;
    const char = sftpTypedChar(ev);
    if (!char || !typing.type(char, ev.timeStamp)) {
      if (!useKey(ev, rows[at])) return;
      typing.stop();
    }
    ev.preventDefault();
    ev.stopPropagation();
  });
  const rowUnder = (ev) => rows[ev.target.closest('tr')?._at];
  let pressed = null; // the key of the row of the last click
  /// The first click counts when the button is let go, the second of a double-click when it
  /// is pressed: a listing that arrives while it is down replaces the rows, and a click on
  /// a row that is gone never comes.
  const click = (ev) => {
    const second = ev.type === 'mousedown';
    if (ev.button || (ev.detail > 1) !== second) return;
    if (second) ev.preventDefault(); // the focus would go to nowhere with the row that is pressed
    typing.stop();
    const row = rowUnder(ev);
    if (!row || (second && row.key !== pressed)) return; // the rows have moved under the mouse
    pressed = row.key;
    const arrow = ev.target.closest('.sftp-arrow');
    if (!second && !arrow) openRow(row);
    else if (isOpen(row)) close(row);
    else expand(row, !arrow); // a double-click: the first click has asked for it
  };
  wrap.addEventListener('pointerdown', (ev) => {
    const row = rowUnder(ev);
    if (!row || ev.button || ev.pointerType === 'touch' || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) return;
    if (!ev.target.closest('.sftp-arrow')) o.onDrag(ev, row.path);
  });
  wrap.addEventListener('mousedown', click);
  wrap.addEventListener('click', click);
  wrap.addEventListener('contextmenu', (ev) => {
    ev.preventDefault();
    const row = rowUnder(ev);
    if (!row) return;
    go(rows.indexOf(row));
    o.onMenu(ev.clientX, ev.clientY, row.path);
  });

  // ── what the pane calls ──
  return {
    wrap, draw, changed,
    /// The list shows the folder `path`, in which are the folders `names`. The way there
    /// is open. What else was open stays so.
    show(path, names, tops) {
      const moved = o.key(path) !== here;
      const left = moved && stale && herePath;
      here = o.key(path);
      herePath = path;
      stale = false;
      way = new Map([[here, '']]);
      const above = o.above(path);
      const top = above.at(-1) ?? path;
      roots = tops.some((r) => o.key(r) === o.key(top)) ? tops : [...tops, top];
      let below = path;
      for (const dir of above) {
        const key = o.key(dir);
        const folder = folderAt(key);
        const name = o.name(below);
        way.set(key, name);
        if (moved) folder.open = true;
        if (!folder.read && !folder.names.some((n) => o.keyIn(key, n) === o.keyIn(key, name))) {
          folder.names.push(name);
          folder.sorted = false;
        }
        below = dir;
      }
      fill(path, names);
      if (moved) drawAt(here);
      else draw();
      if (left) changed(left);
    },
    /// A drag rests on the drawn row `tr`: open its folder. That row stays under the pointer.
    openAt: (tr) => {
      const row = rows[tr._at];
      if (!row || isOpen(row) || !hasMore(row)) return;
      folderAt(row.key).open = true;
      if (row.key === here) draw();
      else read(row);
    },
    /// Anything may have changed: what the user has open on the screen is read again, and the
    /// rest when it is expanded. From the top down, one by one: a folder that is gone by then is
    /// not asked for.
    refresh: async () => {
      const open = wrap.clientHeight ? rows.filter((r) => isOpen(r) && r.folder.read && r.key !== here) : [];
      for (const [key, folder] of folders) if (key !== here && !open.some((r) => r.key === key)) folder.read = false;
      draw();
      for (const row of open) if (folders.get(row.key) === row.folder) await read(row);
    },
    /// The file `path` was transferred to this side.
    fileCame(path) { came.add(o.above(path)[0]); },
    /// The folders that came with transfers: the first one above that was read has changed if it
    /// does not have the way there, which is asked for once: it can be a link. One that is being
    /// read is left for the next time, as the answer may be older than the transfer.
    newFolders() {
      for (const dir of came) {
        const up = [dir, ...o.above(dir)].map((path) => ({ path, key: o.key(path), folder: folders.get(o.key(path)) }));
        const i = up.findIndex(({ folder }) => folder?.read || folder?.busy);
        if (up[i]?.folder.busy) continue;
        came.delete(dir);
        const next = up[i - 1]?.key;
        if (i < 1 || sought.has(next) || up[i].folder.names.some((n) => o.keyIn(up[i].key, n) === next)) continue;
        sought.add(next);
        changed(up[i].path);
      }
    },
    /// The entry `path` is not there any more. It is not drawn: there can be many, and
    /// what is in their folder has changed.
    drop(path) {
      const folder = folders.get(o.key(o.above(path)[0]));
      if (folder) folder.names = folder.names.filter((n) => n !== o.name(path));
      forget(o.key(path));
    },
    /// The folder `path` is called `name` now. What is open in it stays so, and so does the
    /// keyboard on it.
    rename(path, name) {
      const dir = o.key(o.above(path)[0]);
      const [from, to] = [o.key(path), o.keyIn(dir, name)];
      const now = (key) => ((key + '/').startsWith(from + '/') ? to + key.slice(from.length) : key);
      for (const [key, folder] of [...folders]) {
        folders.delete(key);
        folders.set(now(key), folder);
      }
      if (cursor) cursor = now(cursor);
      const folder = folders.get(dir);
      if (folder) {
        folder.names = folder.names.map((n) => (n === o.name(path) ? name : n));
        folder.sorted = false;
      }
      draw();
    },
    /// Nothing is known any more: the connection ended.
    clear() {
      folders.clear();
      way.clear();
      roots = [];
      here = herePath = cursor = null;
      draw();
    },
  };
}
