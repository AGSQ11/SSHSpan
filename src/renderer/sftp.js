/**
 * sftp.js - SFTP file-browser panel for Connect tabs (FileZilla-parity pass).
 * ---------------------------------------------------------------------------
 * Per-tab panel: remote listing with sortable columns, multi-select,
 * hidden-file toggle, per-server bookmarks, recursive search, chmod dialog,
 * statvfs free-space display, activity log, dual-pane local view, and a
 * global background transfer queue with progress.
 *
 * Loaded dynamically by app.js after terminal.js and sftp-list.js, which is the
 * list of files itself, for both panes.
 */

'use strict';

const sftpCore = window.__TAURI__.core;
const sftpWindow = window.__TAURI__.window;
const sftpListen = window.__TAURI__.event.listen;

/// A command of the backend. One about a session is not sent without one: the tab
/// may have lost it since a menu or a dialog opened. An answer that comes behind a lock
/// of the vault waits for the unlock: what is said of it can have a path in it.
async function sftpCall(cmd, args) {
  if (args && [args.sessionId, args.fromSessionId, args.targetSessionId].includes(null)) throw new Error('Not connected.');
  try {
    return await sftpCore.invoke(cmd, args);
  } finally {
    if (!state.unlocked) await nextUnlock();
  }
}

// ─── per-tab state helpers ──────────────────────────────────────────────────

function sftpTab(tabId) {
  return state.sessions.get(tabId) || null;
}

function sftpJoin(dir, name) {
  return dir.endsWith('/') ? dir + name : dir + '/' + name;
}

function sftpParent(dir) {
  if (dir === '/' || !dir) return '/';
  const trimmed = dir.endsWith('/') ? dir.slice(0, -1) : dir;
  const idx = trimmed.lastIndexOf('/');
  return idx <= 0 ? '/' : trimmed.slice(0, idx);
}

// `settings_get` returns a fixed allowlist of keys plus the rows of sftpStartKey,
// read by prefix, so the folders of a server round-trip through the same config
// table as every other setting and arrive in `state.settings` like the rest. Read
// them from there rather than keeping a second copy anywhere.
function sftpSettingGet(key, fallback) {
  const v = state.settings && state.settings[key];
  return v === undefined || v === null ? fallback : v;
}

/// The setting with the folder in which a side of a server's files opens. By the
/// id of the server: its name can change, or be that of another one.
function sftpStartKey(side, serverId) {
  return (side === 'local' ? 'sftpLocalDir:' : 'sftpRemoteDir:') + serverId;
}

/// How long after the last step a folder is saved: a walk through folders is one
/// write.
const SFTP_KEEP_FOLDER_MS = 1000;
const sftpFolderTimers = new Map(); // by sftpStartKey

/// The user went to the folder `path` on a side: the files of this server open there
/// next time. Not kept for a server that is not saved, or is deleted before the write.
function sftpKeepFolder(tab, side, path) {
  const { serverId } = tab;
  const saved = () => state.servers.some((s) => s.id === serverId);
  if (!saved()) return;
  const key = sftpStartKey(side, serverId);
  state.settings = state.settings || {};
  state.settings[key] = path; // at once, for another tab of this server
  clearTimeout(sftpFolderTimers.get(key));
  sftpFolderTimers.set(key, setTimeout(() => {
    if (saved()) call('settings_set', { key, value: path }).catch((e) => sftpLog(tab.tabId, `Could not remember the folder: ${errSpelled(e)}`, 'error'));
  }, SFTP_KEEP_FOLDER_MS));
}

/// The local folder of a tab, or that in which it will begin: the one last used on its server, else
/// that of the tab which was in front when it was opened (`localFrom`, app.js).
function sftpLocalStart(tab) {
  return tab ? tab.localPath ?? sftpSettingGet(sftpStartKey('local', tab.serverId), tab.localFrom || '') : '';
}

/// Is the SFTP panel visible for this tab? Split shows the full file browser
/// beside the shell, so it counts. A dozen handlers used to gate on
/// `mode !== 'sftp'`, which silently disabled Ctrl+A, drag&drop, uploads,
/// compare shortcuts and the transfer-done auto-refresh in split mode while
/// navigation still worked - a half-broken panel is worse than a disabled one.
function sftpPanelVisible(tab) {
  return !!tab && tab.mode !== 'ssh';
}

/// Is a dialog open? The same test app.js's own shortcuts use (modalStack).
function sftpDialogOpen() {
  return typeof modalStack !== 'undefined' && modalStack.length > 0;
}

/// Is this tab's file panel actually in front of the user: its tab active on
/// a file surface, the Servers view showing (switching to Keys hides the
/// panel but leaves the tab active) and no dialog or server drawer over it?
/// Window-wide input - an OS file drop, the SFTP shortcuts - acts only on a
/// panel that passes: a key file dropped on the Keys view used to be uploaded
/// to the active tab's server, and Ctrl+A was taken from every text field in
/// the app.
function sftpPanelOnScreen(tab) {
  return sftpPanelInView(tab) && !sftpDialogOpen() && !serverDrawerOpen();
}

/// The same with a dialog or the server drawer over it.
function sftpPanelInView(tab) {
  if (!sftpPanelVisible(tab) || tab.tabId !== state.activeTabId || state.view !== 'connect') return false;
  const panel = document.getElementById('sftpPanel-' + tab.tabId);
  return !!panel && panel.getClientRects().length > 0;
}

/// Whether hidden files, whose names begin with a dot, are shown: one switch
/// for both lists of every tab. They are when it was never set.
function sftpHiddenShown() {
  return state.settings?.sftpShowHidden !== '0';
}

/// The names to leave out: the setting sftpLeaveOut, { on, names }. What cannot be read leaves
/// out nothing, as in Rust (sftp/leave_out.rs), which leaves them out of the folders it sends.
function sftpLeaveOut() {
  try {
    const { on, names } = JSON.parse(sftpSettingGet('sftpLeaveOut', ''));
    if (Array.isArray(names) && names.every((n) => typeof n === 'string')) return { on: on === true, names };
  } catch { /* never set, or damaged */ }
  return { on: false, names: [] };
}

/// Character by character: the lower case of a text can depend on what is around a character.
const sftpLetters = (text) => Array.from(text, (c) => c.toLowerCase());

/// Whether the whole name fits: "*" is any text, or none, and "?" one character. The steps are
/// those of `fits` in Rust, and leave_out_cases.json holds the two equal.
function sftpFits(pattern, name) {
  let [p, n, after, from] = [0, 0, -1, 0]; // what follows the last "*", and where in the name that is looked for
  while (n < name.length) {
    if (pattern[p] === '*') { after = ++p; from = n; }
    else if (pattern[p] === '?' || pattern[p] === name[n]) { p++; n++; }
    else if (after >= 0) { p = after; n = ++from; }
    else return false;
  }
  return pattern.slice(p).every((c) => c === '*');
}

let sftpLeftOut = { of: null, patterns: [] }; // of the setting as it was asked for last
function sftpIsLeftOut(name) {
  const of = sftpSettingGet('sftpLeaveOut', '');
  if (sftpLeftOut.of !== of) {
    const { on, names } = sftpLeaveOut();
    sftpLeftOut = { of, patterns: on ? names.map(sftpLetters) : [] };
  }
  if (!sftpLeftOut.patterns.length) return false;
  const letters = sftpLetters(name);
  return sftpLeftOut.patterns.some((pattern) => sftpFits(pattern, letters));
}

/// Whether an entry with this name is listed, and is in the trees.
const sftpIsListed = (name) => (sftpHiddenShown() || !name.startsWith('.')) && !sftpIsLeftOut(name);

/// Of the entries of a folder those that are listed.
const sftpListed = (entries) => entries.filter((e) => sftpIsListed(e.name));

/// The same for the remote folder on screen, with the search result that was opened there: it is
/// shown whatever it is called (sftpShowFound).
const sftpRemoteListed = (tab) => tab._entries.filter((e) => sftpIsListed(e.name) || (tab._found?.base === e.name && tab._found.folder === tab.sftpPath));

/// A control's tooltip, with the key that does the same, if there is one.
function sftpTitle(b, title, key) {
  b.title = key ? `${title} (${key})` : title;
  if (key) b.setAttribute('aria-keyshortcuts', key.replace('Ctrl', 'Control'));
}

// ─── the layout ─────────────────────────────────────────────────────────────

/// How Files and Split are laid out, for all tabs: the setting sftpLayout. What was
/// never changed is not in it, and is as the window makes it.
///
///   size     the borders: { local, terminal }, a share in percent; { queue }, the
///            height in px, and { queueMost }, the share in percent that this was where it
///            was set; { log, splitLog }, the lines it shows; { trees }, the rows
///   closed   the parts that are switched off: { log, splitLog, trees, splitTrees, queue }, and
///            { same }, the identical files of compared lists
///   columns  { local, remote }, the `layout` of each list (sftpListCreate)
///   sort     { local, remote }, the order in which a new tab begins
let sftpLayout; // set at the end of this file, and again by sftpApplyLayout

const SFTP_LAYOUT_SIZES = ['local', 'terminal', 'queue', 'queueMost', 'log', 'splitLog', 'trees'];

/// Read it from the settings, value by value: one that is damaged, or that this version
/// does not know, counts as never set, and is gone with the next save.
function sftpReadLayout() {
  let from = {};
  try { from = JSON.parse(sftpSettingGet('sftpLayout', '{}')); } catch { /* the defaults */ }
  const part = (of, key) => (of && typeof of[key] === 'object' && of[key]) || {};
  const pick = (of, ok) => Object.fromEntries(Object.entries(of).filter(([k, v]) => ok(k, v)));
  const isSize = (v) => typeof v === 'number' && v > 0 && v < 10000;
  const layout = {
    size: pick(part(from, 'size'), (k, v) => SFTP_LAYOUT_SIZES.includes(k) && isSize(v)),
    closed: pick(part(from, 'closed'), (k, v) => ['log', 'splitLog', 'trees', 'splitTrees', 'queue', 'same'].includes(k) && typeof v === 'boolean'),
    columns: {}, sort: {},
  };
  for (const [side, columns] of [['local', SFTP_LOCAL_COLUMNS], ['remote', SFTP_REMOTE_COLUMNS]]) {
    const known = (key) => columns.some((c) => c.key === key);
    const { key, desc } = part(part(from, 'sort'), side);
    layout.sort[side] = known(key) ? { key, desc: desc === true } : { key: 'name', desc: false };
    const is = part(part(from, 'columns'), side);
    layout.columns[side] = {
      order: Array.isArray(is.order) ? is.order.filter(known) : [],
      shown: pick(part(is, 'shown'), (k, v) => k !== 'name' && known(k) && typeof v === 'boolean'),
      width: pick(part(is, 'width'), (k, v) => known(k) && isSize(v)),
      rest: typeof is.rest === 'number' && isSize(Math.abs(is.rest)) ? is.rest : 0,
    };
  }
  // Permissions and Owner were turned off when there was no choice for each column yet.
  if (!part(from, 'columns').remote && sftpSettingGet('sftpShowOwnerCols') === '0') layout.columns.remote.shown = { permissions: false, owner: false, type: false };
  return layout;
}

/// How long after the last change the layout is saved: a drag is one write.
const SFTP_KEEP_LAYOUT_MS = 500;
let sftpLayoutTimer = 0;
function sftpKeepLayout() {
  clearTimeout(sftpLayoutTimer);
  sftpLayoutTimer = setTimeout(async () => {
    const value = JSON.stringify(sftpLayout);
    if (value === sftpSettingGet('sftpLayout')) return;
    try {
      await call('settings_set', { key: 'sftpLayout', value });
      state.settings = state.settings || {};
      state.settings.sftpLayout = value;
    } catch (e) { toast(`The layout was not saved: ${errSpelled(e)}`, 'err'); } // the screen stays as the user has it
  }, SFTP_KEEP_LAYOUT_MS);
}

/// Put the layout of the settings on the screen: after the start, and after a backup was
/// restored (app.js).
function sftpApplyLayout() {
  clearTimeout(sftpLayoutTimer);
  sftpLayout = sftpReadLayout();
  sftpPaintBorders();
  for (const [tabId, tab] of state.sessions) {
    if (!tab._remoteList) continue; // no panel yet
    tab._localList.relayout();
    tab._remoteList.relayout();
    sftpPaintLog(tabId);
    applySftpDualChrome(tabId);
  }
  renderQueuePanel();
}

/// The borders, from the layout to the page: one place for all tabs. Of a size only as
/// much is taken as fits (styles.css), so a low window does not change the choice.
/// There the transfers take no larger share than where their height was set.
function sftpPaintBorders() {
  const root = document.getElementById('sftpBody');
  const { size } = sftpLayout;
  const set = (name, value) => (value === undefined ? root.style.removeProperty(name) : root.style.setProperty(name, value));
  set('--local-pct', size.local && sftpFitLocal(size.local).toFixed(2) + '%');
  set('--log-lines', size.log);
  set('--split-log-lines', size.splitLog);
  set('--tree-rows', size.trees);
  set('--q-h', size.queue && size.queue + 'px');
  set('--q-cap', size.queueMost && `max(35%, ${Math.min(size.queueMost, SFTP_QUEUE_MAX_SHARE * 100)}%)`);
  sftpApplySplit();
}

/// Ensure the tab record has all the SFTP fields this module uses.
function sftpTabState(tab) {
  if (!tab.sftpSelected) tab.sftpSelected = new Set();
  // The order of each list, kept with the tab. It begins as the one chosen last, but by
  // name when the user has hidden that column since: no title would show the order.
  const order = (side) => {
    const { key, desc } = sftpLayout.sort[side];
    return sftpLayout.columns[side].shown[key] === false ? { key: 'name', desc: false } : { key, desc };
  };
  if (!tab.sftpSort) tab.sftpSort = order('remote');
  if (!tab.localSort) tab.localSort = order('local');
  if (tab.dualPane === undefined) tab.dualPane = state.sftpDualPane === true;
  // Both sides begin in the folder last used on this server. '' is the start folder
  // of the side: home on this computer (sftpLocalStart), on the server the one that
  // sftp_open says.
  if (tab.localPath === undefined) tab.localPath = sftpLocalStart(tab);
  if (tab.sftpPath === undefined) tab.sftpPath = sftpSettingGet(sftpStartKey('remote', tab.serverId), '');
  if (tab.sftpPreserveTs === undefined) tab.sftpPreserveTs = state.settings?.sftpPreserveTs === '1';
  // Local-pane selection, mirroring sftpSelected on the remote side.
  if (!tab.localSelected) tab.localSelected = new Set();
  return tab;
}

/// How many lines the activity log of a tab keeps. Up to half of them are failures
/// that stay while older ordinary lines go: a batch of many files writes two lines
/// for each of them.
const SFTP_LOG_MAX = 200;
/// The height of a line of it, in px (styles.css), and how many lines it shows.
const SFTP_LOG_LINE = 17;
const sftpLogLines = (view) => Math.max(1, Math.floor(view.clientHeight / SFTP_LOG_LINE));

/// One line in a tab's activity log: '' for what happens, 'ok' for what is done,
/// 'error' for what failed. The words say so too, not the colour alone. A name goes
/// in through sftpInText (sftpLocalInText for a path on this computer): a line is a
/// sentence, and a right-to-left name left loose takes the words and numbers next to
/// it into its own run. The backend's own words are spelled out whole (spellOut), as
/// its errors are. Nothing secret goes in, and nothing is written to the disk.
function sftpLog(tabId, text, kind = '') {
  const tab = sftpTab(tabId);
  if (!tab) return;
  const line = document.createElement('div');
  line.className = kind && 'log-' + kind;
  line.textContent = line.title = `${new Date().toTimeString().slice(0, 8)} ${text}`;
  const log = tab.log || (tab.log = []);
  log.push(line);
  if (log.length > SFTP_LOG_MAX) {
    const failed = (l) => l.className === 'log-error';
    const many = log.filter(failed).length > SFTP_LOG_MAX / 2;
    log.splice(log.findIndex((l) => failed(l) === many), 1);
  }
  // Drawn once per frame, however many lines come: a layout for each of them would
  // stop the window while a batch of small files runs.
  if (!tab._logFrame) tab._logFrame = requestAnimationFrame(() => { tab._logFrame = 0; sftpPaintLog(tabId); });
}

/// An action failed: the reason in a message, and what failed with it in the log.
function sftpFailed(tabId, what, e) {
  sftpLog(tabId, `${what}: ${errSpelled(e)}`, 'error');
  sftpSayWhy(tabId, what, e);
}

/// The reason in a message. A lock closes the tab, and its log goes with it: then the
/// message also says what failed.
function sftpSayWhy(tabId, what, e) {
  toast(sftpTab(tabId) ? errSpelled(e) : `${what}: ${errSpelled(e)}`, 'err');
}

/// "(and 2 more)" after the first of `n` notes; the rest are in the log, if that is there.
function sftpMoreNotes(tabId, n) {
  return n > 1 ? ` (and ${n - 1} more${sftpTab(tabId) ? ' - see the activity log' : ''})` : '';
}

/// The activity log has a height of its own in Split, where it is closed at first: its
/// name in the layout.
const sftpLogName = (tab) => (tab.mode === 'split' ? 'splitLog' : 'log');
const sftpLogIsOpen = (tab) => (tab.mode === 'split' ? sftpLayout.closed.splitLog === false : tab.mode === 'sftp' && !sftpLayout.closed.log);

/// Bring the log on screen up to date, or hide it. Only new lines are put in, so a
/// selection in the others stays. The newest line is in view, unless the user has
/// scrolled up or selects text in it: then the lines in view stay where they are.
function sftpPaintLog(tabId) {
  const tab = sftpTab(tabId);
  const view = document.getElementById('sftpLog-' + tabId);
  if (!tab || !view) return;
  view.hidden = !sftpLogIsOpen(tab);
  if (tabId !== state.activeTabId || !view.clientHeight) return; // drawn when it is shown
  const log = new Set(tab.log);
  const lines = [...view.children];
  const at = (line) => line.getBoundingClientRect().bottom - view.getBoundingClientRect().top;
  const keep = view._up || view.matches(':active') || (document.activeElement === view && !getSelection().isCollapsed);
  const first = keep && lines.find((line) => log.has(line) && at(line) > 1);
  // Its place is measured once, not at each drawing: WebKitGTK scrolls by whole pixels,
  // but a line is 16.7 or 16.8 high at some interface scales, and the errors add up.
  if (first !== view._first) { view._first = first; view._at = first && at(first); }
  for (const line of lines) if (!log.has(line)) line.remove();
  view.append(...[...log].slice(view.childElementCount));
  if (!keep) view.scrollTop = view.scrollHeight;
  else if (first) view.scrollTop += at(first) - view._at;
  view._top = view.scrollTop; // read again: it is rounded, and never past an end
}

/// Scroll the log by `n` lines, to where the lines in view are whole. Says whether it
/// moved. A long failure can take several lines, so the lowest of all is one line.
function sftpScrollLog(view, n) {
  const line = Math.min(...[...view.children].map((l) => l.getBoundingClientRect().height));
  const was = view.scrollTop;
  view.scrollTop = (Math.round(was / line) + n) * line;
  return view.scrollTop !== was;
}

// A selection that the mouse pulls past an edge of the log takes in other parts of the
// page too, such as the hidden names of the buttons above. When the button is let go it
// is cut to the log, which has the focus then.
document.addEventListener('mouseup', () => {
  const view = document.activeElement;
  const sel = getSelection();
  if (!view || !view.matches('.sftp-log') || sel.isCollapsed || !sel.containsNode(view, true)) return;
  const range = sel.getRangeAt(0).cloneRange();
  if (view.contains(range.startContainer) && view.contains(range.endContainer)) return;
  if (!view.contains(range.startContainer)) range.setStart(view, 0);
  if (!view.contains(range.endContainer)) range.setEnd(view, view.childElementCount);
  sel.removeAllRanges();
  sel.addRange(range);
});

/// The log of a tab, above the two sides. A right-click has Copy and Clear, as on
/// the terminal.
function sftpMakeLog(tabId) {
  const view = document.createElement('div');
  view.className = 'sftp-log';
  view.id = 'sftpLog-' + tabId;
  view.tabIndex = 0; // it scrolls
  view.setAttribute('role', 'region');
  view.setAttribute('aria-label', 'Activity log');
  let onText = false;
  let selecting = false; // the mouse was last used for text; the wheel and the keys end it
  view.addEventListener('mousedown', (ev) => { onText = selecting = ev.target !== view; }); // not on the scroll bar
  view.addEventListener('mouseleave', () => { onText = false; });
  view.addEventListener('scroll', () => {
    if (view.scrollTop === view._top) return; // sftpPaintLog kept the lines in view
    // Chromium scrolls while the mouse selects within 20 px of an edge, and in a log
    // this low that is nearly everywhere. It may when the mouse has left the log.
    if (onText && view.matches(':active')) { view.scrollTop = view._top; return; }
    view._top = view.scrollTop;
    view._first = null; // in another place
    if (selecting) return; // not to read older lines: when it is gone, the end is in view again
    view._up = view.scrollHeight - view.clientHeight - view.scrollTop > 4;
  });
  // A step of a mouse wheel is four to six lines, so in a log of one line most would never
  // be in view. Here it is as many as the log shows.
  view.addEventListener('wheel', (ev) => {
    selecting = false;
    if (Math.abs(ev.deltaY) < 30) return; // a touchpad
    const steps = Math.round(ev.deltaY / 100) || Math.sign(ev.deltaY);
    if (sftpScrollLog(view, steps * sftpLogLines(view))) ev.preventDefault();
  });
  // The newest line stays in view when the log gets lower: in Split, in a small window. The
  // scroll event can come when the log is lower still, so it must not count as the user's.
  // Its border box: a scroll bar that comes with the wrapping is no other size.
  new ResizeObserver(() => {
    view.classList.toggle('wraps', sftpLogLines(view) >= 3); // a failure (styles.css)
    if (view._up) return;
    view.scrollTop = view.scrollHeight;
    view._top = view.scrollTop;
  }).observe(view, { box: 'border-box' });
  // Without the marks that keep a name to itself in its line (sftpInText): a path
  // pasted with them is another path.
  const plain = (text) => text.replace(/[\u2068\u2069]/g, '');
  const selected = () => plain(String(getSelection()));
  view.addEventListener('copy', (ev) => {
    const text = selected();
    if (!text) return; // the clipboard keeps what it has
    ev.preventDefault();
    ev.clipboardData.setData('text/plain', text);
  });
  view.addEventListener('keydown', (ev) => {
    selecting = false;
    if (ev.shiftKey || ev.altKey) return;
    const ctrl = ev.ctrlKey || ev.metaKey;
    const by = { ArrowUp: -1, ArrowDown: 1 }[ev.key];
    if (by && !ctrl) { ev.preventDefault(); sftpScrollLog(view, by); }
    if (!ctrl || chordLetter(ev) !== 'a') return;
    ev.preventDefault(); // the webview would select the whole page
    getSelection().selectAllChildren(view);
  });
  view.addEventListener('contextmenu', (ev) => {
    const some = getSelection().containsNode(view, true) && selected();
    const range = some && getSelection().getRangeAt(0).cloneRange();
    const line = ev.target.closest('.sftp-log > div');
    const text = some || (line ? plain(line.textContent) : '');
    const log = sftpTab(tabId).log || [];
    openMenu({ x: ev.clientX, y: ev.clientY }, [
      { label: some ? 'Copy' : 'Copy line', icon: 'copy', disabled: !text, onSelect: () => sftpCopyPath(text, 'Copied.') },
      { label: 'Copy all', icon: 'copy', disabled: !log.length, onSelect: () => sftpCopyPath(plain(log.map((l) => l.textContent).join('\n')), 'Log copied.') },
      'sep',
      { label: 'Clear log', icon: 'eraser', disabled: !log.length, onSelect: () => { log.length = 0; view._up = false; sftpPaintLog(tabId); } },
    ], { label: 'Activity log' });
    if (range) getSelection().addRange(range); // WebKit drops it when the menu takes the focus
  });
  return view;
}

/// A border below a part that shows whole lines, over its lower edge, dragged or moved with
/// Up and Down. It goes from line to line, so that no line is cut.
///
///   o.className, o.title, o.label, o.controls   the element
///   o.unit, o.height        what one line is called, and its height in px
///   o.least, o.now(), o.most()   how many there can be, are, and are at most
///   o.keep(n)               the user wants `n`
function sftpMakeLinesHandle(o) {
  const handle = document.createElement('div');
  handle.className = o.className;
  handle.title = o.title;
  handle.setAttribute('role', 'separator');
  handle.setAttribute('aria-orientation', 'horizontal');
  handle.setAttribute('aria-label', o.label);
  handle.setAttribute('aria-controls', o.controls);
  handle.tabIndex = 0;
  const paint = () => {
    const n = o.now();
    for (const [k, v] of [['min', o.least], ['max', o.most()], ['now', n]]) handle.setAttribute('aria-value' + k, String(v));
    handle.setAttribute('aria-valuetext', plural(n, o.unit));
  };
  const set = (n) => {
    const to = Math.max(o.least, Math.min(o.most(), Math.round(n)));
    if (to === o.now()) return; // a height that does not fit now is kept
    o.keep(to);
    sftpKeepLayout();
    paint();
  };
  handle.addEventListener('focus', paint);
  handle.addEventListener('pointerdown', (ev) => {
    const [y, n] = [ev.clientY, o.now()];
    sftpFollowPointer(handle, ev, (e) => set(n + (e.clientY - y) / o.height));
  });
  handle.addEventListener('keydown', (ev) => {
    const by = { ArrowUp: -1, ArrowDown: 1 }[ev.key];
    if (!by) return;
    ev.preventDefault();
    set(o.now() + by);
  });
  return handle;
}

/// How much room the lists of a tab have beyond six rows, which they keep, in px
/// (styles.css).
function sftpSpareRoom(tabId) {
  const panes = document.querySelector(`#sftpPanel-${tabId} .sftp-paneswrap`);
  return panes.getBoundingClientRect().height - parseFloat(getComputedStyle(panes).flexBasis);
}

/// The border below the log.
function sftpMakeLogHandle(tabId) {
  const now = () => sftpLogLines(document.getElementById('sftpLog-' + tabId));
  return sftpMakeLinesHandle({
    className: 'sftp-loghandle', title: 'Drag to resize the activity log', label: 'Resize the activity log', controls: 'sftpLog-' + tabId,
    unit: 'line', height: SFTP_LOG_LINE, least: 1, now,
    most: () => now() + Math.max(0, Math.floor(sftpSpareRoom(tabId) / SFTP_LOG_LINE)),
    keep: (n) => {
      sftpLayout.size[sftpLogName(sftpTab(tabId))] = n;
      sftpPaintBorders();
      sftpPaintLog(tabId); // the newest line stays in view
    },
  });
}

function sftpToggleLog(tabId) {
  const tab = sftpTab(tabId);
  sftpLayout.closed[sftpLogName(tab)] = sftpLogIsOpen(tab);
  sftpKeepLayout();
  // Opened with its button it begins at the newest line. A surface without the log, such as
  // Shell, does not close it: after that it is still where the user has scrolled it to.
  document.getElementById('sftpLog-' + tabId)._up = false;
  sftpPaintLog(tabId);
  sftpPaintToolbar(tabId);
}

// ─── mode switching ─────────────────────────────────────────────────────────

/// Put a tab, the active one if none is given, on one of the three surfaces. 'split'
/// shows the file browser with the shell below it, because editing a file and running
/// a command against it is one task - the old single toggle made you give up one
/// to see the other. Without a session there is still a file browser to go back to if
/// the tab had one (hasSurfaces, app.js).
async function setSessionMode(mode, tab = sftpTab(state.activeTabId)) {
  if (!tab) return;
  const live = window.tabSessionLive(tab.tabId);
  if (!live && !tab._remoteList) {
    toast('Connect first - the file browser runs over the live session.', 'err');
    return;
  }
  // The latest click is the one that counts: a Files click, then Split while
  // the file browser is still opening, ends in Split - and so does nothing
  // else (A5-12 b).
  const turn = tab._modeTurn = (tab._modeTurn || 0) + 1;
  let onScreen = false; // the files, while they were opened
  if (live && (mode === 'sftp' || mode === 'split') && !tab.sftpReady) {
    onScreen = tab.mode === mode;
    tab._modeWanted = mode;
    const opened = await sftpOpenOnce(tab);
    if (tab._modeTurn !== turn || sftpTab(tab.tabId) !== tab) return;
    if (!opened) {
      // The files are on screen already, but this server gives none: its shell works.
      // Not when the session ended meanwhile.
      if (tab.mode === 'ssh' || !window.tabSessionLive(tab.tabId)) return;
      mode = 'ssh';
      onScreen = false;
    }
  } else if (tab._modeWanted) {
    // Shell while the file browser opens: it is no longer what was asked for.
    tab._modeWanted = null;
    sftpPaintModeBusy();
  }
  tab.mode = mode;
  // After Reconnect or Open files the user may be at work on the local side, and
  // showing a surface moves the focus.
  if (onScreen) {
    updateTerminalHead();
    focusFilesIfLost();
  } else if (state.activeTabId === tab.tabId) {
    if (typeof window.activateSessionSurface === 'function') window.activateSessionSurface(tab.tabId);
    if (mode === 'split') focusFilesIfLost(true);
  }
  if (mode === 'sftp' || mode === 'split') await refreshSftpPanel(tab.tabId);
  updateTerminalHead();
}

/// Open SFTP on a tab's session, once: every Files/Split click while it is
/// opening awaits the same request (A5-12 b - a second click used to send a
/// second sftp_open). Resolves true when the tab's file browser is ready.
/// The Shell/Files/Split control shows it is busy meanwhile.
function sftpOpenOnce(tab) {
  if (tab._sftpOpening) { sftpPaintModeBusy(); return tab._sftpOpening; }
  const sessionId = tab.sessionId;
  // The session can end - or be replaced by a reconnect - meanwhile. What comes
  // then is about nothing any more, and the next session has a request of its own.
  const ours = () => tab._sftpOpening === opening && sftpTab(tab.tabId) === tab;
  const opening = tab._sftpOpening = (async () => {
    try {
      const r = await sftpCall('sftp_open', { sessionId });
      if (!ours() || !window.tabSessionLive(tab.tabId)) return false;
      sftpTabState(tab);
      tab.sftpReady = true;
      tab._startPath = r.cwd || '/';
      // The folder it was in before a reconnect, or the one last used on the server.
      tab.sftpPath = tab.sftpPath || tab._startPath;
      // The mode and both folders come back, but not this.
      if (tab._syncEnded) toast('Synchronized browsing is off: it ended with the connection.', 'info');
      tab._syncEnded = false;
      return true;
    } catch (e) {
      if (ours()) sftpFailed(tab.tabId, 'Could not open the file browser', e);
      return false;
    } finally {
      if (ours()) sftpEndOpening(tab);
    }
  })();
  sftpPaintModeBusy();
  return opening;
}

/// SFTP is not being opened on a tab any more.
function sftpEndOpening(tab) {
  tab._sftpOpening = null;
  tab._modeWanted = null;
  sftpPaintModeBusy();
}

/// The Shell/Files/Split control while the ACTIVE tab's file browser opens:
/// busy, and the surface asked for marked as pending. Painted again whenever
/// a surface is shown (a tab switch), so the marks follow the tab on screen.
function sftpPaintModeBusy() {
  const seg = document.getElementById('termModeSeg');
  if (!seg) return;
  const tab = sftpTab(state.activeTabId);
  const wanted = tab && tab._sftpOpening ? tab._modeWanted : null;
  if (wanted) seg.setAttribute('aria-busy', 'true');
  else seg.removeAttribute('aria-busy');
  for (const b of seg.querySelectorAll('.seg-btn')) b.classList.toggle('pending', !!wanted && b.dataset.mode === wanted);
}

/// Kept for the terminal context menu and anything else that just wants the
/// other surface; it now cycles shell -> files -> split.
async function toggleSshSftpMode() {
  const tab = sftpTab(state.activeTabId);
  if (!tab) return;
  const next = tab.mode === 'ssh' ? 'sftp' : tab.mode === 'sftp' ? 'split' : 'ssh';
  await setSessionMode(next);
}

/// File browser and shell at once. The surfaces are siblings in a flex column,
/// so showing both is a class on the wrapper plus leaving the terminal
/// visible; xterm has to be re-fit afterwards or it keeps the old size.
function showSplitForTab(tabId) {
  showSftpForTab(tabId, true);
  if (typeof window.showTabTerminal === 'function') window.showTabTerminal(tabId, tabHasShell(tabId));
  requestAnimationFrame(() => {
    if (typeof window.fitActiveTerminal === 'function') window.fitActiveTerminal();
  });
}

// ─── the terminal / file-browser splitter (Split, A1-15) ────────────────────
//
// #surfaceSplitter was drawn with a resize cursor and did nothing: no handler
// ever read it. It is a separator now - dragged, or moved with the arrow keys
// - and it writes the one value Split is laid out from, --split-pct (the
// terminal's share; the file browser takes the rest, see styles.css).

/// The terminal's share of the Split surface, in percent.
const SFTP_SPLIT_PCT = 46;
/// Neither side is squeezed below these: a terminal of a few lines or a file
/// list of one row is no use.
const SFTP_SPLIT_TERM_MIN_PX = 96;
const SFTP_SPLIT_FILES_MIN_PX = 240;
const SFTP_SPLITTER_PX = 6;
/// The local pane's share of the dual-pane row, in percent (A1-15).
const SFTP_LOCAL_PCT_MIN = 20;
const SFTP_LOCAL_PCT_MAX = 80;

const sftpFitLocal = (pct) => Math.min(SFTP_LOCAL_PCT_MAX, Math.max(SFTP_LOCAL_PCT_MIN, pct));

/// The terminal shares the surface can take at its current height.
function sftpSplitBounds() {
  const surface = document.getElementById('sessionSurface');
  const h = (surface && surface.getBoundingClientRect().height) || 600;
  const lo = Math.min(50, (SFTP_SPLIT_TERM_MIN_PX / h) * 100);
  const hi = Math.max(lo, 100 - ((SFTP_SPLIT_FILES_MIN_PX + SFTP_SPLITTER_PX) / h) * 100);
  return { lo, hi, fit: (pct) => Math.min(hi, Math.max(lo, pct)) };
}

/// Give the terminal the share `pct`, or without one the share chosen before, as
/// much of it as fits: a low window does not change the choice.
function sftpApplySplit(pct) {
  const surface = document.getElementById('sessionSurface');
  const sp = document.getElementById('surfaceSplitter');
  if (!surface) return;
  const { lo, hi, fit } = sftpSplitBounds();
  let shown = fit(sftpLayout.size.terminal || SFTP_SPLIT_PCT);
  const to = pct === undefined ? shown : Math.round(fit(pct) * 100) / 100;
  if (Math.abs(to - shown) >= 0.01) { // else a larger share that does not fit now is kept
    shown = sftpLayout.size.terminal = to;
    sftpKeepLayout();
  }
  surface.style.setProperty('--split-pct', shown.toFixed(2) + '%');
  if (sp) {
    sp.setAttribute('aria-valuenow', String(Math.round(shown)));
    sp.setAttribute('aria-valuemin', String(Math.floor(lo)));
    sp.setAttribute('aria-valuemax', String(Math.ceil(hi)));
  }
}

/// Follow a press on a handle until it is let go: `onMove(event)` for each
/// move, as long as the handle is on the screen: Shell or another tab can come
/// meanwhile. Pointer capture keeps the moves coming outside the handle and needs
/// no document listener idling between drags. Shared by the splitters and the
/// transfer panel's handle; the handle is marked .dragging meanwhile.
function sftpFollowPointer(handle, ev, onMove) {
  if (ev.button !== 0) return;
  // It selects no text and takes no focus. Not said of the press itself: then there
  // would be no mousedown, with which open menus and drawers close.
  const quiet = (e) => e.preventDefault();
  handle.addEventListener('mousedown', quiet);
  handle.setPointerCapture(ev.pointerId);
  handle.classList.add('dragging');
  const move = (e) => { if (handle.getClientRects().length) onMove(e); };
  const up = () => {
    handle.classList.remove('dragging');
    handle.removeEventListener('mousedown', quiet);
    handle.removeEventListener('pointermove', move);
    handle.removeEventListener('pointerup', up);
    handle.removeEventListener('pointercancel', up);
  };
  handle.addEventListener('pointermove', move);
  handle.addEventListener('pointerup', up);
  handle.addEventListener('pointercancel', up);
}

/// Drag (pointer events, so it works whatever the webview does with HTML5
/// drags) and keyboard for a separator: `toPct(event)` maps the pointer to a
/// share, `apply(pct)` sets it, `current()` reads it.
function sftpWireSeparator(sep, { toPct, apply, current }) {
  sep.addEventListener('pointerdown', (ev) => sftpFollowPointer(sep, ev, (e) => apply(toPct(e))));
  sep.addEventListener('keydown', (ev) => {
    const step = { ArrowLeft: -2, ArrowDown: -2, ArrowRight: 2, ArrowUp: 2, PageDown: -10, PageUp: 10 }[ev.key];
    if (step === undefined && ev.key !== 'Home' && ev.key !== 'End') return;
    ev.preventDefault();
    if (ev.key === 'Home') apply(-Infinity);
    else if (ev.key === 'End') apply(Infinity);
    else apply(current() + step);
  });
}

function sftpWireSurfaceSplitter() {
  const sp = document.getElementById('surfaceSplitter');
  if (!sp || sp._sftpWired) return;
  sp._sftpWired = true;
  sp.setAttribute('role', 'separator');
  sp.setAttribute('aria-orientation', 'horizontal');
  sp.setAttribute('aria-label', 'Resize the terminal and the file browser');
  sp.setAttribute('aria-controls', 'terminalBody');
  sp.tabIndex = 0;
  sftpWireSeparator(sp, {
    toPct: (e) => {
      const r = document.getElementById('sessionSurface').getBoundingClientRect();
      return ((r.bottom - e.clientY - SFTP_SPLITTER_PX / 2) / (r.height || 1)) * 100;
    },
    apply: sftpApplySplit,
    current: () => sftpSplitBounds().fit(sftpLayout.size.terminal || SFTP_SPLIT_PCT),
  });
  // At first, and again when there is more or less room.
  new ResizeObserver(() => sftpApplySplit()).observe(document.getElementById('sessionSurface'));
}
sftpWireSurfaceSplitter();

function sftpSetSplit(on) {
  const surface = document.getElementById('sessionSurface');
  const splitter = document.getElementById('surfaceSplitter');
  if (surface) surface.classList.toggle('split', on);
  if (splitter) splitter.hidden = !on;
}
const clearSplit = () => sftpSetSplit(false);

/// The files of a tab, alone or, with `split`, above its shell. Which of the two comes
/// first: a tab in Split that is shown once more may not be laid out as Files meanwhile.
/// Files shows more of the log and of the transfers, so they would lose their place.
function showSftpForTab(tabId, split = false) {
  const body = document.getElementById('terminalBody');
  const sbody = document.getElementById('sftpBody');
  sftpSetSplit(split);
  if (body) body.style.display = split ? 'flex' : 'none';
  if (split) sftpApplySplit();
  if (sbody) {
    sbody.classList.add('visible');
    for (const child of sbody.children) {
      child.style.display = child.id === 'sftpQueuePanel' ? '' : 'none';
    }
    let panel = document.getElementById('sftpPanel-' + tabId);
    if (!panel) {
      panel = buildSftpPanel(tabId);
      // Above the transfers, which the first tab's panel has put there already.
      sbody.insertBefore(panel, document.getElementById('sftpQueuePanel'));
    }
    panel.style.display = 'flex';
    // Whether the local pane is open, and with it the toolbar, is shown on
    // every activation, not only when it is toggled.
    applySftpDualChrome(tabId);
  }
  if (sbody && !document.getElementById('sftpQueuePanel')) sbody.appendChild(buildQueuePanel());
  wireQueueEvents();
  // What the queue knows, and which of its servers are connected by now.
  renderQueuePanel();
  sftpPaintLog(tabId);
  const rec = window.tabRecord ? window.tabRecord(tabId) : null;
  if (rec && rec.hostEl) rec.hostEl.style.display = split ? 'block' : 'none';
  // While this tab was in the background its file browser opened, or a transfer
  // that finished changed its folder: list it now that it is shown.
  const tab = sftpTab(tabId);
  if (tab && tab._listingDirty && tab.sftpReady) {
    tab._listingDirty = false;
    refreshSftpPanel(tabId, { forceFresh: true });
  }
  sftpPaintModeBusy();
}

function showSshForTab(tabId) {
  const rec = window.tabRecord ? window.tabRecord(tabId) : null;
  const sbody = document.getElementById('sftpBody');
  clearSplit();
  if (sbody) {
    sbody.classList.remove('visible');
    for (const child of sbody.children) child.style.display = 'none';
  }
  const body = document.getElementById('terminalBody');
  if (body) body.style.display = 'flex';
  if (rec && rec.hostEl) rec.hostEl.style.display = 'block';
  if (typeof window.showTabTerminal === 'function') window.showTabTerminal(tabId);
  requestAnimationFrame(() => {
    if (typeof window.fitActiveTerminal === 'function') window.fitActiveTerminal();
  });
  sftpPaintModeBusy();
}

// ─── panel construction ─────────────────────────────────────────────────────

/// The toolbar: its groups, each button as [name, icon, label, tooltip, key,
/// what it does]. The name is part of its class, .sftp-tb-<name>. What a button
/// shows of the state is sftpPaintToolbar's.
const sftpToolbarGroups = (tabId) => [
  [
    ['log', 'panel-log', 'Log', 'Activity log', '', () => sftpToggleLog(tabId)],
    ['trees', 'panel-trees', 'Trees', 'Folder trees, on both sides', '', () => sftpToggleTrees(tabId)],
    ['local', 'panel-local', 'Local', 'Local files', '', () => toggleDualPane(tabId)],
    ['queue', 'panel-queue', 'Queue', 'Transfers', '', sftpToggleQueue],
  ], [
    ['refresh', 'refresh-cw', 'Refresh', 'Refresh', 'F5', () => sftpRefreshLists(tabId)],
    ['pause', 'pause', 'Pause', 'Pause all transfers', 'Ctrl+P', sftpQueuePauseOrResume],
    ['disconnect', 'unplug', 'Disconnect', 'Disconnect this session and its shell', '', () => disconnectActiveTab()],
  ], [
    ['filter', 'filter', 'Filter', 'Filter the list', 'Ctrl+F', () => sftpToggleFilter(tabId)],
    ['leaveout', 'leave-out', 'Leave out', '', '', sftpOpenLeaveOut],
    ['hidden', 'eye', 'Hidden', 'Show hidden files, on both sides', '', sftpToggleHidden],
    ['compare', 'compare', 'Compare', '', 'Ctrl+O', () => sftpCmpToggle(tabId)],
    ['sync', 'link', 'Sync', 'Synchronized browsing: a folder opened on one side opens on the other', 'Ctrl+Y', () => sftpSyncToggle(tabId)],
    ['search', 'search', 'Search', 'Search the names in the remote folder and its subfolders', 'F3', () => toggleSearchBar(tabId)],
  ], [
    ['bookmarks', 'star', 'Bookmarks', 'Bookmarks', '', (ev) => openBookmarkMenu(ev, tabId)],
    ['more', 'ellipsis', 'More', 'More actions', '', (ev) => openSftpMoreMenu(tabId, ev.currentTarget)],
  ],
];

function sftpMakeToolbar(tabId) {
  const bar = document.createElement('div');
  bar.className = 'sftp-toolbar';
  for (const group of sftpToolbarGroups(tabId)) {
    const box = document.createElement('div');
    box.className = 'sftp-tb-group';
    for (const [name, icon, label, title, key, act] of group) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'sftp-tb sftp-tb-' + name;
      // Without room for it the label is not drawn, but it is still the
      // button's name (styles.css).
      b.innerHTML = `${ico(icon)}<span class="btn-label">${label}</span>`;
      sftpTitle(b, title, key);
      b.addEventListener('click', act);
      box.appendChild(b);
    }
    bar.appendChild(box);
  }
  for (const name of ['bookmarks', 'more']) {
    const b = bar.querySelector('.sftp-tb-' + name);
    b.setAttribute('aria-haspopup', 'menu');
    b.setAttribute('aria-expanded', 'false');
  }
  new ResizeObserver(() => sftpFitToolbar(bar)).observe(bar);
  return bar;
}

/// Labels where all of them have room. What they need depends on the font, and each
/// system has another one.
function sftpFitToolbar(bar) {
  if (!bar.clientWidth) return; // behind another tab
  bar.classList.remove('icons');
  bar.classList.toggle('icons', bar.scrollWidth > bar.clientWidth);
}

/// Show on the toolbar of a tab what is on, and what can be done now. Whatever
/// changes one of these calls it; a tab in the background is painted when it is
/// shown (showSftpForTab).
function sftpPaintToolbar(tabId) {
  const tab = sftpTab(tabId);
  const bar = document.querySelector(`#sftpPanel-${tabId} .sftp-toolbar`);
  if (!tab || !bar) return;
  const b = (name) => bar.querySelector('.sftp-tb-' + name);
  const compared = sftpCmpModeOf(tabId);
  const out = sftpLeaveOut();
  const jobs = [...queueJobs.values()];
  const on = {
    log: sftpLogIsOpen(tab),
    trees: sftpTreesAreOpen(tab),
    local: !!tab.dualPane,
    queue: jobs.length > 0 && !sftpQueueIsClosed(),
    filter: !!sftpOpenFilters(tab).length,
    leaveout: out.on,
    hidden: sftpHiddenShown(),
    compare: !!compared,
    sync: sftpSyncIsOn(tabId),
    search: !document.getElementById('sftpSearchBar-' + tabId).hidden,
  };
  for (const [name, is] of Object.entries(on)) b(name).setAttribute('aria-pressed', String(is));
  b('queue').disabled = !jobs.length;
  b('disconnect').disabled = !window.tabSessionLive(tabId);
  // Without a connection there is the local side, or nothing, to use these on.
  for (const name of ['refresh', 'filter']) b(name).disabled = !tab.sftpReady && !tab.dualPane;
  for (const name of ['compare', 'sync', 'search', 'bookmarks']) b(name).disabled = !tab.sftpReady;
  sftpTitle(b('leaveout'), out.on ? `Leaving out ${plural(out.names.length, 'name')}, on both sides and of folders that are sent - click to change`
    : 'Names to leave out, on both sides and of folders that are sent');
  sftpTitle(b('compare'), compared === 'size' ? 'Comparing by size - click to compare by time'
    : compared === 'mtime' ? 'Comparing by time - click to stop' : 'Compare the two lists by size, then by time', 'Ctrl+O');
  // Pause while a transfer runs or waits, else Resume, as Ctrl+P does.
  const resume = !sftpQueueGoing() && sftpQueueRests();
  const pause = b('pause');
  const idle = !resume && !sftpQueueGoing();
  if (idle && document.activeElement === pause) sftpFocusQueue(); // the last transfer has ended
  pause.disabled = idle;
  if (pause._resume === resume) return;
  pause._resume = resume;
  pause.innerHTML = `${ico(resume ? 'play' : 'pause')}<span class="btn-label">${resume ? 'Resume' : 'Pause'}</span>`;
  sftpTitle(pause, resume ? 'Resume the paused transfers' : 'Pause all transfers', 'Ctrl+P');
  sftpFitToolbar(bar);
}

/// The line that stands in for the server while a tab has no file connection, under
/// the toolbar, where it shows at every size of the parts below it.
function sftpMakeConnectionLine() {
  const line = document.createElement('div');
  line.className = 'sftp-offline';
  line.tabIndex = -1; // see sftpFocusList
  line.setAttribute('role', 'group');
  line.setAttribute('aria-label', 'Connection');
  const text = document.createElement('span');
  text.className = 'sftp-offline-text';
  text.setAttribute('role', 'status');
  const again = document.createElement('button');
  again.type = 'button';
  again.className = 'primary-btn';
  again.innerHTML = `${ico('refresh-cw')}<span class="btn-label">Reconnect</span>`;
  again.title = 'Reconnect this tab';
  again.addEventListener('click', () => reconnectActiveTab());
  line.append(text, again);
  return line;
}

/// Show in the file panel of a tab whether it has a connection. Without one the
/// remote side is out of reach of the mouse and the keyboard (inert) and its list
/// says so; the local side works as before.
function sftpPaintConnection(tabId) {
  const tab = sftpTab(tabId);
  const panel = document.getElementById('sftpPanel-' + tabId);
  if (!tab || !panel) return;
  const on = !!tab.sftpReady;
  const coming = !!tab.connecting || window.tabSessionLive(tabId);
  const line = panel.querySelector('.sftp-offline');
  if (line.hidden !== on) ignoreSecondClick(); // the lists move by its height
  line.hidden = on;
  line.classList.toggle('coming', coming);
  // The reason too: the log can be closed.
  const says = coming ? tab.status : tab.offReason ? `Disconnected: ${tab.offReason}` : 'Disconnected';
  sftpSay(line.firstChild, says);
  line.firstChild.title = says; // whole, where the line is cut
  line.lastChild.disabled = coming; // Cancel is in the header
  const remote = panel.querySelector('.sftp-remote');
  if (remote.inert === on) { // it changed
    remote.inert = !on;
    panel.classList.toggle('local-used', sftpListInUse(tab) === tab._localList);
    tab._remoteBox.show(); // the folder it opens in is known before
    if (!on) {
      document.getElementById('sftpSearchBar-' + tabId).hidden = true;
      // The local side comes with the first remote folder, which does not come now.
      if (tab.dualPane && !tab._localLoaded) refreshLocalPane(tabId);
    }
    if (!tab._entries) {
      tab._remoteList.open([], null); // draws why it is empty
      document.getElementById('sftpFsInfo-' + tabId).textContent = '';
    }
  }
  sftpPaintToolbar(tabId);
}

/// The lists on screen whose filter bar is open.
function sftpOpenFilters(tab) {
  return [tab._remoteList, tab.dualPane && tab._localList].filter((list) => list && !list.bar.hidden);
}

/// The Filter button: close the filter bars that are open, or open the one of
/// the list last used.
function sftpToggleFilter(tabId) {
  const tab = sftpTab(tabId);
  const open = sftpOpenFilters(tab);
  const inUse = sftpListInUse(tab);
  if (!open.length) { inUse.openBar(); return; }
  for (const list of open) list.closeBar();
  inUse.wrap.focus(); // each bar that closes gives the focus to its own list
}

function buildSftpPanel(tabId) {
  const panel = document.createElement('div');
  panel.className = 'sftp-panel';
  panel.id = 'sftpPanel-' + tabId;
  panel.style.display = 'none';
  const tab = sftpTabState(sftpTab(tabId));

  // ── search bar (hidden until toggled) ──
  const searchBar = document.createElement('div');
  searchBar.className = 'sftp-searchbar';
  searchBar.id = 'sftpSearchBar-' + tabId;
  searchBar.hidden = true;
  const searchInput = document.createElement('input');
  searchInput.type = 'text';
  searchInput.placeholder = 'Find in this directory tree...';
  searchInput.id = 'sftpSearchInput-' + tabId;
  // A name and a hint of its own (A1-34): it had a placeholder only, and the
  // file names typed into it picked up spellcheck and autofill.
  searchInput.setAttribute('aria-label', 'Search file names under this folder');
  searchInput.spellcheck = false;
  searchInput.autocomplete = 'off';
  const searchHint = document.createElement('span');
  searchHint.className = 'sftp-searchhint';
  searchHint.id = 'sftpSearchHint-' + tabId;
  searchHint.textContent = 'Enter searches the names under this folder and its subfolders; Escape closes.';
  const found = sftpMakeFoundList(tabId);
  const searchResults = document.createElement('div');
  searchResults.className = 'sftp-searchresults';
  searchResults.id = 'sftpSearchResults-' + tabId;
  searchResults.hidden = true; // until the first search
  searchResults.append(found.wrap, found.says);
  const searchStatus = document.createElement('span');
  searchStatus.className = 'sftp-searchstatus';
  searchStatus.id = 'sftpSearchStatus-' + tabId;
  searchStatus.setAttribute('role', 'status');
  searchInput.setAttribute('aria-describedby', searchHint.id + ' ' + searchStatus.id);
  searchBar.appendChild(searchInput);
  searchBar.appendChild(searchHint);
  searchBar.appendChild(searchStatus);
  searchBar.appendChild(searchResults);

  searchBar.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') {
      toggleSearchBar(tabId);
      sftpListInUse(tab).wrap.focus();
      ev.stopPropagation(); // the page's Escape leaves Maximize
    } else if (ev.target !== searchInput) return;
    else if (ev.key === 'Enter') runSearch(tabId, searchInput.value.trim());
    else if (ev.key === 'ArrowDown' && !searchResults.hidden) {
      found.wrap.focus();
      if (!found.picked().length) found.select(found.shown()[0]?.name);
    } else return;
    ev.preventDefault();
  });

  // ── the two sides: path box, list, filter bar, status line ──
  const localPane = document.createElement('div');
  localPane.className = 'sftp-pane sftp-local';
  localPane.id = 'sftpLocalPane-' + tabId;
  localPane.hidden = true;
  const localBox = tab._localBox = sftpMakePathBox(tabId, 'local');
  localBox.input.id = 'sftpLocalPath-' + tabId;
  const localList = sftpMakeLocalList(tabId);
  const localStatus = sftpMakeStatusLine();
  localPane.append(localBox.head, sftpMakeTree(tabId, 'local'), localList.wrap, localList.bar, localStatus, localList.says, sftpMakeBusySign());

  const remotePane = document.createElement('div');
  remotePane.className = 'sftp-pane sftp-remote';
  const remoteBox = tab._remoteBox = sftpMakePathBox(tabId, 'remote');
  remoteBox.input.id = 'sftpPath-' + tabId;
  const remoteList = sftpMakeRemoteList(tabId);
  const remoteStatus = sftpMakeStatusLine();
  const fsInfo = document.createElement('span');
  fsInfo.className = 'sftp-fsinfo';
  fsInfo.id = 'sftpFsInfo-' + tabId;
  remoteStatus.appendChild(fsInfo);
  remotePane.append(remoteBox.head, sftpMakeTree(tabId, 'remote'), remoteList.wrap, remoteList.bar, remoteStatus, remoteList.says, sftpMakeBusySign());

  tab._beside = sftpListsBeside(localList, remoteList);

  // The side used last: its title is lit (styles.css), and Filter, Ctrl+F and
  // Ctrl+A act on its list (sftpListInUse) when the focus is in neither.
  const use = (side) => {
    tab._lastPane = side;
    panel.classList.toggle('local-used', side === 'local');
  };
  for (const [pane, side] of [[localPane, 'local'], [remotePane, 'remote']]) {
    for (const type of ['click', 'focusin']) pane.addEventListener(type, () => use(side));
  }

  // ── splitter between the local and the remote pane (A1-15) ──
  // ONE share: --local-pct sizes the local pane and the remote pane takes
  // what is left (styles.css). The drag used to set --local-pct while the
  // remote pane kept a fixed 50% of its own, so a drag pushed the remote pane
  // past the edge or left a blank strip. A separator for the keyboard too.
  const splitter = document.createElement('div');
  splitter.className = 'sftp-splitter';
  splitter.id = 'sftpSplitter-' + tabId;
  splitter.setAttribute('role', 'separator');
  splitter.setAttribute('aria-orientation', 'vertical');
  splitter.setAttribute('aria-label', 'Resize the local and the remote pane');
  splitter.setAttribute('aria-controls', localPane.id);
  splitter.setAttribute('aria-valuemin', String(SFTP_LOCAL_PCT_MIN));
  splitter.setAttribute('aria-valuemax', String(SFTP_LOCAL_PCT_MAX));
  splitter.tabIndex = 0;
  const localPct = () => sftpFitLocal(sftpLayout.size.local || 50);
  const sayLocalPct = () => splitter.setAttribute('aria-valuenow', String(Math.round(localPct())));
  sayLocalPct();
  splitter.addEventListener('focus', sayLocalPct); // it may have been moved in another tab
  sftpWireSeparator(splitter, {
    toPct: (e) => {
      const r = splitter.parentElement.getBoundingClientRect();
      return ((e.clientX - r.left) / (r.width || 1)) * 100;
    },
    apply: (pct) => {
      sftpLayout.size.local = Math.round(sftpFitLocal(pct) * 100) / 100;
      sftpPaintBorders();
      sftpKeepLayout();
      sayLocalPct();
    },
    current: localPct,
  });
  const panes = document.createElement('div');
  panes.className = 'sftp-panes';
  panes.append(localPane, splitter, remotePane);

  // ── drop overlay ──
  // The line over the status lines while files from the desktop are over the window: what a
  // drop there does (wireSftpDrop).
  const panesWrap = document.createElement('div');
  panesWrap.className = 'sftp-paneswrap';
  const hint = document.createElement('div');
  hint.className = 'sftp-drop-hint';
  panesWrap.append(panes, hint);
  new ResizeObserver(() => {
    if (!panes.clientHeight) return; // behind another tab
    const low = sftpSpareRoom(tabId) < 2 * SFTP_DEFAULT_ROW_H + 1;
    if (low) sftpLeaveTrees(panel);
    panel.classList.toggle('low', low);
  }).observe(panes);

  panel.append(sftpMakeToolbar(tabId), sftpMakeConnectionLine(), searchBar, sftpMakeLog(tabId), sftpMakeLogHandle(tabId), panesWrap);
  remoteBox.show(); // known before it is listed
  wireSftpDrop();
  // The saved comparison applies to a tab that opens with both sides.
  sftpCmpApplyPersisted(tabId);
  return panel;
}

/// Keep the times of transferred files, so that a copy has the time of its
/// original. Set for this tab, and saved for the next ones.
function sftpPreserveTsToggle(tabId) {
  const tab = sftpTabState(sftpTab(tabId));
  if (!tab) return;
  const on = tab.sftpPreserveTs = !tab.sftpPreserveTs;
  sftpSaveSetting('sftpPreserveTs', on ? '1' : '0', () => { tab.sftpPreserveTs = !on; });
  sftpLog(tabId, on ? 'File times are kept from now on' : 'File times are not kept from now on');
}

/// Save a preference set from the file browser, whose control has already
/// changed on screen. When settings_set refuses it, `revert` puts the
/// control back to what is in effect and the backend's own message is shown
/// - the rule every Settings row follows (A5-32, app.js save()); these writes
/// used to leave the control flipped on a failure, so the screen and the
/// setting the next launch reads disagreed. state.settings changes only after
/// a save that went through. Resolves true when saved.
async function sftpSaveSetting(key, value, revert) {
  try {
    await call('settings_set', { key, value });
  } catch (e) {
    if (typeof revert === 'function') revert();
    toast(errSpelled(e), 'err');
    return false;
  }
  state.settings = state.settings || {};
  state.settings[key] = value;
  return true;
}

/// The Hidden button: show hidden files in both lists of every tab, or do not,
/// once that is saved.
async function sftpToggleHidden() {
  if (await sftpSaveSetting('sftpShowHidden', sftpHiddenShown() ? '0' : '1')) sftpApplyHidden();
}

/// Draw the lists of every tab again as the Hidden switch and the names to leave
/// out have them, from what was listed before. Settings and a restored backup
/// change these too (app.js).
function sftpApplyHidden() {
  for (const [tabId, tab] of state.sessions) {
    if (!tab._remoteList) continue; // no panel yet
    sftpPaintToolbar(tabId);
    tab._found = null;
    tab._remoteList.relist();
    tab._localList.relist();
    tab._remoteTree.draw();
    tab._localTree.draw();
  }
}

/// What the dialog offers for the list, one name each: two on a button look like a way to type them.
const SFTP_LEAVE_OUT_OFFERS = ['node_modules', '.git', '.svn', '__pycache__', '.DS_Store', 'Thumbs.db', 'desktop.ini', '*.swp', '*~'];

/// The dialog for the names to leave out. Its switch is on while there is no list: who opens it
/// then wants to make one.
function sftpOpenLeaveOut() {
  const modal = el('leaveOutModal');
  const [on, box, offers] = ['leaveOutOn', 'leaveOutNames', 'leaveOutSuggestions'].map(el);
  const is = sftpLeaveOut();
  on.checked = is.on || !is.names.length;
  box.value = is.names.join('\n');
  const typed = () => [...new Set(box.value.split('\n').map((line) => line.trim()).filter(Boolean))];
  offers.replaceChildren(...SFTP_LEAVE_OUT_OFFERS.map((name) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'ghost-btn';
    b.textContent = name;
    // Into the list, or out again.
    b.onclick = () => {
      const now = typed();
      box.value = (now.includes(name) ? now.filter((n) => n !== name) : [...now, name]).join('\n');
      paint();
    };
    return b;
  }));
  const paint = () => {
    const now = typed();
    for (const b of offers.children) b.setAttribute('aria-pressed', String(now.includes(b.textContent)));
  };
  box.oninput = paint;
  paint();
  const close = () => {
    unregisterModalCloser(modal);
    modal.hidden = true;
    box.value = '';
  };
  registerModalCloser(modal, close); // Escape and a lock
  for (const b of modal.querySelectorAll('[data-close]')) b.onclick = close;
  modal.onclick = (ev) => { if (ev.target === modal) close(); };
  modal.querySelector('form').onsubmit = async (ev) => {
    ev.preventDefault();
    const names = typed();
    if (!(await sftpSaveSetting('sftpLeaveOut', JSON.stringify({ on: on.checked && names.length > 0, names })))) {
      box.focus(); // the reason is see-through while it lies over the focus, which is on Save
      return;
    }
    close();
    sftpApplyHidden();
  };
  modal.hidden = false;
  setTimeout(() => on.focus(), 0); // not at once: what had the focus is noted first, and gets it back
}

/// More: what is needed less often. An item that switches something says what
/// choosing it does now.
function openSftpMoreMenu(tabId, anchor) {
  const tab = sftpTabState(sftpTab(tabId));
  if (!tab) return;
  const disabled = !tab.sftpReady;
  const list = sftpListInUse(tab);
  const side = list === tab._localList ? 'local' : 'remote';
  openMenu(anchor, [
    { label: 'Upload files...', icon: 'upload-cloud', disabled: !sftpUploadDir(tab), onSelect: () => sftpUploadSelected(tabId) },
    { label: 'New folder on the server...', icon: 'folder-plus', disabled, onSelect: () => sftpMkdirPrompt(tabId) },
    { label: 'New file on the server...', icon: 'file-text', disabled, onSelect: () => sftpTouchPrompt(tabId) },
    'sep',
    { label: tab.sftpPreserveTs ? 'Do not keep file times' : 'Keep file times', sub: 'when files are transferred', icon: 'history',
      onSelect: () => sftpPreserveTsToggle(tabId) },
    { label: 'Columns...', sub: `of the ${side} list`, icon: 'columns-2', onSelect: () => list.openColumns(anchor) },
    { label: sftpLayout.closed.same ? 'Show identical files' : 'Hide identical files', sub: 'while comparing', icon: 'compare', disabled: !tab.compare,
      onSelect: () => sftpToggleSame(tabId) },
    { label: 'Select what differs', sub: `in the ${side} list, but not what is older`, icon: 'check-circle', disabled: !list.kinds(),
      onSelect: () => { list.selectMarked(); list.wrap.focus(); } },
    { label: 'Bandwidth limit...', sub: 'in Settings', icon: 'settings', onSelect: sftpOpenBandwidthLimit },
    'sep',
    { label: 'Search keys, servers and actions...', icon: 'search', key: 'Ctrl+K', onSelect: () => openPalette() },
  ], { alignRight: true, label: 'More file browser actions' });
}

/// The bandwidth limit is a row of Settings: go there, to its first control.
async function sftpOpenBandwidthLimit() {
  await switchView('settings');
  showSettingsSection('general');
  document.getElementById('settingsBpsUnlimited').focus();
}

// ─── UI helpers: entry icons ─────────────────────────────────────────────────

/// Icon span for listing rows: a folder, or a file by its kind, which its `name` tells.
/// `isLink` overlays a small corner badge (CSS ::after, see .sftp-eicon.is-link
/// in styles.css) - SSH_FXP_READDIR/lstat already told us it's a symlink, so
/// the badge is free; what it points AT is resolved lazily on interaction,
/// never here (see sftpResolveSymlink / sftpRemoteEnter).
function sftpEntryIcon(isDir, isLink, name = '') {
  const span = document.createElement('span');
  span.className = 'sftp-eicon' + (isDir ? ' is-dir' : '') + (isLink ? ' is-link' : '');
  span.innerHTML = ico(isDir ? 'folder' : SFTP_FILE_ICONS.get(sftpExtension(name)) || 'file');
  return span;
}

/// The icon of a file by its extension; a plain sheet for one that is not here.
const SFTP_FILE_ICONS = new Map(Object.entries({
  'file-text': 'txt md log csv conf cfg ini env doc docx odt rtf pdf xls xlsx ods ppt pptx',
  'file-image': 'png jpg jpeg gif webp avif heic svg ico bmp tif tiff psd',
  'file-media': 'mp3 wav flac ogg m4a mp4 m4v mkv mov avi webm',
  'file-archive': 'zip gz tgz bz2 xz zst 7z rar tar jar deb rpm iso',
  'file-code': 'js mjs cjs ts jsx tsx vue php py rb pl lua go rs c h cc cpp hpp cs java kt swift sh bash ps1 bat sql html htm css scss less json xml yml yaml toml',
}).flatMap(([icon, extensions]) => extensions.split(' ').map((e) => [e, icon])));

/// The extension of a file name in small letters, or '': letters and digits after the last
/// dot, ten at most and not digits alone (access.log.1), of a name that does not begin
/// with that dot.
const SFTP_EXTENSION = /.\.(?=\d*[a-z])([a-z\d]{1,10})$/i;
const sftpExtension = (name) => (SFTP_EXTENSION.exec(name) || ['', ''])[1].toLowerCase();

/// What the Type column says: "Folder", "Link", "PHP file", or "File" without an extension.
function sftpTypeText(e) {
  if (e.isLink) return 'Link';
  if (e.isDir) return 'Folder';
  const extension = sftpExtension(e.name);
  return extension ? extension.toUpperCase() + ' file' : 'File';
}

// ─── names as shown ─────────────────────────────────────────────────────────
//
// A file name is whatever the server's owner chose. Shown as it is, a
// direction override reverses what follows it ("report<RLO>gnp.exe" reads as
// "reportexe.png"), a line break adds a line of its own to a question, and
// two ONE DOT LEADERs (U+2024), two LISU TONE MYA TIs or " .." pass for "..",
// the parent folder. So wherever a name is shown - the listing, a question, a
// toast, the activity log - such characters are spelled out ("<U+202E>",
// "\n", "<U+0020>"), and inside a sentence the name is kept to itself so it
// cannot carry the words after it along.

/// The characters spelled out in any name: those spelled out wherever text
/// from outside is shown (SPELLED_CHARS, app.js - controls, format and
/// default-ignorable characters, line and paragraph separators, spaces other
/// than U+0020, U+2800 and U+1D159, which show as nothing, so ".." + U+2800
/// read as ".."), and the dots that only ever stand in for "." (U+2024,
/// U+2025, U+FE52, U+FF0E). Made from that list, so the two cannot drift.
const SFTP_ODD_CHARS = new RegExp(SPELLED_CHARS.source.slice(0, -1) + '\\u{2024}\\u{2025}\\u{FE52}\\u{FF0E}]', 'gu');
const SFTP_ODD_CHAR = new RegExp(SFTP_ODD_CHARS.source, 'u');

/// Characters that pass for a dot: Unicode's confusables of FULL STOP, the
/// middle dots, the ellipsis. Most have uses of their own (U+0660 is the
/// Arabic-Indic zero, U+00B7 the Catalan middle dot), so they are spelled out
/// only in a name of nothing else - one that passes for ".", ".." or "...".
const SFTP_DOT_LOOKALIKES = /[\u00B7\u0387\u0660\u06F0\u0701\u0702\u1427\u16EB\u2024-\u2027\u2219\u22C5\u2E31\u2E33\u30FB\uA4F8\uA60E\uA78F\uFE52\uFF0E\uFF65]|\u{10A50}/gu;
const SFTP_DOT_LOOKALIKE = new RegExp(SFTP_DOT_LOOKALIKES.source, 'u');

/// Whether a name passes for dots: with everything that shows as nothing
/// taken out (BLANK_CHARS, app.js - the space, U+2800, the Hangul fillers,
/// marks, format characters), nothing is left, or only dots and look-alikes
/// ("", " ", " ..", ".. ", "..<U+2800>", "...", two U+A4F8).
function sftpDotsOnly(name) {
  const bare = String(name == null ? '' : name).replace(BLANK_CHARS, '');
  return bare === '' || [...bare].every((ch) => ch === '.' || SFTP_DOT_LOOKALIKE.test(ch));
}

/// One name with what cannot be seen, or passes for something else, spelled
/// out: its odd characters; in a name of nothing but dots, the look-alikes;
/// and spaces at either end, or more than one in a row. A name that shows
/// nothing (showsNothing, app.js) is spelled out whole - a mark alone, a
/// spacing or an enclosing one too, which was shown as it is.
function sftpSpellName(name) {
  if (name && showsNothing(name)) return Array.from(name, spellChar).join('');
  let out = name.replace(SFTP_ODD_CHARS, spellChar);
  // In a name of nothing but dots, the look-alikes and the marks: ".." with a
  // combining mark on its last dot still reads as "..".
  if (sftpDotsOnly(name)) out = out.replace(SFTP_DOT_LOOKALIKES, spellChar).replace(/\p{M}/gu, spellChar);
  return out.replace(/^ +| +$| {2,}/g, (run) => '<U+0020>'.repeat(run.length));
}

/// `text` - a name, or a path of names - spelled out name by name
/// (sftpSpellName): a path through a folder named with two U+A4F8 reads
/// "/home/u/<U+A4F8><U+A4F8>/app.conf", not "/home/u/../app.conf". Text only
/// - the result goes through textContent.
function sftpSpell(text) {
  return String(text == null ? '' : text).split('/').map(sftpSpellName).join('/');
}

/// A name for a sentence in plain text (a toast, a question, a line of the
/// activity log): spelled out, then kept to itself between FIRST STRONG
/// ISOLATE and POP DIRECTIONAL ISOLATE. Spelled out first, it holds no
/// isolate or override of its own to break out with.
function sftpInText(text) {
  return '\u2068' + sftpSpell(text) + '\u2069';
}

/// A path on this computer spelled out name by name, as sftpSpell does a
/// remote one: a download keeps the name the server gave it. A Windows path -
/// backslashes and no forward slash, the way joinPlatformPath (app.js) tells
/// one - is taken apart at its backslashes, so a folder in it of look-alike
/// dots, or padded with spaces, is spelled out there too. The empty parts of a
/// drive root or a UNC path stay empty: sftpSpellName leaves "" as it is.
function sftpSpellLocal(path) {
  const p = String(path == null ? '' : path);
  return p.includes('\\') && !p.includes('/') ? p.split('\\').map(sftpSpellName).join('\\') : sftpSpell(p);
}

/// Where the name begins in a path of this computer (`local`) or of a server.
const sftpNameAt = (path, local) => path.lastIndexOf(local && !path.includes('/') ? '\\' : '/') + 1;

/// A path on this computer for a sentence in plain text (a toast, a line of
/// the activity log): spelled out name by name (sftpSpellLocal), then kept to
/// itself as sftpInText keeps a remote one.
function sftpLocalInText(path) {
  return '\u2068' + sftpSpellLocal(path) + '\u2069';
}

/// A name the listing flags: one it spells out anything of; one that shows
/// nothing (showsNothing, app.js - blanks, marks or format characters only);
/// one that passes for dots (sftpDotsOnly - "..." reads as a way up, and so
/// do " .." and two U+A4F8); and "~", which passes for the home folder.
/// Emoji, symbols and punctuation are visible content, like letters: a name
/// of them is shown as it is (they used to be flagged as no letter or digit).
function sftpUnusualName(name) {
  const n = String(name == null ? '' : name);
  return showsNothing(n) || sftpDotsOnly(n) || n === '~' || sftpSpellName(n) !== n;
}

/// The Name cell of a listing row, both panes (A1-16). The cell stays a table
/// cell - it was itself the flex box, which took it out of the table's column
/// layout, so long names pushed the other columns about and rows wrapped to
/// different heights. Icon and name sit in a nested flex wrapper; the name is
/// one line, cut with an ellipsis, and shown whole on hover. An unusual name
/// is shown spelled out, with a flag that says why.
function sftpNameCell(entry, isLink) {
  const td = document.createElement('td');
  const wrap = document.createElement('span');
  wrap.className = 'sftp-namewrap';
  wrap.appendChild(sftpEntryIcon(entry.isDir, isLink, entry.name));
  const name = document.createElement('span');
  name.className = 'sftp-name';
  const shown = sftpSpell(entry.name);
  name.textContent = shown;
  name.title = shown;
  wrap.appendChild(name);
  if (sftpUnusualName(entry.name)) {
    const flag = document.createElement('span');
    flag.className = 'sftp-name-flag';
    flag.setAttribute('aria-hidden', 'true');
    flag.textContent = '!';
    flag.title = sftpUnusualNote(entry.name);
    wrap.appendChild(flag);
  }
  td.appendChild(wrap);
  return td;
}

/// What the flag on an unusual name says - in its tooltip, and after the
/// question before an upload into such a folder. The name is kept to itself.
function sftpUnusualNote(name) {
  const n = String(name == null ? '' : name);
  if (!n) return 'Unusual name: it is empty.';
  const shown = sftpInText(n);
  if (!n.replace(/ /g, '')) return `Unusual name: ${shown} - only spaces.`;
  if (showsNothing(n)) return `Unusual name: ${shown} - only blank, mark or format characters, spelled out here.`;
  if (sftpDotsOnly(n)) return `Unusual name: ${shown} - only dots, or characters that look like dots, so it can read as a way up.`;
  if (n === '~') return `Unusual name: ${shown} - it can read as your home folder.`;
  return `Unusual name: ${shown} - it holds characters that are invisible or look like others, spelled out here.`;
}

/// Validate and resolve a typed remote path: it must start with '/'; empty and
/// '.' segments drop out and '..' removes the segment before it, never going
/// above the root. sftp_list_dir echoes whatever path it was asked for, so an
/// unresolved '/var/www/..' used to become the tab's folder verbatim: Up then
/// went one level DEEPER and the dots leaked into every path built from it.
function sftpUiNormalizeRemotePath(input) {
  if (!input || !input.startsWith('/')) return null;
  const parts = [];
  for (const seg of input.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') parts.pop();
    else parts.push(seg);
  }
  return { path: '/' + parts.join('/'), parts };
}

// ─── the path boxes ─────────────────────────────────────────────────────────

/// How many folders the drop-down of a path box remembers, besides the present
/// one.
const SFTP_RECENT_MAX = 20;

/// What a typed path has to be.
const SFTP_TYPE_LOCAL = 'Type the full path of a folder on this computer, such as /home/you or C:\\Users\\you.';
const SFTP_TYPE_REMOTE = 'Remote paths must start with /';

/// The head of a pane: which side it is, and the box with the path of the folder
/// on screen, a field with a drop-down (sftpFolderMenu). At rest the box shows
/// the path spelled out, as the lists show names (sftpSpell). Enter goes to what
/// was typed; Escape, or leaving the box, puts the present path back. The caller
/// gives the field its id. Returns { head, input, show }: show() after the pane
/// moved to another folder.
function sftpMakePathBox(tabId, side) {
  const tab = sftpTab(tabId);
  const local = side === 'local';
  const head = document.createElement('div');
  head.className = 'sftp-panehead';
  const title = document.createElement('span');
  title.className = 'sftp-panetitle';
  title.textContent = local ? 'Local site' : 'Remote site';
  const box = document.createElement('div');
  box.className = 'sftp-pathbox';
  const input = document.createElement('input');
  input.type = 'text';
  input.className = 'sftp-path';
  input.setAttribute('aria-label', title.textContent + ' path');
  input.spellcheck = false;
  input.autocomplete = 'off';
  const open = document.createElement('button');
  open.type = 'button';
  open.className = 'sftp-pathmenu';
  open.innerHTML = ico('chevron-down');
  open.title = local ? 'Parent folders, recent folders, home' : 'Parent folders and recent folders';
  open.setAttribute('aria-label', local ? 'Local folders' : 'Remote folders');
  open.setAttribute('aria-haspopup', 'menu');
  open.setAttribute('aria-expanded', 'false');
  box.append(input, open);
  head.append(title, box);

  const list = () => (local ? tab._localList : tab._remoteList);
  let real = '';  // the path the box shows...
  let shown = ''; // ...and how
  // At rest the end of a long path is in view: it tells two folders apart.
  const toEnd = () => { if (document.activeElement !== input) input.scrollLeft = input.scrollWidth; };
  const put = () => { input.value = input.title = shown; toEnd(); };
  const show = () => {
    const typing = document.activeElement === input && input.value !== shown;
    real = (local ? tab.localPath : tab.sftpPath) || '';
    shown = local ? sftpSpellLocal(real) : sftpSpell(real);
    if (!typing) put();
  };
  const go = (typed) => {
    if (typed && typed !== shown) {
      const path = sftpRealNames(typed, shown, real);
      const norm = local ? sftpNormalizeLocalPath(path, real) : (sftpUiNormalizeRemotePath(path) || {}).path;
      if (!norm) {
        toast(local ? SFTP_TYPE_LOCAL : SFTP_TYPE_REMOTE, 'err');
        put();
        input.select();
        return;
      }
      sftpGoTo(tabId, side, norm);
    }
    list().wrap.focus(); // leaves the box, which shows the present path until the new folder is there
  };
  input.addEventListener('focus', () => input.select());
  // WebKit puts the cursor where the box was clicked after the focus event, and
  // nothing is selected then: the first click is the focus alone.
  input.addEventListener('mousedown', (ev) => {
    if (document.activeElement === input) return;
    ev.preventDefault();
    input.focus();
  });
  // A window that loses the focus keeps what is being typed.
  input.addEventListener('blur', () => {
    if (document.activeElement === input) return;
    put();
    requestAnimationFrame(toEnd); // a field that loses the focus goes back to its start, after this event
  });
  new ResizeObserver(toEnd).observe(input); // also when its tab comes to the front
  box.addEventListener('keydown', (ev) => {
    if (ev.isComposing) return;
    if (ev.key === 'ArrowDown') sftpFolderMenu(tabId, side, open);
    else if (ev.target !== input) return;
    else if (ev.key === 'Enter') go(input.value.trim());
    else if (ev.key === 'Escape') { put(); list().wrap.focus(); }
    else return;
    ev.preventDefault();
    ev.stopPropagation(); // the page's Escape leaves Maximize
  });
  open.addEventListener('click', () => sftpFolderMenu(tabId, side, open));
  return { head, input, show };
}

/// A typed path with the names as they are: those of the leading folders that
/// were not edited, which the box spells out (`shown`), are taken from `real`.
function sftpRealNames(typed, shown, real) {
  const cut = sftpIsWindowsPath(real) ? /([\\/])/ : /(\/)/;
  const [t, s, r] = [typed, shown, real].map((path) => path.split(cut));
  let same = 0;
  while (same < t.length && t[same] === s[same]) same++;
  return [...r.slice(0, same), ...t.slice(same)].join('');
}

/// Resolve a typed local path as sftpUiNormalizeRemotePath does a remote one:
/// "." and ".." drop out, never above the root - "/", a drive or a share.
/// Two slashes begin a share only on Windows, which the folder shown, `here`,
/// tells. Null for a path that is not absolute: the backend would look for it in
/// the folder this program was started in.
function sftpNormalizeLocalPath(input, here) {
  const root = /^(?:[A-Za-z]:(?=[\\/]|$)|[\\/]{2}[^\\/]+[\\/]+[^\\/]+)/.exec(input);
  if (!root || (input.startsWith('//') && !sftpIsWindowsPath(here))) return (sftpUiNormalizeRemotePath(input) || {}).path || null;
  const parts = [];
  for (const seg of input.slice(root[0].length).split(/[\\/]/)) {
    if (seg === '..') parts.pop();
    else if (seg && seg !== '.') parts.push(seg);
  }
  return root[0].replace(/\//g, '\\') + '\\' + parts.join('\\');
}

/// Copy a path, or one per line, or another text, and say so.
function sftpCopyPath(text, said = 'Path copied.') {
  copyText(text).then((ok) => toast(ok ? said : 'Clipboard unavailable.', ok ? 'ok' : 'err'));
}

/// The folders above `path` on a side, nearest first, up to the root.
function sftpFoldersAbove(path, local) {
  const above = [];
  for (let p = path; local ? sftpLocalHasParent(p) : sftpParent(p) !== p;) {
    p = local ? sftpLocalParent(p) : sftpParent(p);
    above.push(p);
  }
  return above;
}

/// Show another folder on one side, chosen by its path. With synchronized browsing
/// the other side goes with it, up as many folders or one down. To any other folder it cannot
/// follow, and synchronized browsing ends: the sides are not in step any more. Resolves true when
/// the folder is shown.
async function sftpGoTo(tabId, side, path) {
  const tab = sftpTab(tabId);
  const local = side === 'local';
  const here = () => (local ? tab.localPath : tab.sftpPath);
  const from = here();
  // A folder in the list is opened as by a double-click there: the other side goes along.
  const entries = (sftpSyncActive(tabId) && (local ? tab._localEntries : tab._entries)) || [];
  const [key, fromKey] = [path, from].map((p) => sftpFolderKey(p, local));
  const inList = entries.find((e) => e.isDir && sftpFolderKeyIn(fromKey, e.name) === key);
  if (inList) return (local ? sftpLocalEnter : sftpRemoteEnter)(tabId, inList);
  const up = sftpSyncActive(tabId) ? sftpFoldersAbove(from, local).findIndex((p) => sftpFolderKey(p, local) === key) + 1 : 0;
  if (up) {
    // One request moves both, so there is no race between them.
    let { sftpPath, localPath } = tab;
    for (let i = 0; i < up; i++) [sftpPath, localPath] = [sftpParent(sftpPath), sftpLocalParent(localPath)];
    return refreshSftpPanel(tabId, { path: sftpPath, localPath });
  }
  const went = await (local ? sftpLocalNavigate(tabId, path) : refreshSftpPanel(tabId, { path }));
  if (!went || here() === from || !sftpSyncActive(tabId)) return went;
  sftpSyncToggle(tabId);
  toast(`Synchronized browsing is off: only the ${side} side went to another folder.`, 'warn');
  return went;
}

/// A side of the tab shows the folder `path`: the newest of its recent folders,
/// each of which is kept once. `chosen`: the user went there, by its path; it is not a
/// refresh, nor the folder in which the side began.
function sftpRemember(tab, side, path, chosen) {
  if (chosen) sftpKeepFolder(tab, side, path);
  const recent = tab._recent || (tab._recent = { local: [], remote: [] });
  recent[side] = [path, ...recent[side].filter((p) => p !== path)].slice(0, SFTP_RECENT_MAX + 1);
}

/// The drop-down of a path box: the folders above the present one, nearest
/// first, then the recent ones, newest first, and what else there is to do with
/// the path. A path is spelled out, a long one cut at its start, where the
/// folders of one list are alike; the tooltip has the whole of it.
function sftpFolderMenu(tabId, side, anchor) {
  const tab = sftpTab(tabId);
  const local = side === 'local';
  const here = local ? tab.localPath : tab.sftpPath;
  const above = sftpFoldersAbove(here, local);
  const recent = ((tab._recent || {})[side] || []).filter((p) => p !== here && !above.includes(p));
  const spelled = (p) => (local ? sftpSpellLocal(p) : sftpSpell(p));
  const folder = (icon) => (p) => {
    const chars = [...spelled(p)];
    return {
      icon, label: chars.length > 80 ? '...' + chars.slice(-77).join('') : chars.join(''), title: chars.join(''),
      onSelect: () => { sftpGoTo(tabId, side, p); (local ? tab._localList : tab._remoteList).wrap.focus(); },
    };
  };
  const more = [{ label: 'Copy path', icon: 'copy', disabled: !here, onSelect: () => sftpCopyPath(here) }];
  if (local) {
    more.unshift({ label: 'Home folder', icon: 'folder-open', onSelect: () => { sftpGoTo(tabId, side, tab._localHome || ''); tab._localList.wrap.focus(); } });
  }
  const groups = [above.map(folder('folder')), recent.map(folder('folder-clock')), more].filter((g) => g.length);
  openMenu(anchor, groups.flatMap((g, i) => (i ? ['sep', ...g] : g)), { alignRight: true, label: local ? 'Local folders' : 'Remote folders' });
}

// ─── the status lines ───────────────────────────────────────────────────────

/// The line under a list (sftpUpdateStatus).
function sftpMakeStatusLine() {
  const line = document.createElement('div');
  line.className = 'sftp-status';
  const text = document.createElement('span');
  text.className = 'sftp-status-text';
  line.appendChild(text);
  return line;
}

/// "2 files, 1 folder and 1 link. Total size: 3.4 KB" - what is in `entries`,
/// each kind that there is. `what` follows the kinds ("selected").
function sftpCountText(entries, what) {
  const n = { file: 0, folder: 0, link: 0 };
  let size = 0;
  for (const e of entries) {
    // What a link leads to is not known, and its size is that of its target's name.
    const kind = e.isLink ? 'link' : e.isDir ? 'folder' : 'file';
    n[kind]++;
    if (kind === 'file') size += e.size || 0;
  }
  const kinds = Object.keys(n).filter((k) => n[k]).map((k) => plural(n[k], k));
  const last = kinds.pop();
  return (kinds.length ? kinds.join(', ') + ' and ' : '') + last + what + (n.file ? `. Total size: ${formatSftpSize(size)}` : '');
}

/// The status line of one side: what is selected, or else what the list shows
/// and how many entries it does not, for the Hidden switch, the names to leave
/// out or the filter bar.
/// Empty until the folder was listed. The count of a whole folder is kept until
/// the list shows others: it would be done again for every arrow key. The tooltip
/// has all of it, for a pane too narrow for the line.
function sftpUpdateStatus(tabId, side) {
  const tab = sftpTab(tabId);
  const local = side === 'local';
  const list = local ? tab._localList : tab._remoteList;
  const all = local ? tab._localLoaded && tab._localEntries : tab._entries;
  const text = list.wrap.parentElement.querySelector('.sftp-status-text');
  const shown = list.shown();
  const picked = list.picked();
  const say = (what) => {
    text.textContent = what;
    text.title = (what && what + '\n') + 'The size is that of the files. Folders and links are not in it. '
      + 'Ctrl+click selects one more, Shift+click a range, Ctrl+A all.';
  };
  if (picked.length) { say(sftpCountText(picked, ' selected')); return; }
  if (!all) { say(''); return; }
  if (text._counted !== shown || text._of !== all) {
    text._counted = shown;
    text._of = all;
    const left = all.length - shown.length;
    text._says = [shown.length && sftpCountText(shown, ''), left && `Not shown: ${left}`].filter(Boolean).join('. ') || 'Empty folder';
    text._legend = sftpCompareLegend(tab, list.kinds(), left);
  }
  say(text._says);
  if (!text._legend) return;
  text.replaceChildren(...text._legend);
  text.title = `${text.textContent}\nFolders are compared by name only: open one to compare what is in it.\n${text.title}`;
}

/// For the status line of a compared list, in place of the counts of the folder: what the signs
/// of its rows mean, and how many there are. Null while the lists are not compared.
function sftpCompareLegend(tab, kinds, left) {
  if (!kinds) return null;
  const parts = Object.entries(SFTP_MARKS).filter(([kind]) => kinds[kind]).flatMap(([kind, [sign, word]]) => {
    const part = document.createElement('span');
    part.className = 'sftp-says-' + kind;
    part.textContent = `${sign} ${kinds[kind]} ${word}`;
    return [', ', part];
  });
  const same = kinds.hidden ? `, ${kinds.hidden} identical hidden` : kinds.same ? `, ${kinds.same} identical` : '';
  const rest = left > kinds.hidden ? `. Not shown: ${left - kinds.hidden}` : '';
  return [`By ${tab.compare === 'size' ? 'size' : 'time'}: `, ...(parts.length ? parts.slice(1) : [kinds.missing ? `${kinds.missing} missing here` : 'no differences']), same + rest];
}

// ─── directory listing cache (Task 6) ───────────────────────────────────────
//
// Short-TTL, per-tab, per-path cache so back/forward navigation (Up, a
// bookmark, synchronized browsing, a search-result click) doesn't re-pay a
// full SSH_FXP_READDIR round trip when the directory was just seen. Never
// trusted past a mutation: mkdir/touch/rename/delete/chmod all force a fresh
// read of the directory they touched (refreshSftpPanel's forceFresh option -
// see openSftpFileMenu, sftpMkdirPrompt, sftpTouchPrompt, sftpRenamer,
// openChmodDialog); a cross-directory move (drag a remote row onto another
// remote directory) additionally invalidates the drop target explicitly,
// since that directory isn't the one being refreshed. The queue-completion
// listener below drops a tab's whole cache whenever a transfer finishes for
// it, and the session-disconnect hook further down drops it on disconnect so
// a later reconnect can never surface a listing read under the old session.
// The explicit Refresh toolbar button always passes forceFresh too. A stale
// listing after a delete is worse than a slow one - when in doubt, invalidate.

const SFTP_DIR_CACHE_TTL_MS = 12000;

function sftpCacheGet(tab, path) {
  const hit = tab._dirCache && tab._dirCache.get(path);
  if (!hit) return null;
  if (Date.now() - hit.ts > SFTP_DIR_CACHE_TTL_MS) { tab._dirCache.delete(path); return null; }
  return hit;
}

function sftpCacheSet(tab, path, entries, canonicalPath) {
  if (!tab._dirCache) tab._dirCache = new Map();
  tab._dirCache.set(path, { entries, path: canonicalPath, ts: Date.now() });
}

/// The cache, to drop some of it. A listing that is still on its way may be as old as what is
/// dropped, so sftpReadFolders does not keep it (`_cacheDrops`).
function sftpCacheToDrop(tab) {
  tab._cacheDrops = (tab._cacheDrops || 0) + 1;
  return tab._dirCache || new Map();
}

function sftpCacheInvalidate(tab, path) {
  if (tab) sftpCacheToDrop(tab).delete(path);
}

function sftpCacheInvalidateAll(tab) {
  if (tab) sftpCacheToDrop(tab).clear();
}

/// Drop the cached listing of `path` and of every folder under it: a folder
/// that was deleted, renamed or moved, whose subfolders may be cached too.
function sftpCacheInvalidateTree(tab, path) {
  if (!tab || !path) return;
  const cache = sftpCacheToDrop(tab);
  const prefix = path.endsWith('/') ? path : path + '/';
  for (const key of [...cache.keys()]) {
    if (key === path || key.startsWith(prefix)) cache.delete(key);
  }
}

/// After a change made on the server: forget the listings it made stale - the
/// folders whose contents changed (`dirs`), what is gone from them or has moved
/// (`gone`), and the trees in which something changed (`trees`) - and list the
/// folder on screen again if it is one of them, or once the one is there that is on
/// its way, whose listing may be older. Refreshing whatever folder happened to be on
/// screen instead missed the one that changed when the tab had moved on.
async function sftpAfterRemoteChange(tabId, tab, { dirs = [], gone = [], trees = gone }) {
  for (const t of trees) sftpCacheInvalidateTree(tab, t);
  for (const d of dirs) sftpCacheInvalidate(tab, d);
  if (sftpTab(tabId) !== tab || !tab.sftpPath) return;
  for (const p of gone) tab._remoteTree.drop(p);
  for (const d of new Set(dirs)) tab._remoteTree.changed(d);
  const cur = tab.sftpPath;
  const shown = dirs.includes(cur) || trees.some((t) => cur === t || cur.startsWith(t.endsWith('/') ? t : t + '/'));
  if (!shown && !tab._navSeq) return;
  await refreshSftpPanel(tabId, { forceFresh: true });
}

/// Replace a tab's full entry list and rebuild the name→entry index used for
/// O(1) lookups elsewhere (the context menu, drag payloads) instead of
/// re-scanning the array per lookup.
function sftpSetEntries(tab, entries) {
  tab._entries = entries || [];
  tab._entryMap = new Map(tab._entries.map(e => [e.name, e]));
}

// A finished transfer (upload/download/server-copy) landing in a directory
// makes any cached listing of it stale. Rather than track exactly which
// directory each job's destination was, drop the WHOLE per-tab cache for
// every tab of a server that a finished job touches (its own, and - for a
// "Send to" server copy - the other one too). Cheap (a Map.clear())
// and errs toward freshness. This registers its OWN 'sftp-queue' listener,
// independent of the transfer-queue panel's (wireQueueEvents) - Tauri
// supports multiple listeners per event, so this never has to touch that
// code. sftpCacheInvalidatedJobIds dedupes so a job resent across repeated
// snapshot broadcasts doesn't re-clear the cache indefinitely.
const sftpCacheInvalidatedJobIds = new Set();
function sftpWireQueueCacheInvalidation() {
  sftpListen('sftp-queue', (ev) => {
    for (const j of ev.payload.jobs || []) {
      if (j.state !== 'done' || sftpCacheInvalidatedJobIds.has(j.id)) continue;
      if (sftpCacheInvalidatedJobIds.size > 5000) sftpCacheInvalidatedJobIds.clear();
      sftpCacheInvalidatedJobIds.add(j.id);
      const ends = sftpQueueEnds(j);
      for (const t of state.sessions.values()) {
        // Not only the tab of its session: after a lost connection a file goes on in any
        // tab of the server, and one that was nearly done ends when its tab has none. After
        // a lock it goes on without a tab.
        const on = ([server, session]) => t.sessionId === session || (!!server && t.serverId === server);
        if (!ends.some(on)) continue;
        sftpCacheInvalidateAll(t);
        // Its rows are stale too: redrawn by the transfer-done ticker while
        // on screen, or when the tab is shown again (showSftpForTab).
        t._listingDirty = true;
        const to = { upload: j.remotePath, download: j.localPath, serverCopy: ends[1] && on(ends[1]) && j.targetRemotePath }[j.kind];
        if (to) (j.kind === 'download' ? t._localTree : t._remoteTree)?.fileCame(to);
      }
    }
  }).catch(() => {});
}
sftpWireQueueCacheInvalidation();

// ─── cache disposal on disconnect (Task 6) ──────────────────────────────────
//
// onSessionClosed (defined in app.js, invoked by terminal.js when a session
// drops - server-side hangup or the Disconnect button) keeps the SAME tab
// object alive so Reconnect can reuse it; only tab.sftpReady/tab.sessionId
// reset. Left alone, tab._dirCache would survive the disconnect intact, and
// a reconnect (a new sessionId - possibly even a different account/keypair
// against the same host) could then serve a listing read under the OLD
// session. sftp.js loads after app.js assigns window.onSessionClosed (see
// the module doc comment at the top of this file), so wrapping it here -
// rather than editing app.js, which is off-limits - always captures the
// real handler first and still runs it.
//
// An outright tab CLOSE needs no equivalent hook for the caches:
// closeSessionTab and clearConnectView (both in app.js) delete the tab from
// state.sessions outright, and _dirCache lives only on that now-unreferenced
// tab object, so it is dropped for free once the object is garbage collected
// - nothing else in this file indexes the cache by tabId independently of the
// tab. The edit-conflict questions are kept apart from the tab, so both call
// sftpPruneEditConflicts.
const sftpPrevOnSessionClosed = window.onSessionClosed;
window.onSessionClosed = function sftpOnSessionClosedWithCacheDrop(tabId) {
  const tab = sftpTab(tabId);
  if (tab) sftpCacheInvalidateAll(tab);
  if (tab) sftpEndEdits(tab);
  // ...so no question about one of its edits is left either.
  if (tab && tab.sessionId) sftpDropEditConflicts((c) => c.sessionId === tab.sessionId);
  if (tab) sftpForgetPendingListings(tab);
  sftpDisposeSearch(tabId); // an in-flight recursive search dies with its session
  if (typeof sftpPrevOnSessionClosed === 'function') sftpPrevOnSessionClosed(tabId);
  renderQueuePanel(); // its paused transfers cannot go on now
};

/// sftp_close stopped every edit watch of the session and deleted the local copies: what
/// the user saves in an editor that is still open goes nowhere.
function sftpEndEdits(tab) {
  const open = [...(tab._edits || [])];
  tab._edits = null;
  if (!open.length) return;
  for (const path of open) sftpLog(tab.tabId, `Stopped editing ${sftpInText(path)}: what you save now does not go to the server`, 'error');
  const [what, it] = open.length === 1 ? [`${sftpInText(open[0].split('/').pop())} is`, 'it'] : [`${open.length} files are`, 'them'];
  toast(`The connection ended, so ${what} no longer saved to the server. Open ${it} for editing again after Reconnect.`, 'warn');
}

/// The session of a tab closed: its SFTP still being opened and its remote
/// listings still in flight are about nothing any more. Make them stale (their
/// answers and errors are dropped) and drop the "navigation pending" state, or the
/// reconnected tab's first refresh would wait behind the dead request - up to its
/// timeout - and its error would still be shown. The remote rows go, and nothing can
/// be done with a file that may not be there any more; the folder stays, for the next
/// session. The local side is not about the session.
function sftpForgetPendingListings(tab) {
  tab._listSeq = (tab._listSeq || 0) + 1;
  tab._navSeq = 0;
  tab._refreshSeq = 0;
  tab._refreshAfterNav = false;
  sftpBusyEnd(tab, 'remote');
  sftpEndOpening(tab);
  tab._entries = tab._entryMap = null;
  tab._notOpened = false;
  if (tab._remoteList) {
    tab._remoteList.open([], null);
    tab._remoteTree.clear();
  }
  sftpCompare(tab.tabId);
  // The local side can move on alone, and the two are not in step any more. The line
  // comes before the one that says why the connection ended (onSessionClosed, app.js):
  // a low window shows only the last.
  if (sftpSyncTabs.delete(tab.tabId)) {
    sftpLog(tab.tabId, 'Synchronized browsing off');
    tab._syncEnded = true;
  }
}

// ─── a listing that is slow, or fails ───────────────────────────────────────
//
// A listing that takes longer than a moment says so on its own side, over the
// rows that stay on screen: it used to look as if nothing had happened, and
// people clicked again. The sign belongs to the newest listing of its side: an
// overtaken one neither keeps it up nor takes it down.

/// Quicker listings show no sign, so it does not flicker.
const SFTP_BUSY_AFTER_MS = 150;

function sftpMakeBusySign() {
  const sign = document.createElement('div');
  sign.className = 'sftp-busy';
  sign.hidden = true;
  sign.innerHTML = '<span class="sftp-spinner" aria-hidden="true"></span>Loading...';
  return sign;
}

/// The list of one side ('remote' or 'local') is busy, or no longer.
function sftpPaintBusy(tabId, side, on) {
  const tbody = document.getElementById((side === 'local' ? 'sftpLocalTbody-' : 'sftpTbody-') + tabId);
  if (!tbody) return; // the tab closed, or the vault locked
  tbody.closest('.sftp-pane').querySelector('.sftp-busy').hidden = !on;
  if (on) tbody.parentElement.setAttribute('aria-busy', 'true');
  else tbody.parentElement.removeAttribute('aria-busy');
}

/// Listing number `seq` of a side began.
function sftpBusyBegin(tab, side, seq) {
  if (!tab._busy) tab._busy = {};
  if (tab._busy[side]) clearTimeout(tab._busy[side].timer);
  tab._busy[side] = { seq, timer: setTimeout(() => sftpPaintBusy(tab.tabId, side, true), SFTP_BUSY_AFTER_MS) };
}

/// Listing number `seq` of a side ended; without `seq`, whichever is running.
function sftpBusyEnd(tab, side, seq) {
  const busy = tab._busy && tab._busy[side];
  if (!busy || (seq !== undefined && busy.seq !== seq)) return;
  clearTimeout(busy.timer);
  tab._busy[side] = null;
  sftpPaintBusy(tab.tabId, side, false);
}

/// A folder could not be listed: which one and why, in a message and in the
/// activity log. `folder` is the folder as a sentence names it.
function sftpListingFailed(tabId, folder, e) {
  const text = `Could not open ${folder}: ${errSpelled(e)}`;
  sftpLog(tabId, text, 'error');
  toast(text, 'err');
}

/// The folder in which a side should begin cannot be opened, so it begins in
/// `start`. A message says it too: what is still selected on the other side would go
/// to another folder than the one the user has in mind.
function sftpStartGone(tabId, folder, e, start) {
  const text = `${folder} is not available, showing ${start} instead - ${errSpelled(e)}`;
  sftpLog(tabId, text);
  toast(text, 'warn');
}

/// List a remote folder and show it: the tab's current one, or `opts.path` to
/// navigate. `opts.localPath` also moves the local pane once the remote side
/// has succeeded (bookmarks, synchronized browsing), both in one picture; otherwise
/// the open local pane is listed again then, unless `opts.remoteOnly`. Resolves true
/// when the listing was applied.
///
/// Every remote navigation goes through here, and it is a transaction: the
/// tab's folder changes only once the new listing has ARRIVED, and only the
/// newest request of the tab may apply its answer. Assigning the path first
/// left a failed open on the unreadable folder while the rows still showed the
/// old one, so the next download, rename or delete was built from a folder the
/// user was not looking at; and a slow listing that came back after a quicker,
/// newer one overwrote it.
///
/// A plain refresh (no `opts.path`: a finished transfer, a mkdir, the tab shown
/// again) never overtakes a navigation that is still waiting for its listing -
/// being newer, it would have the navigation's answer thrown away as stale and
/// undo the user's double-click. It is held and runs once the navigation has
/// settled; likewise a refresh a navigation overtakes runs again after it.
async function refreshSftpPanel(tabId, opts = {}) {
  const tab = sftpTab(tabId);
  if (!tab || !tab.sftpReady) return false;
  if (!opts.path && tab._navSeq) {
    tab._refreshAfterNav = true;
    return false;
  }
  const seq = tab._listSeq = (tab._listSeq || 0) + 1;
  if (opts.path) {
    if (tab._refreshSeq) tab._refreshAfterNav = true; // that refresh is about to be dropped
    tab._navSeq = seq;
    tab._navTurn = (tab._navTurn || 0) + 1; // see sftpRemoteEnter
    if (opts.localPath !== undefined && tab._localNavSeq) tab._localSeq++; // that one is of an older request
  } else {
    tab._refreshSeq = seq;
  }
  sftpBusyBegin(tab, 'remote', seq);
  try {
    return await sftpShowListing(tabId, tab, opts, seq);
  } finally {
    if (tab._refreshSeq === seq) tab._refreshSeq = 0;
    if (tab._navSeq === seq) {
      tab._navSeq = 0;
      if (tab._refreshAfterNav) {
        tab._refreshAfterNav = false;
        refreshSftpPanel(tabId, { forceFresh: true });
      }
    }
    // After the held refresh has begun, which then keeps the sign up.
    sftpBusyEnd(tab, 'remote', seq);
  }
}

/// In this time a tab sees that its session has ended, and the workers of its transfers
/// have stopped.
const SFTP_END_SEEN_MS = 2000;

/// Did the connection end with this failure of a listing in `sessionId`? The tab sees that a
/// moment later (terminal.js), and then the line above the files says it. If not, only the
/// files have lost their channel, and the next failure of that session is said at once.
async function sftpEndSeen(tab, sessionId, e) {
  if (tab._outlived === sessionId || !/session closed|channel closed|not open for this session/i.test(errText(e))) return;
  await new Promise((seen) => setTimeout(seen, SFTP_END_SEEN_MS));
  if (tab.sessionId === sessionId) tab._outlived = sessionId;
}

/// One listing request of refreshSftpPanel (request number `seq`): list, then
/// show it only if it is still the tab's newest request.
async function sftpShowListing(tabId, tab, opts, seq) {
  sftpTabState(tab);
  if (!tab._remoteList) { tab._listingDirty = true; return false; } // no panel until the tab is shown (showSftpForTab)
  const path = opts.path || tab.sftpPath;
  const sessionId = tab.sessionId;
  let entries, canonicalPath;
  try {
    const cached = !opts.forceFresh && sftpCacheGet(tab, path);
    if (cached) {
      entries = cached.entries;
      canonicalPath = cached.path;
    } else {
      const r = await sftpCall('sftp_list_dir', { sessionId, path });
      entries = r.entries || [];
      canonicalPath = r.path || path;
      // Not from an overtaken request: its rows may be older than those cached.
      if (seq === tab._listSeq) sftpCacheSet(tab, path, entries, canonicalPath);
    }
  } catch (e) {
    await sftpEndSeen(tab, sessionId, e);
    // An overtaken request has nothing left to say about what is on screen,
    // nor has one whose tab closed.
    if (seq !== tab._listSeq || sftpTab(tabId) !== tab) return false;
    // The first folder of a session is the one last used, which can be gone. After
    // another error, such as a timeout, it stays, and F5 tries it again.
    const start = tab._startPath;
    if (!tab._entries && !opts.path && start && path !== start && /No such file|Permission denied/.test(errText(e))) {
      sftpStartGone(tabId, sftpInText(path), e, sftpInText(start));
      tab.sftpPath = start;
      tab._remoteBox.show();
      return sftpShowListing(tabId, tab, opts, seq);
    }
    sftpListingFailed(tabId, sftpInText(path), e);
    if (!tab._entries) {
      tab._notOpened = true;
      tab._remoteList.open([], null); // draws why it is empty
    }
    // The local side waits for the first remote folder, but not when that fails.
    if (tab.dualPane && !tab._localLoaded && !opts.remoteOnly) refreshLocalPane(tabId);
    return false;
  }
  const current = () => seq === tab._listSeq && sftpTab(tabId) === tab && tab.sessionId === sessionId;
  if (!current()) return false;
  // The local side first and this one at once after it, in the same picture: until then both show
  // folders that belong together. With synchronized browsing neither goes without the other.
  const both = tab.dualPane && opts.localPath !== undefined;
  if (both) {
    const went = await sftpLocalNavigate(tabId, opts.localPath, current);
    if (!current() || (!went && sftpSyncIsOn(tabId))) return false;
  }
  const from = tab.sftpPath;
  // A folder that the user opened, or the first one. A refresh writes nothing.
  const opened = opts.path || !tab._entries;
  tab.sftpPath = canonicalPath;
  sftpSetEntries(tab, entries);
  if (opened) sftpLog(tabId, `Opened ${sftpInText(canonicalPath)}: ${entries.length ? sftpCountText(entries, '') : 'empty folder'}`);
  tab._remoteBox.show();
  sftpRemember(tab, 'remote', canonicalPath, !!opts.path);
  if (opts.path && tab._found?.folder !== canonicalPath) tab._found = null;
  const listed = sftpRemoteListed(tab);
  // The list keeps the selection to what it shows: Delete reached a .ssh
  // folder that the dotfile toggle had hidden.
  if (canonicalPath === from) tab._remoteList.update(listed);
  else tab._remoteList.open(listed, sftpWayBack(canonicalPath, from));
  tab._remoteTree.show(canonicalPath, sftpFoldersIn(entries), ['/']);
  applySftpDualChrome(tabId);
  if (tab.dualPane) {
    if (!both && !opts.remoteOnly) refreshLocalPane(tabId);
  } else if (!both && opts.localPath !== undefined) {
    // Listed when the local pane opens - as a first load, so a folder that
    // is gone by then falls back to home with a message (refreshLocalPane).
    // Until then it shows no rows: those of the folder before are other files.
    tab.localPath = opts.localPath;
    tab._localLoaded = false;
    tab._localEntries = [];
    tab._localList.open(tab._localEntries, null);
    tab._localBox.show();
  }
  updateFsInfo(tabId);
  return true;
}

/// F5, the Refresh button and the menu item: both sides again, from the server and from the
/// disk, each on its own - a slow server, or one that refuses, does not hold up
/// the local list. The filter bar, the selection, the scroll position and the
/// current row outlast it. Links are looked up again when next used. What the user has open
/// in the trees is read again too.
function sftpRefreshLists(tabId) {
  const tab = sftpTab(tabId);
  if (!tab) return;
  if (tab._linkCache) tab._linkCache.clear();
  sftpCacheInvalidateAll(tab);
  refreshSftpPanel(tabId, { forceFresh: true, remoteOnly: true });
  if (tab.dualPane) refreshLocalPane(tabId);
  tab._remoteTree.refresh();
  tab._localTree.refresh();
}

// ─── the file lists: cells, columns, what their rows do ─────────────────────

/// Size cell for one row. Files: formatted byte count. Links: nothing, their
/// size is the length of the target's name. Directories: nothing until
/// "Calculate size" (context menu) has run for this row - then a spinner while
/// sftp_dir_size is in flight, then the result (a "+"-suffixed floor, with an
/// explanatory tooltip, when the walk hit its cap rather than presenting a
/// wrong exact total).
function sftpFillSizeCell(td, entry) {
  if (!entry.isDir) {
    td.title = '';
    td.textContent = entry.isLink ? '' : formatSftpSize(entry.size);
    return;
  }
  const sz = entry._dirSize;
  if (sz && sz.state === 'pending') {
    td.textContent = '';
    const sp = document.createElement('span');
    sp.className = 'sftp-spinner';
    td.appendChild(sp);
    td.title = 'Calculating size...';
  } else if (sz && sz.state === 'done') {
    td.textContent = sz.truncated ? `${formatSftpSize(sz.bytes)}+` : formatSftpSize(sz.bytes);
    td.title = sz.truncated
      ? `Stopped at the walk's cap (50,000 entries / 120s) - actual size is at least this much. ${sz.files} file(s), ${sz.dirs} folder(s) scanned.`
      : `${sz.files} file(s), ${sz.dirs} folder(s)`;
  } else if (sz && sz.state === 'error') {
    td.textContent = 'Error';
    // What the backend said, spelled out: it quotes the folder's path.
    td.title = sz.error ? spellOut(sz.error) : 'Could not calculate size.';
  } else {
    td.textContent = '';
    td.title = 'Right-click the folder and choose Calculate size';
  }
}

/// The Modified cell of a row, both lists.
function sftpTimeCell(entry) {
  const td = document.createElement('td');
  td.textContent = entry.modifiedMs ? sftpTimeText(new Date(entry.modifiedMs)) : '-';
  if (entry.modifiedMs) td.title = fmtTime(new Date(entry.modifiedMs).toISOString()); // with seconds
  return td;
}

/// "2026-12-20 09:14", this computer's time: one width, in the order that sorts.
function sftpTimeText(d) {
  const two = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`;
}

/// The columns both lists have. The size of a folder or a link is not shown, so
/// they sort by it as equals.
const sftpShownSize = (e) => (e.isDir || e.isLink ? 0 : e.size || 0);
const SFTP_NAME_COLUMN = { key: 'name', label: 'Name', width: 130, cell: (e) => sftpNameCell(e, e.isLink) };
const SFTP_SIZE_COLUMN = { key: 'size', label: 'Size', width: 90, className: 'sftp-sizecell', compare: (a, b) => sftpShownSize(a) - sftpShownSize(b) };
const SFTP_TYPE_COLUMN = { key: 'type', label: 'Type', width: 84, spare: 3, text: sftpTypeText,
  cell: (e) => {
    const td = document.createElement('td');
    td.textContent = td.title = sftpTypeText(e);
    return td;
  } };
const SFTP_TIME_COLUMN = { key: 'modified', label: 'Modified', width: 138, compare: (a, b) => (a.modifiedMs || 0) - (b.modifiedMs || 0), cell: sftpTimeCell };

/// The columns of the remote list.
const SFTP_REMOTE_COLUMNS = [
  SFTP_NAME_COLUMN,
  { ...SFTP_SIZE_COLUMN,
    cell: (e) => {
      const td = document.createElement('td');
      sftpFillSizeCell(td, e);
      return td;
    } },
  SFTP_TYPE_COLUMN,
  SFTP_TIME_COLUMN,
  { key: 'permissions', label: 'Permissions', width: 98, spare: 1, className: 'sftp-permcell', compare: (a, b) => (a.permissions ?? -1) - (b.permissions ?? -1),
    cell: (e) => {
      const td = document.createElement('td');
      td.textContent = formatMode(e.permissions);
      if (e.permissions != null) td.title = '0' + (e.permissions & 0o7777).toString(8);
      return td;
    } },
  { key: 'owner', label: 'Owner', width: 84, spare: 2, className: 'sftp-ownercell', compare: (a, b) => (a.uid ?? -1) - (b.uid ?? -1) || (a.gid ?? -1) - (b.gid ?? -1),
    cell: (e) => {
      const td = document.createElement('td');
      td.textContent = td.title = (e.uid == null && e.gid == null) ? '-' : `${e.uid ?? '?'}:${e.gid ?? '?'}`; // long in a container
      return td;
    } },
];

/// The list of one pane (sftpListCreate): in `o` what that pane has of its own,
/// here what both have. `enter(entry, chosen)` opens a folder or link,
/// `send(names)` sends entries to the other side, and `entries()` is all of the
/// folder, or null before it was listed.
function sftpMakeList(tabId, side, { enter, send, entries, ...o }) {
  const tab = sftpTabState(sftpTab(tabId));
  const sendAll = (picked) => send(picked.map((e) => e.name));
  const list = sftpListCreate({
    inUse: () => sftpListInUse(tab) === list,
    covered: sftpDialogOpen,
    // One folder or link alone is opened, anything else is sent, a folder in a
    // larger selection too.
    onOpen: (picked, chosen) => {
      if (picked.length === 1 && (picked[0].isDir || picked[0].isLink)) enter(picked[0], chosen);
      else sendAll(picked);
    },
    onSend: sendAll,
    get layout() { return sftpLayout.columns[side]; },
    onLayout: sftpKeepLayout, // a tab in the background takes it over when it is shown
    onSort: () => { sftpLayout.sort[side] = { ...o.sort }; sftpKeepLayout(); },
    onChange: () => sftpUpdateStatus(tabId, side),
    onDrag: (ev, entry) => sftpDrag(ev, sftpDragFromRow(tabId, side, entry.name)),
    onFilter: () => sftpPaintToolbar(tabId),
    /// Why the folder shows no row, the filter bar aside.
    emptyText: () => {
      if (side === 'remote' && !tab.sftpReady) return 'Not connected.';
      const is = entries();
      if (!is) return side === 'remote' && tab._notOpened ? 'This folder could not be opened. F5 tries again.' : '';
      const out = is.some((e) => sftpIsLeftOut(e.name));
      return is.length ? `Only hidden ${out ? 'or left-out ' : ''}items in this folder: ${is.length}.` : 'This folder is empty.';
    },
    ...o,
  });
  /// Show what is listed of the entries now (sftpApplyHidden), or once the list
  /// is on screen: its current row must stay in view.
  list.relist = sftpPlacer(list.wrap, () => {
    if (entries()) list.update(sftpListed(entries()));
  });
  return list;
}

/// The list of the remote pane, and what its rows do.
function sftpMakeRemoteList(tabId) {
  const tab = sftpTabState(sftpTab(tabId));
  const list = tab._remoteList = sftpMakeList(tabId, 'remote', {
    label: 'Remote files',
    columns: SFTP_REMOTE_COLUMNS,
    sort: tab.sftpSort,
    // The listing does not say what a link leads to: it may be a folder.
    withFolders: (e) => e.isDir || e.isLink,
    selected: tab.sftpSelected,
    hasUp: () => !!tab._entries && sftpParent(tab.sftpPath) !== tab.sftpPath,
    entries: () => tab._entries,
    rowTitle: (e) => (sftpUnusualName(e.name) ? sftpUnusualNote(e.name) + ' ' : '') + (e.isLink
      ? 'Symlink - double-click to resolve and open'
      : e.isDir ? 'Double-click to open folder' : 'Double-click to download'),
    enter: (entry, chosen) => sftpRemoteEnter(tabId, entry, chosen),
    send: (names) => queueDownloads(tabId, names.map((n) => sftpJoin(tab.sftpPath, n))),
    onUp: () => sftpNavigateUp(tabId),
    onMenu: (x, y, entry) => (entry ? openSftpFileMenu(x, y, tabId, entry) : openSftpDirMenu(x, y, tabId)),
    onRename: (entry) => sftpRename(tabId, 'remote', entry, tab.sftpPath),
    onDelete: (entries) => sftpRemoteDelete(sftpPick(tabId, 'remote', entries), true),
  });
  list.tbody.id = 'sftpTbody-' + tabId;
  return list;
}

// ─── the folder trees ───────────────────────────────────────────────────────
//
// Above each list, one switch and one height for both sides and all tabs. Expanding a
// folder is the only thing that they ask for: a click on a network drive can begin a
// sign-in, so no folder is read before the user wants it.

/// They are open at first where the lists have room for them: not in Split and not in a
/// low window. Else as the user switched them there.
const sftpTallWindow = matchMedia('(min-height: 641px)');
const sftpTreesName = (tab) => (tab.mode === 'split' ? 'splitTrees' : 'trees');
const sftpTreesAtFirst = (tab) => tab.mode === 'sftp' && sftpTallWindow.matches;
function sftpTreesAreOpen(tab) {
  const closed = sftpLayout.closed[sftpTreesName(tab)];
  return closed === undefined ? sftpTreesAtFirst(tab) : !closed;
}
sftpTallWindow.addEventListener('change', () => { for (const tabId of state.sessions.keys()) applySftpDualChrome(tabId); });

function sftpToggleTrees(tabId) {
  const tab = sftpTab(tabId);
  const open = !sftpTreesAreOpen(tab);
  if (open === sftpTreesAtFirst(tab)) delete sftpLayout.closed[sftpTreesName(tab)];
  else sftpLayout.closed[sftpTreesName(tab)] = !open;
  sftpKeepLayout();
  applySftpDualChrome(tabId);
  if (open && !tab._remoteTree.wrap.clientHeight) toast('There is no room for the folder trees now. They show in a higher window.', 'info');
}

/// The trees of a panel go from the screen: the keyboard goes on in the list below.
function sftpLeaveTrees(panel) {
  panel.querySelector('.sftp-treebox:focus-within')?.nextElementSibling.focus();
}

/// The names of the folders among entries. A link is none: what it leads to is not known.
const sftpFoldersIn = (entries) => entries.filter((e) => e.isDir).map((e) => e.name);

/// A path as its side compares paths: "/home/me", or on Windows, without regard to case,
/// "c:/users/me". The second is that of a folder in the one with the key `key`.
function sftpFolderKey(path, local) {
  const key = path.split(local ? sftpLocalSeparator(path) : '/').filter(Boolean).join('/');
  return local && sftpIsWindowsPath(path) ? key.toLowerCase() : '/' + key;
}
const sftpFolderKeyIn = (key, name) => (key === '/' ? '' : key) + '/' + (key[0] === '/' ? name : name.toLowerCase());

/// The tree of one side in its box, with the border below it. The border comes first in the
/// page: Tab goes from the tree to the list.
function sftpMakeTree(tabId, side) {
  const tab = sftpTab(tabId);
  const local = side === 'local';
  const tree = tab[local ? '_localTree' : '_remoteTree'] = sftpTreeCreate({
    label: local ? 'Local folder tree' : 'Remote folder tree',
    key: (path) => sftpFolderKey(path, local),
    keyIn: sftpFolderKeyIn,
    above: (path) => sftpFoldersAbove(path, local),
    join: local ? joinPlatformPath : sftpJoin,
    name: (path) => (local ? sftpLocalName(path) : path.split('/').pop()),
    listed: sftpIsListed,
    read: (path) => sftpReadFolders(tabId, side, path),
    onOpen: (path) => sftpOpenFromTree(tabId, side, path),
    onMenu: (x, y, path) => openSftpTreeMenu(x, y, tabId, side, path),
    onDrag: (ev, path) => sftpDrag(ev, sftpTreeFolder(tabId, side, path)?.picked()),
    onKey: (key, path) => {
      const folder = sftpTreeFolder(tabId, side, path);
      if (!folder) toast('The top folder cannot be renamed or deleted.', 'info');
      else if (folder.inUse) toast('The list shows this folder or one in it. Open another one first.', 'info');
      else if (key === 'F2') folder.rename();
      else folder.remove(true);
    },
    covered: sftpDialogOpen,
  });
  tree.wrap.id = `sftp${local ? 'Local' : 'Remote'}Tree-${tabId}`;
  const box = document.createElement('div');
  box.className = 'sftp-treebox';
  const now = () => Math.floor(tree.wrap.clientHeight / SFTP_DEFAULT_ROW_H);
  box.append(sftpMakeLinesHandle({
    className: 'sftp-treehandle', title: 'Drag to resize the folder trees', label: 'Resize the folder trees', controls: tree.wrap.id,
    unit: 'row', height: SFTP_DEFAULT_ROW_H, least: 2, now,
    most: () => Math.floor((sftpSpareRoom(tabId) - 1) / SFTP_DEFAULT_ROW_H),
    keep: (n) => { sftpLayout.size.trees = n; sftpPaintBorders(); },
  }), tree.wrap);
  return box;
}

/// Open a folder chosen in a tree. The one that the list shows is not listed again, unless
/// another is on its way there: the folder chosen last counts.
function sftpOpenFromTree(tabId, side, path) {
  const tab = sftpTab(tabId);
  const local = side === 'local';
  const same = sftpFolderKey(path, local) === sftpFolderKey(local ? tab.localPath : tab.sftpPath, local);
  if (!same || tab._navSeq || tab._localNavSeq) sftpGoTo(tabId, side, path);
}

/// The folder `path` of a tree as the actions of the list take one: `entry` in the folder
/// `dir`, and how to rename and remove it. Null for a root. `inUse`: the list shows it or a
/// folder in it, so that it cannot be renamed, moved or deleted from here. `picked`: as sftpPick.
function sftpTreeFolder(tabId, side, path) {
  const tab = sftpTab(tabId);
  const local = side === 'local';
  const [dir] = sftpFoldersAbove(path, local);
  if (!dir) return null;
  const key = (p) => sftpFolderKey(p, local);
  const here = local ? tab.localPath : tab.sftpPath;
  const entry = { name: local ? sftpLocalName(path) : path.split('/').pop(), isDir: true };
  const inUse = [here, ...sftpFoldersAbove(here, local)].some((p) => key(p) === key(path));
  return {
    entry, dir, inUse,
    picked: () => ({ tabId, side, dir, inUse, sessionId: tab.sessionId, items: [{ path, ...entry }] }),
    rename: () => (local ? sftpLocalRenamePrompt : sftpRenamePrompt)(tabId, entry, dir),
    remove: (byKey) => (local ? sftpLocalDelete(tabId, [entry.name], entry, byKey, dir)
      : sftpRemoteDelete({ tabId, dir, sessionId: tab.sessionId, items: [{ path, ...entry }] }, byKey)),
  };
}

/// The menu of a folder in a tree: what a list offers for a folder, as far as it is about
/// one folder that need not be on the screen.
function openSftpTreeMenu(x, y, tabId, side, path) {
  const tab = sftpTab(tabId);
  const local = side === 'local';
  const folder = sftpTreeFolder(tabId, side, path);
  const fixed = !folder || folder.inUse;
  openMenu({ x, y }, [
    { label: 'Open', icon: 'folder-open', key: 'Enter', onSelect: () => sftpOpenFromTree(tabId, side, path) },
    local ? { label: 'Upload folder', icon: 'upload-cloud', disabled: !folder || !sftpUploadDir(tab), onSelect: () => sftpLocalUpload(tabId, [folder.entry.name], '', folder.dir) }
      : { label: 'Download', icon: 'download', disabled: !folder, onSelect: () => queueDownloads(tabId, [path]) },
    { label: sftpAddLabel(1), icon: 'panel-queue', disabled: !folder || (local && !sftpUploadDir(tab)),
      onSelect: () => (local ? sftpLocalUpload(tabId, [folder.entry.name], '', folder.dir, true) : queueDownloads(tabId, [path], '', true)) },
    { label: 'New folder...', icon: 'folder-plus', onSelect: () => (local ? sftpLocalMkdirPrompt : sftpMkdirPrompt)(tabId, path) },
    { label: 'New folder and open it...', icon: 'folder-plus', onSelect: () => (local ? sftpLocalMkdirPrompt : sftpMkdirPrompt)(tabId, path, true) },
    'sep',
    ...(local ? [] : [{ label: 'File permissions...', icon: 'settings', disabled: !folder, onSelect: () => openChmodDialog(tabId, [path], true) }]),
    { label: 'Rename...', icon: 'pencil', key: 'F2', disabled: fixed, onSelect: () => folder.rename() },
    { label: 'Move to...', icon: 'move', disabled: fixed, onSelect: () => sftpMoveToPrompt(folder.picked()) },
    { label: 'Delete', icon: 'trash-2', key: 'Del', danger: true, disabled: fixed, onSelect: () => folder.remove() },
    'sep',
    { label: 'Copy path', icon: 'copy', onSelect: () => sftpCopyPath(path) },
    ...(local ? [{ label: 'Open in file manager', icon: 'folder-open', onSelect: () => sftpCall('sftp_local_open_folder', { path }).catch((e) => toast(errSpelled(e), 'err')) }] : []),
  ], { label: 'Folder ' + (local ? sftpSpellLocal(path) : sftpSpell(path)) });
}

/// The names of the folders in `path`, which is expanded in a tree: from a listing that is
/// still fresh, else asked for once. Null when that failed, which it says.
async function sftpReadFolders(tabId, side, path) {
  const tab = sftpTab(tabId);
  if (!tab) return null; // closed, while its tree read another folder
  const { sessionId } = tab;
  const local = side === 'local';
  const gone = () => sftpTab(tabId) !== tab || (!local && tab.sessionId !== sessionId);
  const drops = tab._cacheDrops;
  try {
    if (local) return sftpFoldersIn((await sftpCall('sftp_local_list', { path })).entries || []);
    const cached = sftpCacheGet(tab, path);
    if (cached) return sftpFoldersIn(cached.entries);
    const r = await sftpCall('sftp_list_dir', { sessionId, path });
    if (gone()) return null;
    const newer = sftpCacheGet(tab, path); // the list has read it meanwhile
    if (!newer && tab._cacheDrops === drops) sftpCacheSet(tab, path, r.entries || [], r.path || path);
    return sftpFoldersIn(newer ? newer.entries : r.entries || []);
  } catch (e) {
    if (!local) await sftpEndSeen(tab, sessionId, e);
    if (!gone()) sftpListingFailed(tabId, local ? sftpLocalInText(path) : sftpInText(path), e);
    return null;
  }
}

/// The name in the remote folder `dir` that leads to `from`, a folder
/// somewhere below it; null when it is not below.
function sftpWayBack(dir, from) {
  const top = dir.endsWith('/') ? dir : dir + '/';
  return from.startsWith(top) ? from.slice(top.length).split('/')[0] : null;
}

/// Open a folder of the remote pane, or a link. What a link leads to is asked
/// first (lazily, on demand; never during listing render, see sftpEntryIcon's
/// doc comment): a folder is opened, a file downloaded if `mayDownload`, and a
/// dangling link toasts and does nothing else.
///
/// The newest request counts: once the user asked for another folder, this one
/// is not opened any more. A refresh is no such request.
async function sftpRemoteEnter(tabId, entry, mayDownload) {
  const tab = sftpTab(tabId);
  const { sftpPath: dir, sessionId } = tab;
  const path = sftpJoin(dir, entry.name);
  const localPath = joinPlatformPath(tab.localPath, entry.name); // for synchronized browsing
  const into = tab.dualPane && tab._localLoaded ? tab.localPath : undefined; // the one shown now, should a file come down
  const turn = tab._navTurn = (tab._navTurn || 0) + 1;
  const overtaken = () => sftpTab(tabId) !== tab || tab.sessionId !== sessionId || tab._navTurn !== turn;
  if (entry.isLink) {
    const r = await sftpResolveSymlink(tabId, path);
    if (sftpTab(tabId) !== tab || tab.sessionId !== sessionId) return;
    const why = !r || r.ok === false ? errSpelled((r && r.error) || 'unknown error') : r.broken ? 'its target does not exist' : '';
    if (why) sftpLog(tabId, `Could not open ${sftpInText(path)}: ${why}`, 'error');
    if (!r || r.ok === false) {
      toast(`Could not resolve "${sftpInText(entry.name)}": ${why}`, 'err');
      return;
    }
    if (tab.sftpPath === dir) sftpMarkLinkRow(tabId, entry.name, !!r.broken);
    if (r.broken) {
      toast(`"${sftpInText(entry.name)}" is a broken symlink - its target doesn't exist.`, 'warn');
      return;
    }
    if (!r.isDir) {
      if (mayDownload) queueDownloads(tabId, [path], into);
      else toast(`"${sftpInText(entry.name)}" leads to a file. Select it to download it.`, 'info');
      return;
    }
    if (overtaken()) return;
  }
  return sftpSyncActive(tabId) ? sftpSyncRemoteNav(tabId, entry.name, { path, localPath }, overtaken) : refreshSftpPanel(tabId, { path });
}

/// Resolve a symlink's target (sftp_resolve_link), on demand, once - cached
/// per path, until the user refreshes the lists, so re-activating the same link
/// never re-pays the round trip.
/// NEVER called while rendering a listing (that would cost one round trip
/// per link in a link-heavy directory) - only from user interaction. A
/// broken link comes back as `{ok:true, broken:true}` from the backend, not
/// as a thrown error.
function sftpResolveSymlink(tabId, fullPath) {
  const tab = sftpTab(tabId);
  if (!tab) return Promise.resolve(null);
  if (!tab._linkCache) tab._linkCache = new Map();
  if (tab._linkCache.has(fullPath)) return Promise.resolve(tab._linkCache.get(fullPath));
  if (!tab._linkPending) tab._linkPending = new Map();
  if (tab._linkPending.has(fullPath)) return tab._linkPending.get(fullPath);
  const p = sftpCall('sftp_resolve_link', { sessionId: tab.sessionId, path: fullPath })
    .then(r => { tab._linkCache.set(fullPath, r); return r; })
    .catch(e => ({ ok: false, error: errText(e) }))
    .finally(() => { tab._linkPending.delete(fullPath); });
  tab._linkPending.set(fullPath, p);
  return p;
}

/// Reflect a resolved symlink's broken/ok state on its icon badge, if the row
/// happens to still be mounted (windowing may have scrolled it away by now).
function sftpMarkLinkRow(tabId, name, broken) {
  const tr = document.querySelector(`#sftpTbody-${tabId} tr[data-name="${CSS.escape(name)}"]`);
  const icon = tr && tr.querySelector('.sftp-eicon.is-link');
  if (icon) icon.classList.toggle('broken', !!broken);
}

/// The tab an SFTP keyboard shortcut may act on, or null. Only while its file
/// panel is in front of the user (sftpPanelOnScreen: no dialog over it, the
/// Servers view showing) with no menu open, never in the terminal, whose
/// programs use the same keys, and never for a key typed into a text field,
/// where Ctrl+A is "select all" and Ctrl+Y "redo": both used to be taken from
/// every input in the app - the rename prompt, the path field, the Keys search -
/// while a Files tab was active, changing the file selection behind them.
function sftpShortcutTab(ev) {
  const tab = sftpTab(state.activeTabId);
  if (!tab || !sftpPanelOnScreen(tab) || terminalMenuOpen()) return null;
  const t = ev.target;
  if (t && t.closest && t.closest('#terminalBody, input:not([type="checkbox"]), textarea, select, [contenteditable]:not([contenteditable="false"])')) return null;
  return tab;
}

/// The list the user works in: that of the pane used last (buildSftpPanel), which
/// is the one with the focus if one has it, else the remote one. Without a connection
/// the remote one is out of reach.
function sftpListInUse(tab) {
  return tab.dualPane && (tab._lastPane === 'local' || !tab.sftpReady) ? tab._localList : tab._remoteList;
}

/// Give the keyboard to the files of a tab: to the list last used, or, when that was
/// of a server that is gone, to the line that says so, and to its button after an
/// attempt that failed. Not to the button at once: what the user types when the
/// connection ends would press it. Nor while the tab connects: it cannot be used then.
function sftpFocusList(tabId) {
  const tab = sftpTab(tabId);
  const line = document.querySelector(`#sftpPanel-${tabId} .sftp-offline`);
  let to = tab.endedSeq === tab.connectSeq || line.lastChild.disabled ? line : line.lastChild;
  if (tab.sftpReady || (tab.dualPane && tab._lastPane === 'local')) to = sftpListInUse(tab).wrap;
  to.focus();
}

/// What the keys of the panel do: a letter with Ctrl, Cmd on a Mac, or F3.
const SFTP_PANEL_KEYS = {
  f: (tab) => (tab.sftpReady || tab.dualPane) && sftpListInUse(tab).openBar(),
  o: (tab) => tab.sftpReady && sftpCmpToggle(tab.tabId),
  y: (tab) => tab.sftpReady && sftpSyncToggle(tab.tabId),
  p: () => sftpQueuePauseOrResume(),
  F3: (tab) => tab.sftpReady && openSearchBar(tab.tabId),
};
// While the panel is in front (sftpShortcutTab). A held key counts once. That
// the webview does not act on them is app.js's part (isWebviewKey).
document.addEventListener('keydown', (ev) => {
  if (ev.shiftKey || ev.altKey) return;
  const act = SFTP_PANEL_KEYS[ev.ctrlKey || ev.metaKey ? chordLetter(ev) : ev.key === 'F3' ? 'F3' : ''];
  const tab = act && sftpShortcutTab(ev);
  if (!tab) return;
  ev.preventDefault();
  if (!ev.repeat) act(tab);
});

// Ctrl+A with no element in particular focused (the page body, or the line that stands in
// for the server) selects all in the list last used, and beside the list of transfers all
// of its open tab, if that list is not closed. A list that has the focus takes the key
// itself (sftpSelecting).
document.addEventListener('keydown', (ev) => {
  if (!(ev.ctrlKey || ev.metaKey) || ev.shiftKey || ev.altKey || ev.key.toLowerCase() !== 'a') return;
  const active = sftpShortcutTab(ev);
  const none = [document, document.body, document.documentElement].includes(ev.target) || ev.target.closest('.sftp-offline, .sftp-tree');
  const queue = !none && ev.target.closest('#sftpQueuePanel');
  if (!active || !(none || queue)) return;
  ev.preventDefault();
  if (none || sftpQueueIsClosed()) { sftpListInUse(active).selectAll(); return; }
  queue._q.list.focus({ preventScroll: true });
  queue._q.sel.all();
});

// F5 lists the folders on screen again. F7 goes to the other list, or to the
// remote one from elsewhere and when it is alone; F6 to the path boxes, the
// remote one first. Without a connection both go to the local side. They work
// wherever the focus is but in the terminal, whose programs use them (xterm sends
// them to the shell and stops them), and not under a dialog or a menu. A held key
// counts once. That the webview does not act on F5 and F7 is app.js's part
// (isWebviewKey).
document.addEventListener('keydown', (ev) => {
  if (!['F5', 'F6', 'F7'].includes(ev.key) || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey || ev.repeat) return;
  const tab = sftpTab(state.activeTabId);
  if (!tab || !sftpPanelOnScreen(tab) || terminalMenuOpen()) return;
  const within = (sel) => !!ev.target.closest && !!ev.target.closest(sel);
  if (within('#terminalBody')) return;
  ev.preventDefault();
  const toLocal = (from) => tab.dualPane && (!tab.sftpReady || within(from));
  if (ev.key === 'F5') sftpRefreshLists(tab.tabId);
  else if (ev.key === 'F7') (toLocal('.sftp-remote') ? tab._localList : tab._remoteList).wrap.focus();
  else {
    const box = toLocal('.sftp-remote .sftp-path') ? tab._localBox : tab._remoteBox;
    box.input.focus();
  }
});

function formatSftpSize(bytes) {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
  if (bytes < 1024 * 1024 * 1024) return (bytes / 1024 / 1024).toFixed(1) + ' MB';
  return (bytes / 1024 / 1024 / 1024).toFixed(2) + ' GB';
}

/// Classic `ls -l`-style mode string ("drwxr-xr-x") from a raw POSIX mode
/// (st_mode, type bits included - see the Rust-side SftpEntry doc comment).
/// Handles setuid/setgid/sticky (lower-case when the underlying x bit is
/// also set, upper-case otherwise). Null (a Windows local, or a server that
/// omitted it) renders as an em dash, never a guess.
function formatMode(mode) {
  if (mode == null) return '-';
  let typeChar;
  switch (mode & 0o170000) {
    case 0o120000: typeChar = 'l'; break; // symlink
    case 0o100000: typeChar = '-'; break; // regular file
    case 0o040000: typeChar = 'd'; break; // directory
    case 0o060000: typeChar = 'b'; break; // block device
    case 0o020000: typeChar = 'c'; break; // char device
    case 0o010000: typeChar = 'p'; break; // fifo
    case 0o140000: typeChar = 's'; break; // socket
    default: typeChar = '?';
  }
  const bits = [
    [0o400, 'r'], [0o200, 'w'], [0o100, 'x'],
    [0o040, 'r'], [0o020, 'w'], [0o010, 'x'],
    [0o004, 'r'], [0o002, 'w'], [0o001, 'x'],
  ];
  const rwx = bits.map(([bit, ch]) => (mode & bit) ? ch : '-');
  if (mode & 0o4000) rwx[2] = (mode & 0o100) ? 's' : 'S'; // setuid
  if (mode & 0o2000) rwx[5] = (mode & 0o010) ? 's' : 'S'; // setgid
  if (mode & 0o1000) rwx[8] = (mode & 0o001) ? 't' : 'T'; // sticky
  return typeChar + rwx.join('');
}

function sftpNavigateUp(tabId) {
  const tab = sftpTab(tabId);
  if (tab && sftpParent(tab.sftpPath) !== tab.sftpPath) sftpGoTo(tabId, 'remote', sftpParent(tab.sftpPath));
}

/// New folder / New file go into the folder the prompt NAMES - the one on
/// screen when it opened. A navigation that landed while it was open used to
/// put the folder in the new one instead. Afterwards only that
/// folder's listing is dropped, and re-listed if it is still on screen. `dir`:
/// the folder, when it is not the one on screen now (a menu opened before).
/// `open`: go into the new folder.
async function sftpMkdirPrompt(tabId, dir, open) {
  sftpCreatePrompt(tabId, dir, open ? 'New folder and open it' : 'New folder', 'Create a folder in', 'new-folder', (sessionId, path) => sftpCall('sftp_mkdir', { sessionId, path }), 'folder', open);
}

async function sftpTouchPrompt(tabId, dir) {
  sftpCreatePrompt(tabId, dir, 'New file', 'Create an empty file in', 'new-file.txt', (sessionId, path) => sftpCall('sftp_touch', { sessionId, path }), 'file');
}

/// Whether the answer to a dialog may still act on the session it was asked
/// about - the tab can close, reconnect or be torn down by a lock while it is
/// open. Says so when it may not, rather than ignoring the answer.
function sftpSameSession(tabId, tab, sessionId) {
  if (sftpTab(tabId) === tab && tab.sessionId === sessionId) return true;
  toast('The connection changed while the dialog was open - nothing was done. Try again.', 'warn');
  return false;
}

/// `create(sessionId, path)` makes the folder or the file: a call with its
/// command named in it, so scripts/check-ipc-args.js checks its arguments.
function sftpCreatePrompt(tabId, dir, title, ask, initial, create, kind, open) {
  const tab = sftpTab(tabId);
  if (!tab) return;
  dir = dir || tab.sftpPath;
  const { sessionId, sftpPath: was } = tab;
  promptModal(title, `${ask} ${sftpInText(dir)}:`, initial, async (name) => {
    if (!name) return;
    if (!sftpSameSession(tabId, tab, sessionId)) return;
    const what = `${kind} ${sftpInText(sftpJoin(dir, name))}`;
    try {
      await create(sessionId, sftpJoin(dir, name));
      sftpLog(tabId, `Created ${what}`, 'ok');
      await sftpAfterRemoteChange(tabId, tab, { dirs: [dir] });
      sftpShowNew(tab, 'remote', was, dir, name, open);
    } catch (e) { sftpFailed(tabId, `Could not create ${what}`, e); }
  }, { file: kind === 'file' });
}

/// `name` was made in the folder `dir` of a side: go there (`open`), or select it where the list
/// shows that folder. Not when the user has left the folder `was`, where it was asked for.
function sftpShowNew(tab, side, was, dir, name, open) {
  const local = side === 'local';
  const here = local ? tab.localPath : tab.sftpPath;
  if (sftpTab(tab.tabId) !== tab || here !== was || (local ? tab._localNavSeq : tab._navSeq)) return;
  if (here === dir) {
    const list = local ? tab._localList : tab._remoteList;
    list.select(name);
    if (document.activeElement.closest('.sftp-toolbar')) list.wrap.focus(); // asked for in More
  }
  if (open) sftpGoTo(tab.tabId, side, (local ? joinPlatformPath : sftpJoin)(dir, name));
}

// ─── statvfs display ────────────────────────────────────────────────────────

async function updateFsInfo(tabId) {
  const tab = sftpTab(tabId);
  const el = document.getElementById('sftpFsInfo-' + tabId);
  if (!tab || !el) return;
  const { sftpPath: path, sessionId } = tab;
  let r = null;
  try {
    r = await sftpCall('sftp_fs_info', { sessionId, path });
  } catch { /* shown as not known */ }
  if (tab.sftpPath !== path || tab.sessionId !== sessionId) return; // about a folder that is not shown any more
  // What the user can fill, as df's Avail: a server keeps a part for root.
  el.textContent = r && r.supported ? `${formatSftpSize(r.availBytes || 0)} free${r.readOnly ? ' (read-only)' : ''}` : '';
  el.title = r && r.supported ? `On the server, of ${formatSftpSize(r.totalBytes || 0)}` : '';
}

// ─── context menu ───────────────────────────────────────────────────────────

// Session-scoped delete-confirmation state (classic scripts share the global
// lexical scope, so the names are sftp-prefixed on purpose). "Don't ask again"
// is kept per side: one flag meant ticking it while clearing out remote files
// also switched off the prompt for permanent, recursive LOCAL deletes.
const sftpDeleteConfirmSuppressed = { remote: false, local: false };
/// The delete on the server that runs, or null. `deleted`: how many entries are gone, without
/// those of the call `id`, of which the backend says so (`now`). `atLeast`: it can be more, for
/// the server left a request without an answer.
let sftpDeletion = null;
sftpListen('sftp-delete', (ev) => {
  const p = (ev && ev.payload) || {};
  if (sftpDeletion && sftpDeletion.id === p.deleteId) sftpDeletion.now = p.deleted;
}).catch(() => {});

/// `"a.txt", "b.txt", "c.txt" and 2 more` - what a confirmation is about, so
/// it can never be agreed to without seeing what it deletes.
function sftpNameList(names, max = 3) {
  const shown = names.slice(0, max).map((n) => `"${sftpInText(n)}"`).join(', ');
  return names.length > max ? `${shown} and ${names.length - max} more` : shown;
}

/// The question before `items` ({ name, isDir, isLink }) of a side are deleted.
function sftpDeleteQuestion(items, side) {
  const from = side === 'local' ? 'this computer' : 'the server';
  const folders = items.filter((i) => i.isDir).length;
  const files = items.length - folders;
  const last = 'This cannot be undone.';
  if (items.length === 1) {
    const [{ name, isDir, isLink }] = items;
    const called = `"${sftpInText(name)}"`;
    const what = isDir ? `folder ${called} with everything in it` : `${isLink ? 'link' : 'file'} ${called}`;
    return `Delete the ${what} from ${from}${isLink ? ', but not what it leads to' : ''}? ${last}`;
  }
  const what = [files && plural(files, 'file'), folders && `${plural(folders, 'folder')} with everything in ${folders === 1 ? 'it' : 'them'}`];
  return `Delete ${what.filter(Boolean).join(' and ')} from ${from}? ${sftpNameList(items.map((i) => i.name))}. ${last}`;
}

/// In-app delete confirmation: names the item(s), Yes / Cancel, and a
/// session-scoped "don't ask again" checkbox for this `side` ('remote' or
/// 'local') only (never persisted - a restart restores the safety prompt).
/// `byKey`: asked by the Delete key, which is hit by mistake more easily than
/// a menu item, so it always asks and does not offer the checkbox.
/// Runs onYes only on Yes.
function sftpConfirmDelete(message, onYes, side = 'remote', byKey = false) {
  if (sftpDeleteConfirmSuppressed[side] && !byKey) { onYes(); return; }
  el('deleteTitle').textContent = 'Delete';
  el('deleteMessage').textContent = message;
  el('deleteSkipLabel').textContent = `Don't ask again for ${side} deletes from the menu this session.`;
  el('deleteSkipSession').checked = false;
  el('deleteSkipSession').closest('.toggle-chip').hidden = byKey;
  el('deleteModal').hidden = false;
  const finish = (yes) => {
    unregisterModalCloser(el('deleteModal'));
    el('deleteModal').hidden = true;
    // Only a confirmed delete may disarm the prompt. Reading the checkbox on
    // every exit meant ticking it and then backing out via Cancel still
    // switched the safety prompt off for the session, so the NEXT delete -
    // one the user never agreed to skip confirming - went through silently.
    if (yes && el('deleteSkipSession').checked) sftpDeleteConfirmSuppressed[side] = true;
    el('deleteModal').removeEventListener('click', onBackdrop);
    if (yes) onYes();
  };
  function onBackdrop(ev) {
    if (ev.target === el('deleteModal')) finish(false);
  }
  el('deleteYesBtn').onclick = () => finish(true);
  el('deleteCancelBtn').onclick = () => finish(false);
  // Escape, a vault lock and a backdrop click all mean "no" - abandoning a
  // destructive prompt must never be harder than confirming it, and every exit
  // is the safe answer. Escape and the lock arrive through this closer: the
  // central modal handler runs it for the topmost layer, wherever focus is
  // (see registerModalCloser in app.js).
  registerModalCloser(el('deleteModal'), () => finish(false));
  el('deleteModal').addEventListener('click', onBackdrop);
  // Focus Cancel, not Yes: a reflexive Enter or Space on a delete prompt must
  // not be the thing that deletes.
  setTimeout(() => el('deleteCancelBtn').focus(), 0);
}

/// How often the count of a delete is drawn.
const SFTP_DELETION_MS = 250;

/// Say in the line under the remote list, in the place of its counts, how far a delete is. Its Stop
/// is where Tab goes from the list. Returns what takes it away.
function sftpShowDeletion(tab, deletion) {
  const line = document.createElement('div');
  line.className = 'sftp-deletion';
  const text = document.createElement('span');
  const stop = document.createElement('button');
  stop.type = 'button';
  stop.className = 'ghost-btn';
  stop.textContent = 'Stop';
  stop.setAttribute('aria-label', 'Stop deleting');
  const draw = () => {
    const count = `${deletion.deleted + deletion.now} deleted`;
    text.textContent = deletion.stopped ? `Stopping. ${count}` : `${count} so far`;
  };
  stop.addEventListener('click', () => {
    if (deletion.stopped) return;
    deletion.stopped = true;
    call('sftp_remove_cancel', { deleteId: deletion.id }).catch(() => {});
    draw();
  });
  line.append(text, stop);
  const { wrap } = tab._remoteList;
  wrap.parentElement.querySelector('.sftp-status').prepend(line);
  draw();
  const timer = setInterval(draw, SFTP_DELETION_MS);
  return () => {
    clearInterval(timer);
    const had = line.contains(document.activeElement);
    line.remove();
    if (had) wrap.focus();
  };
}

/// Delete remote items (`picked`: sftpPick), after a question that names them.
/// What was picked goes, each as the kind it was, also when a slow listing has
/// put another folder in the pane since. `byKey`: see sftpConfirmDelete.
function sftpRemoteDelete({ tabId, dir, sessionId, items }, byKey) {
  const tab = sftpTab(tabId);
  const one = items.length === 1 && `"${sftpInText(items[0].name)}"`;
  sftpConfirmDelete(sftpDeleteQuestion(items, 'remote'), async () => {
    if (!sftpSameSession(tabId, tab, sessionId)) return;
    if (sftpDeletion) { toast('A delete is already in progress - one moment.', 'info'); return; }
    const deletion = sftpDeletion = { id: '', deleted: 0, now: 0, atLeast: false, stopped: false };
    const all = one ? sftpInText(items[0].path) : `${items.length} items in ${sftpInText(dir)}`;
    sftpLog(tabId, `Deleting ${all}`);
    let hide = null;
    const slow = sftpSlowStatus(`Deleting ${one || `${items.length} items`}...`, sessionId, () => { hide = sftpShowDeletion(tab, deletion); });
    let fail = 0, lastErr = '';
    const gone = [];
    for (const [i, { path, isDir }] of items.entries()) {
      if (deletion.stopped) break;
      deletion.id = `${Date.now().toString(36)}-${i}`;
      let error;
      try {
        const r = await sftpCall('sftp_remove', { sessionId, path, isDir, deleteId: deletion.id });
        deletion.now = r.deleted;
        if (r.atLeast) deletion.atLeast = true;
        if (r.ok) gone.push(path);
        error = r.error; // none when it was only stopped
      } catch (e) { error = e; }
      deletion.deleted += deletion.now;
      deletion.now = 0;
      if (error) {
        fail++;
        lastErr = errSpelled(error);
        sftpLog(tabId, `Could not delete ${sftpInText(path)}: ${lastErr}`, 'error');
      }
    }
    sftpDeletion = null;
    slow.done();
    hide?.();
    if (gone.length === items.length) {
      sftpLog(tabId, `Deleted ${all}`, 'ok');
      toast(`Deleted ${one || `${items.length} items`}.`, 'ok');
    } else {
      const count = `${deletion.atLeast ? 'at least ' : ''}${deletion.deleted} deleted${fail ? `, ${fail} failed` : ''}`;
      const went = new Set(gone);
      const left = sftpNameList(items.filter((i) => !went.has(i.path)).map((i) => i.name));
      sftpLog(tabId, `${deletion.stopped ? 'Stopped deleting' : 'Deleting'} ${all}: ${count}`, fail ? 'error' : '');
      toast((deletion.stopped ? `Stopped: ${count}. Still there, whole or in part: ${left}.` : `${count[0].toUpperCase()}${count.slice(1)}.`) + (fail ? ' ' + lastErr : ''), fail ? 'err' : 'warn');
    }
    // A stale listing after a delete is worse than a slow one: the
    // folder they were in, and every cached listing at or under a deleted
    // path - a folder visited before it was deleted was otherwise served
    // from the cache, contents and all. One that is still there can have lost some
    // of what was in it.
    const paths = items.map((i) => i.path);
    await sftpAfterRemoteChange(tabId, tab, { dirs: [dir, ...paths], gone, trees: paths });
  }, 'remote', byKey);
}

/// Whether an entry is renamed in a dialog: the list spells its name out, and an input would not
/// show what is in it.
const sftpRenamedInDialog = (entry) => sftpSpell(entry.name) !== entry.name;

/// Rename an entry of the list of a side: F2 and the menu. In its row, or in a dialog when the list
/// does not show it in the folder `dir` any more.
function sftpRename(tabId, side, entry, dir) {
  const tab = sftpTab(tabId);
  const local = side === 'local';
  const [list, here] = local ? [tab._localList, tab.localPath] : [tab._remoteList, tab.sftpPath];
  const refuse = (name) => ((local ? tab._localEntries : tab._entries).some((e) => e.name === name) ? `${sftpInText(name)} already exists.` : '');
  const inRow = dir === here && !sftpRenamedInDialog(entry)
    && list.edit(entry, refuse, (local ? sftpLocalRenamer : sftpRenamer)(tabId, entry, dir));
  if (!inRow) (local ? sftpLocalRenamePrompt : sftpRenamePrompt)(tabId, entry, dir);
}

/// How an entry on the server gets the name that is typed in its row or in the dialog; it resolves
/// to whether the entry has it. The folder, `dir` or the one shown, the name and the session are
/// those of now: a listing or a reconnect can come before the answer.
function sftpRenamer(tabId, entry, dir) {
  const tab = sftpTab(tabId);
  const { name, isDir } = entry;
  const { sessionId } = tab;
  dir = dir || tab.sftpPath;
  const from = sftpJoin(dir, name);
  return async (newName) => {
    if (!sftpSameSession(tabId, tab, sessionId)) return false;
    if (newName.includes('/')) { // to another folder, as by "Move to..."
      const to = sftpUiNormalizeRemotePath(newName.startsWith('/') ? newName : sftpJoin(dir, newName)).path;
      if (await sftpMove({ tabId, side: 'remote', sessionId, items: [{ path: from, name, isDir, to }] }, sftpParent(to))) toast(`Moved to ${sftpInText(to)}.`, 'ok');
      return false;
    }
    try {
      await sftpCall('sftp_rename', { sessionId, from, to: sftpJoin(dir, newName) });
    } catch (e) {
      sftpFailed(tabId, `Could not rename ${sftpInText(from)}`, e);
      return false;
    }
    sftpLog(tabId, `Renamed ${sftpInText(from)} to ${sftpInText(newName)}`, 'ok');
    if (tab.sftpPath === dir) sftpRenameShown(tab, 'remote', name, newName);
    tab._remoteTree.rename(from, newName);
    // Its folder changed; a renamed folder's old subtree is gone.
    sftpAfterRemoteChange(tabId, tab, { dirs: [dir], gone: isDir ? [from] : [] });
    return true;
  };
}

/// Rename in a dialog. `dir`: the folder of the entry, when it is not the one shown.
function sftpRenamePrompt(tabId, entry, dir) {
  if (sftpTab(tabId)) sftpAskNewName(entry, sftpRenamer(tabId, entry, dir));
}

/// Ask for the new name of an entry of either side and hand it to `rename` as
/// it was typed: a space at its end is part of a name. Nothing is renamed when
/// the name was not changed, or is nothing but spaces, which nobody could see.
function sftpAskNewName(entry, rename) {
  const from = entry.name; // an earlier rename that finishes now changes it
  promptModal('Rename', 'New name:', entry.name, (name) => {
    if (name !== from && name.trim()) rename(name);
  }, { exact: true, file: !entry.isDir });
}

/// An entry was renamed: in its list too, whose next listing may be slow or
/// fail. If the keyboard is on it, or it is selected, it stays so.
function sftpRenameShown(tab, side, from, to) {
  if (sftpTab(tab.tabId) !== tab) return; // closed meanwhile
  const local = side === 'local';
  const entries = (local ? tab._localEntries : tab._entries) || [];
  const entry = entries.find((e) => e.name === from);
  if (!entry) return;
  const selected = local ? tab.localSelected : tab.sftpSelected;
  if (selected.delete(from)) selected.add(to);
  entry.name = to;
  if (!local) sftpSetEntries(tab, entries);
  if (local) tab._localList.update(sftpListed(entries));
  else tab._remoteList.update(sftpRemoteListed(tab));
}

/// On-demand recursive directory size (Task 9, context menu "Calculate
/// size"). Can take up to 120s (the walk's own server-side cap) - the size
/// cell shows a spinner meanwhile and is patched in place when it resolves,
/// without needing a full listing refresh (which would also cost a round
/// trip and could race the calculation). `dir` and `entry`: the folder and the
/// item in it, when that is not the folder on screen now (a menu opened before).
async function sftpCalcDirSize(tabId, name, dir, entry) {
  const tab = sftpTab(tabId);
  if (!tab || !tab._entryMap) return;
  dir = dir || tab.sftpPath;
  entry = entry || tab._entryMap.get(name);
  if (!entry || !entry.isDir) return;
  if (entry._dirSize && entry._dirSize.state === 'pending') return; // already running
  const show = (size) => {
    entry._dirSize = size;
    // The folder may have been listed again since, or be another one.
    const now = tab.sftpPath === dir && tab._entryMap && tab._entryMap.get(name);
    if (!now) return;
    now._dirSize = size;
    sftpPatchSizeCell(tabId, name, now);
  };
  show({ state: 'pending' });
  const fullPath = sftpJoin(dir, name);
  try {
    const r = await sftpCall('sftp_dir_size', { sessionId: tab.sessionId, path: fullPath });
    show({ state: 'done', bytes: r.bytes || 0, files: r.files || 0, dirs: r.dirs || 0, truncated: !!r.truncated });
    const said = `Size of ${sftpInText(fullPath)}: ${r.truncated ? 'more than ' : ''}${formatSftpSize(r.bytes || 0)} in ${plural(r.files, 'file')} and ${plural(r.dirs, 'folder')}`;
    sftpLog(tabId, said, 'ok');
    const shown = sftpTab(tabId) === tab && (sftpLogIsOpen(tab) || tab._remoteList.wrap.querySelector('th.sftp-sizecell'));
    if (!shown) toast(said, 'ok');
  } catch (e) {
    show({ state: 'error', error: errText(e) });
    sftpLog(tabId, `Could not get the size of ${sftpInText(fullPath)}: ${errSpelled(e)}`, 'error');
    toast(`Size failed for "${sftpInText(name)}": ${errSpelled(e)}`, 'err');
  }
}

/// Patch just the size cell of a mounted row - the row may not be mounted
/// right now (windowing scrolled it away), in which case nothing needs to
/// happen here: sftpFillSizeCell reads entry._dirSize the next time this row
/// is actually built.
function sftpPatchSizeCell(tabId, name, entry) {
  const tr = document.querySelector(`#sftpTbody-${tabId} tr[data-name="${CSS.escape(name)}"]`);
  if (!tr) return;
  const td = tr.querySelector('.sftp-sizecell'); // the user may have hidden it
  if (td) sftpFillSizeCell(td, entry);
}

/// Right-click on the remote list's empty space: what can be done in this
/// folder - the file menu only ever existed on a row. In this folder: another
/// one may arrive while the menu is open.
function openSftpDirMenu(x, y, tabId) {
  closeKeyConnectMenu();
  const tab = sftpTab(tabId);
  if (!tab) return;
  const dir = tab.sftpPath;
  openMenu({ x, y }, [
    { label: 'Parent directory', icon: 'arrow-up', key: 'Backspace', onSelect: () => sftpNavigateUp(tabId) },
    { label: 'Copy current path', icon: 'copy', onSelect: () => sftpCopyPath(dir) },
    { label: 'Upload...', icon: 'upload-cloud', disabled: !sftpUploadDir(tab), onSelect: () => sftpUploadSelected(tabId, dir) },
    { label: 'New folder...', icon: 'folder-plus', onSelect: () => sftpMkdirPrompt(tabId, dir) },
    { label: 'New folder and open it...', icon: 'folder-plus', onSelect: () => sftpMkdirPrompt(tabId, dir, true) },
    { label: 'New file...', icon: 'file-text', onSelect: () => sftpTouchPrompt(tabId, dir) },
    { label: 'Filter...', icon: 'search', key: 'Ctrl+F', onSelect: () => tab._remoteList.openBar() },
    { label: 'Refresh', icon: 'refresh-cw', key: 'F5', onSelect: () => sftpRefreshLists(tabId) },
  ], { label: 'Folder' });
}

/// Upload, from the toolbar or the folder menu (A5-40): the native picker for
/// several files (system_pick_files - Rust opens it and returns paths, nothing
/// is read here), then every picked file into the folder on screen, or `dir`
/// when a menu took it before, with ONE sftp_queue_add. Uploading used to need
/// the local pane and a selection in it, which nothing on screen explained. The
/// local pane keeps its own Upload in its menu.
async function sftpUploadSelected(tabId, dir) {
  const tab = sftpTab(tabId);
  if (!tab) return;
  if (!tab.sftpReady) { toast('Not connected.', 'err'); return; } // before any question
  sftpTabState(tab);
  dir = dir || tab.sftpPath || '/';
  let pick;
  try {
    // The folder in the picker's title as the listing shows it: the backend
    // drops control, format and direction characters from a title without a
    // trace (file_dialog_title) and keeps look-alikes, so a folder named
    // with two U+A4F8 read as "..".
    pick = await sftpCall('system_pick_files', { title: 'Upload to ' + sftpSpell(dir), multiple: true });
  } catch (e) {
    toast(errSpelled(e), 'err');
    return;
  }
  const paths = pick && !pick.canceled ? arrayOrEmpty(pick.paths) : [];
  if (!paths.length) return;
  // The file's name on either platform's separator.
  const baseName = (p) => String(p).split(/[\\/]/).filter(Boolean).pop() || String(p);
  await queueUploads(tabId, paths.map((p) => ({ local: p, remote: sftpJoin(dir, baseName(p)) })),
    (r) => sftpReportPickedUploads(tabId, r));
}

/// What became of each picked file (sftp_queue_add's `items`, one per
/// picked file - `status` "queued" or "error", `added`, `error`, `warnings`
/// (that item's own notes) - with each error also first in `warnings`; the
/// call fails only when every file does). An item counts as queued only when
/// it put a transfer in the queue: "queued" with `added` 0 is a pick the
/// backend walked and skipped (a FIFO, a link to a folder), its reason in its
/// warnings. Shown generically: what was not queued and every note in the activity
/// log (a transfer has lines of its own there, sftpLogJob), and a toast that
/// counts what went and names the first that did not (or, all queued, the first
/// note), the notes spelled out as sftpReportQueueWarnings spells them. Without
/// `items` (an older backend) the usual queue report is used.
function sftpReportPickedUploads(tabId, r) {
  const items = arrayOrEmpty(r && r.items).filter(Boolean);
  if (!items.length) {
    sftpReportQueueWarnings(tabId, r);
    if (r && r.added > 0) toast(sftpQueuedText(r.added), 'ok');
    return;
  }
  const queued = (i) => i.status === 'queued' && i.added > 0;
  const notesOf = (i) => arrayOrEmpty(i.warnings).map(String);
  const reasonOf = (i) => i.error || notesOf(i)[0] || `${i.path}: nothing to upload`;
  // On screen: the backend's words spelled out whole; the reason written
  // here names the path the way a sentence names one.
  const reasonShown = (i) => (i.error || notesOf(i)[0] ? spellOut(reasonOf(i)) : `${sftpLocalInText(i.path)}: nothing to upload`);
  const left = items.filter((i) => !queued(i));
  const shown = new Set();
  for (const i of items) {
    if (!queued(i)) sftpLog(tabId, `Not queued: ${reasonShown(i)}`, 'error');
    shown.add(reasonOf(i));
    for (const w of notesOf(i)) {
      if (!queued(i) && w === reasonOf(i)) continue;
      sftpLog(tabId, `Note: ${spellOut(w)}`);
      shown.add(w);
    }
    if (i.error) shown.add(i.error);
  }
  // Notes that belong to no item (a renamed download, say): the usual report.
  sftpReportQueueWarnings(tabId, { warnings: arrayOrEmpty(r && r.warnings).filter((w) => !shown.has(w)) });
  const notes = items.filter(queued).flatMap(notesOf);
  const more = (n) => sftpMoreNotes(tabId, n);
  if (left.length) {
    toast(`${items.length - left.length} of ${items.length} files queued - ${reasonShown(left[0])}${more(left.length)}`, 'warn');
  } else if (notes.length) {
    toast(`${plural(items.length, 'file')} queued for upload - ${spellOut(notes[0])}${more(notes.length)}`, 'warn');
  } else {
    toast(r.paused ? sftpAddedText(r) : sftpQueuedText(items.length), 'ok');
  }
}

/// "Rename", and with dots where a dialog comes.
const sftpRenameLabel = (entry) => (sftpRenamedInDialog(entry) ? 'Rename...' : 'Rename');

/// The address of a file on the server of a tab: with the user name, never with a password.
function sftpUrl(tab, path) {
  const user = window.serverById(tab.serverId)?.username;
  const at = bwAddress(tab.host, tab.port === 22 ? null : tab.port);
  return `sftp://${user ? encodeURIComponent(user) + '@' : ''}${at}${path.split('/').map(encodeURIComponent).join('/')}`;
}

/// Right-click menu for a remote file/dir (selection-aware). Every item is
/// about what was picked when it opened: another folder may arrive while it is
/// open, where the same names are other files.
function openSftpFileMenu(x, y, tabId, entry) {
  closeKeyConnectMenu();
  const tab = sftpTabState(sftpTab(tabId));
  const picked = tab && sftpDragFromRow(tabId, 'remote', entry.name);
  if (!picked) return;
  const { dir, items: about } = picked;
  const multi = about.length > 1;
  const fullPath = sftpJoin(dir, entry.name);
  const paths = about.map((i) => i.path);
  // The shared menu (openMenu, app.js): a role=menu the keyboard opens
  // (Shift+F10, the Menu key) and walks, Escape closes, and the focus goes
  // back to the row (A2-50). In the same groups as in the local list; what
  // cannot be done with these items is grey.
  const items = [];
  const mk = (label, icon, fn, o) => { items.push({ label, icon, onSelect: fn, ...o }); };
  const sep = () => { items.push('sep'); };

  mk('Open', 'folder-open', () => {
    if (tab.sftpPath === dir) sftpRemoteEnter(tabId, entry, true); // as Enter does
    else toast('The list shows another folder now, so nothing was done.', 'warn');
  }, { key: 'Enter', disabled: multi || !(entry.isDir || entry.isLink) });
  sep();
  mk(multi ? `Download ${about.length} items` : 'Download', 'download', () => queueDownloads(tabId, paths), { key: 'Alt+Down' });
  mk(sftpAddLabel(about.length), 'panel-queue', () => queueDownloads(tabId, paths, '', true));
  mk('Download as...', 'download', () => sftpDownloadTo(tabId, fullPath, entry), { disabled: multi || entry.isDir });
  mk('Open with system app', 'pencil', () => sftpOpenForEdit(tabId, fullPath, entry.name), { disabled: multi || entry.isDir });
  if (!multi && tab._edits && tab._edits.has(fullPath)) mk('Stop editing', 'x', () => sftpStopEdit(tabId, fullPath));
  sep();
  mk('New folder...', 'folder-plus', () => sftpMkdirPrompt(tabId, dir));
  mk('New folder and open it...', 'folder-plus', () => sftpMkdirPrompt(tabId, dir, true));
  mk('New file...', 'file-text', () => sftpTouchPrompt(tabId, dir));
  mk('Refresh', 'refresh-cw', () => sftpRefreshLists(tabId), { key: 'F5' });
  sep();
  mk(sftpRenameLabel(entry), 'pencil', () => sftpRename(tabId, 'remote', entry, dir), { key: 'F2', disabled: multi });
  // What a drag onto a folder does, without dragging (SC 2.5.7).
  mk(multi ? `Move ${about.length} items to...` : 'Move to...', 'move', () => sftpMoveToPrompt(picked));
  mk(multi ? `Delete ${about.length} items` : 'Delete', 'trash-2', () => sftpRemoteDelete(picked), { danger: true, key: 'Del' });
  sep();
  mk(multi ? `Copy ${about.length} paths` : 'Copy path', 'copy', () => sftpCopyPath(paths.join('\n'), multi ? 'Paths copied.' : undefined));
  mk(multi ? `Copy ${about.length} URLs` : 'Copy URL', 'copy', () => sftpCopyPath(paths.map((p) => sftpUrl(tab, p)).join('\n'), multi ? 'URLs copied.' : 'URL copied.'));
  sep();
  mk('File permissions...', 'settings', () => openChmodDialog(tabId, paths, about.some((i) => i.isDir)));
  mk('Calculate size', 'hard-drive', () => sftpCalcDirSize(tabId, entry.name, dir, entry), { disabled: !entry.isDir });
  sep();
  mk('Select all', 'check-circle', () => { if (tab.sftpPath === dir) tab._remoteList.selectAll(); }, { key: 'Ctrl+A' });

  // Send to → other connected SFTP tabs (download → temp → upload).
  const others = [...state.sessions.values()].filter(t =>
    t.tabId !== tabId && window.tabSessionLive(t.tabId) && sftpUploadDir(t));
  if (others.length > 0 && !multi) {
    sep();
    for (const other of others) mk('Send to ' + serverInText(other.serverName), 'send', () => sftpSendTo(tabId, fullPath, other));
  }

  openMenu({ x, y }, items, { label: multi ? about.length + ' items' : 'File ' + sftpSpell(entry.name) });
}

// ─── chmod dialog ───────────────────────────────────────────────────────────

/// The nine permission boxes and the bit each one stands for.
const SFTP_CHMOD_BITS = [
  ['owner', 'r', 0o400], ['owner', 'w', 0o200], ['owner', 'x', 0o100],
  ['group', 'r', 0o040], ['group', 'w', 0o020], ['group', 'x', 0o010],
  ['other', 'r', 0o004], ['other', 'w', 0o002], ['other', 'x', 0o001],
];
const SFTP_MODE_TYPED = /^[0-7]{3,4}$/;
let sftpChmodOpenSeq = 0;

/// "644", or "2775" when setuid/setgid/sticky are set.
function sftpModeDigits(mode) {
  const digits = (mode & 0o777).toString(8).padStart(3, '0');
  return mode & 0o7000 ? ((mode & 0o7000) >> 9).toString(8) + digits : digits;
}

/// The sftp_chmod calls for one path. setuid/setgid/sticky - a shared
/// folder's setgid, typically - must never reach the files of a recursive
/// run: once that made every file in the tree setgid. The backend now gives
/// the folders it walks the full mode and every file only the plain bits
/// (commands/sftp.rs sftp_chmod); this split asks for the same in two calls,
/// so a backend that applied one mode to everything cannot do it either. The
/// folders get the full mode first (that call is what restores traversal of a
/// tree the owner cannot enter, e.g. a 2664 folder), then the files the plain
/// bits in a call of their own. A mode without special bits is one call.
///
/// `kind` is the path's type as its own stat reports it ('dir' | 'file' |
/// 'unknown'), and only a stat-reported folder is split: that is the only
/// case in which the backend walks. A stat without type bits gets a change to
/// the path itself whatever applyTo says, so the two calls would set the full
/// mode and then the plain bits on that same path - stripping the special
/// bits the user meant to keep. A file, or a path of unknown type, is ONE
/// full-mode call (nothing spreads from it).
function sftpChmodRequests(mode, kind, recursive, scope) {
  if (!recursive || kind !== 'dir' || !(mode & 0o7000) || scope === 'dirs') return [{ mode, applyTo: scope }];
  const requests = scope === 'all' ? [{ mode, applyTo: 'dirs' }] : [];
  requests.push({ mode: mode & 0o777, applyTo: 'files' });
  return requests;
}

/// Permissions dialog for one or more remote paths. It starts from what is
/// really there - every path is stat'ed - and changes only what the user
/// changes:
///   - setuid/setgid/sticky show as a fourth digit and are kept; typing the
///     numeric value sets exactly what was typed (masking the stat to 0o777
///     used to drop them silently from a setgid shared folder);
///   - with several paths, a box whose bit differs between them is
///     indeterminate and leaves that bit as it is on each path (the first
///     path's mode used to be applied to all of them);
///   - Recurse and Apply-to start fresh every time (a tick left over from the
///     last use made the next chmod recursive without being asked);
///   - when a mode cannot be read, Apply stays disabled and says why, instead
///     of offering 644, which strips a folder's x bit.
/// `folders`: whether the listing has a folder among them. Without one there is nothing to
/// recurse into; what the server says of the paths decides, since a link can lead to a folder.
function openChmodDialog(tabId, paths, folders) {
  const tab = sftpTab(tabId);
  if (!tab || !paths.length) return;
  const modal = document.getElementById('chmodModal');
  if (!modal) { toast('chmod dialog missing from page.', 'err'); return; }
  const title = document.getElementById('chmodTitle');
  title.textContent = paths.length === 1
    ? `Permissions - ${sftpInText(paths[0].split('/').filter(Boolean).pop())}`
    : `Permissions - ${paths.length} items`;

  const boxes = SFTP_CHMOD_BITS.map(([who, bit, mask]) => ({ mask, cb: document.getElementById(`chmod-${who}-${bit}`) }));
  const octal = document.getElementById('chmodOctal');
  const recurse = document.getElementById('chmodRecurse');
  const applyTo = document.getElementById('chmodApplyTo');
  const applyBtn = document.getElementById('chmodApplyBtn');
  const cancelBtn = document.getElementById('chmodCancelBtn');
  const hint = document.getElementById('chmodHint');
  const sessionId = tab.sessionId;
  const openId = ++sftpChmodOpenSeq;
  let modes = null;   // each path's current mode & 0o7777, once read
  let kinds = null;   // each path's type from its stat's type bits: 'dir' | 'file' | 'unknown'
  let special = null; // setuid/setgid/sticky as typed; null keeps each path's own

  const showRecurse = (on) => { for (const n of [recurse, applyTo]) n.closest('label').hidden = !on; };
  showRecurse(folders);
  recurse.checked = false;
  applyTo.value = 'all';
  hint.hidden = true;
  hint.textContent = '';
  applyBtn.disabled = true; // until the current modes are known
  octal.value = '';
  octal.placeholder = '...';
  for (const { cb } of boxes) { cb.checked = false; cb.indeterminate = false; }

  const rwx = () => boxes.reduce((m, { mask, cb }) => (cb.checked ? m | mask : m), 0);
  const showOctal = () => {
    hint.hidden = true;
    const specials = special !== null ? [special] : (modes || []).map((m) => m & 0o7000);
    if (boxes.some(({ cb }) => cb.indeterminate) || new Set(specials).size > 1) {
      octal.value = '';
      octal.placeholder = 'mixed';
      return;
    }
    octal.value = sftpModeDigits((specials[0] || 0) | rwx());
    octal.placeholder = '644';
  };
  for (const { cb } of boxes) {
    cb.onchange = () => { cb.indeterminate = false; showOctal(); };
  }
  octal.oninput = () => {
    const v = octal.value.trim();
    if (!SFTP_MODE_TYPED.test(v)) return;
    hint.hidden = true;
    const n = parseInt(v, 8);
    for (const { mask, cb } of boxes) { cb.checked = !!(n & mask); cb.indeterminate = false; }
    special = v.length === 4 ? n & 0o7000 : 0;
  };

  (async () => {
    const results = await Promise.all(paths.map((p) =>
      sftpCall('sftp_get_permissions', { sessionId, path: p })
        .then((r) => (r && r.mode != null
          ? {
            mode: r.mode & 0o7777,
            kind: (r.mode & 0o170000) === 0o040000 ? 'dir' : (r.mode & 0o170000) ? 'file' : 'unknown',
          }
          : { error: 'the server did not report them' }))
        .catch((e) => ({ error: errText(e) }))));
    if (openId !== sftpChmodOpenSeq || modal.hidden) return; // closed or reopened meanwhile
    const bad = results.findIndex((r) => r.error);
    if (bad >= 0) {
      hint.textContent = `Could not read the current permissions of ${sftpInText(paths[bad])}: ${spellOut(results[bad].error)}`;
      hint.hidden = false;
      sftpLog(tabId, hint.textContent, 'error');
      return;
    }
    modes = results.map((r) => r.mode);
    // The stat's own type, not the listing's: the backend decides whether to
    // walk from the same stat (see sftpChmodRequests).
    kinds = results.map((r) => r.kind);
    showRecurse(kinds.some((k) => k !== 'file'));
    for (const { mask, cb } of boxes) {
      const n = modes.filter((m) => m & mask).length;
      cb.checked = n === modes.length;
      cb.indeterminate = n > 0 && n < modes.length;
    }
    showOctal();
    applyBtn.disabled = false;
  })();

  const close = () => {
    unregisterModalCloser(modal);
    modal.hidden = true;
  };
  // Escape and a vault lock close it without applying, matching the backdrop
  // click below. The central modal handler runs this for the topmost layer only,
  // so the keystroke cannot also reach whatever is open behind the dialog (see
  // registerModalCloser in app.js).
  registerModalCloser(modal, close);
  cancelBtn.onclick = close;
  // The header's X: [data-close] is wired per dialog in app.js, and this one
  // never was - the X did nothing (A1-28).
  const xBtn = modal.querySelector('.modal-header [data-close]');
  if (xBtn) xBtn.onclick = close;
  modal.onclick = (ev) => { if (ev.target === modal) close(); };
  modal.onkeydown = (ev) => {
    if (ev.key === 'Enter' && ev.target.matches('input') && !ev.repeat) applyBtn.click();
  };

  applyBtn.onclick = async () => {
    if (!modes) return;
    if (octal.value.trim() && !SFTP_MODE_TYPED.test(octal.value.trim())) { // the boxes are still those of before
      hint.textContent = 'Type three or four digits from 0 to 7.';
      hint.hidden = false;
      octal.focus();
      return;
    }
    const recursive = recurse.checked;
    const scope = applyTo.value;
    const targets = paths.map((p, i) => {
      let mode = modes[i];
      for (const { mask, cb } of boxes) if (!cb.indeterminate) mode = cb.checked ? (mode | mask) : (mode & ~mask);
      if (special !== null) mode = (mode & 0o777) | special;
      return [p, mode, kinds[i]];
    });
    close();
    let changed = 0, failed = 0;
    const errors = [];
    for (const [p, mode, kind] of targets) {
      for (const req of sftpChmodRequests(mode, kind, recursive, scope)) {
        try {
          // A recursive run reports the entries it could not change instead
          // of failing outright; those count as failures too. Each quotes
          // its path, so it is spelled out.
          const r = await sftpCall('sftp_chmod', { sessionId, path: p, mode: req.mode, recursive, applyTo: req.applyTo });
          changed += r.changed || 0;
          failed += r.failedCount || 0;
          errors.push(...(r.failed || []).map((f) => spellOut(f)));
        } catch (e) {
          failed++;
          errors.push(`${sftpInText(p)}: ${errSpelled(e)}`);
        }
      }
    }
    const same = new Set(targets.map(([, m]) => m)).size === 1;
    const shown = same ? sftpModeDigits(targets[0][1]) : '';
    for (const e of errors) sftpLog(tabId, `Could not set permissions: ${e}`, 'error');
    sftpLog(tabId, `Permissions ${shown && shown + ' '}on ${paths.length === 1 ? sftpInText(paths[0]) : plural(paths.length, 'item')}: ${changed} changed${failed ? `, ${failed} failed` : ''}`, failed ? 'error' : 'ok');
    if (failed) toast(`${changed} updated, ${failed} failed: ${errors[0] || 'unknown error'}`, 'err');
    else toast(same ? `Permissions set (${shown}).` : `Permissions set on ${paths.length} items.`, 'ok');
    // The Permissions column of a cached listing would otherwise show the
    // pre-chmod mode until the TTL expires: the folders the items
    // are in, and with a recursive run everything under them.
    sftpAfterRemoteChange(tabId, tab, {
      dirs: [...new Set(paths.map((p) => sftpParent(p)))],
      trees: recursive ? paths : [],
    });
  };

  modal.hidden = false;
  setTimeout(() => octal.focus(), 0); // not at once: what had the focus is noted first, and gets it back
}

// ─── search ─────────────────────────────────────────────────────────────────

// Every `sftp-search` event carries the id of the search it belongs to (Task
// 10), so ONE listener routes them all: a tab's current search owns its
// results and anything else - a superseded walk, whose {done, cancelled}
// summary now arrives at once - is ignored. The per-search listener this
// replaces was registered after an await, so a double Enter registered two of
// them and every result showed twice for the rest of the tab's life; and with
// no id, a superseded walk's summary overwrote the live one.
const sftpSearches = new Map(); // tabId -> the tab's current search
let sftpSearchSeq = 0;

/// Stop a tab's search, if one is running: the backend walk is cancelled and
/// its events are ignored from here on. Also run when its session closes.
function sftpDisposeSearch(tabId) {
  const search = sftpSearches.get(tabId);
  if (!search) return;
  sftpSearches.delete(tabId);
  clearTimeout(search.timer);
  search.status.textContent = 'Search stopped.'; // its last event is not listened to any more
  call('sftp_search_cancel', { sessionId: search.sessionId, searchId: search.id }).catch(() => {});
}

/// The walk's caps, as commands/sftp.rs sets them (SEARCH_MAX_MATCHES,
/// SEARCH_MAX_ENTRIES, SEARCH_TIMEOUT): whichever is hit first ends it.
const SFTP_SEARCH_MAX_MATCHES = 500;
const SFTP_SEARCH_MAX_ENTRIES = 200000;

/// Which cap ended a capped search, from its own counts (the done event says
/// only `capped`): the result cap, the entry cap, or else the time cap. It
/// always said "capped at 500", even after 2 minutes with 3 matches.
function sftpSearchCapText(p) {
  if (Number(p.matched) >= SFTP_SEARCH_MAX_MATCHES) return `stopped at ${SFTP_SEARCH_MAX_MATCHES} results`;
  if (Number(p.scanned) >= SFTP_SEARCH_MAX_ENTRIES) return `stopped after scanning ${SFTP_SEARCH_MAX_ENTRIES.toLocaleString('en-US')} entries`;
  return 'stopped after 2 minutes';
}

function sftpOnSearchEvent(ev) {
  const p = (ev && ev.payload) || {};
  const search = [...sftpSearches.values()].find((x) => x.id === p.searchId);
  if (!search || p.sessionId !== search.sessionId) return;
  if (p.done) {
    sftpSearches.delete(search.tabId); // finished: nothing left to cancel
    sftpDrawFound(search);
    search.status.textContent = p.cancelled
      ? 'Search stopped.'
      : `${plural(p.matched, 'result')}${p.capped ? ' (' + sftpSearchCapText(p) + ')' : ''} · ${plural(p.scanned, 'name')} searched`;
    return;
  }
  const at = p.path.lastIndexOf('/');
  search.rows.push({ name: p.path, base: p.path.slice(at + 1), folder: p.path.slice(0, at) || '/', isDir: !!p.isDir, size: p.size || 0, modifiedMs: p.modifiedMs });
  search.timer = search.timer || setTimeout(sftpDrawFound, SFTP_FOUND_MS, search);
}
sftpListen('sftp-search', sftpOnSearchEvent).catch(() => {});

/// How long the results of a search are collected before they are drawn: one by one, each would
/// draw all of them.
const SFTP_FOUND_MS = 100;

/// Draw what was found so far. The current row, the selection and the place stay, and a list that
/// nobody has used yet stays at its top.
function sftpDrawFound(search) {
  const { list, rows } = search;
  clearTimeout(search.timer);
  search.timer = 0;
  if (sftpTab(search.tabId)?._foundOf !== search) return; // the list has a newer search
  // Not under a button that is down: a click on a row that was drawn again never comes.
  if (list.wrap.matches(':active')) { search.timer = setTimeout(sftpDrawFound, SFTP_FOUND_MS, search); return; }
  if (list.picked().length || list.wrap.scrollTop || document.activeElement === list.wrap) list.update([...rows]);
  else list.open([...rows], null);
}

/// The list of the results. What tells two of them apart is the path, their `name`; the user sees
/// `base` in the folder `folder`.
function sftpMakeFoundList(tabId) {
  const tab = sftpTab(tabId);
  const none = () => {};
  const columns = [
    { ...SFTP_NAME_COLUMN, cell: (e) => sftpNameCell({ name: e.base, isDir: e.isDir }, false) },
    { key: 'folder', label: 'Folder', width: 300, className: 'sftp-foldercell', compare: (a, b) => sftpCompareNames(a.folder, b.folder),
      cell: (e) => {
        const td = document.createElement('td');
        td.title = sftpSpell(e.folder);
        td.append(bdiOf(td.title));
        td.firstChild.dir = 'ltr'; // cut at its start (styles.css), where the folders are alike
        return td;
      } },
    // Where it is narrow the folder is more use than these.
    ...SFTP_LOCAL_COLUMNS.filter((c) => c.key === 'size' || c.key === 'modified').map((c, i) => ({ ...c, spare: i + 1 })),
  ];
  const list = tab._foundList = sftpListCreate({
    label: 'Search results',
    columns,
    layout: sftpDefaultColumns(),
    sort: { key: 'name', desc: false },
    selected: new Set(),
    nameOf: (e) => e.base,
    opensFiles: true, // it only shows where they are
    withFolders: (e) => e.isDir,
    hasUp: () => false,
    inUse: () => true,
    covered: sftpDialogOpen,
    emptyText: () => '',
    rowTitle: (e) => (sftpUnusualName(e.base) ? sftpUnusualNote(e.base) + ' ' : '') + 'Double-click to show it in its folder',
    onOpen: (entries) => {
      if (entries.length === 1) sftpShowFound(tabId, entries[0]);
      else toast('Select one result to open its folder.', 'info');
    },
    onSend: (entries) => queueDownloads(tabId, entries.map((e) => e.name)),
    onMenu: (x, y, entry) => entry && openSftpFoundMenu(x, y, tabId, entry),
    onUp: none, onRename: none, onDelete: none, onDrag: none, onSort: none, onLayout: none, onChange: none, onFilter: none,
  });
  list.tbody.id = 'sftpFoundTbody-' + tabId;
  return list;
}

/// Right-click menu of the results, in the words of the remote list's.
function openSftpFoundMenu(x, y, tabId, entry) {
  const picked = sftpTab(tabId)._foundList.picked();
  const n = picked.length;
  const paths = picked.map((e) => e.name);
  openMenu({ x, y }, [
    { label: 'Open its folder', icon: 'folder-open', key: 'Enter', disabled: n > 1, onSelect: () => sftpShowFound(tabId, entry) },
    'sep',
    { label: n > 1 ? `Download ${n} items` : 'Download', icon: 'download', key: 'Alt+Down', onSelect: () => queueDownloads(tabId, paths) },
    { label: sftpAddLabel(n), icon: 'panel-queue', onSelect: () => queueDownloads(tabId, paths, '', true) },
    'sep',
    { label: n > 1 ? `Copy ${n} paths` : 'Copy path', icon: 'copy', onSelect: () => sftpCopyPath(paths.join('\n'), n > 1 ? 'Paths copied.' : undefined) },
  ], { label: n > 1 ? n + ' items' : 'File ' + sftpSpell(entry.base) });
}

/// Open the folder of a search result, with the result selected there. It is shown even when the
/// Hidden button or a name to leave out hides it, until another folder opens (sftpRemoteListed): both
/// are settings for every tab, and the second one is about what is sent too. A filter bar is closed.
async function sftpShowFound(tabId, found) {
  const tab = sftpTab(tabId);
  const list = tab._remoteList;
  document.getElementById('sftpSearchBar-' + tabId).hidden = true;
  sftpPaintToolbar(tabId);
  // That of one list narrows both while they are compared.
  for (const l of sftpOpenFilters(tab)) if (l === list || tab.compare) l.closeBar();
  list.wrap.focus();
  tab._found = found;
  sftpCacheInvalidate(tab, found.folder); // what was listed before can be older than the search
  const went = await sftpGoTo(tabId, 'remote', found.folder);
  if (tab._found !== found) return; // the user went elsewhere
  if (!went) { tab._found = null; return; }
  if (list.select(found.base)) return;
  const there = tab._entries.some((e) => e.name === found.base);
  toast(`${sftpInText(found.base)} is not ${there ? 'shown: identical files are hidden while the lists are compared' : 'there any more'}.`, 'warn');
}

function toggleSearchBar(tabId) {
  const bar = document.getElementById('sftpSearchBar-' + tabId);
  if (!bar) return;
  if (bar.hidden) { openSearchBar(tabId); return; }
  bar.hidden = true;
  sftpPaintToolbar(tabId);
}

/// Open the search bar, or go back to it, with the text of its box selected.
function openSearchBar(tabId) {
  document.getElementById('sftpSearchBar-' + tabId).hidden = false;
  document.getElementById('sftpSearchInput-' + tabId).select();
  sftpPaintToolbar(tabId);
}

async function runSearch(tabId, query) {
  if (!query) return;
  const tab = sftpTab(tabId);
  if (!tab) return;
  const results = document.getElementById('sftpSearchResults-' + tabId);
  const status = document.getElementById('sftpSearchStatus-' + tabId);
  if (!results || !status) return;
  sftpDisposeSearch(tabId); // a new search replaces the tab's previous walk
  const list = tab._foundList;
  const search = {
    id: `${tabId}-${Date.now().toString(36)}-${++sftpSearchSeq}`,
    tabId, sessionId: tab.sessionId, list, rows: [], timer: 0, status,
  };
  sftpSearches.set(tabId, search);
  tab._foundOf = search;
  results.hidden = false;
  document.getElementById('sftpSearchHint-' + tabId).hidden = true; // the status takes its line
  list.open([], null);
  status.textContent = 'Searching...';
  sftpLog(tabId, `Searching for "${sftpInText(query)}" in ${sftpInText(tab.sftpPath)}`);
  try {
    await call('sftp_search', { sessionId: tab.sessionId, rootPath: tab.sftpPath, query, searchId: search.id });
  } catch (e) {
    if (sftpSearches.get(tabId) !== search) return;
    sftpSearches.delete(tabId);
    status.textContent = 'Search failed: ' + errSpelled(e);
    sftpLog(tabId, status.textContent, 'error');
  }
}

// ─── bookmarks ──────────────────────────────────────────────────────────────

const sftpBookmarks = async (serverId) => (await sftpCall('sftp_bookmarks_list', { serverId })).bookmarks || [];

const sftpBookmarkTaken = (name) => `A bookmark named ${sftpInText(name)} is there already.`;

/// Save all the bookmarks of a server. False when it failed, which a message says.
async function sftpSaveBookmarks(tabId, serverId, bookmarks) {
  try {
    await sftpCall('sftp_bookmarks_save', { serverId, bookmarks });
    return true;
  } catch (e) {
    sftpFailed(tabId, 'Could not save the bookmarks', e);
    return false;
  }
}

async function openBookmarkMenu(ev, tabId) {
  const tab = sftpTab(tabId);
  if (!tab) return;
  // The button, taken BEFORE the first await: ev.currentTarget is reset to
  // null once event dispatch completes.
  const anchor = ev.currentTarget;
  const { serverId } = tab;
  if (isEphemeralId(serverId)) {
    openMenu(anchor, [
      { label: 'An unsaved server keeps no bookmarks', icon: 'star', disabled: true, onSelect: () => {} },
      { label: 'Save this server...', icon: 'server', onSelect: () => saveEphemeralServer(serverId) },
    ], { label: 'Bookmarks' });
    return;
  }
  const bookmarks = await sftpBookmarks(serverId);
  if (sftpTab(tabId) !== tab) return; // closed meanwhile

  // The shared menu (openMenu, app.js): the keyboard walks it, Escape closes
  // it and the focus goes back to the button (A2-50). It closes any other
  // menu itself, and a second click on the button closes this one - a close
  // here first made that second click open it again.
  const items = bookmarks.length
    ? bookmarks.map((b) => ({
      label: sftpSpell(b.name), icon: 'star',
      onSelect: () => (b.localPath ? refreshSftpPanel(tabId, { path: b.remotePath, localPath: b.localPath }) : sftpGoTo(tabId, 'remote', b.remotePath)),
    }))
    : [{ label: 'No bookmarks yet', icon: 'star', disabled: true, onSelect: () => {} }];
  items.push('sep',
    { label: 'Bookmark this directory...', icon: 'plus', onSelect: () => sftpAddBookmark(tabId) },
    { label: 'Edit bookmarks...', icon: 'pencil', disabled: !bookmarks.length, onSelect: () => sftpEditBookmarks(tabId) });
  openMenu(anchor, items, { label: 'Bookmarks' });
}

/// Ask for a name for the folder on screen, and again when that is taken: `initial` is the text then.
function sftpAddBookmark(tabId, initial) {
  const tab = sftpTab(tabId);
  const { serverId, sftpPath: remotePath } = tab;
  const localPath = tab.dualPane ? tab.localPath : null;
  promptModal('Bookmark', `Name for ${sftpInText(remotePath)}:`, initial || remotePath.split('/').filter(Boolean).pop() || 'root', async (name) => {
    if (!name) return;
    const there = await sftpBookmarks(serverId);
    if (there.some((b) => b.name === name)) {
      toast(sftpBookmarkTaken(name), 'err');
      if (sftpTab(tabId) === tab && tab.sftpPath === remotePath) sftpAddBookmark(tabId, name);
      return;
    }
    if (!(await sftpSaveBookmarks(tabId, serverId, [...there, { name, remotePath, localPath }]))) return;
    sftpLog(tabId, `Bookmark "${sftpInText(name)}" saved for ${sftpInText(remotePath)}`, 'ok');
    toast('Bookmark saved.', 'ok');
  });
}

/// The dialog for the bookmarks of the server of a tab. Save writes what was changed in one step.
/// One that was removed is gone at once, also when Cancel follows: the user has said yes to that.
async function sftpEditBookmarks(tabId) {
  const tab = sftpTab(tabId);
  const { serverId } = tab;
  let saved = await sftpBookmarks(serverId);
  if (sftpTab(tabId) !== tab || sftpDialogOpen()) return;
  const modal = el('bookmarksModal');
  const [list, up, down, remove] = ['bookmarksList', 'bookmarkUpBtn', 'bookmarkDownBtn', 'bookmarkRemoveBtn'].map(el);
  const fields = { name: el('bookmarkName'), remotePath: el('bookmarkRemote'), localPath: el('bookmarkLocal') };
  const rows = saved.map((was) => ({ ...was, was }));
  const row = () => rows[list.selectedIndex];
  let at = 0;

  /// Show the bookmark that is selected in the list. Ctrl+click takes the selection away: it stays.
  const pick = () => {
    if (!row()) list.selectedIndex = at;
    at = list.selectedIndex;
    for (const [key, input] of Object.entries(fields)) {
      input.value = row()[key] || '';
      input.removeAttribute('aria-invalid');
    }
    const had = document.activeElement;
    up.disabled = at === 0;
    down.disabled = at === rows.length - 1;
    if (had.disabled) list.focus(); // the button that was pressed
  };
  const show = (i) => {
    list.replaceChildren(...rows.map((b) => {
      const option = document.createElement('option');
      option.textContent = option.title = sftpSpell(b.name);
      return option;
    }));
    list.selectedIndex = Math.min(i, rows.length - 1);
    pick();
  };
  const move = (by) => {
    const i = list.selectedIndex;
    if (!rows[i + by]) return;
    [rows[i], rows[i + by]] = [rows[i + by], rows[i]];
    show(i + by);
  };
  const close = () => {
    unregisterModalCloser(modal);
    modal.hidden = true;
    list.replaceChildren();
    for (const input of Object.values(fields)) input.value = '';
  };
  const removeRow = async () => {
    const b = row();
    if (!(await confirmModal('Remove bookmark', `Remove the bookmark ${sftpInText(b.was.name)}?`, 'Remove'))) return;
    const rest = saved.filter((x) => x !== b.was);
    if (!(await sftpSaveBookmarks(tabId, serverId, rest)) || modal.hidden) return;
    saved = rest;
    const i = rows.indexOf(b);
    rows.splice(i, 1);
    if (!rows.length) { close(); return; }
    show(i);
    list.focus();
  };

  list.onchange = pick;
  list.onkeydown = (ev) => {
    const by = ev.altKey && { ArrowUp: -1, ArrowDown: 1 }[ev.key];
    if (by) move(by);
    else if (ev.key === 'Delete' && !ev.repeat) removeRow();
    else return;
    ev.preventDefault();
  };
  up.onclick = () => move(-1);
  down.onclick = () => move(1);
  remove.onclick = removeRow;
  // Only what is typed is taken over: a field cannot show every character that a path can have.
  for (const [key, input] of Object.entries(fields)) {
    input.oninput = () => {
      row()[key] = input.value;
      input.removeAttribute('aria-invalid');
      if (key === 'name') list.options[list.selectedIndex].textContent = sftpSpell(input.value);
    };
  }
  /// Put what was typed in form. Says which field cannot be saved so, and why.
  const wrong = (b) => {
    const typed = Object.keys(fields).filter((key) => b[key] !== b.was[key]);
    for (const key of typed) b[key] = b[key].trim();
    if (typed.includes('name')) {
      if (!b.name) return ['name', 'A bookmark needs a name.'];
      if (rows.some((x) => x !== b && x.name.trim() === b.name)) return ['name', sftpBookmarkTaken(b.name)];
    }
    if (typed.includes('remotePath')) {
      const to = sftpUiNormalizeRemotePath(b.remotePath);
      if (!to) return ['remotePath', SFTP_TYPE_REMOTE];
      b.remotePath = to.path;
    }
    if (typed.includes('localPath') && b.localPath) {
      const to = sftpNormalizeLocalPath(b.localPath, tab._localHome || tab.localPath);
      if (!to) return ['localPath', SFTP_TYPE_LOCAL];
      b.localPath = to;
    }
    return null;
  };
  registerModalCloser(modal, close); // Escape and a lock
  for (const b of modal.querySelectorAll('[data-close]')) b.onclick = close;
  modal.onclick = (ev) => { if (ev.target === modal) close(); };
  modal.querySelector('form').onsubmit = async (ev) => {
    ev.preventDefault();
    for (const b of rows) {
      const no = wrong(b);
      if (!no) continue;
      list.selectedIndex = rows.indexOf(b);
      pick();
      fields[no[0]].setAttribute('aria-invalid', 'true');
      fields[no[0]].focus();
      toast(no[1], 'err');
      return;
    }
    const next = rows.map(({ name, remotePath, localPath }) => ({ name, remotePath, localPath: localPath || null }));
    if (await sftpSaveBookmarks(tabId, serverId, next)) close();
  };
  show(0);
  modal.hidden = false;
  setTimeout(() => list.focus(), 0); // not at once: what had the focus is noted first, and gets it back
}

// ─── local pane (dual mode) ─────────────────────────────────────────────────

/// Single source of truth for the dual-pane chrome: panel class, pane and
/// splitter visibility, and the Local button, all derived from tab.dualPane.
/// Called on toggle AND on build/refresh/show: the toggle used to be the only
/// writer, so a persisted-on dual pane opened hidden, and queue-driven
/// auto-open never lit the button.
function applySftpDualChrome(tabId) {
  const tab = sftpTab(tabId);
  if (!tab) return;
  const panel = document.getElementById('sftpPanel-' + tabId);
  if (panel) {
    panel.classList.toggle('dual', !!tab.dualPane);
    if (!sftpTreesAreOpen(tab)) sftpLeaveTrees(panel);
    panel.classList.toggle('trees', sftpTreesAreOpen(tab));
  }
  const localPane = document.getElementById('sftpLocalPane-' + tabId);
  const splitter = document.getElementById('sftpSplitter-' + tabId);
  if (localPane) localPane.hidden = !tab.dualPane;
  if (splitter) splitter.hidden = !tab.dualPane;
  sftpCompare(tabId);
  sftpPaintToolbar(tabId);
}

/// `opts.persist: false` opens or closes the pane without saving a layout
/// preference: a download opens it to show where the file goes, which is not
/// the user choosing the dual layout for every future session (it used to be
/// saved as exactly that). The Local button saves. Resolves when the pane that
/// was opened has been listed.
function toggleDualPane(tabId, opts = {}) {
  const tab = sftpTab(tabId);
  if (!tab) return;
  sftpTabState(tab);
  let listed;
  const show = (on) => {
    tab.dualPane = on;
    applySftpDualChrome(tabId);
    if (on) listed = refreshLocalPane(tabId);
    // The saved comparison mode applies, and is worked out, when both panes show.
    sftpCmpApplyPersisted(tabId);
  };
  const on = !tab.dualPane;
  show(on);
  if (opts.persist === false) return listed;
  // Saved as the layout every session opens with. A write the backend
  // refuses puts the pane back as it was and says why, like app.js's save():
  // left open, the screen disagreed with what the next launch would restore.
  // The mirror changes only once the write went through.
  sftpSaveSetting('sftpDualPane', on ? '1' : '0', () => {
    if (sftpTab(tabId) === tab && tab.dualPane === on) show(!on);
  }).then((saved) => { if (saved) state.sftpDualPane = on; });
  return listed;
}

/// Core local-pane listing: lists `path` ('' = home; default: the pane's
/// current folder) and only once that worked makes it the pane's folder and
/// renders it - the same transaction as the remote side (refreshSftpPanel).
/// Resolves true when applied, false when a newer listing of this pane
/// overtook it, or when `wanted()` says that the request for both sides that it
/// is a part of does not count any more; throws when it failed, with nothing
/// changed (callers decide what to say).
///
/// As on the remote side, a plain refresh (no `path`) never overtakes a local
/// navigation still waiting for its listing - a remote refresh in dual mode
/// re-lists this pane and used to undo the double-click that way. It is held
/// and runs once the navigation has settled.
async function sftpUiLocalLoad(tabId, path, wanted = () => true) {
  const tab = sftpTab(tabId);
  if (!tab) return false;
  if (path === undefined && tab._localNavSeq) {
    tab._localRefreshAfterNav = true;
    return false;
  }
  // The newest listing, for a download that waits for the pane's first folder.
  return tab._localListing = sftpLocalLoadNow(tabId, tab, path, wanted);
}

/// sftpUiLocalLoad for a listing that is not held.
async function sftpLocalLoadNow(tabId, tab, path, wanted) {
  const navigating = path !== undefined;
  const seq = tab._localSeq = (tab._localSeq || 0) + 1;
  if (navigating) {
    if (tab._localRefreshSeq) tab._localRefreshAfterNav = true; // that refresh is about to be dropped
    tab._localNavSeq = seq;
  } else {
    tab._localRefreshSeq = seq;
  }
  sftpBusyBegin(tab, 'local', seq);
  try {
    return await sftpLocalShowListing(tabId, tab, path, seq, wanted);
  } finally {
    if (tab._localRefreshSeq === seq) tab._localRefreshSeq = 0;
    if (tab._localNavSeq === seq) {
      tab._localNavSeq = 0;
      if (tab._localRefreshAfterNav) {
        tab._localRefreshAfterNav = false;
        refreshLocalPane(tabId);
      }
    }
    sftpBusyEnd(tab, 'local', seq); // last, as on the remote side
  }
}

/// One listing request of sftpUiLocalLoad (request number `seq`).
async function sftpLocalShowListing(tabId, tab, path, seq, wanted) {
  sftpTabState(tab);
  const tbody = document.getElementById('sftpLocalTbody-' + tabId);
  if (!tbody) return false;
  const target = path === undefined ? (tab.localPath || '') : path;
  let r;
  try {
    r = await sftpCall('sftp_local_list', { path: target });
  } catch (e) {
    if (seq !== tab._localSeq || sftpTab(tabId) !== tab || !wanted()) return false;
    throw e;
  }
  if (seq !== tab._localSeq || sftpTab(tabId) !== tab || !wanted()) return false;
  const resolved = r.path || target;
  const from = tab.localPath;
  // Not when the path changed while the pane was closed (a bookmark's folder).
  const sameFolder = tab._localLoaded && resolved === from;
  tab.localPath = resolved;
  tab._localLoaded = true;
  tab._localHome = r.home;
  // _localEntries is the cached ARRAY of local entries (the directory
  // comparison and the status line read it).
  tab._localEntries = r.entries || [];
  tab._localBox.show();
  sftpRemember(tab, 'local', resolved, !!path);
  // Another folder starts with nothing selected, like the remote pane: a
  // selection of names must not follow the user to files that share them.
  // Up from a folder leaves the keyboard on that folder.
  const listed = sftpListed(tab._localEntries);
  if (sameFolder) tab._localList.update(listed);
  else tab._localList.open(listed, sftpLocalParent(from) === resolved ? sftpLocalName(from) : null);
  tab._localTree.show(resolved, sftpFoldersIn(tab._localEntries), r.drives || []);
  sftpCompare(tabId);
  return true;
}

/// A folder of this computer as a sentence names it ('' = home).
function sftpLocalFolderInText(path) {
  return path ? sftpLocalInText(path) : 'your home folder';
}

/// Move the local pane to `path` ('' = home) if it can be listed; otherwise
/// keep the folder on screen and say why. Every local navigation (double-click,
/// Open, Up, Home, a typed path, synchronized browsing) goes through here: the
/// old refresh silently fell back to the home folder on ANY error, so a click
/// on an unreadable folder looked ignored and lost the user's place.
async function sftpLocalNavigate(tabId, path, wanted) {
  try {
    return await sftpUiLocalLoad(tabId, path, wanted);
  } catch (e) {
    sftpListingFailed(tabId, sftpLocalFolderInText(path), e);
    return false;
  }
}

/// The columns of the local list, those that its rows fill (A1-31).
const SFTP_LOCAL_COLUMNS = [
  SFTP_NAME_COLUMN,
  { ...SFTP_SIZE_COLUMN,
    cell: (e) => {
      const td = document.createElement('td');
      td.textContent = e.isDir || e.isLink ? '' : formatSftpSize(e.size);
      return td;
    } },
  SFTP_TYPE_COLUMN,
  SFTP_TIME_COLUMN,
];

/// The list of the local pane, and what its rows do.
function sftpMakeLocalList(tabId) {
  const tab = sftpTabState(sftpTab(tabId));
  const list = tab._localList = sftpMakeList(tabId, 'local', {
    label: 'Local files',
    columns: SFTP_LOCAL_COLUMNS,
    sort: tab.localSort,
    withFolders: (e) => e.isDir,
    selected: tab.localSelected,
    hasUp: () => sftpLocalHasParent(tab.localPath),
    entries: () => (tab._localLoaded ? tab._localEntries : null),
    rowTitle: (e) => (e.isLink ? 'Link - double-click to open its folder or upload its file' : ''),
    enter: (entry, chosen) => sftpLocalEnter(tabId, entry, chosen),
    send: (names) => sftpLocalUpload(tabId, names),
    onUp: () => localNavigateUp(tabId),
    onMenu: (x, y, entry) => openSftpLocalMenu(x, y, tabId, entry),
    onRename: (entry) => sftpRename(tabId, 'local', entry, tab.localPath),
    onDelete: (entries) => sftpLocalDelete(tabId, entries.map((e) => e.name), null, true),
  });
  list.tbody.id = 'sftpLocalTbody-' + tabId;
  return list;
}

/// Open a folder of the local pane, or a link. The listing does not say what a
/// link leads to, so it is opened as a folder first; one to a file is uploaded
/// if `maySend`: when the user chose it (sftpListCreate's onOpen), never by the
/// menu's Open. The upload gets the link itself: whether it may be followed is the
/// backend's to decide, as for any other pick.
async function sftpLocalEnter(tabId, entry, maySend) {
  const tab = sftpTab(tabId);
  // joinPlatformPath keeps the path's own separator; a hard-coded '/' made
  // `C:\Users\u/Documents`, which Up could no longer take apart.
  const dir = tab.localPath;
  const path = joinPlatformPath(dir, entry.name);
  const remoteDir = sftpUploadDir(tab); // the one shown now, should a file go up
  // Somewhere else by now, or on the way: the newest request wins. A refresh
  // is no such request.
  const turn = tab._localEnterSeq = (tab._localEnterSeq || 0) + 1;
  const begun = [tab._localNavSeq, tab._navSeq];
  const moved = () => sftpTab(tabId) !== tab || tab.localPath !== dir || tab._localEnterSeq !== turn
    || [tab._localNavSeq, tab._navSeq].some((seq, i) => seq && seq !== begun[i]);
  try {
    // With synchronized browsing the remote side goes along. A link can lead to a
    // file, and for a folder that is missing there the user is asked: then it has to
    // be known first whether this one can be opened. Else the request for both goes
    // out at once, or an older one would win meanwhile. A remote folder chosen
    // meanwhile is the newer request, also while it is still being looked for on this
    // side.
    const remoteTurn = tab._navTurn;
    const there = (tab._entries || []).some((e) => e.name === entry.name);
    if (sftpSyncActive(tabId) && (entry.isLink || !there)) await sftpCall('sftp_local_list', { path });
    if (moved() || tab._navTurn !== remoteTurn || await sftpSyncLocalNav(tabId, entry.name, moved)) return;
    await sftpUiLocalLoad(tabId, path);
  } catch (e) {
    if (moved()) return;
    // What the backend answers for a path that is no folder.
    const isFile = entry.isLink && /^Not a directory/.test(errText(e));
    if (isFile && maySend) sftpLocalUpload(tabId, [entry.name], remoteDir);
    else sftpListingFailed(tabId, sftpLocalInText(path), e);
  }
}

/// The remote folder of a tab as the place for uploads, or ''. The folder last used
/// on the server can be gone, and an upload would make it again: not before it was
/// listed. The start folder is the server's own answer; it takes files even if it
/// cannot be listed.
function sftpUploadDir(tab) {
  return tab.sftpReady && (tab._entries || tab.sftpPath === tab._startPath) ? tab.sftpPath : '';
}

/// Upload entries of the local pane, by name, to `remoteDir` on the server, or
/// to the folder shown there. `from`: the folder they are in, when it is not the one shown.
/// `later`: see queueDownloads.
function sftpLocalUpload(tabId, names, remoteDir, from, later) {
  const tab = sftpTab(tabId);
  if (!sftpPanelVisible(tab) || !tab.sftpReady) { toast('Not connected.', 'err'); return; }
  const dir = remoteDir || sftpUploadDir(tab);
  if (!dir) { toast('No folder of the server is open yet, so nothing was uploaded.', 'err'); return; }
  queueUploads(tabId, names.map((n) => ({
    local: joinPlatformPath(from || tab.localPath, n),
    remote: sftpJoin(dir, n),
  })), null, later);
}

/// Right-click menu for the local pane (selection-aware). The backend gates
/// every local mutation through the same app-data + system-directory rules the
/// transfer paths use (see `validate_local_mutation`), so the entries here are
/// safe to offer; each destructive one confirms first. Passing a null entry
/// builds the empty-space menu.
function openSftpLocalMenu(x, y, tabId, entry) {
  closeKeyConnectMenu();
  const tab = sftpTabState(sftpTab(tabId));
  if (!tab) return;
  // The shared menu (openMenu, app.js), like the remote list's (A2-50).
  const items = [];
  // It is about the folder shown now. Another one may arrive while it is open,
  // where the same names are other files.
  const dir = tab.localPath;
  const act = (fn) => () => {
    if (tab.localPath === dir) fn();
    else toast('The local pane shows another folder now, so nothing was done.', 'warn');
  };
  const mk = (label, icon, fn, o) => { items.push({ label, icon, onSelect: act(fn), ...o }); };
  const sep = () => { items.push('sep'); };

  const refresh = () => mk('Refresh', 'refresh-cw', () => { refreshLocalPane(tabId); tab._localTree.refresh(); }, { key: 'F5' });
  const newFolder = () => {
    mk('New folder...', 'folder-plus', () => sftpLocalMkdirPrompt(tabId));
    mk('New folder and open it...', 'folder-plus', () => sftpLocalMkdirPrompt(tabId, dir, true));
  };

  if (entry) {
    const names = tab.localSelected.size ? tab._localList.picked().map((e) => e.name) : [entry.name];
    const picked = sftpDragFromRow(tabId, 'local', entry.name);
    const multi = names.length > 1;
    mk('Open', 'folder-open', () => sftpLocalEnter(tabId, entry), { key: 'Enter', disabled: multi || !(entry.isDir || entry.isLink) });
    sep();
    // The queue expands a folder into one transfer per file (sftp_queue_add),
    // so this is the same entry for files and folders rather than two that
    // differ only in wording.
    mk(multi ? `Upload ${names.length} items` : (entry.isDir ? 'Upload folder' : 'Upload'), 'upload-cloud',
      () => sftpLocalUpload(tabId, names), { key: 'Alt+Down', disabled: !sftpUploadDir(tab) });
    mk(sftpAddLabel(names.length), 'panel-queue', () => sftpLocalUpload(tabId, names, '', '', true), { disabled: !sftpUploadDir(tab) });
    sep();
    newFolder();
    refresh();
    sep();
    // Local-side file management. The backend commands behind these
    // (sftp_local_rename/remove/mkdir/open_folder) are gated by the same
    // app-data + system-directory rules as the transfer paths, and every
    // destructive one confirms first.
    mk(sftpRenameLabel(entry), 'pencil', () => sftpRename(tabId, 'local', entry, dir), { key: 'F2', disabled: multi });
    mk(multi ? `Move ${names.length} items to...` : 'Move to...', 'move', () => sftpMoveToPrompt(picked));
    mk(multi ? `Delete ${names.length} items` : 'Delete', 'trash-2',
      () => sftpLocalDelete(tabId, names, entry), { danger: true, key: 'Del' });
    sep();
    mk(multi ? `Copy ${names.length} paths` : 'Copy path', 'copy',
      () => sftpCopyPath(names.map(n => joinPlatformPath(tab.localPath, n)).join('\n'), multi ? 'Paths copied.' : undefined));
    sep();
    mk(multi ? 'Open containing folder' : (entry.isDir ? 'Open in file manager' : 'Open containing folder'),
      'folder-open', () => {
        const target = multi ? tab.localPath : joinPlatformPath(tab.localPath, entry.name);
        sftpCall('sftp_local_open_folder', { path: target })
          .catch((e) => toast(errSpelled(e), 'err'));
      });
  } else {
    mk('Parent directory', 'arrow-up', () => localNavigateUp(tabId), { key: 'Backspace' });
    mk('Copy current path', 'copy', () => {
      if (!tab.localPath) { toast('Local pane has no path yet.', 'info'); return; }
      sftpCopyPath(tab.localPath);
    });
    newFolder();
    mk('Filter...', 'search', () => tab._localList.openBar(), { key: 'Ctrl+F' });
    sep();
    refresh();
  }

  openMenu({ x, y }, items, { label: entry ? 'Local file ' + sftpSpell(entry.name) : 'Local folder' });
}

/// Prompt for and create a folder in the local pane (the dual-pane counterpart
/// to the remote "New folder" button), or in the folder `dir`. `open`: go into it.
function sftpLocalMkdirPrompt(tabId, dir, open) {
  const tab = sftpTab(tabId);
  const was = tab && tab.localPath;
  dir = dir || was; // the folder the prompt is about, as for a rename
  if (!dir) { toast('Local pane has no path yet.', 'info'); return; }
  promptModal(open ? 'New folder and open it' : 'New folder', 'Folder name:', '', async (name) => {
    const trimmed = (name || '').trim();
    if (!trimmed) return;
    try {
      await sftpCall('sftp_local_mkdir', { path: joinPlatformPath(dir, trimmed) });
      await sftpAfterLocalChange(tabId, dir);
      toast('Folder created.', 'ok');
      sftpShowNew(tab, 'local', was, dir, trimmed, open);
    } catch (e) { toast(errSpelled(e), 'err'); }
  });
}

/// Something was changed in the local folder `dir`. Of its entries `tried` were to be deleted,
/// and `gone` are not there any more: list the pane again, and tell the tree what the list does
/// not.
async function sftpAfterLocalChange(tabId, dir, tried = [], gone = []) {
  const tree = sftpTab(tabId)?._localTree;
  if (!tree) return; // the tab closed
  for (const name of gone) tree.drop(joinPlatformPath(dir, name));
  for (const path of [dir, ...tried.map((name) => joinPlatformPath(dir, name))]) tree.changed(path);
  await refreshLocalPane(tabId);
}

/// The same as sftpRenamer for an entry on this computer.
function sftpLocalRenamer(tabId, entry, dir) {
  const tab = sftpTab(tabId);
  const { name } = entry;
  dir = dir || tab.localPath;
  const from = joinPlatformPath(dir, name);
  return async (newName) => {
    try {
      await sftpCall('sftp_local_rename', { from, to: joinPlatformPath(dir, newName) });
    } catch (e) {
      toast(errSpelled(e), 'err');
      return false;
    }
    if (tab.localPath === dir) sftpRenameShown(tab, 'local', name, newName);
    tab._localTree.rename(from, newName);
    sftpAfterLocalChange(tabId, dir).then(() => toast('Renamed.', 'ok'));
    return true;
  };
}

function sftpLocalRenamePrompt(tabId, entry, dir) {
  if (sftpTab(tabId) && entry) sftpAskNewName(entry, sftpLocalRenamer(tabId, entry, dir));
}

/// Delete the selected local entries, after a confirmation that names them.
/// The folder and each entry's kind are taken when the question is asked, so
/// a "yes" removes exactly what it named even if the pane moved meanwhile.
/// `byKey`: the Delete key asked, see sftpConfirmDelete. `dir`: the folder that `entry`
/// is in, when that is not the one shown.
async function sftpLocalDelete(tabId, names, entry, byKey, dir) {
  const tab = sftpTab(tabId);
  if (!tab || !names.length) return;
  const there = new Map((dir ? [entry] : tab._localEntries || []).map((e) => [e.name, e]));
  const items = names.map((name) => ({ ...there.get(name), name }));
  // The folder the question is about: the pane may move while it is open.
  dir = dir || tab.localPath;
  sftpConfirmDelete(sftpDeleteQuestion(items, 'local'), async () => {
    let ok = 0, fail = 0, lastErr = null;
    const gone = [];
    for (const { name, isDir } of items) {
      // The user or a lock closed it: the rest stays, as on the server.
      if (sftpTab(tabId) !== tab) { fail = names.length - ok; lastErr = 'The tab was closed.'; break; }
      try {
        await sftpCall('sftp_local_remove', {
          path: joinPlatformPath(dir, name),
          isDir: !!isDir,
        });
        gone.push(name);
        ok++;
      } catch (err) { fail++; lastErr = errSpelled(err); }
    }
    await sftpAfterLocalChange(tabId, dir, names, gone);
    if (fail) toast(`${ok} deleted, ${fail} failed${lastErr ? `: ${lastErr}` : ''}`, 'err');
    else toast(ok === 1 ? 'Deleted.' : `${ok} items deleted.`, 'ok');
  }, 'local', byKey);
}

/// Re-list the local pane's current folder (the pane opening, a mutation, a
/// remote navigation in dual mode). A failure keeps the folder and says why,
/// with one exception: the pane's FIRST load of a remembered folder (the one last
/// used on this server, or a bookmark's) can find it gone - deleted since, or
/// remembered on another machine sharing the vault - and then opens the home folder
/// instead, once, and says so.
async function refreshLocalPane(tabId) {
  const tab = sftpTab(tabId);
  if (!tab) return;
  const firstLoad = !tab._localLoaded;
  const wanted = tab.localPath;
  try {
    await sftpUiLocalLoad(tabId);
  } catch (e) {
    const folder = sftpLocalFolderInText(wanted);
    if (!firstLoad || !wanted) { sftpListingFailed(tabId, folder, e); return; }
    sftpStartGone(tabId, folder, e, sftpLocalFolderInText(''));
    await sftpLocalNavigate(tabId, '');
  }
}

// A local path and a name are joined by app.js's joinPlatformPath.

/// What separates the names in a local path. Both separators do (Windows takes
/// either, and a typed path can mix them), except after a single leading slash:
/// a backslash there is part of a name (joinPlatformPath).
function sftpLocalSeparator(p) {
  return /^\/(?!\/)/.test(p) ? /\/+/ : /[\\/]+/;
}

/// Parent folder of a local path, for Up. A drive letter or UNC share is
/// kept, and the parent of a first-level folder is the drive ROOT `C:\` -
/// never the bare `C:`, which Windows reads as "the current directory on drive
/// C". A root is its own parent. Splitting on one guessed separator turned
/// `C:\Users\u/Documents` into `/C:\Users\u`, and `/home` into '' (home).
function sftpLocalParent(p) {
  if (!p) return p;
  const unc = /^(\\\\|\/\/)[^\\/]+[\\/][^\\/]+/.exec(p);
  const drive = !unc && /^[A-Za-z]:/.exec(p);
  const prefix = unc ? unc[0] : drive ? drive[0] : '';
  const root = unc ? prefix.replace(/\//g, '\\') + '\\' : drive ? prefix + '\\' : '/';
  const parts = p.slice(prefix.length).split(sftpLocalSeparator(p)).filter(Boolean);
  parts.pop();
  return parts.length ? root + parts.join(root === '/' ? '/' : '\\') : root;
}

/// Whether a local folder has a parent, and so a ".." row. A drive or a share
/// has none, however its path is written: `C:/` and `\\nas\share` are roots too.
function sftpLocalHasParent(p) {
  const bare = (path) => path.split(sftpLocalSeparator(p)).filter(Boolean).join('/');
  return !!p && bare(sftpLocalParent(p)) !== bare(p);
}

/// The name of a local folder in its parent.
function sftpLocalName(p) {
  return p.split(sftpLocalSeparator(p)).filter(Boolean).pop();
}

function localNavigateUp(tabId) {
  const tab = sftpTab(tabId);
  if (tab && sftpLocalHasParent(tab.localPath)) sftpGoTo(tabId, 'local', sftpLocalParent(tab.localPath));
}

// ─── downloads / uploads via the queue ──────────────────────────────────────

/// What sftp_queue_add left out or changed while expanding a request
/// (symbolic links and special files skipped, unreadable folders, unusable
/// names, colliding downloads renamed): every line goes to the activity log
/// and the first to a toast, so nothing drops out of a transfer unseen. A
/// note quotes the path it is about - a remote name the backend could not
/// use among them - so it is spelled out (spellOut, app.js). The reason of an
/// item that failed is one of them.
function sftpReportQueueWarnings(tabId, r) {
  const failed = new Set(arrayOrEmpty(r && r.items).map((i) => i && spellOut(i.error)));
  const warnings = ((r && r.warnings) || []).map((w) => spellOut(w));
  if (!warnings.length) return;
  for (const w of warnings) sftpLog(tabId, `${failed.has(w) ? 'Not queued' : 'Note'}: ${w}`, failed.has(w) ? 'error' : '');
  // The backend sends 25 notes at most, and then how many more there are.
  const hidden = warnings.length > 1 && /^\.\.\.and (\d+) more$/.exec(warnings.at(-1));
  toast(warnings[0] + sftpMoreNotes(tabId, warnings.length + (hidden ? hidden[1] - 1 : 0)), 'warn');
}

/// Files that did not get into the queue. `names`: which, when there is no log to say it in.
function sftpNotQueued(tabId, names, e) {
  sftpFailed(tabId, sftpTab(tabId) ? 'Not queued' : `Could not queue ${sftpNameList(names)}`, e);
}

/// As the backend says it.
const SFTP_ENDED = 'The connection has ended.';

const sftpAddLabel = (n) => (n > 1 ? `Add ${n} items to queue` : 'Add to queue');
/// `paused`: what the backend says of the files, because Pause all and Resume all can come
/// while it still reads a folder.
const sftpAddedText = ({ added, paused }) => `${plural(added, 'file')} added to the queue.${paused ? ` Resume all starts ${added === 1 ? 'it' : 'them'}.` : ''}`;
/// `into`: where they go on this computer, for a download.
const sftpQueuedText = (added, into) => `${plural(added, 'file')} queued for ${into ? `download to ${sftpLocalInText(into)}` : 'upload'}.`;

/// What became of `names`, which were sent, in the log and in one message: `queued`, when files
/// are in the queue. A folder without a file is not in it. The command itself has made it, if it
/// was not there `on` the other side. `verb`: what cannot be done without files. The folders that
/// are new.
function sftpSaySent(tabId, names, r, queued, verb, on, nameOf = sftpInText) {
  sftpReportQueueWarnings(tabId, r);
  const folders = arrayOrEmpty(r.folders);
  for (const f of folders) sftpLog(tabId, `Created folder ${nameOf(f)}`, 'ok');
  const left = r.leftOut > 0 && plural(r.leftOut, 'item');
  if (left) sftpLog(tabId, `Left out by name, of ${sftpNameList(names)}: ${left}`);
  const say = (text, kind) => toast(text + (left ? ` Left out by name: ${left}.` : ''), kind);
  if (r.added > 0) say(queued, 'ok');
  else if (folders.length) say(`${plural(folders.length, 'folder')} created on ${on}. There are no files to ${verb}.`, 'ok');
  else if (!arrayOrEmpty(r.warnings).length) say(`There are no files to ${verb}, and the folders are on ${on} already.`, 'info');
  else if (left) toast(`Left out by name: ${left}.`, 'info');
  return folders;
}

/// The commands that still look for their files, which are not in the list yet: `held`, whether
/// they will wait there for Resume, and `shown`, whether the line under the list says so.
const sftpLooking = new Set();

/// Wait for the `answer` of such a command. Most have their files at once: nothing is shown then.
async function sftpLook(answer, held) {
  const look = { held: !!held, shown: false };
  sftpLooking.add(look);
  const timer = setTimeout(() => { look.shown = true; renderQueuePanel(); }, SFTP_BUSY_AFTER_MS);
  try {
    return await answer;
  } finally {
    clearTimeout(timer);
    sftpLooking.delete(look);
    renderQueuePanel();
  }
}

/// Pause all and Resume all are for these files too.
function sftpHoldLooking(held) {
  for (const look of sftpLooking) look.held = held;
  renderQueuePanel();
}

/// What the line under the list says of them.
function sftpLookingText() {
  const looks = [...sftpLooking].filter((look) => look.shown);
  if (!looks.length) return '';
  return looks.every((look) => look.held) ? 'looking for files, which stay paused' : 'looking for files';
}

/// `into`: the local folder to download to (a drag onto the local pane or
/// one of its folders); without it, the local pane's folder. A name that is taken there
/// is for the queue: it asks at the turn of the file. `later`: only add the files, for
/// Resume to start them.
async function queueDownloads(tabId, remotePaths, into, later) {
  const tab = sftpTab(tabId);
  if (!tab) return;
  if (!tab.sftpReady) { toast('Not connected.', 'err'); return; } // before any question
  const names = remotePaths.map((p) => p.split('/').filter(Boolean).pop()).filter(Boolean);
  // Plain "Download" lands in the local pane's current directory. If the
  // local pane isn't open, open it so the destination is always visible -
  // never a hidden temp folder. Explicit placement stays on "Download as...".
  sftpTabState(tab);
  const opening = tab.dualPane ? null : toggleDualPane(tabId, { persist: false });
  // Not listed yet: where the pane opens is known only then (a remembered
  // folder can be gone).
  if (!into && !tab._localLoaded) {
    await (opening || refreshLocalPane(tabId));
    // Overtaken by a newer listing of the pane, it applied nothing: wait for that.
    for (let last; !tab._localLoaded && tab._localListing !== last;) {
      last = tab._localListing;
      await last.catch(() => {});
    }
    if (sftpTab(tabId) !== tab) { sftpNotQueued(tabId, names, SFTP_ENDED); return; } // closed meanwhile
  }
  const dir = into || (tab._localLoaded && tab.localPath);
  if (!dir) {
    toast('The local pane shows no folder yet, so nothing was downloaded. Open one and try again.', 'err');
    return;
  }
  try {
    const r = await sftpLook(sftpCall('sftp_queue_add', {
      sessionId: tab.sessionId,
      direction: 'download',
      items: remotePaths.map((remote) => ({ remote })),
      destDir: dir,
      preserveTs: !!tab.sftpPreserveTs,
      paused: !!later,
    }), later);
    const folders = sftpSaySent(tabId, names, r, later || r.paused ? sftpAddedText(r) : sftpQueuedText(r.added, dir), 'download', 'this computer', sftpLocalInText);
    if (folders.length && sftpTab(tabId) === tab) {
      for (const parent of new Set(folders.map(sftpLocalParent))) tab._localTree.changed(parent);
      await refreshLocalPane(tabId);
    }
  } catch (e) {
    // A batch whose every item failed is refused with a sentence per item,
    // each quoting its path: spelled out like the notes (errSpelled, app.js).
    sftpNotQueued(tabId, names, e);
  }
}

/// `report(r)`, when given, shows the result of sftp_queue_add in place of the
/// usual report (the Upload picker's per-file report). `later`: see queueDownloads.
async function queueUploads(tabId, pairs, report, later) {
  const tab = sftpTab(tabId);
  const names = pairs.map((p) => p.remote.split('/').pop());
  if (!tab) { sftpNotQueued(tabId, names, SFTP_ENDED); return; } // the picker was open, and the tab closed
  try {
    const r = await sftpLook(sftpCall('sftp_queue_add', {
      sessionId: tab.sessionId,
      direction: 'upload',
      items: pairs.map(({ local, remote }) => ({ local, remote })),
      preserveTs: !!tab.sftpPreserveTs,
      paused: !!later,
    }), later);
    if (typeof report === 'function') {
      report(r);
      return;
    }
    const folders = sftpSaySent(tabId, names, r, later || r.paused ? sftpAddedText(r) : sftpQueuedText(r.added), 'upload', 'the server');
    if (folders.length) await sftpAfterRemoteChange(tabId, tab, { dirs: [...new Set(folders.map(sftpParent))] });
  } catch (e) { sftpNotQueued(tabId, names, e); } // as in queueDownloads
}

/// A Windows local path: a drive letter, a UNC share, or backslashes only.
/// Such folders treat names without regard to case.
function sftpIsWindowsPath(p) {
  return /^[A-Za-z]:([\\/]|$)/.test(p || '') || /^\\\\/.test(p || '') || (/\\/.test(p || '') && !/\//.test(p || ''));
}

function fmtSftpTime(ms) {
  if (!ms) return '-';
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? '-' : d.toLocaleString();
}

/// "Download as...": one file to a path of the save dialog, which asks when a file is there.
async function sftpDownloadTo(tabId, fullPath, entry) {
  const tab = sftpTab(tabId);
  if (!tab) return;
  if (!tab.sftpReady) { toast('Not connected.', 'err'); return; } // before any question
  try {
    const pick = await sftpCall('system_pick_save_path', { title: 'Save remote file', defaultName: entry.name });
    if (pick.canceled) return;
    if (sftpTab(tabId) !== tab || !tab.sessionId) throw SFTP_ENDED; // while the dialog was open
    const r = await sftpCall('sftp_download', {
      sessionId: tab.sessionId,
      remote: fullPath,
      local: pick.path,
      preserveTs: !!tab.sftpPreserveTs,
    });
    toast(r.paused ? sftpAddedText(r) : sftpQueuedText(r.added, pick.path), 'ok');
  } catch (e) { sftpNotQueued(tabId, [entry.name], e); }
}

async function sftpOpenForEdit(tabId, fullPath, name) {
  const tab = sftpTab(tabId);
  if (!tab) return;
  // Its Stop editing still checks (that can take 10 s): the backend would
  // hand out the very edit it is closing, and the stop would then delete the
  // copy just reopened. Refused here, nothing sent; the backend refuses it
  // too, and its words are shown as they are.
  if (sftpStopping.has(sftpEditKey(tab.sessionId, fullPath))) {
    toast(`${sftpInText(name)} is being closed - try again when it has stopped.`, 'err');
    return;
  }
  try {
    const r = await sftpCall('sftp_open_for_edit', { sessionId: tab.sessionId, remote: fullPath });
    // The save watch exists from here on (even if no editor opens), so the
    // file's menu offers to stop it (sftpStopEdit).
    (tab._edits || (tab._edits = new Set())).add(fullPath);
    await call('system_open_external', { url: r.localPath });
    // A file already open for editing in this session opens the SAME local
    // copy again (`reused`) - say so, or a second "Editing..." reads as a
    // fresh download that dropped the unsaved changes in the first copy.
    if (r && r.reused) {
      sftpLog(tabId, `Opened the same copy of ${sftpInText(fullPath)} again: it is open for editing already`);
      toast(`${sftpInText(name)} is already open for editing - this opens the same copy, and saving it still uploads.`, 'info');
      return;
    }
    sftpLog(tabId, `Editing ${sftpInText(fullPath)}: each save goes to the server`);
    toast(`Editing ${sftpInText(name)} - saves upload automatically.`, 'info');
  } catch (e) { sftpFailed(tabId, `Could not open ${sftpInText(fullPath)} for editing`, e); }
}

/// The edits whose "Stop editing" is running, by sftpEditKey: the backend
/// may take up to 10 s (it waits for an upload of the file that is still
/// running), and a second click meanwhile starts nothing.
const sftpStopping = new Set();
const sftpEditKey = (sessionId, remote) => sessionId + '\n' + remote;

/// How long a check may take before a message says it is running
/// (sftpSlowStatus).
const SFTP_SLOW_MS = 1000;

/// The checks that sftpSlowStatus says are running, each with its message on
/// screen and the session it is about. Files of one name share a message (toast).
const sftpSlowChecks = new Set();

/// `text` in a message that stays until done() - once what it describes has
/// taken longer than SFTP_SLOW_MS. Not over the locked page: neither after a lock
/// meanwhile, nor once its session is gone (sftpPruneEditConflicts). `also` is called with it.
function sftpSlowStatus(text, sessionId, also) {
  const check = { sessionId };
  const timer = setTimeout(() => {
    if (!state.unlocked) return;
    check.item = toast(text, 'info', { sticky: true });
    sftpSlowChecks.add(check);
    also?.();
  }, SFTP_SLOW_MS);
  return { done() { clearTimeout(timer); sftpSlowDone(check); } };
}

function sftpSlowDone(check) {
  if (sftpSlowChecks.delete(check) && ![...sftpSlowChecks].some((c) => c.item === check.item)) check.item.dismiss();
}

/// "Stop editing": end the save-back of a file opened in an external editor
/// (sftp_close_edit also removes the local copy). The backend decides
/// whether that loses anything: a copy holding changes that are not on the
/// server - a save still waiting, an upload that failed or was held back as
/// a conflict, a save its watcher missed - is kept, and its answer
/// { unsynced: true, error } says so in words that are the question here
/// (Cancel focused; invisible and direction characters spelled out, the name
/// in it coming from the server). Only a yes sends force: true, which closes
/// it anyway; only { ok: true } is closed - any other answer is said as an
/// error and the edit goes on. The check can take up to 10 s (a running
/// upload is waited for): it is said after a second, and an answer that
/// comes after a lock, with the tab closed or its session another, is
/// dropped unasked - the question would sit on the unlock dialog.
async function sftpStopEdit(tabId, fullPath) {
  const tab = sftpTab(tabId);
  if (!tab) return;
  const sessionId = tab.sessionId;
  const key = sftpEditKey(sessionId, fullPath);
  if (sftpStopping.has(key)) return;
  sftpStopping.add(key);
  const name = fullPath.split('/').filter(Boolean).pop() || fullPath;
  const current = () => state.unlocked && sftpTab(tabId) === tab && tab.sessionId === sessionId;
  try {
    const slow = sftpSlowStatus(`Checking ${sftpInText(name)} for changes that are not on the server\u{2026}`, sessionId);
    let r;
    try {
      r = await sftpCall('sftp_close_edit', { sessionId, remote: fullPath });
    } finally {
      slow.done();
    }
    if (r && r.unsynced === true) {
      if (!current()) return;
      const said = typeof r.error === 'string' && r.error.trim() ? spellOut(r.error)
        : `${sftpInText(name)} has changes that are not on the server. Stop editing and lose them?`;
      const sure = await confirmModal('Stop editing', said, 'Stop editing');
      // The vault, the tab or its session may have gone while it was open.
      if (!sure || !current()) return;
      r = await sftpCall('sftp_close_edit', { sessionId, remote: fullPath, force: true });
    }
    if (!(r && r.ok === true)) throw r;
    if (tab._edits) tab._edits.delete(fullPath);
    sftpDropEditConflicts((c) => c.sessionId === sessionId && c.remote === fullPath);
    sftpLog(tabId, `Stopped editing ${sftpInText(fullPath)}`);
    toast(`Stopped syncing ${sftpInText(name)}.`, 'info');
  } catch (e) {
    sftpFailed(tabId, `Could not stop editing ${sftpInText(fullPath)}`, e);
  } finally {
    sftpStopping.delete(key);
  }
}

/// A backend message placed inside a sentence of ours, closed exactly once:
/// it usually ends with its own period, and the old "...: <message>. ..."
/// read "Save again to retry.." (A7-19).
function sftpSentence(text) {
  const t = String(text || '').trim();
  return /[.!?]$/.test(t) ? t : t + '.';
}

/// The tab whose session `sessionId` is, or undefined.
function sftpTabOfSession(sessionId) {
  return [...state.sessions.values()].find((t) => t.sessionId && t.sessionId === sessionId);
}

/// The tab that has the session `sessionId` or had it last: what fails with a
/// connection is told after it has ended.
function sftpTabThatHad(sessionId) {
  return sftpTabOfSession(sessionId) || [...state.sessions.values()].find((t) => t.lastSessionId && t.lastSessionId === sessionId);
}

/// Every save-back of a file open in an external editor is reported: the
/// `sftp-edit-sync` event `{ sessionId, editId, remote }` plus ok, a failure's
/// `error`, a `reloaded` flag, or a conflict. A failed upload used to be
/// silent, so a user could close the editor believing the change was live on
/// the server. A conflict - the file changed, or was deleted, on the server
/// since it was opened - is a question, not a failure: the prompt below asks
/// what to do (A7-19). Names are spelled out and kept to themselves in the
/// toasts (a direction override in a file name must not reorder them). What a save says
/// behind a lock of the vault waits for the unlock, like an answer (sftpCall).
async function sftpOnEditSync(ev) {
  if (!state.unlocked) await nextUnlock();
  const p = (ev && ev.payload) || {};
  const tab = sftpTabThatHad(p.sessionId);
  const remote = String(p.remote || '');
  const name = remote.split('/').filter(Boolean).pop() || remote || 'file';
  if (p.conflict) {
    if (tab) sftpLog(tab.tabId, `Not saved yet: ${sftpInText(remote)} was ${p.reason === 'deleted' ? 'deleted' : 'changed'} on the server since you opened it`);
    sftpQueueEditConflict(p);
    return;
  }
  // Saved, or reloaded, some other way meanwhile: nothing is left to ask
  // about that file - the prompt used to stay up, offering to settle a
  // conflict that was gone.
  if (p.ok) sftpDropEditConflicts((c) => (p.editId ? c.editId === p.editId : c.sessionId === p.sessionId && c.remote === remote));
  if (p.ok && p.reloaded) {
    if (tab) sftpLog(tab.tabId, `Reloaded ${sftpInText(remote)} from the server`, 'ok');
    toast(`Reloaded ${sftpInText(name)} - your copy is now the server's version.`, 'ok');
    return;
  }
  if (p.ok) {
    if (tab) {
      sftpLog(tab.tabId, `Saved ${sftpInText(remote)} to the server`, 'ok');
      // The file changed on the server: so did its folder's listing.
      sftpCacheInvalidate(tab, sftpParent(remote));
      tab._listingDirty = true;
    }
    toast(`Saved "${sftpInText(name)}" to ${tab && tab.serverName ? serverInText(tab.serverName) : 'the server'}.`, 'ok');
  } else {
    const why = spellOut(p.error || 'unknown error');
    if (tab) sftpLog(tab.tabId, `Could not save ${sftpInText(remote)} to the server: ${why}`, 'error');
    toast(`Could not save "${sftpInText(name)}" to the server: ${sftpSentence(why)} The edit is only on this computer.`, 'err');
  }
}
sftpListen('sftp-edit-sync', sftpOnEditSync).catch(() => {});

// ─── edit conflicts (A7-19) ─────────────────────────────────────────────────
//
// One prompt (#editConflictModal) asks about ONE file at a time. Each edit's
// newest conflict is kept (only the newest can be settled: sftp_edit_resolve
// with its conflictId): a newer one for the file on screen replaces the
// question, one for another file waits its turn and the prompt says how many
// are waiting. Putting another file's question in the place of the one on
// screen let a click meant for a.conf overwrite b.conf, and left a.conf's
// save never uploaded - the backend does not raise an unchanged conflict
// again. After the prompt appears or changes, Overwrite and Reload take no
// click for a moment, so a click aimed at what was there cannot land on
// them; Reload is disabled, never removed, for a deleted file, so no button
// moves. Cancel, Escape and a backdrop click leave the file as it is (its
// next save asks again) and go on to the next file - which, for the same
// moment, they cannot dismiss: the second click of a double-click, or a
// second Enter, would send it away unseen. A vault lock drops every question
// (its own closer, whatever state.unlocked still says), and so does the end of
// their session or the closing of their tab.

/// How long Overwrite and Reload stay disabled after the question changes -
/// and Cancel after the prompt moves on to another file.
const SFTP_EDIT_ARM_MS = 750;
/// editId -> that edit's newest conflict, in the order the files came up:
/// { editId, conflictId, reason, remote, name, sessionId, remoteSize,
///   remoteModifiedMs, busy, armed, dismissable }.
const sftpEditConflicts = new Map();
/// The question on screen (one of sftpEditConflicts' values), or null.
let sftpEditConflict = null;
let sftpEditConflictTimer = 0;

/// A conflict - an event, or a fresh one in an answer: the newest of its edit,
/// shown now if nothing is, in place of an older question about the same
/// file, or after the file on screen.
function sftpQueueEditConflict(p) {
  const remote = String(p.remote || '');
  const c = {
    editId: p.editId, conflictId: p.conflictId, reason: p.reason, remote, sessionId: p.sessionId,
    name: remote.split('/').filter(Boolean).pop() || remote || 'file',
    remoteSize: p.remoteSize, remoteModifiedMs: p.remoteModifiedMs, busy: false, armed: false, dismissable: false,
  };
  // An edit of a session no tab holds any more (closed, or the vault locked
  // meanwhile) has no one left to answer for it.
  if (!sftpTabOfSession(c.sessionId)) return;
  const prev = sftpEditConflicts.get(c.editId);
  if (prev && prev.conflictId === c.conflictId) return; // asked already (an answer's fresh conflict, then its event)
  // What is on screen is the question of a prompt that is up. A hidden one
  // asks nothing: queued behind it, every later question went unseen.
  const shown = sftpEditConflictOnScreen();
  sftpEditConflicts.set(c.editId, c); // an edit keeps its turn when its question is renewed
  if (!shown) sftpShowEditConflict(c, '');
  else if (shown.editId === c.editId) sftpShowEditConflict(c, 'newer');
  else sftpPaintEditQueue(`Another file needs an answer after this one: ${sftpSpell(c.name)}.`);
}

/// The question the prompt shows, or null when it is not up.
function sftpEditConflictOnScreen() {
  const modal = document.getElementById('editConflictModal');
  return modal && !modal.hidden ? sftpEditConflict : null;
}

/// A <bdi> holding `text` spelled out: kept to itself, whatever direction its
/// characters take.
function sftpBdi(text) {
  const b = document.createElement('bdi');
  b.textContent = sftpSpell(text);
  return b;
}

function sftpShowEditConflict(c, why) {
  const modal = document.getElementById('editConflictModal');
  if (!modal) {
    sftpEditConflicts.delete(c.editId);
    toast(`${sftpInText(c.name)} changed on the server since you opened it - the dialog to choose what happens is missing, so nothing was uploaded.`, 'err');
    return;
  }
  sftpEditConflict = c;
  const deleted = c.reason === 'deleted';
  const unsure = c.reason === 'unverifiable';
  const tab = sftpTabOfSession(c.sessionId);
  document.getElementById('editConflictTitle').replaceChildren(sftpBdi(c.name),
    deleted ? ' was deleted on the server' : unsure ? ' may have changed on the server' : ' changed on the server');
  document.getElementById('editConflictMessage').replaceChildren(sftpBdi(c.name), deleted
    ? ' was deleted on the server since you opened it.'
    : unsure
      ? ' could not be checked on the server, so it may have changed since you opened it.'
      : ' changed on the server since you opened it.');
  document.getElementById('editConflictDetail').textContent = deleted
    ? 'Overwrite puts your copy back on the server. There is nothing to reload. Cancel uploads nothing; your copy stays on this computer.'
    : 'Overwrite replaces the server\'s version with your copy. Reload replaces your copy with the server\'s version. Cancel uploads nothing - saving again asks again.';
  const now = !deleted && (c.remoteSize != null || c.remoteModifiedMs)
    ? ` - now ${c.remoteSize != null ? formatSftpSize(c.remoteSize) : 'size unknown'}${c.remoteModifiedMs ? `, modified ${fmtSftpTime(c.remoteModifiedMs)}` : ''}`
    : '';
  document.getElementById('editConflictServer').replaceChildren(
    tab && tab.serverName ? bdiOf(spellOut(tab.serverName)) : 'Server', ': ', sftpBdi(c.remote), now);
  const err = document.getElementById('editConflictError');
  err.textContent = '';
  err.hidden = true;
  const reload = document.getElementById('editConflictReloadBtn');
  reload.title = deleted ? 'Nothing to reload: the file was deleted on the server' : 'Replace your copy with the server\'s version';
  // A changed question is said out loud too; a new prompt says it all itself.
  const live = document.getElementById('editConflictLive');
  if (live) {
    live.textContent = why === 'newer'
      ? `${sftpSpell(c.name)} changed again on the server - this now asks about the newer change.`
      : why === 'next' ? `Next file: ${sftpSpell(c.name)}.` : '';
  }
  sftpPaintEditQueue(null);
  // Overwrite and Reload wait a moment before they take a click; so does
  // Cancel (and Escape, and a backdrop click) when the prompt has just moved
  // on to another file.
  clearTimeout(sftpEditConflictTimer);
  c.armed = false;
  c.dismissable = why !== 'next';
  sftpPaintEditButtons();
  sftpEditConflictTimer = setTimeout(() => {
    if (sftpEditConflict !== c) return;
    c.armed = true;
    c.dismissable = true;
    sftpPaintEditButtons();
  }, SFTP_EDIT_ARM_MS);
  if (modal.hidden) {
    // Escape is Cancel; a vault lock drops every question - it closes the
    // dialogs while the vault still reads as unlocked, so it has its own.
    registerModalCloser(modal, () => sftpCancelEditConflict(), () => sftpDropAllEditConflicts());
    modal.onclick = (ev) => { if (ev.target === modal) sftpCancelEditConflict(); };
    modal.hidden = false;
  }
  // Cancel has the focus - on a replaced question too: both other answers
  // replace somebody's work, so a reflexive Enter must not be one of them.
  // Deferred like confirmModal's, after the modal manager noted the opener.
  setTimeout(() => { if (sftpEditConflict === c) document.getElementById('editConflictCancelBtn').focus(); }, 0);
}

/// Overwrite and Reload take a click only once armed and while no answer is
/// on its way; Reload never for a deleted file. Cancel waits only while the
/// prompt has just moved on to another file - aria-disabled, so it keeps the
/// focus put on it.
function sftpPaintEditButtons() {
  const c = sftpEditConflict;
  const ready = !!c && c.armed && !c.busy;
  const ow = document.getElementById('editConflictOverwriteBtn');
  const rl = document.getElementById('editConflictReloadBtn');
  const cancel = document.getElementById('editConflictCancelBtn');
  if (ow) ow.disabled = !ready;
  if (rl) rl.disabled = !ready || c.reason === 'deleted';
  if (cancel) {
    if (c && !c.dismissable) cancel.setAttribute('aria-disabled', 'true');
    else cancel.removeAttribute('aria-disabled');
  }
}

/// "N more files need an answer after this one", from the files waiting;
/// `say`, when given, is announced as well.
function sftpPaintEditQueue(say) {
  const note = document.getElementById('editConflictQueue');
  const waiting = Math.max(0, sftpEditConflicts.size - (sftpEditConflict ? 1 : 0));
  if (note) {
    note.textContent = waiting === 1 ? '1 more file needs an answer after this one.'
      : `${waiting} more files need an answer after this one.`;
    note.hidden = waiting === 0;
  }
  const live = document.getElementById('editConflictLive');
  if (live && say) live.textContent = say;
}

/// Cancel, Escape, a backdrop click: leave the file on screen as it is (its
/// next save asks again) and ask about the next one. Not in the moment after
/// the prompt moved on to this file: a second click, or a second Enter, meant
/// for the last one would send this one away unseen.
function sftpCancelEditConflict() {
  const c = sftpEditConflict;
  if (c && !c.dismissable) return;
  if (c) sftpEditConflicts.delete(c.editId);
  sftpNextEditConflict();
}

/// The next file's question, or close the prompt.
function sftpNextEditConflict() {
  const next = sftpEditConflicts.values().next().value;
  if (next) sftpShowEditConflict(next, 'next');
  else sftpCloseEditConflict();
}

/// A vault lock: every edit session ends with it, so every question goes, on
/// screen or waiting - the lock closes the dialogs while the vault still reads
/// as unlocked, so this cannot be told from Cancel by state.unlocked.
function sftpDropAllEditConflicts() {
  sftpEditConflicts.clear();
  sftpCloseEditConflict();
}

/// Tabs closed outright (closeSessionTab, clearConnectView - neither ends in
/// onSessionClosed): no question is left about an edit of a session that no
/// tab holds any more, and no message that it is being checked.
function sftpPruneEditConflicts() {
  sftpDropEditConflicts((c) => !sftpTabOfSession(c.sessionId));
  for (const check of sftpSlowChecks) if (!sftpTabOfSession(check.sessionId)) sftpSlowDone(check);
}
window.sftpPruneEditConflicts = sftpPruneEditConflicts;

function sftpCloseEditConflict() {
  const modal = document.getElementById('editConflictModal');
  sftpEditConflict = null;
  clearTimeout(sftpEditConflictTimer);
  if (!modal) return;
  unregisterModalCloser(modal);
  modal.onclick = null;
  modal.hidden = true;
}

/// Drop the questions `match` picks - edits settled some other way, or ended
/// - and go on to the next file if the one on screen is among them.
function sftpDropEditConflicts(match) {
  let onScreen = false;
  for (const [id, c] of [...sftpEditConflicts]) {
    if (!match(c)) continue;
    sftpEditConflicts.delete(id);
    if (c === sftpEditConflict) onScreen = true;
  }
  if (onScreen) sftpNextEditConflict();
  else if (sftpEditConflict) sftpPaintEditQueue(null);
}

/// Overwrite or Reload: answer the question on screen. A refusal is shown in
/// the prompt in the backend's words and the prompt stays to choose again; a
/// fresh conflict in the answer (the server changed again) replaces it; an
/// answer that comes back after the question changed is about nothing on
/// screen and is left alone.
async function sftpAnswerEditConflict(action) {
  const c = sftpEditConflict;
  if (!c || c.busy || !c.armed || (action === 'reload' && c.reason === 'deleted')) return;
  c.busy = true;
  sftpPaintEditButtons();
  const err = document.getElementById('editConflictError');
  err.hidden = true;
  try {
    const r = await sftpCall('sftp_edit_resolve', { editId: c.editId, conflictId: c.conflictId, action });
    if (sftpEditConflict !== c) return; // replaced, settled or closed meanwhile
    if (r && r.conflict) {
      sftpQueueEditConflict(Object.assign({ sessionId: c.sessionId, editId: c.editId, remote: c.remote }, r));
      return;
    }
    sftpEditConflicts.delete(c.editId);
    sftpNextEditConflict();
  } catch (e) {
    if (sftpEditConflict !== c) return;
    c.busy = false;
    sftpPaintEditButtons();
    err.textContent = errSpelled(e);
    err.hidden = false;
  }
}

(function sftpWireEditConflict() {
  const btn = (id, fn) => { const b = document.getElementById(id); if (b) b.addEventListener('click', fn); };
  btn('editConflictCancelBtn', () => sftpCancelEditConflict());
  btn('editConflictReloadBtn', () => sftpAnswerEditConflict('reload'));
  btn('editConflictOverwriteBtn', () => sftpAnswerEditConflict('overwrite'));
})();

// Server-to-server "Send to": enqueues a queue job that downloads from the
// source and uploads to the target on fresh SFTP channels (the interactive
// browse sessions are never used - some servers fail reads on the
// long-lived channel). Progress shows in the transfer queue panel - the call
// only queues it, so nothing says "Sent" (the job may yet fail). The file's
// name and the server's are spelled out and kept to themselves, as in every
// sentence here, and a refusal, which quotes the path, is spelled out too
// (errSpelled, app.js).
async function sftpSendTo(fromTabId, fullPath, targetTab) {
  const name = fullPath.split('/').filter(Boolean).pop() || 'file';
  const to = serverInText(targetTab.serverName);
  try {
    const r = await sftpLook(sftpCall('sftp_server_copy', {
      fromSessionId: state.sessions.get(fromTabId)?.sessionId,
      remote: fullPath,
      targetSessionId: targetTab.sessionId,
      targetDir: targetTab.sftpPath || '/',
    }));
    const folders = sftpSaySent(fromTabId, [name], r, `Queued ${sftpInText(name)} for sending to ${to} - see Transfers.`, 'send', to, (f) => `${sftpInText(f)} on ${to}`);
    if (folders.length) await sftpAfterRemoteChange(targetTab.tabId, targetTab, { dirs: [...new Set(folders.map(sftpParent))] });
  } catch (e) { sftpFailed(fromTabId, `Could not send ${sftpInText(fullPath)} to ${to}`, e); }
}

// ─── transfer queue panel ───────────────────────────────────────────────────
//
// One flat list, one row per file, in three tabs: what runs, waits or is paused;
// what failed; what is done. The line under the list has the tabs, the buttons for
// all rows and a summary, and stays when the list is closed.

const queueJobs = new Map(); // id -> job, in the order of the queue
let queueWired = false;
/// The tab that is open: queued | failed | done. A cancelled job is under failed,
/// where its Retry button is.
let queueTab = 'queued';
/// The jobs selected in the open tab, by id, also those whose rows are not drawn.
const sftpQueueSelected = new Set();
/// Whether the user closed the list of transfers. The line under it stays, so a
/// failure is seen; an empty queue is only that line anyway.
const sftpQueueIsClosed = () => !!sftpLayout.closed.queue;
function sftpCloseQueue(closed) {
  sftpLayout.closed.queue = closed;
  sftpKeepLayout();
}

/// Up to so many rows are all drawn. Of a longer list only those in view are, like in a
/// file list (sftpRenderRows).
const SFTP_QUEUE_DRAWN = 100;

/// How long the buttons of a row that came to the place of another one take no click.
/// After the user's own click, which brought it there, only a double-click must not
/// count twice.
const SFTP_QUEUE_AIM_MS = 500;
const SFTP_QUEUE_NEXT_MS = 250;

/// The Queue button.
function sftpToggleQueue() {
  sftpCloseQueue(!sftpQueueIsClosed());
  renderQueuePanel();
}

/// "12.5 MB/s" - a transfer rate in the unit that fits (it was always KB/s,
/// so 10 MB/s read "10240.0 KB/s").
function sftpFormatRate(bytesPerSec) {
  return formatSftpSize(Math.round(bytesPerSec || 0)) + '/s';
}

/// True when some tab holds a live session matching this id. Its job can go on there, also
/// when the tab has another server id since: an unsaved server that was saved meanwhile.
function sftpQueueLiveSession(sessionId) {
  if (!sessionId) return false;
  return [...state.sessions.values()].some(t => t.sessionId === sessionId);
}

/// Is a connected tab open on this saved server? The backend resumes or
/// retries a job whose session is gone on the newest live session of the
/// SAME SERVER, so that is what decides whether Resume can work once the job's
/// original session has ended. Matching only the session id meant a job
/// restored after a restart could never be resumed: a reconnect always makes
/// a new session id, while the UI told the user to reconnect.
function sftpQueueServerLive(serverId) {
  if (!serverId) return false;
  return [...state.sessions.values()].some(t =>
    t.serverId === serverId && t.sessionId && window.tabSessionLive(t.tabId));
}

/// The servers of a job, each as [id, session, name]: a serverCopy needs the source AND
/// the target.
const sftpQueueEnds = (j) => [[j.serverId, j.sessionId, j.serverName],
  ...(j.kind === 'serverCopy' && (j.targetServerId || j.targetSessionId) ? [[j.targetServerId, j.targetSessionId, j.targetServerName]] : [])];

/// Those that are not connected: neither its own session is live, nor another one of the
/// server. As the backend decides it (`rebind_endpoint`).
const sftpQueueAway = (j) => sftpQueueEnds(j).filter(([id, session]) => !sftpQueueLiveSession(session) && !sftpQueueServerLive(id));

/// Their names, as a sentence has them.
const sftpEndNames = (ends) => [...new Set(ends.map(([, , name]) => (name ? `"${serverInText(name)}"` : 'the server')))];

/// A paused job can resume when every server it touches is connected. The renderer
/// checks first so it never offers a Resume that cannot work.
const sftpQueueJobResumable = (j) => !sftpQueueAway(j).length;

/// How long the last run of a job took. Only that run counts, so a file that went on
/// after a pause, a lost connection or a failure says so.
const sftpJobTime = (j) => sftpClock((j.endedAt - j.startedAt) / 1000) + (j.resume === 'resume' ? ' after a break' : '');

/// The line in the activity log when a transfer starts, and when it ends or an
/// automatic retry is due. `was`: the job as it was known before. Its times tell what
/// is new, because a whole list has every job again. The log is that of the tab whose
/// session the job has or had: files fail after their connection has ended. When that
/// tab is closed, it is the log of a tab on the same server, so no failure is lost.
function sftpLogJob(j, was = {}) {
  const began = j.state === 'active' && j.startedAt && j.startedAt !== was.startedAt;
  const again = j.state === 'queued' && j.retryAt && j.retryAt !== was.retryAt;
  const asks = j.state === 'asking' && j.question.id !== was.question?.id;
  if (!began && !again && !asks && !(j.endedAt && j.endedAt !== was.endedAt)) return;
  const tab = sftpTabThatHad(j.sessionId) || [...state.sessions.values()].find((t) => t.serverId === j.serverId);
  if (!tab) return;
  const what = j.kind === 'upload' ? 'Upload' : j.kind === 'download' ? 'Download' : `Send to ${serverInText(j.targetServerName)}`;
  const file = j.kind === 'upload' || !j.remotePath ? sftpLocalInText(j.localPath) : sftpInText(j.remotePath);
  const target = j.remotePath ? sftpInText(j.remotePath) : file;
  const note = spellOut(j.error);
  const say = (text, kind) => sftpLog(tab.tabId, `${what} ${text}`, kind);
  if (began) say(`${j.attempts ? 'started again' : j.resume === 'resume' ? 'resumed' : 'started'}: ${file}`);
  else if (again) say(`interrupted: ${target} - ${note}`); // not failed: it goes on by itself
  else if (asks) say(`waits for your answer: ${sftpQueueTargetText(j)} already exists`);
  else if (j.state === 'failed') say(`failed: ${target} - ${note || 'no reason was given'}`, 'error');
  else if (j.state === 'cancelled') {
    if (!j.removed) say(`cancelled: ${file}`); // else one line is for all of them (sftpQueueRemove)
  }
  else if (sftpQueueSkipped(j)) say(`skipped: ${file} - ${note.replace('Skipped - ', '')}`);
  else {
    const size = j.size == null ? '' : `, ${formatSftpSize(j.size)}`;
    // "Download as...", and what got a number: the line has the path on the server only.
    const renamed = j.kind === 'download' && sftpLocalName(j.localPath) !== j.remotePath.split('/').pop();
    const as = renamed ? `, saved as ${sftpLocalInText(j.localPath)}` : '';
    say(`finished: ${file}${size} in ${sftpJobTime(j)}${as}${note && ` - ${note}`}`, 'ok');
  }
}

function wireQueueEvents() {
  if (queueWired) return;
  queueWired = true;
  sftpListen('sftp-queue', (ev) => {
    for (const j of queueEventJobs(ev)) {
      // Only an event of its own progress has the speed of a job.
      const was = queueJobs.get(j.id);
      if (j.state === 'active' && j.speed == null && was && was.state === 'active') j.speed = was.speed;
      // It ran when its connection was lost, and has not run since.
      j.ran = !!was && ((j.waits && was.state === 'active') || (was.ran && (j.waits || j.state === 'queued')));
      queueJobs.set(j.id, j);
      sftpQueueRunSaw(j);
      sftpLogJob(j, was);
    }
    for (const id of queueJobs.keys()) {
      if (!queueJobGone(id)) continue;
      queueJobs.delete(id);
      sftpQueueRun.open.delete(id);
    }
    sftpQueueRunOver();
    sftpQueueDrawSoon();
  }).then(() => {
    // The starting state, asked for ONCE, now that its answer (an sftp-queue
    // event carrying the snapshot) has a listener. renderQueuePanel used to
    // ask whenever the list was empty - and the answer re-rendered the still
    // empty list, which asked again: an endless IPC loop from one click.
    call('sftp_queue_list').catch(() => {});
  }).catch(() => { queueWired = false; });
}

/// Draw the queue before the next picture, once for all events until then: small files
/// end one after another, and each drawing lays out the page.
let sftpQueueFrame = 0;
function sftpQueueDrawSoon() {
  sftpQueueFrame = sftpQueueFrame || requestAnimationFrame(() => {
    sftpQueueFrame = 0;
    renderQueuePanel();
    sftpQuestionTurn();
  });
}

/// The run of the queue: the jobs that still run or wait, and what became of those
/// that ended since the last message. A paused job leaves the run without being
/// counted, or one of them would keep every later message back; it joins again when
/// it is resumed, or when its lost connection is back. So does one that asks, until it is
/// answered. `paused`: the last job that left was paused.
const sftpQueueRun = { open: new Set(), ended: new Map(), paused: false };

/// Left out, for its destination exists. A file that was sent can have a note too: its
/// owner could not be kept.
const sftpQueueSkipped = (j) => j.state === 'done' && /^Skipped - /.test(j.error);

function sftpQueueRunSaw(j) {
  const { open, ended } = sftpQueueRun;
  const over = ['done', 'failed', 'cancelled'].includes(j.state);
  if (over || ['paused', 'asking'].includes(j.state)) {
    if (!open.delete(j.id)) return;
    sftpQueueRun.paused = j.state === 'paused';
    if (over) ended.set(j.id, sftpQueueSkipped(j) ? 'skipped' : j.state);
  } else {
    open.add(j.id);
    ended.delete(j.id); // a Retry
  }
}

/// Say once that the run has ended, and how: not when a pause stopped it, and not to a user
/// who cancelled it all. Not either while files ask and the user sees them.
function sftpQueueRunOver() {
  const { open, ended, paused } = sftpQueueRun;
  if (open.size || paused || !ended.size) return;
  // Away from the files another message tells of those that ask (sftpQuestionTell).
  const asking = sftpPanelInView(sftpTab(state.activeTabId)) && sftpAsking().length;
  if (asking && !document.hidden) return;
  const count = (how) => [...ended.values()].filter((x) => x === how).length;
  const [done, skipped, failed] = ['done', 'skipped', 'failed'].map(count);
  ended.clear();
  if (!(done + skipped + failed)) return;
  const held = [...queueJobs.values()].filter(sftpQueueIsPaused).length;
  const text = [plural(done + skipped + failed, 'file'), skipped && `${skipped} skipped`, failed && `${failed} failed`,
    asking && filesAskText(asking), held && `${held} more ${held === 1 ? 'is' : 'are'} paused`];
  toast(`Transfers finished: ${text.filter(Boolean).join(', ')}.`, failed ? 'err' : 'ok', { sticky: document.hidden });
}

// ─── the question of the queue ──────────────────────────────────────────────
//
// A file whose name is taken waits in the queue (`asking`), and the others go on. The dialog
// (#conflictModal) asks about one file at a time, and goes on to the next one. It comes by
// itself only over the files, and not while the user types, edits a name in its row, holds a
// mouse button or has a menu open. The terminal has the focus in a text field, too. Until then,
// and after "Ask later", the line under the transfers has a button for it, and so has the row of
// each file.

/// So long a new question takes no answer: a key or a click was meant for what was there.
const SFTP_QUESTION_MS = 750;
let sftpQuestionTimer = 0;
/// The job whose question is on screen, or null.
let sftpQuestion = null;
/// The transfers, by number, that do not ask by themselves any more, and the file that does so
/// all the same: the user has answered from its row, and it can have changed meanwhile.
const sftpQuestionLater = new Set();
let sftpQuestionOf = null;
/// The message while the files are not on screen, and the transfers that it told of.
let sftpQuestionNote = null;
const sftpQuestionTold = new Set();
let sftpMouseDown = false;

const sftpAsking = () => [...queueJobs.values()].filter((j) => j.state === 'asking');
const sftpAskingNow = () => sftpAsking().filter((j) => !sftpQuestionLater.has(j.batch) || j.id === sftpQuestionOf);

/// Ask, go on to the next question, or stop asking, as the queue is now.
function sftpQuestionTurn() {
  if (!state.unlocked) return;
  const asking = sftpAsking();
  const [next] = sftpAskingNow();
  const tab = sftpTab(state.activeTabId);
  const onFiles = sftpPanelInView(tab);
  if (onFiles || !asking.length) sftpQuestionUntell();
  const comes = sftpPanelOnScreen(tab) && !document.hidden && !sftpMouseDown && !isTextEntry(document.activeElement)
    && !tab._localList.editing() && !tab._remoteList.editing()
    && !terminalMenuOpen() && !document.querySelector('.sftp-drop-hint.dragover');
  // A screen reader does not hear of the line under the transfers. Said once, without a number.
  sftpSay(el('conflictWaits'), next && !sftpQuestion && onFiles && !comes ? 'Files wait for your answer.' : '');
  if (sftpQuestion) {
    if (asking.some((j) => j.question.id === sftpQuestion.question.id)) sftpQuestionPaint();
    else if (next) sftpQuestionShow(next);
    else sftpQuestionClose();
  } else if (!next) return;
  else if (!onFiles) sftpQuestionTell(asking);
  else if (comes) sftpQuestionShow(next);
}

/// One message for all, which stays. Once closed it comes again only for another transfer.
function sftpQuestionTell(asking) {
  const text = `${filesAskText(asking.length)}. Open ${state.sessions.size ? 'Files' : 'the files of any server'} to answer.`;
  if (sftpQuestionNote && !sftpQuestionNote._done) sftpSay(sftpQuestionNote.querySelector('.toast-text'), text);
  else if (asking.some((j) => !sftpQuestionTold.has(j.batch))) sftpQuestionNote = toast(text, 'warn', { sticky: true, pinned: true });
  for (const j of asking) sftpQuestionTold.add(j.batch);
}

function sftpQuestionUntell() {
  if (sftpQuestionNote) sftpQuestionNote.dismiss();
  sftpQuestionNote = null;
}

/// The vault has locked: after the unlock every file asks anew.
function sftpQuestionForget() {
  sftpQuestionLater.clear();
  sftpQuestionOf = null;
  sftpQuestionTold.clear();
  sftpQuestionUntell();
}

/// No file that waits now asks by itself any more, nor does a later one of its transfer. Only
/// `job` does.
function sftpQuestionPutOff(job) {
  for (const j of sftpAsking()) sftpQuestionLater.add(j.batch);
  sftpQuestionOf = job ? job.id : null;
}

/// The user wants to answer: for `job` alone, so the others are put off, or without it for
/// all that wait.
function sftpQuestionOpen(job) {
  const now = job ? queueJobs.get(job.id) : sftpAsking()[0];
  if (!now || !now.question) return;
  if (job) sftpQuestionPutOff(job);
  else sftpQuestionLater.clear();
  sftpQuestionShow(now);
}

/// "a.tar.gz" is "a.tar (1).gz", as `numbered` in queue.rs makes it. A number that is there
/// already can be a year.
const sftpNumbered = (name) => name.replace(/(.)(\.[^.]*)?$/s, '$1 (1)$2');

/// Put one of the two files into its box: where it is, its size and its date. `server`: its
/// name, or null for this computer. `than`: the other file, when this one is compared with it.
function sftpQuestionFile(id, title, server, path, { size, ms, link }, than) {
  const make = (tag, cls, ...parts) => {
    const n = document.createElement(tag);
    n.className = cls;
    n.append(...parts);
    return n;
  };
  const fact = (word, value, mine, theirs, more, less) => {
    const differs = mine == null || theirs == null || mine === theirs ? '' : mine > theirs ? more : less;
    return make('p', 'conflict-fact', make('span', '', word), ' ', value, ' ', make('b', '', differs));
  };
  const local = server == null;
  const spell = local ? sftpSpellLocal : sftpSpell;
  const at = sftpNameAt(path, local);
  el(id).replaceChildren(
    make('h3', '', `${title} on `, local ? 'this computer' : bdiOf(spellOut(server))),
    make('p', 'conflict-path', bdiOf(spell(path.slice(0, at))), make('b', '', bdiOf(spell(path.slice(at))))),
    ...(link == null ? [] : [fact('Link', link ? sftpBdi(link) : 'does not say where it leads')]),
    fact('Size', size == null ? 'not known' : formatSftpSize(size) + (size < 1024 ? '' : ` (${size.toLocaleString()} bytes)`), size, than?.size, 'larger', 'smaller'),
    fact('Modified', ms == null ? 'not known' : fmtSftpTime(ms), ms, than?.ms, 'newer', 'older'),
  );
}

/// What cannot be decided for a file cannot be chosen. Returns why, for the line below.
function sftpQuestionLimits(choice, q, source, there) {
  const isLink = there.link != null;
  const times = source.ms != null && there.ms != null;
  const sizes = source.size != null && there.size != null;
  const replaces = (times && source.ms > there.ms) || (sizes && source.size !== there.size);
  const cannot = {
    overwrite: !q.replaceable, newer: isLink || !times, sizeDiffers: isLink || !sizes,
    newerOrSize: isLink || !(replaces || (times && sizes)),
  };
  for (const radio of choice) radio.disabled = !!cannot[radio.value];
  const unknown = (file, { size, ms }, more = '') => {
    const what = [ms == null && 'date', size == null && 'size'].filter(Boolean);
    return what.length && `The ${what.join(' and ')} of the ${file} file ${what.length > 1 ? 'are not known, so they' : 'is not known, so it'} cannot be compared${more}.`;
  };
  return [
    q.changed && 'The existing file has changed meanwhile.',
    !q.replaceable && 'This is a link that SSHSpan does not follow, so it cannot be overwritten.',
    q.replaceable && isLink && 'This is a link. Overwrite replaces the file it leads to. The "if" choices cannot be used for links.',
    q.replaceable && unknown('new', source),
    q.replaceable && unknown('existing', there, ', and SSHSpan may not notice a later change'),
  ].filter(Boolean).join(' ');
}

function sftpQuestionShow(job) {
  const modal = el('conflictModal');
  const { choice, newName, rest } = modal.firstElementChild.elements;
  const q = job.question;
  const [from, to, target] = {
    upload: [null, job.serverName, job.remotePath],
    download: [job.serverName, null, job.localPath],
    serverCopy: [job.serverName, job.targetServerName, job.targetRemotePath],
  }[job.kind];
  const source = { size: q.sourceSize, ms: q.sourceModifiedMs };
  const there = { size: q.size, ms: q.modifiedMs, link: q.linkTo };
  sftpQuestionFile('conflictSource', 'New file', from, from == null ? job.localPath : job.remotePath, source, there);
  sftpQuestionFile('conflictTarget', 'Existing file', to, target, there);
  el('conflictWhy').textContent = sftpQuestionLimits(choice, q, source, there);
  const name = target.slice(sftpNameAt(target, to == null));
  choice.value = 'skip';
  newName.value = newName.defaultValue = sftpNumbered(name);
  rest.checked = false;
  sftpQuestion = job;
  sftpQuestionPaint();
  sftpQuestionFailed('');
  const isNext = !modal.hidden;
  sftpQuestionTakes(isNext ? 'choices' : 'nothing');
  el('conflictLive').textContent = isNext ? `Next file: ${sftpSpell(name)} already exists. ${el('conflictWhy').textContent}` : '';
  if (!isNext) {
    // A lock closes it, and the file still waits after it.
    registerModalCloser(modal, sftpQuestionAskLater, sftpQuestionClose);
    modal.hidden = false;
  }
  for (const path of modal.querySelectorAll('.conflict-path')) path.scrollTop = path.lastChild.offsetTop; // the name
  modal.querySelector('.modal-body').scrollTop = 0;
  const skip = [...choice].at(-1);
  skip.scrollIntoView({ block: 'nearest' }); // it can have the focus already, from the file before
  const focus = () => { if (modalStack.at(-1)?.node === modal) skip.focus(); }; // not from a dialog above it
  if (isNext) focus(); // at once: the next letter can be for the name that was there
  else setTimeout(focus, 0); // after the modal manager has noted what had the focus
}

function sftpQuestionFailed(text) {
  el('conflictError').textContent = text;
  el('conflictError').hidden = !text;
  if (text) el('conflictError').scrollIntoView({ block: 'nearest' });
}

/// What follows from the choice, and how many files wait or get the same answer: not those
/// that have one of their own. Files of a transfer can still be coming.
function sftpQuestionPaint() {
  const { id, batch } = sftpQuestion;
  const { choice, rest } = el('conflictModal').firstElementChild.elements;
  const others = [...queueJobs.values()].filter((j) => j.batch === batch && j.id !== id && !j.answered && sftpQueueTabOf(j) === 'queued').length;
  el('conflictRest').classList.toggle('none', !others);
  const [files, exist] = others === 1 ? ['other file', 'it already exists'] : [`${others} other files`, 'they already exist'];
  sftpSay(el('conflictRestText'), `Do the same for the ${files} that you added with this one, if ${exist}`);
  el('conflictNumbers').hidden = !(rest.checked && choice.value === 'rename');
  const waits = sftpAskingNow().length;
  sftpSay(el('conflictLaterText'), `Ask later: ${waits > 1 ? `${waits} files stay` : 'the file stays'} in the queue until you answer.`);
}

/// "Ask later", Escape and a click beside the dialog.
function sftpQuestionAskLater() {
  sftpQuestionPutOff();
  sftpQuestionClose();
}

function sftpQuestionClose() {
  const modal = el('conflictModal');
  sftpQuestion = null;
  unregisterModalCloser(modal);
  modal.hidden = true;
}

/// The event about the answered file brings the next question, or closes the dialog.
async function sftpQuestionAnswer() {
  const job = sftpQuestion;
  const { choice, newName, rest } = el('conflictModal').firstElementChild.elements;
  sftpQuestionTakes('busy');
  sftpQuestionFailed('');
  if (rest.checked) sftpQuestionLater.delete(job.batch); // a link still asks
  try {
    await call('sftp_queue_answer', {
      questionId: job.question.id, onExists: choice.value,
      // Null for the name that was offered: it can be taken too, and then the next number is.
      newName: choice.value === 'rename' && newName.value !== newName.defaultValue ? newName.value : null, rest: rest.checked,
    });
  } catch (e) {
    if (sftpQuestion !== job) return;
    sftpQuestionTakes('all');
    sftpQuestionFailed(errSpelled(e));
  }
}

/// What the dialog takes from now on: 'nothing' of a new question, 'choices' but no answer yet
/// when it goes on to the next file, 'all', or nothing while it is 'busy' with an answer.
function sftpQuestionTakes(what) {
  clearTimeout(sftpQuestionTimer);
  el('conflictModal').firstElementChild.dataset.takes = what;
  if (what === 'nothing' || what === 'choices') sftpQuestionTimer = setTimeout(sftpQuestionTakes, SFTP_QUESTION_MS, 'all');
}

/// Stop the keys and clicks that the dialog does not take. Each such key of a new dialog starts
/// the wait again, which ends when the keyboard is quiet. For the next file only a letter does:
/// it was for a name. A key that is held down only writes a name.
function sftpQuestionGuard(ev) {
  const modal = el('conflictModal');
  const isKey = ev.type === 'keydown';
  if (!sftpQuestion || (!isKey && !modal.contains(ev.target))) return;
  const { takes } = modal.firstElementChild.dataset;
  if (modalStack.at(-1)?.node !== modal) {
    if (isKey && takes !== 'busy') sftpQuestionTakes('nothing'); // for the dialog above it
    return;
  }
  if (isKey && (ev.ctrlKey || ev.metaKey) && ev.key.length === 1) return; // Ctrl+L, or Ctrl+A in the name
  const answers = isKey ? ['Enter', 'Escape'].includes(ev.key) : !ev.target.closest('fieldset, #conflictRest');
  const inName = ev.target.name === 'newName';
  const held = ev.repeat && (answers || !inName);
  const writes = isKey && ev.key.length === 1 && ev.key !== ' ' && !inName;
  if (takes === 'nothing' ? isKey : takes === 'choices' && writes) sftpQuestionTakes(takes);
  if (!held && (takes === 'all' || (takes === 'choices' && !answers))) return;
  ev.preventDefault();
  ev.stopPropagation();
}

(function sftpWireQuestion() {
  const modal = el('conflictModal');
  const form = modal.firstElementChild;
  const { choice, newName } = form.elements;
  for (const type of ['mousedown', 'click', 'keydown']) window.addEventListener(type, sftpQuestionGuard, true);
  for (const type of ['pointerdown', 'pointerup', 'pointercancel']) {
    window.addEventListener(type, (ev) => { sftpMouseDown = ev.buttons > 0; }, true);
  }
  modal.addEventListener('mousedown', (ev) => {
    if (ev.target !== modal || ev.button) return;
    ev.preventDefault(); // or it takes the focus from where it goes back to
    sftpQuestionAskLater();
  });
  for (const id of ['conflictCloseBtn', 'conflictLaterBtn']) el(id).addEventListener('click', sftpQuestionAskLater);
  form.addEventListener('submit', (ev) => { ev.preventDefault(); sftpQuestionAnswer(); });
  let byMouse = false;
  form.addEventListener('mousedown', () => { byMouse = true; });
  form.addEventListener('keydown', (ev) => {
    byMouse = false;
    // The arrow keys do not go round: the next one after Skip would be Overwrite.
    const free = [...choice].filter((radio) => !radio.disabled);
    const end = { ArrowUp: free[0], ArrowLeft: free[0], ArrowDown: free.at(-1), ArrowRight: free.at(-1) }[ev.key];
    if (ev.target === end) ev.preventDefault();
  });
  form.addEventListener('change', (ev) => {
    if (!sftpQuestion) return; // the name loses the focus when the dialog closes
    sftpQuestionPaint();
    // With the arrow keys the user can be on the way to another choice.
    if (byMouse && ev.target.value === 'rename') toName();
  });
  // To the name, with the part before its ending selected.
  const toName = () => { newName.focus(); sftpSelectStem(newName); };
  const rename = () => { choice.value = 'rename'; sftpQuestionPaint(); };
  newName.addEventListener('input', rename);
  newName.addEventListener('click', () => { if (choice.value !== 'rename') { rename(); toName(); } });
})();

/// Countdown ticker for auto-retry backoffs (Task 2). A single shared
/// interval for the module's whole lifetime - never one per row - so there
/// is nothing to leak as the panel is hidden: it just checks whether any job
/// currently needs a tick and no-ops otherwise. renderQueuePanel() patches
/// the rows in place, so re-invoking it here is exactly as safe as the
/// backend pushing another sftp-queue event.
setInterval(() => {
  const retrying = [...queueJobs.values()].some(j => j.state === 'queued' && j.retryAt);
  if (retrying) renderQueuePanel();
  sftpQuestionTurn(); // what was in its way can be gone
}, 1000);

/// The bytes a job moves in all. A "Send to" moves its file twice, to this
/// computer and on, and its bytesDone counts both (progress_total in queue.rs).
const sftpQueueTotal = (j) => (j.size || 0) * (j.kind === 'serverCopy' ? 2 : 1);
const sftpQueueLeft = (j) => Math.max(0, sftpQueueTotal(j) - (j.bytesDone || 0));
/// All bytes are there: the partial file is checked and renamed. A size of 0 can be
/// one that the server did not tell.
const sftpQueueCopied = (j) => j.size > 0 && !sftpQueueLeft(j);

/// A time as a clock shows it: "0:36", "12:05", "1:02:05".
function sftpClock(seconds) {
  const s = Math.max(1, Math.ceil(seconds));
  const two = (n) => String(n).padStart(2, '0');
  const m = Math.floor(s / 60);
  return m < 60 ? `${m}:${two(s % 60)}` : `${Math.floor(m / 60)}:${two(m % 60)}:${two(s % 60)}`;
}

/// The same for all transfers together, which is a guess: "about 5 min".
function sftpAboutTime(seconds) {
  const m = Math.round(seconds / 60);
  if (m < 1) return 'under 1 min';
  return m < 60 ? `about ${m} min` : `about ${Math.floor(m / 60)} h ${m % 60} min`;
}

/// The transfer panel's height (A1-01). Until the user
/// resizes it, it takes at most about a third of the file surface - at the
/// default window it took 220px of 460 and left the file list no rows - and
/// while the queue is empty it is only its last line (renderQueuePanel).
const SFTP_QUEUE_MIN_PX = 96;
const SFTP_QUEUE_MAX_SHARE = 0.7;

/// The heights the transfer panel can take in this window, the way
/// styles.css lays it out: never under --q-least, never so tall that the
/// file list loses its floor (--q-floor), and one the user chose up to
/// SFTP_QUEUE_MAX_SHARE of the surface. Both ends are raised to its last line
/// plus one job, which styles.css never goes below (A1-02): its height less what
/// the job list has beyond one row (--q-row). In a window too small to resize
/// it both are the height it has, which its default share of the surface can
/// keep a little under the only one left. The handle offers only these: it
/// used to offer 70% of the surface, the floor then ignored the height it
/// kept, and that "taller" height made the panel SHORTER than the default in a
/// larger window later.
function sftpQueueBounds(panel) {
  const body = panel.parentElement;
  const bodyH = body ? body.getBoundingClientRect().height : window.innerHeight;
  const css = getComputedStyle(panel);
  const least = parseFloat(css.getPropertyValue('--q-least')) || 73;
  const floor = parseFloat(css.getPropertyValue('--q-floor')) || 155;
  const row = parseFloat(css.getPropertyValue('--q-row')) || 45;
  const list = panel.querySelector('.sftp-queuelist');
  const now = panel.getBoundingClientRect().height;
  const snug = list ? Math.round(now - Math.max(0, list.getBoundingClientRect().height - row)) : 0;
  const hi = Math.max(snug, Math.round(Math.max(least, Math.min(bodyH - floor, bodyH * SFTP_QUEUE_MAX_SHARE))));
  const lo = Math.max(snug, Math.min(SFTP_QUEUE_MIN_PX, hi));
  return lo < hi ? { lo, hi } : { lo: Math.round(now), hi: Math.round(now) };
}

function buildQueuePanel() {
  const panel = document.createElement('div');
  panel.className = 'sftp-queuepanel empty';
  panel.id = 'sftpQueuePanel';

  // Top-edge handle: resize the panel - dragged (pointer capture, so no
  // document listeners sit idle between drags) or with the arrow keys.
  const handle = document.createElement('div');
  handle.className = 'sftp-queuehandle';
  handle.title = 'Drag to resize the transfer panel';
  handle.setAttribute('role', 'separator');
  handle.setAttribute('aria-orientation', 'horizontal');
  handle.setAttribute('aria-label', 'Resize the transfer panel');
  handle.tabIndex = 0;
  // A focusable separator says where it stands: the panel's height in px,
  // within the heights it can take in this window.
  const paintHandle = () => {
    const { lo, hi } = sftpQueueBounds(panel);
    const h = Math.round(panel.getBoundingClientRect().height);
    handle.setAttribute('aria-valuemin', String(Math.min(lo, h)));
    handle.setAttribute('aria-valuemax', String(Math.max(hi, h)));
    handle.setAttribute('aria-valuenow', String(h));
    handle.setAttribute('aria-valuetext', `${h} pixels high`);
  };
  // A height that would change nothing on screen is not kept.
  const resizeTo = (h) => {
    const { lo, hi } = sftpQueueBounds(panel);
    const want = Math.round(Math.max(lo, Math.min(hi, h)));
    if (want !== Math.round(panel.getBoundingClientRect().height)) {
      sftpLayout.size.queue = want;
      sftpLayout.size.queueMost = Math.ceil(want / panel.parentElement.getBoundingClientRect().height * 100);
      sftpPaintBorders();
      sftpKeepLayout();
    }
    paintHandle();
  };
  handle.addEventListener('focus', paintHandle);
  handle.addEventListener('pointerdown', (ev) => {
    const startY = ev.clientY;
    const startH = panel.getBoundingClientRect().height;
    sftpFollowPointer(handle, ev, (e) => resizeTo(startH - (e.clientY - startY)));
  });
  handle.addEventListener('keydown', (ev) => {
    const step = { ArrowUp: 24, ArrowDown: -24 }[ev.key];
    if (step === undefined) return;
    ev.preventDefault();
    resizeTo(panel.getBoundingClientRect().height + step);
  });

  // The last line of the panel. It stands before the list in the page, so the
  // keyboard need not go through the buttons of every row to get to it.
  const foot = document.createElement('div');
  foot.className = 'sftp-queuefoot';
  const tabs = document.createElement('div');
  tabs.className = 'sftp-queuetabs';
  tabs.setAttribute('role', 'tablist');
  tabs.setAttribute('aria-label', 'Transfers');
  for (const [t, label, rest] of [['queued', 'Queued', 'files'], ['failed', 'Failed', 'transfers'], ['done', 'Successful', 'transfers']]) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'sftp-queuetab';
    b.dataset.tab = t;
    b.setAttribute('role', 'tab');
    b.setAttribute('aria-controls', 'sftpQueueList');
    b.innerHTML = `${label}<span class="q-word"> ${rest}</span><span class="q-count"></span>`;
    if (t === 'failed') b.title = 'Failed and cancelled transfers - Retry starts one again';
    b.addEventListener('click', () => {
      queueTab = t;
      if (sftpQueueIsClosed()) sftpCloseQueue(false);
      renderQueuePanel();
    });
    tabs.appendChild(b);
  }
  wireRovingGroup(tabs, '.sftp-queuetab');
  // Icon and label; in a narrow panel the label is visually hidden but stays
  // the button's name, so the line stays one line (A1-02).
  const all = document.createElement('div');
  all.className = 'sftp-queueall';
  const allBtn = (icon, label, title, key, act) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'sftp-tb';
    sftpTitle(b, title, key);
    b.innerHTML = `${ico(icon)}<span class="btn-label">${label}</span>`;
    b.addEventListener('click', act);
    all.appendChild(b);
    return b;
  };
  const pauseAll = allBtn('pause', 'Pause all', 'Pause every transfer that runs or waits', 'Ctrl+P', sftpQueuePauseAll);
  const resumeAll = allBtn('play', 'Resume all', 'Resume every paused transfer whose server is connected (Ctrl+P when none runs or waits)', '', () => sftpQueueResumeAllResumable());
  const cancelAll = allBtn('trash-2', 'Cancel all', 'Stop and remove every transfer in the queue', '', sftpQueueCancelAll);
  const retryAll = allBtn('refresh-cw', 'Retry all', 'Retry every failed transfer whose server is connected, but not the cancelled ones', '', sftpQueueRetryAll);
  const clear = allBtn('trash-2', '', '', '', sftpQueueClear);
  retryAll.classList.add('keeps-word'); // its sign is that of Refresh in the toolbar
  const ask = document.createElement('button');
  ask.type = 'button';
  ask.className = 'sftp-queueask';
  ask.addEventListener('click', () => sftpQuestionOpen());
  const summary = document.createElement('span');
  summary.className = 'sftp-queuesummary';
  summary.id = 'sftpQueueSummary';
  foot.append(tabs, all, ask, summary);

  // The rows of the open tab. It holds the focus for all of them, as a file list
  // does, and is where the keyboard goes when a row that had it leaves the list.
  const list = document.createElement('div');
  list.className = 'sftp-queuelist';
  list.id = 'sftpQueueList';
  list.tabIndex = 0;
  list.setAttribute('role', 'grid');
  list.setAttribute('aria-label', 'Transfers');
  list.setAttribute('aria-multiselectable', 'true');
  // Another row, or another button, has just come under the pointer: a click on a
  // button was meant for the one that was there. A key (detail 0) goes with its row. As
  // long as the buttons of the row under the pointer take no click, they look so.
  const held = (row) => {
    const ms = row._q.free - performance.now();
    row.classList.toggle('held', ms > 0);
    if (ms > 0) setTimeout(held, ms, row);
    return ms > 0;
  };
  list.addEventListener('mouseover', (ev) => {
    const row = ev.target.closest('.sftp-queueitem');
    if (row) held(row);
  });
  list.addEventListener('click', (ev) => {
    const row = ev.target.closest('button') && ev.target.closest('.sftp-queueitem');
    if (!row) return;
    if (ev.detail && held(row)) ev.stopPropagation();
    else row._q.clicked = true;
  }, true);
  list.addEventListener('scroll', () => { panel._q.scrolled = list.scrollTop > 0; });
  list.innerHTML = `
    <table class="sftp-table sftp-queuetable" role="rowgroup">
      <thead role="none"><tr role="row">
        <th class="q-path q-from">Local file</th>
        <th class="q-dir" aria-label="Direction"></th>
        <th class="q-path q-to">Remote file</th>
        <th class="q-server">Server</th>
        <th class="q-size">Size</th>
        <th class="q-status"></th>
        <th class="q-prog">Progress</th>
        <th class="q-time">Ended</th>
        <th class="q-act" aria-label="Actions"></th>
      </tr></thead>
      <tbody role="none"></tbody>
    </table>
    <div class="sftp-queuenote hint"></div>`;
  for (const th of list.querySelectorAll('th')) th.setAttribute('role', 'columnheader');

  panel.append(handle, foot, list);
  panel._q = {
    tabs: [...tabs.children], pauseAll, resumeAll, cancelAll, retryAll, clear, ask, summary, list, scrolled: false, set: null,
    rows: list.querySelector('tbody'), statusTitle: list.querySelector('th.q-status'), note: list.querySelector('.sftp-queuenote'),
    ids: [], // of the jobs of the open tab, in order
    view: null, // which of the rows are in view (sftpRowsInView)
    doubt: null, // the job whose row had only just come under the pointer when it was pressed
  };
  panel._q.view = sftpRowsInView(panel._q.rows, () => list.querySelector('thead').getBoundingClientRect().height);
  panel._q.sel = sftpQueueWireRows(panel._q);
  return panel;
}

/// Selecting rows, the keys and the menu of the list of transfers.
function sftpQueueWireRows(q) {
  const { list, view } = q;
  const sel = sftpSelecting({
    selected: sftpQueueSelected,
    count: () => q.ids.length,
    keyAt: (i) => q.ids[i],
    all: () => sftpQueueIds(sftpQueueJobs()),
    page: view.page,
    moved: () => { renderQueuePanel(); view.reveal(sel.current); },
    changed: renderQueuePanel,
  });
  const rowOf = (ev) => ev.target.closest('.sftp-queueitem')?._at ?? -1;
  // The mouse was pressed at row `i`: was that the row the user aimed at?
  const aimed = (i) => { q.doubt = i >= 0 && view.rowDrawn(i)._q.free > performance.now() ? q.ids[i] : null; };
  // A click is for the row that the mouse was pressed on. In a list in motion another
  // one, or none, can be under the pointer when it is released. Pressed on a button or a
  // title and released beside it, it is for none.
  let pressed; // the id of that row's job; null for a button or a title
  list.addEventListener('mousedown', (ev) => {
    const i = rowOf(ev);
    aimed(i);
    pressed = ev.target.closest('button, th') ? null : q.ids[i];
  });
  // Dragged off the rows, WebKit marks the text of the whole screen, though that of a row
  // cannot be marked.
  list.addEventListener('selectstart', (ev) => ev.preventDefault());
  list.addEventListener('click', (ev) => {
    if (ev.target.closest('button, th')) return;
    const id = ev.detail ? pressed : q.ids[rowOf(ev)]; // no count: not from a mouse
    if (id === undefined) { sftpQueueSelected.clear(); renderQueuePanel(); }
    else if (q.ids.includes(id)) sel.click(q.ids.indexOf(id), ev);
  });
  list.addEventListener('contextmenu', (ev) => {
    ev.preventDefault();
    const i = rowOf(ev);
    aimed(i); // Windows opens the menu when the button is released
    if (i >= 0) sel.menu(i);
    openQueueMenu(ev.clientX, ev.clientY, i >= 0 ? sftpQueuePicked() : []);
  });
  list.addEventListener('keydown', (ev) => {
    if (sftpDialogOpen()) return; // it has yet to take the focus
    if (ev.target !== list) { // on a button of a row
      if (ev.key === ' ') return;
      sel.current = rowOf(ev);
    }
    if (sel.key(ev)) list.focus({ preventScroll: true });
    else if (ev.key === 'ContextMenu' || (ev.key === 'F10' && ev.shiftKey)) {
      if (sel.current >= 0) sel.menu(sel.current); // none after Ctrl+A alone: the menu is for all then
      const box = (view.rowDrawn(sel.current) || list).getBoundingClientRect();
      openQueueMenu(box.left + 12, box.top + 12, sftpQueuePicked());
    } else if (ev.key === 'Delete' && !(ev.ctrlKey || ev.metaKey || ev.altKey || ev.shiftKey)) {
      // The selection only: the row the keyboard is on may have come there by itself. A
      // button is for its own row, as with the menu key.
      if (ev.target !== list && !sftpQueueSelected.has(q.ids[sel.current])) {
        sel.only(sel.current);
        renderQueuePanel();
      }
      if (!ev.repeat) sftpQueueRemove(sftpQueuePicked());
    } else return;
    ev.preventDefault();
    ev.stopPropagation();
  });
  return sel;
}

/// The tab that lists a job.
const sftpQueueTabOf = (j) => (j.state === 'done' ? 'done' : j.state === 'failed' || j.state === 'cancelled' ? 'failed' : 'queued');
/// The jobs of the open tab, and those of them that are selected.
const sftpQueueJobs = () => [...queueJobs.values()].filter((j) => sftpQueueTabOf(j) === queueTab);
const sftpQueuePicked = () => sftpQueueJobs().filter((j) => sftpQueueSelected.has(j.id));
const sftpQueueIds = (jobs) => jobs.map((j) => j.id);

/// The menu of `picked`, rows of the open tab, with what fits them, and of the whole tab.
function openQueueMenu(x, y, picked) {
  const all = sftpQueueJobs();
  if (!all.length) return;
  const items = [];
  // An item is for `jobs`, those of the rows that it fits. With more than one row
  // selected it says how many. It acts on what they are when it is chosen: files begin
  // and end while the menu is open.
  const mk = (label, icon, jobs, act, o) => {
    const ids = new Set(sftpQueueIds(jobs));
    const onSelect = () => {
      const now = sftpQueueJobs().filter((j) => ids.has(j.id));
      if (now.length) act(now);
    };
    if (jobs.length) items.push({ label, icon, onSelect, ...o });
  };
  const of = (verb, jobs) => (picked.length > 1 ? `${verb} ${plural(jobs.length, 'transfer')}` : verb);
  const send = (go) => (jobs) => go(sftpQueueIds(jobs)).catch((e) => toast(errSpelled(e), 'err'));
  const is = (...states) => picked.filter((j) => states.includes(j.state));
  const asks = is('asking');
  if (asks.length === 1) mk('Answer...', 'question', asks, ([j]) => sftpQuestionOpen(j)); // for more there is the line below
  const going = picked.filter((j) => sftpQueueIsGoing(j) && !j.stopping);
  mk(of('Pause', going), 'pause', going, send((jobIds) => call('sftp_queue_pause', { jobIds })));
  const paused = picked.filter(sftpQueueIsPaused);
  const ready = paused.filter(sftpQueueJobResumable);
  if (ready.length) mk(of('Resume', ready), 'play', ready, send((jobIds) => call('sftp_queue_resume', { jobIds })));
  else mk(of('Resume', paused), 'play', paused, null, { disabled: true, title: 'Reconnect to the server first' });
  const over = is('failed', 'cancelled');
  mk(of('Retry', over), 'refresh-cw', over, sftpQueueRetry);
  mk(of('Remove', picked), 'trash-2', picked, sftpQueueRemove, { danger: queueTab === 'queued', key: 'Del' });
  if (picked.length) items.push('sep');
  if (queueTab === 'queued') mk('Cancel all', 'trash-2', all, sftpQueueCancelAll, { danger: true });
  else {
    if (queueTab === 'failed') mk('Retry all failed', 'refresh-cw', all, sftpQueueRetryAll, { disabled: !all.some((j) => j.state === 'failed') });
    mk('Remove all', 'trash-2', all, sftpQueueClear);
  }
  openMenu({ x, y }, items, { label: 'Transfers' });
}

/// Whether the user knows which file it is that is selected: its row is in view, and was
/// not one that had only just come under the pointer.
function sftpQueueKnown(j) {
  const { list, doubt } = document.getElementById('sftpQueuePanel')._q;
  const row = sftpQueueRows.get(j.id);
  if (!row || doubt === j.id) return false;
  const [box, view, titles] = [row, list, list.querySelector('th')].map((n) => n.getBoundingClientRect());
  const middle = (box.top + box.bottom) / 2;
  return middle > titles.bottom && middle < view.bottom;
}

/// Take `jobs` of the open tab off the list. From the queue that cancels them, and a
/// question comes first when there is more than one, when one has begun, and for `all` of
/// them. In every tab one comes first, and names the file, when the user may not know
/// which one it is. One that ends meanwhile stays, in the tab it has come to. The log of
/// the tab in front has one line for all that leave the queue.
async function sftpQueueRemove(jobs, all) {
  if (!jobs.length) return;
  const tabId = state.activeTabId;
  try {
    const queued = queueTab === 'queued';
    const begun = !queued ? 0 : jobs.filter((j) => j.state === 'active' || j.bytesDone > 0).length;
    const one = jobs.length === 1;
    const what = one ? `the transfer to ${sftpQueueTargetText(jobs[0])}` : `${all ? 'all ' : ''}${jobs.length} transfers from the queue`;
    const lost = !begun ? '' : one ? ' It has begun, and its progress is lost.' : ` ${begun} ${begun === 1 ? 'has begun, and its' : 'have begun, and their'} progress is lost.`;
    const ask = all || begun || (one ? !sftpQueueKnown(jobs[0]) : queued);
    if (ask && !(await confirmModal(one ? 'Remove transfer' : 'Remove transfers', `Remove ${what}?${lost}`, 'Remove'))) return;
    // The next row comes to its place by the user's own act.
    for (const j of jobs) if (sftpQueueRows.has(j.id)) sftpQueueRows.get(j.id)._q.clicked = true;
    if (!queued) { await call('sftp_queue_remove', { jobIds: sftpQueueIds(jobs) }); return; }
    sftpQueueSelected.clear(); // a running one stays for a moment
    const ids = new Set(sftpQueueIds(jobs));
    const gone = sftpQueueJobs().filter((j) => (all || ids.has(j.id)) && !j.removed).length; // still there after the question
    if (all) {
      sftpLooking.clear();
      await call('sftp_queue_cancel_all'); // also those that have come since
    } else await call('sftp_queue_cancel', { jobIds: sftpQueueIds(jobs), remove: true });
    if (gone) sftpLog(tabId, `Removed ${plural(gone, 'transfer')} from the queue`);
  } catch (e) { toast(errSpelled(e), 'err'); }
}
/// Also for files that are still being looked for. When there are no others, nothing is lost
/// by it, and no question comes.
async function sftpQueueCancelAll() {
  const jobs = sftpQueueJobs();
  if (jobs.length) { await sftpQueueRemove(jobs, true); return; }
  sftpLooking.clear(); // their commands end with an error
  renderQueuePanel();
  try { await call('sftp_queue_cancel_all'); } catch (e) { toast(errSpelled(e), 'err'); }
}

/// Empty the open tab, Failed or Successful. The answer is an sftp-queue event with
/// the list that is left.
function sftpQueueClear() {
  call('sftp_queue_clear_finished', { list: queueTab }).catch((e) => toast(errSpelled(e), 'err'));
}

/// Retry those of `jobs` whose server is connected, and say how many are not: these
/// keep their reason in the list.
async function sftpQueueRetry(jobs) {
  const ready = jobs.filter(sftpQueueJobResumable);
  const apart = jobs.filter((j) => !sftpQueueJobResumable(j));
  try {
    if (ready.length) await call('sftp_queue_retry', { jobIds: sftpQueueIds(ready) });
  } catch (e) { toast(errSpelled(e), 'err'); return; }
  if (jobs.length === 1 && !ready.length) {
    toast(`Reconnect to ${sftpEndNames(sftpQueueAway(jobs[0])).join(' and ')} to retry.`, 'info');
  } else sftpQueueSayApart('retry', 'Retried', ready.length, apart);
}
/// Not the cancelled ones: the user did not want those.
const sftpQueueRetryAll = () => sftpQueueRetry([...queueJobs.values()].filter((j) => j.state === 'failed'));

/// Say which servers to connect for the transfers `apart`, or how many they are when others went on.
function sftpQueueSayApart(what, done, went, apart) {
  if (!apart.length) return;
  const servers = sftpEndNames(apart.flatMap(sftpQueueAway));
  if (!went) toast(`Reconnect to ${[1, 2].includes(servers.length) ? servers.join(' and ') : 'their servers'} to ${what} these transfers.`, 'info');
  else toast(`${done} ${went} - ${apart.length} more need a reconnect first.`, 'info');
}

async function sftpQueuePauseAll() {
  sftpHoldLooking(true);
  try { await call('sftp_queue_pause_all'); } catch (e) { sftpHoldLooking(false); toast(errSpelled(e), 'err'); }
}

/// Whether a job runs, or goes on by itself: at its turn, or when its lost connection is
/// back. Pause is for these, and for files that will do so when they are found.
const sftpQueueIsGoing = (j) => (j.state === 'active' && !j.pausing) || j.state === 'queued' || !!j.waits;
const sftpQueueGoing = () => [...queueJobs.values()].some(sftpQueueIsGoing) || [...sftpLooking].some((look) => !look.held);
/// Resume is for the other paused ones, also while the worker of one has yet to stop.
const sftpQueueIsPaused = (j) => (j.state === 'paused' && !j.waits) || !!j.pausing;
const sftpQueueRests = () => [...queueJobs.values()].some(sftpQueueIsPaused) || [...sftpLooking].some((look) => look.held);

/// Pause in the toolbar, and Ctrl+P: "Pause all" while a transfer runs or waits,
/// else "Resume all".
function sftpQueuePauseOrResume() {
  if (sftpQueueGoing()) sftpQueuePauseAll();
  else sftpQueueResumeAllResumable();
}

/// "Resume all": one sftp_queue_resume_all. The backend resumes what it can
/// rebind to a connected session of the job's server and leaves
/// the rest paused with a "reconnect" note, so it is safe to call blindly and
/// the per-job loop that worked around it is gone. Which jobs will stay
/// paused is still worked out here, to say so.
async function sftpQueueResumeAllResumable() {
  const paused = [...queueJobs.values()].filter(sftpQueueIsPaused);
  if (!sftpQueueRests()) {
    const asking = sftpAsking().length;
    toast(asking ? `Nothing runs. ${filesAskText(asking)}.` : 'Nothing paused to resume.', 'info');
    return;
  }
  const apart = paused.filter((j) => !sftpQueueJobResumable(j));
  sftpHoldLooking(false);
  try {
    await call('sftp_queue_resume_all');
  } catch (e) { sftpHoldLooking(true); toast(errSpelled(e), 'err'); return; }
  sftpQueueSayApart('resume', 'Resumed', paused.length - apart.length, apart);
}

// ─── transfer queue: rows, patched in place ─────────────────────────────────
//
// Progress arrives as an sftp-queue event per running job several times a
// second. The list used to be rebuilt from scratch for every one of them, so
// the Pause or Cancel button under the pointer was replaced between mousedown
// and mouseup and the click never happened - stopping a running transfer was
// unreliable exactly while it ran. Each job now keeps ONE row element for as
// long as it is drawn: an event updates its text and bar in place, its
// buttons are rebuilt only when what they offer changes, and a row is moved
// only when its place changes (sftpQueuePlaceRows).

/// jobId -> the row element showing it, for the rows that are drawn.
const sftpQueueRows = new Map();

/// Where a job stands in the Queued tab: 0 running, 1 asking, or paused after it had begun,
/// 2 waiting its turn, 3 paused before it began, 4 paused with its server not connected.
/// Within one the order is the queue's. A file that the user pauses while it runs stays
/// near its place, and its Resume button in view.
///
/// No row moves when a connection is lost: a file that waits for it has the place that it
/// had when it ran or waited its turn, and the paused files of the servers in `lost` keep
/// theirs too. When the connection is back a file moves only if it runs then and did not
/// run before: one that stands before the others in the queue can start before them.
function sftpQueuePlace(j, lost = new Set()) {
  if (j.state === 'active' || j.ran) return 0;
  if (j.state === 'asking') return 1;
  if (j.state !== 'paused' || j.waits) return 2;
  if (!sftpQueueAway(j).every(([id]) => lost.has(id))) return 4;
  return j.bytesDone > 0 ? 1 : 3;
}

/// The servers with a tab whose connection was lost, until it is closed or connected again.
const sftpDroppedServers = () => new Set([...state.sessions.values()].filter((t) => t.dropped).map((t) => t.serverId));

/// A lost connection stops its transfers until the user connects again, and the list
/// that shows it can be out of his sight, or closed since an earlier start. Then a message
/// says it, once for a drop, when all of them wait.
function sftpSayDropped(tab) {
  const session = tab.lastSessionId;
  setTimeout(() => {
    const n = [...queueJobs.values()].filter((j) => j.waits && sftpQueueEnds(j).some((end) => end[1] === session)).length;
    if (!n || (!document.hidden && !sftpQueueIsClosed() && sftpPanelOnScreen(sftpTab(state.activeTabId)))) return;
    toast(`The connection to ${serverInText(tab.serverName)} was lost. ${plural(n, 'transfer')} ${n === 1 ? 'waits' : 'wait'} for it: reconnect to continue.`, 'err', { sticky: document.hidden });
  }, SFTP_END_SEEN_MS);
}

/// Set a text only when it is another one: the same text again would lay out the
/// row again.
function sftpSay(node, text) {
  if (node.textContent !== text) node.textContent = text;
}

/// The name of a server, which is cut in its middle when it is too long (styles.css):
/// "web01.example.com" differs from its neighbour at the start, "shop-prod-2" at the end.
function sftpQueueServer(name, after) {
  const chars = Array.from(spellOut(name));
  const b = bdiOf('');
  for (const text of [chars.slice(0, -2).join(''), chars.slice(-2).join('') + after]) {
    b.appendChild(document.createElement('span')).textContent = text;
  }
  return b;
}

/// A path in its cell, spelled out as the listing spells names. Without room for
/// all of it the folders give way first, from their start, and the file's name
/// last (styles.css); the tooltip has it whole. A "\" parts the folders only of a
/// Windows path on this computer (sftpSpellLocal). `server` is named in the
/// tooltip, and with `show` in the cell.
function sftpQueuePath(cell, path, spell, server, show) {
  const p = String(path || '');
  const name = p.slice(sftpNameAt(p, spell === sftpSpellLocal));
  const part = (cls, bdi) => {
    const s = document.createElement('span');
    s.className = cls;
    s.append(bdi);
    return s;
  };
  if (show) cell.append(part('q-on', sftpQueueServer(server, ':')));
  const folder = bdiOf(spell(p.slice(0, p.length - name.length)));
  folder.dir = 'ltr';
  const wrap = document.createElement('div');
  wrap.className = 'q-pathwrap';
  wrap.append(part(folder.textContent.length > 3 ? 'q-folder' : 'q-root', folder), // "/" and "C:\" are never cut
    part('q-file', bdiOf(spell(name))));
  cell.append(wrap);
  cell.title = spell(p) + (server ? ` on ${serverInText(server)}` : '');
}

/// The paths of a job. An answer can give it another name: then it gets a new row.
const sftpQueuePaths = (j) => [j.localPath, j.remotePath, j.targetRemotePath].join('\n');

/// Build one row with what does not change; sftpQueueFillRow puts in the rest.
/// Dynamic text goes in through textContent only.
function sftpQueueBuildRow(j) {
  const row = document.createElement('tr');
  row.className = 'sftp-queueitem';
  row.id = 'sftpQueueRow-' + j.id;
  row.setAttribute('role', 'row');
  const cell = (cls) => {
    const td = document.createElement('td');
    td.className = cls;
    td.setAttribute('role', 'gridcell');
    row.appendChild(td);
    return td;
  };
  // Both sides of a "Send to" are servers. The arrow points to where the file goes.
  const copy = j.kind === 'serverCopy';
  if (copy) sftpQueuePath(cell('q-path q-from'), j.remotePath, sftpSpell, j.serverName, true);
  else sftpQueuePath(cell('q-path q-from'), j.localPath, sftpSpellLocal);
  const dir = cell('q-dir');
  const [icon, cls, what] = copy ? ['arrow-right', 'copy', 'Server to server']
    : j.kind === 'upload' ? ['arrow-right', 'up', 'Upload'] : ['arrow-left', 'down', 'Download'];
  dir.innerHTML = `<span class="q-arrow ${cls}" role="img" aria-label="${what}">${ico(icon)}</span>`
    // SHA-256 checking costs traffic and time: the row says that it is on.
    + (j.verify ? `<span class="q-verify" role="img" aria-label="SHA-256 check" title="Verifying with SHA-256 after transfer">${ico('shield-check')}</span>` : '');
  // The other side too: a narrow panel does not show it.
  dir.firstChild.title = `${what} ${j.kind === 'download' ? 'to' : 'from'} ${row.firstChild.title}`;
  if (copy) sftpQueuePath(cell('q-path q-to'), j.targetRemotePath, sftpSpell, j.targetServerName, true);
  else sftpQueuePath(cell('q-path q-to'), j.remotePath, sftpSpell, j.serverName);
  const server = cell('q-server');
  server.append(sftpQueueServer(copy ? j.targetServerName : j.serverName, ''));
  server.title = server.textContent;
  const size = cell('q-size');
  const status = cell('q-status');
  status.innerHTML = '<span></span><span class="q-word"></span>';
  const prog = cell('q-prog');
  prog.innerHTML = '<div class="q-progwrap"><span class="sftp-queuebar"><span class="sftp-queuefill"></span></span><span class="q-pct"></span></div>';
  row._q = {
    paths: sftpQueuePaths(j), size, status, prog, fill: prog.querySelector('.sftp-queuefill'), pct: prog.querySelector('.q-pct'),
    time: cell('q-time'), actions: cell('q-act'), actionsKey: null, job: null, place: null, moved: false,
    // The buttons became others; one of them was used; when the row takes clicks again.
    swapped: false, clicked: false, free: 0,
  };
  return row;
}

/// "/a/long/path is a folder on the server, so ...": the row has the path already, and the
/// column has no room for it and the reason. The tooltip keeps it.
function sftpQueueReason(j, note) {
  for (const p of [j.targetRemotePath, j.kind === 'download' ? j.localPath : '', j.remotePath]) {
    const path = spellOut(p);
    if (!path) continue;
    if (note.startsWith(path + ': ')) return note.slice(path.length + 2);
    const at = ` ${note} `.indexOf(` ${path} `); // not the start of another path
    if (at >= 0) return note.slice(0, at) + (at ? 'it' : 'It') + note.slice(at + path.length);
  }
  return note;
}

/// What a row says of its job: the text, its kind ('' | 'warn' | 'bad'), the tooltip,
/// and the last word, which goes in a narrow panel. The backend's note is spelled out
/// in both: it can quote the saved server's name ('Reconnect to "..." to resume.') or
/// a remote path. `away`: the names of its servers that are not connected. When there are none,
/// a note that asks for a reconnect is an old one.
function sftpQueueStatus(j, away) {
  const note = spellOut(j.error);
  if (j.state === 'active') {
    if (j.stopping) return ['Stopping', '', note];
    if (sftpQueueCopied(j)) return [j.verify ? 'Checking the copy' : 'Finishing', '', note];
    if (j.pausing) return ['Pausing', '', note];
    if (!j.speed) return ['Starting', '', note];
    if (!j.size) return [sftpFormatRate(j.speed), '', note];
    return [`${sftpFormatRate(j.speed)}, ${sftpClock(sftpQueueLeft(j) / j.speed)}`, '', note, ' left'];
  }
  if (j.state === 'queued') {
    // A retry that is due waits for its turn like the others.
    const secs = Math.ceil((j.retryAt - Date.now()) / 1000);
    if (!j.retryAt || secs <= 0) return ['Queued', '', note];
    // The note is like "connection reset - retrying (2/3)": the numbers come from
    // there, so the most tries are said in one place only.
    const [, now, most] = /\((\d+)\/(\d+)\)\s*$/.exec(note) || [];
    return [`Retry in ${secs} s${most ? ` (${now} of ${most})` : ''}`, 'warn', note];
  }
  if (j.state === 'asking') return ['Waits for your answer', 'warn', `${sftpQueueTargetText(j)} already exists. The other transfers go on.`];
  if (j.waits) {
    const servers = away.length ? away : sftpEndNames(sftpQueueEnds(j)); // none: the page has yet to see it
    return ['Waits for connection', 'warn', `This file goes on by itself when ${servers.join(' and ')} ${servers.length > 1 ? 'are' : 'is'} connected again.`];
  }
  if (j.state === 'paused') {
    return [away.length ? 'Paused, not connected' : j.startedAt || j.bytesDone ? 'Paused' : 'Paused, not started', '',
      away.length || !/\breconnect to /i.test(note) ? note : ''];
  }
  if (j.state === 'failed') return [sftpQueueReason(j, note) || 'Failed', 'bad', note];
  if (j.state === 'cancelled') return [note || 'Cancelled', '', note];
  if (note) return [note, sftpQueueSkipped(j) ? '' : 'warn', note]; // or what an overwrite could not keep
  if (!j.startedAt || !j.endedAt) return ['', '', ''];
  return [(j.resume === 'resume' ? '' : 'Took ') + sftpJobTime(j), '', ''];
}

/// Put a job's current state into its row, touching only what changed.
function sftpQueueFillRow(row, j, place) {
  const q = row._q;
  const names = sftpEndNames(sftpQueueAway(j));
  const away = names.join(' and ');
  if (q.place !== place) { q.place = place; q.moved = true; }
  else if (q.job === j && q.away === away && !j.retryAt) return;
  Object.assign(q, { job: j, away });
  // The size of a "Send to" is not known before it starts.
  sftpSay(q.size, j.size || j.state === 'done' ? formatSftpSize(j.size || 0) : '-');
  const [text, kind, title, word = ''] = sftpQueueStatus(j, names);
  sftpSay(q.status.firstChild, text);
  sftpSay(q.status.lastChild, word);
  q.status.className = 'q-status ' + kind;
  q.status.title = title || text + word;
  // A paused or waiting job keeps the bytes it has, and the bar its position.
  const share = j.size ? Math.min(1, (j.bytesDone || 0) / sftpQueueTotal(j)) : 0;
  const pct = Math.floor(share * 100);
  const shown = pct > 0 || (j.size > 0 && j.state === 'active');
  q.prog.firstChild.hidden = !shown;
  q.fill.style.width = pct + '%';
  q.fill.classList.toggle('paused', j.state !== 'active');
  sftpSay(q.pct, pct + '%');
  q.prog.title = shown ? `${formatSftpSize(Math.round(j.size * share))} of ${formatSftpSize(j.size)}` : '';
  const at = (ms) => (ms ? fmtTime(new Date(ms).toISOString()) : 'unknown'); // with seconds
  sftpSay(q.time, j.endedAt ? sftpTimeText(new Date(j.endedAt)) : '-');
  q.time.title = `Started: ${at(j.startedAt)}\nEnded: ${at(j.endedAt)}`;
  // The buttons are rebuilt only when what they OFFER changes - not on every
  // state change: queued -> active offers the same Pause/Cancel, and
  // replacing them under a pressed pointer ate the click.
  const actionsKey = j.stopping ? 'none' : sftpQueueIsGoing(j) ? 'pause' : j.state === 'asking' ? 'answer'
    : sftpQueueIsPaused(j) ? (away ? `reconnect:${away}` : 'resume')
      : j.state === 'failed' || j.state === 'cancelled' ? 'retry' : 'none';
  if (q.actionsKey !== actionsKey) {
    q.swapped = q.actionsKey !== null;
    q.actionsKey = actionsKey;
    q.actions.replaceChildren(...sftpQueueActionButtons(j));
  }
}

/// The file a job writes, spelled out, and where it is.
function sftpQueueTargetText(j) {
  if (j.kind === 'download') return `${sftpLocalInText(j.localPath)} on this computer`;
  const copy = j.kind === 'serverCopy';
  return `${sftpInText(copy ? j.targetRemotePath : j.remotePath)} on ${serverInText(copy ? j.targetServerName : j.serverName)}`;
}

/// A job row's buttons. Each one's call names its command, so
/// scripts/check-ipc-args.js checks its arguments (a command passed in a
/// variable could not be checked at all).
function sftpQueueActionButtons(j) {
  const btn = (title, iconHtml, send) => {
    const b = document.createElement('button');
    b.className = 'icon-btn';
    b.title = title;
    b.innerHTML = iconHtml;
    if (send) b.addEventListener('click', () => send().catch((e) => toast(errSpelled(e), 'err')));
    return b;
  };
  if (j.stopping) return [];
  const cancel = () => btn('Cancel', ico('x'), () => call('sftp_queue_cancel', { jobIds: [j.id], remove: false }));
  if (sftpQueueIsGoing(j)) {
    return [btn('Pause', ico('pause'), () => call('sftp_queue_pause', { jobIds: [j.id] })), cancel()];
  }
  if (j.state === 'asking') return [btn('Answer...', ico('question'), async () => sftpQuestionOpen(j)), cancel()];
  if (sftpQueueIsPaused(j)) {
    let resume;
    const away = sftpEndNames(sftpQueueAway(j));
    if (!away.length) {
      resume = btn('Resume', ico('play'), () => call('sftp_queue_resume', { jobIds: [j.id] }));
    } else {
      // No connected tab on the job's server - resume_jobs would leave it
      // paused anyway. Disabled, not wired.
      resume = btn(`Reconnect to ${away.join(' and ')} to resume`, ico('play'), null);
      resume.className = 'icon-btn disabled';
      resume.disabled = true;
    }
    // Cancel is the way off a paused row that can never resume - a job
    // restored from a previous run whose server is gone. cancel_jobs
    // transitions Paused as well as Queued, so this is not a no-op.
    return [resume, cancel()];
  }
  if (j.state === 'failed' || j.state === 'cancelled') {
    return [btn('Retry', ico('refresh-cw'), () => call('sftp_queue_retry', { jobIds: [j.id] }))];
  }
  return [];
}

/// Make `rows`, among them the spacers of a long list, the rows of the table. Those that
/// kept their place are in order already and are never detached, so a click on one of them
/// survives whatever the others do. Only a new row, or one whose place changed (_q.moved),
/// is put in or moved.
function sftpQueuePlaceRows(q, rows) {
  const keep = new Set(rows);
  const focused = document.activeElement.closest('.sftp-queueitem');
  for (const [id, row] of sftpQueueRows) if (!keep.has(row)) sftpQueueRows.delete(id);
  for (const row of [...q.rows.children]) if (!keep.has(row)) row.remove();
  if (focused && !focused.isConnected) q.list.focus({ preventScroll: true }); // scrolled away
  let at = q.rows.firstChild;
  for (const row of rows) {
    // Before a row that stays there can only be some that go elsewhere.
    const stays = row.parentNode === q.rows && !row._q?.moved;
    while (stays && at && at !== row) {
      const next = at.nextSibling;
      at.remove();
      at = next;
    }
    if (at === row) at = at.nextSibling;
    else q.rows.insertBefore(row, at);
    if (row._q?.moved) row._q.moved = row._q.clicked = false;
  }
}

/// The selection follows the jobs: one that has left the open tab is not selected any
/// more, and passes the keyboard and the start of a range on to the next row that is
/// still there, or the one before. Another tab has none of them. `ids`: the jobs of the
/// tab, `at`: the place of each.
function sftpQueueFollow(q, ids, at) {
  for (const id of sftpQueueSelected) {
    const j = queueJobs.get(id);
    if (!j || sftpQueueTabOf(j) !== queueTab) sftpQueueSelected.delete(id);
  }
  const { sel } = q;
  for (const which of ['current', 'anchor']) {
    if (sel[which] < 0) continue;
    const near = [...q.ids.slice(sel[which]), ...q.ids.slice(0, sel[which]).reverse()];
    sel[which] = at.get(near.find((id) => at.has(id))) ?? -1;
  }
  q.ids = ids;
}

/// Set an attribute only when it is another one; null takes it away.
function sftpSetAttribute(node, name, value) {
  if (value === null) node.removeAttribute(name);
  else if (node.getAttribute(name) !== value) node.setAttribute(name, value);
}

/// Show on the rows that are drawn which are selected and which is current, and which ones
/// of a longer list they are.
function sftpQueuePaintRows(q) {
  const { list, sel, ids } = q;
  const isLong = ids.length > SFTP_QUEUE_DRAWN;
  sftpSetAttribute(list, 'aria-rowcount', isLong ? String(ids.length + 1) : null);
  for (const row of sftpQueueRows.values()) {
    const on = sftpQueueSelected.has(ids[row._at]);
    sftpSetAttribute(row, 'aria-selected', String(on));
    sftpSetAttribute(row, 'aria-rowindex', isLong ? String(row._at + 2) : null); // 1 is the header
    row.classList.toggle('selected', on);
    row.classList.toggle('sftp-cur', row._at === sel.current);
  }
  sftpSetAttribute(list, 'aria-activedescendant', q.view.rowDrawn(sel.current)?.id ?? null);
}

/// Where a list that the user has scrolled stands, and the height of its rows, which is
/// 0 while it is not on screen; else null. At an interface scale under 100% WebKit gives
/// back up to 1 px less than was set: the list would creep.
function sftpQueueView(q) {
  const row = q.rows.querySelector('.sftp-queueitem');
  if (!q.scrolled || !row) return null;
  const top = q.list.scrollTop;
  return { top: q.set && q.set.got === top ? q.set.top : top, row: row.getBoundingClientRect().height };
}

/// The line beside the tabs: the failures first, and always, because with the list
/// closed nothing else on screen may say them, and the files that wait for the user to
/// connect: `lost` go on by themselves then, `apart` do not. Then what runs and what is
/// left of all that runs or waits its turn, but not of a file that was cancelled and has
/// yet to stop.
function sftpQueueSummary({ running, waiting, lost, paused, apart }, failures, cancelled) {
  const going = [...running, ...waiting].filter((j) => !j.stopping);
  const speed = going.reduce((sum, j) => sum + (sftpQueueCopied(j) ? 0 : j.speed || 0), 0);
  const left = going.reduce((sum, j) => sum + sftpQueueLeft(j), 0);
  return [
    failures && `${failures} failed`,
    lost.length && `${lost.length} ${lost.length === 1 ? 'waits' : 'wait'} for connection`,
    apart.length && `${apart.length} paused, not connected`,
    running.length ? `${running.length} active` : waiting.length && `${waiting.length} queued`,
    speed && sftpFormatRate(speed),
    left && `${formatSftpSize(left)} left`,
    left && speed && sftpAboutTime(left / speed),
    paused.length && `${paused.length} paused`,
    cancelled && !running.length && !waiting.length && `${cancelled} cancelled`,
  ].filter(Boolean).join(' · ');
}

/// The rows of the open tab. `all`: its jobs, in order, `place`: where each one stands,
/// `view`: see sftpQueueView. In a list that the user has scrolled the rows in view stay
/// where they are: the scroll position goes with them.
function sftpQueueShowRows(panel, all, place, view) {
  const q = panel._q;
  if (panel.dataset.tab !== queueTab) {
    panel.dataset.tab = queueTab;
    q.rows.replaceChildren();
    q.ids = [];
    sftpQueueRows.clear();
  }
  // The column Server: only when it would not say the same in every row.
  const serverOf = (j) => (j.kind === 'serverCopy' ? j.targetServerId || j.targetServerName : j.serverId || j.serverName);
  panel.classList.toggle('many-servers', all.some((j) => serverOf(j) !== serverOf(all[0])));
  sftpSay(q.statusTitle, queueTab === 'failed' ? 'Reason' : 'Status');
  sftpSay(q.note, all.length ? '' : { queued: 'Nothing runs or waits.', failed: 'No transfer failed.', done: 'No transfer has finished yet.' }[queueTab]);
  const was = q.ids;
  const ids = sftpQueueIds(all);
  const at = new Map(ids.map((id, i) => [id, i]));
  /// Whether a job leaves its place among the others.
  const goes = (id) => !at.has(id) || (sftpQueueRows.has(id) && sftpQueueRows.get(id)._q.place !== place(queueJobs.get(id)));
  const own = [...sftpQueueRows].some(([id, row]) => row._q.clicked && goes(id));
  let first = -1; // the row at the top of the view, which stays there
  if (view && (was.length !== ids.length || was.some((id, i) => id !== ids[i]))) {
    const from = Math.floor(view.top / view.row);
    first = was.findIndex((id, i) => i >= from && !goes(id));
  }
  const top = first >= 0 ? view.top + (at.get(was[first]) - first) * view.row
    : was.some((id) => at.has(id)) ? undefined : 0; // another tab, or other files
  sftpQueueFollow(q, ids, at);
  sftpRenderRows(q.rows, all, (j, i) => {
    if (sftpQueueRows.get(j.id)?._q.paths !== sftpQueuePaths(j)) sftpQueueRows.set(j.id, sftpQueueBuildRow(j));
    const row = sftpQueueRows.get(j.id);
    sftpQueueFillRow(row, j, place(j));
    row._at = i;
    return row;
  }, () => sftpQueuePaintRows(q), { most: SFTP_QUEUE_DRAWN, put: (rows) => sftpQueuePlaceRows(q, rows), top });
  let shift = 0; // of the view, in rows
  if (first >= 0) {
    const got = q.list.scrollTop;
    q.set = Math.abs(got - top) < 2 ? { top, got } : null; // the list may end before
    shift = Math.round((got - view.top) / view.row);
  }
  // A row at whose place another one was.
  const free = performance.now() + (own ? SFTP_QUEUE_NEXT_MS : SFTP_QUEUE_AIM_MS);
  for (const [id, row] of sftpQueueRows) {
    const before = was[row._at - shift];
    if (row._q.swapped || (before !== undefined && before !== id)) row._q.free = free;
    row._q.swapped = false;
  }
}

/// Show the queue as it is now. Called several times a second: a text that has not
/// changed is not written, a row whose job has not changed is not looked at.
function renderQueuePanel() {
  const panel = document.getElementById('sftpQueuePanel');
  if (!panel) return;
  const q = panel._q;
  // An empty queue is the panel's last line alone (A1-01): the room is the file
  // list's. The first job opens it, on Queued: the tab may have been emptied.
  const empty = !queueJobs.size;
  if (empty) queueTab = 'queued';
  panel.classList.toggle('empty', empty);
  // Files are on their way to the list: the line has its buttons already.
  const looking = sftpLookingText();
  panel.classList.toggle('looking', !!looking);
  panel.classList.toggle('closed', sftpQueueIsClosed());
  // Read before a text is written: after that it would lay out the page once more.
  const view = sftpQueueView(q);
  const lost = sftpDroppedServers();
  const place = (j) => sftpQueuePlace(j, lost);
  const places = [[], [], [], [], []];
  const are = { running: [], waiting: [], asking: [], lost: [], paused: [], apart: [] };
  const lists = { failed: [], done: [] };
  for (const j of queueJobs.values()) {
    const tab = sftpQueueTabOf(j);
    if (tab !== 'queued') { lists[tab].push(j); continue; }
    places[place(j)].push(j);
    are[sftpQueueIsPaused(j) ? (sftpQueueJobResumable(j) ? 'paused' : 'apart') : j.state === 'active' ? 'running' : j.state === 'asking' ? 'asking' : j.waits ? 'lost' : 'waiting'].push(j);
  }
  lists.queued = places.flat();
  const failures = lists.failed.filter((j) => j.state === 'failed').length;

  sftpPaintToolbar(state.activeTabId);

  const focused = panel.contains(document.activeElement) ? document.activeElement : null;
  const focusedRow = focused && focused.closest('.sftp-queueitem');
  const focusedAt = focusedRow && [...focused.parentElement.children].indexOf(focused);
  const byKey = focusedRow && focused.matches(':focus-visible');

  for (const b of q.tabs) {
    const on = b.dataset.tab === queueTab;
    b.classList.toggle('active', on);
    b.setAttribute('aria-selected', String(on));
    b.tabIndex = on ? 0 : -1;
    b.disabled = empty;
    const n = lists[b.dataset.tab].length;
    sftpSay(b.querySelector('.q-count'), n ? ` (${n})` : '');
    b.classList.toggle('bad', b.dataset.tab === 'failed' && failures > 0);
  }
  const all = lists[queueTab];
  q.pauseAll.disabled = !sftpQueueGoing();
  q.resumeAll.disabled = !sftpQueueRests();
  q.cancelAll.hidden = queueTab !== 'queued';
  q.cancelAll.disabled = !all.length && !sftpLooking.size;
  q.retryAll.hidden = queueTab !== 'failed';
  q.retryAll.disabled = !failures;
  q.clear.hidden = queueTab === 'queued';
  q.clear.disabled = !all.length;
  sftpSay(q.clear.lastChild, queueTab === 'failed' ? 'Clear failed' : 'Clear finished');
  q.clear.title = queueTab === 'failed' ? 'Remove the failed and cancelled transfers from the list' : 'Remove the finished transfers from the list';
  q.ask.hidden = !are.asking.length;
  sftpSay(q.ask, filesAskText(are.asking.length));
  q.ask.title = q.ask.textContent;
  const parts = [empty ? '' : sftpQueueSummary(are, failures, lists.failed.length - failures), looking].filter(Boolean).join(' · ');
  const summary = empty && !looking ? 'None yet - uploads and downloads show here' : parts.charAt(0).toUpperCase() + parts.slice(1);
  sftpSay(q.summary, summary);
  q.summary.title = summary; // one line, cut short in a narrow panel

  // The jobs that ended: the last one first, and those that the user cancelled after
  // all that failed, or enough of them would push the failures out of the list.
  const endedPlace = (j) => (j.endedAt || 0) - (j.state === 'cancelled' ? 1e15 : 0);
  if (queueTab !== 'queued') all.sort((a, b) => endedPlace(b) - endedPlace(a));
  // A scrolled list that is not on screen has no place to go by. Its rows wait until it
  // is shown, which draws the queue.
  if (!view || view.row) sftpQueueShowRows(panel, all, queueTab === 'queued' ? place : endedPlace, view);

  // A row that moved or whose buttons changed, and a button that cannot be used any
  // more, lose the focus. It stays at its place in that row, which a keyboard user must
  // see, and goes from "Pause all" to "Resume all" and back. Else it goes to the list,
  // never to a button that does something else.
  if (!focused || ((!empty || looking) && focused === document.activeElement && !focused.disabled && !focused.hidden)) return;
  const id = focusedRow && focusedRow._q.job.id;
  const at = q.ids.indexOf(id);
  if (byKey && at >= 0) q.view.reveal(at);
  const same = focusedRow ? sftpQueueRows.get(id)?._q.actions.children[focusedAt]
    : focused === q.pauseAll ? q.resumeAll : focused === q.resumeAll ? q.pauseAll : null;
  if (!same || same.disabled) sftpFocusQueue();
  else same.focus({ preventScroll: true });
}

/// Give the keyboard to the transfers: to their list, or while that is closed to its
/// open tab. When there are none it goes to the files.
function sftpFocusQueue() {
  const { list, tabs } = document.getElementById('sftpQueuePanel')._q;
  if (!queueJobs.size) { window.sftpFocusList(state.activeTabId); return; }
  const to = sftpQueueIsClosed() ? tabs.find((b) => b.dataset.tab === queueTab) : list;
  to.focus({ preventScroll: true });
}

// Refresh the listings a finished transfer changed: the tab on screen within
// 1.5 s (so a folder of a thousand small files costs one listing, not a
// thousand), a tab in the background as soon as it is shown again
// (showSftpForTab). The old ticker looked at the ACTIVE tab only and used the
// completion up, so a tab whose upload finished while the user was elsewhere
// showed the folder without the new file when they came back. The trees get the folders that
// came with the files. A tab without a connection has its local side to list: the files go on
// in another tab of the server.
setInterval(() => {
  const tab = sftpTab(state.activeTabId);
  if (!sftpPanelOnScreen(tab)) return;
  tab._localTree.newFolders();
  tab._remoteTree.newFolders();
  if (!tab._listingDirty) return;
  tab._listingDirty = false;
  if (tab.sftpReady) refreshSftpPanel(tab.tabId, { forceFresh: true });
  else if (tab.dualPane) refreshLocalPane(tab.tabId);
}, 1500);

// ─── drag and drop ──────────────────────────────────────────────────────────
//
// Rows of the lists and folders of the trees are dragged with pointer events (beginPointerDrag,
// app.js), not HTML5 drag and drop (A3-23): on Windows the webview's drop handling belongs to
// Tauri while `dragDropEnabled` is on, which files from the desktop need (wireSftpDrop), so HTML5
// `dragover` / `drop` never reached the page. Both go through the functions here. Dropped on
//   - a folder of the server or its pane, local items UPLOAD into it, remote ones MOVE (asked);
//   - a folder of this computer or its pane, remote items DOWNLOAD into it, local ones MOVE
//     (asked); files from the desktop do not go there;
//   - the transfers, both are only ADDED to the queue, for the folders that are shown.
// A folder is a row of a list, "..", or a row of a tree. Each has a menu command too, for a single
// pointer without dragging (WCAG 2.2 SC 2.5.7): Move to..., Download, Upload, Add to queue.
//
// A drag is what sftpPick makes, with side 'desktop' for files that come from there, and with
// what sftpDragOver keeps in it.

/// So long a drag rests on a closed folder of a tree before it opens.
const SFTP_OPEN_AT_MS = 1000;
/// So far a click can slip in its own row before it is a drag.
const SFTP_SLIP_PX = 15;

/// What an action on entries of a pane is about: { tabId, side, dir, sessionId,
/// items: [{ path, name, isDir, isLink }] }. Taken when it begins, since a slow listing
/// may put another folder in the pane before it is carried out.
function sftpPick(tabId, side, entries) {
  const tab = sftpTab(tabId);
  const [dir, join] = side === 'remote' ? [tab.sftpPath, sftpJoin] : [tab.localPath, joinPlatformPath];
  return { tabId, side, dir, sessionId: tab.sessionId, items: entries.map((e) => ({ path: join(dir, e.name), name: e.name, isDir: !!e.isDir, isLink: !!e.isLink })) };
}

/// What a drag from row `name` of a pane carries (sftpPick): the selection when
/// the row is part of it, else the row alone; or null.
function sftpDragFromRow(tabId, side, name) {
  const tab = sftpTab(tabId);
  if (!tab || !sftpPanelVisible(tab)) return null;
  sftpTabState(tab);
  const remote = side === 'remote';
  const entries = remote ? (tab._entryMap || new Map()) : new Map((tab._localEntries || []).map((e) => [e.name, e]));
  if (!entries.has(name) || !(remote ? tab.sftpPath : tab.localPath)) return null;
  const picked = (remote ? tab._remoteList : tab._localList).picked();
  return sftpPick(tabId, side, picked.some((e) => e.name === name) ? picked : [entries.get(name)]);
}

const sftpDragLabel = ({ items }) => (items.length === 1 ? sftpSpell(items[0].name) : `${items.length} items`);

/// A press that may become a drag of `drag`, or of nothing.
function sftpDrag(ev, drag) {
  if (!drag) return;
  const tr = ev.target.closest('tr');
  beginPointerDrag(ev, {
    label: sftpDragLabel(drag),
    begins: (x, y) => Math.hypot(x - ev.clientX, y - ev.clientY)
      >= (document.elementFromPoint(x, y)?.closest('tr') === tr ? SFTP_SLIP_PX : POINTER_DRAG_THRESHOLD_PX),
    onStart: () => tr.classList.add('sftp-dragging'),
    over: (x, y, beat) => sftpDragOver(drag, x, y, beat),
    cleanup: sftpClearDropMarks,
    drop: (x, y) => sftpDragDrop(drag, x, y),
  });
}

/// Where `drag` would go when it is released at (x, y): { side, dir, mark, says }, with `queue`
/// for the transfers and `mark` the element to light; { no } when that place does not take it,
/// which says why; or null.
function sftpDropTargetAt(drag, x, y) {
  const hit = document.elementFromPoint(x, y);
  const tab = sftpTab(drag.tabId);
  if (!hit || !tab || (drag.side === 'remote' && !(tab.sftpReady && tab.sessionId === drag.sessionId))) return null;
  const into = (dir, local) => sftpInText((local ? sftpLocalName(dir) : dir.split('/').filter(Boolean).pop()) || dir);
  const queue = hit.closest('#sftpQueuePanel');
  if (queue) {
    const local = drag.side === 'remote';
    const dir = !local ? sftpUploadDir(tab) : tab._localLoaded ? tab.localPath : '';
    if (!dir && !local) return null;
    return { queue: true, side: local ? 'local' : 'remote', dir, mark: queue, says: `Add to queue${dir ? `: ${local ? 'download' : 'upload'} to ${into(dir, local)}` : ''}` };
  }
  const pane = hit.closest(`#sftpPanel-${drag.tabId} .sftp-pane`);
  if (!pane) return null;
  const local = pane.classList.contains('sftp-local');
  const side = local ? 'local' : 'remote';
  if (local && drag.side === 'desktop') return { no: SFTP_DROP_WHERE };
  const here = local ? tab.localPath : sftpUploadDir(tab);
  if (!here) return null;
  const row = hit.closest('tr.sftp-entry[data-isdir="1"], tr.sftp-up, tr.sftp-node');
  const dir = !row ? here
    : row.dataset.path ?? (row.classList.contains('sftp-up') ? (local ? sftpLocalParent : sftpParent)(here)
      : (local ? joinPlatformPath : sftpJoin)(here, row.dataset.name));
  const mark = row || pane;
  const key = (path) => sftpFolderKey(path, local);
  const isOrIn = (has) => [dir, ...sftpFoldersAbove(dir, local)].some((path) => has(key(path)));
  const old = row && (local ? tab._localList : tab._remoteList).renaming();
  if (old && isOrIn((k) => k === key((local ? joinPlatformPath : sftpJoin)(here, old)))) return { no: 'This folder is about to have another name' };
  if (side !== drag.side) return { side, dir, mark, says: `${local ? 'Download' : 'Upload'} to ${into(dir, local)}` };
  // Not into the folder that they are in, nor into one of them.
  if (key(dir) === key(drag.dir)) return { no: 'Already in this folder' };
  drag.keys ||= new Set(drag.items.map((i) => key(i.path)));
  if (isOrIn((k) => drag.keys.has(k))) return { no: 'Not into itself', own: true };
  if (drag.inUse) return { no: 'The list is in this folder' };
  return { side, dir, mark, says: `Move to ${into(dir, local)}` };
}

/// What is under a drag at (x, y): `to`, its target, and `target` and `row` to tell that and the
/// row from others.
function sftpDragSees(drag, x, y) {
  const to = sftpDropTargetAt(drag, x, y);
  const tr = document.elementFromPoint(x, y)?.closest('tr');
  return { x, y, to, target: JSON.stringify(to && [to.queue, to.side, to.dir, to.no]), row: tr && (tr.dataset.path ?? tr.dataset.name ?? tr.matches('.sftp-up')) };
}

/// Rows can change by themselves under a drag, also while the pointer goes on. So the place where
/// it was last is looked at again first: `drag.came`, when another target came there, and
/// `drag.shifted`, when another row did.
function sftpDragLook(drag) {
  if (!drag.at) return;
  const { target, row } = sftpDragSees(drag, drag.at.x, drag.at.y);
  if (target !== drag.at.target) drag.came = performance.now();
  if (row !== drag.at.row) drag.shifted = performance.now();
}

/// Light the target under a drag, and at each `beat` of it scroll the list or tree whose edge it
/// is at, and open the folder of a tree that it rests on.
function sftpDragOver(drag, x, y, beat) {
  sftpDragLook(drag);
  const hit = document.elementFromPoint(x, y);
  const box = hit?.closest('.sftp-tablewrap, .sftp-tree') // or the lines under a list, which are its edge too
    || hit?.closest('.sftp-filterbar, .sftp-status')?.closest('.sftp-pane').querySelector('.sftp-tablewrap');
  drag.edge ||= {};
  if (beat && box) sftpScrollAtEdge(drag.edge, box, y);
  else if (!box) drag.edge = {};
  const node = document.elementFromPoint(x, y)?.closest(`#sftpPanel-${drag.tabId} tr.sftp-node`); // another one, when it has scrolled
  const tree = node?.closest('.sftp-tree'); // both can have a folder with the same path
  if (tree !== drag.tree || node?.dataset.path !== drag.node) Object.assign(drag, { tree, node: node?.dataset.path, since: performance.now() });
  else if (beat && node && !drag.at.to?.own && performance.now() - drag.since >= SFTP_OPEN_AT_MS) {
    drag.since = Infinity;
    const tab = sftpTab(drag.tabId);
    (node.closest('.sftp-local') ? tab._localTree : tab._remoteTree).openAt(node);
  }
  const now = sftpDragSees(drag, x, y);
  const { to } = now;
  // Scrolled by the drag itself, another target came only to a pointer that rests.
  if (now.target !== drag.at?.target) drag.rolled = x === drag.at?.x && y === drag.at.y ? performance.now() : -Infinity;
  drag.at = now;
  for (const n of document.querySelectorAll('.drop-target, .drag-over')) if (n !== to?.mark) n.classList.remove('drop-target', 'drag-over');
  to?.mark?.classList.add(to.mark.matches('tr') ? 'drop-target' : 'drag-over');
  return { ok: !!to?.mark, says: to && (to.says || to.no) };
}

function sftpClearDropMarks() {
  for (const n of document.querySelectorAll('.drop-target, .drag-over, .sftp-dragging')) {
    n.classList.remove('drop-target', 'drag-over', 'sftp-dragging');
  }
}

/// The release of a drag at (x, y). What came under the pointer by itself just now is not what
/// the user aimed at. Other rows are no reason to refuse what goes into the folder shown: files
/// may keep coming in there.
async function sftpDragDrop(drag, x, y) {
  sftpDragLook(drag);
  const to = sftpDropTargetAt(drag, x, y);
  const just = (at) => performance.now() - at < SFTP_QUEUE_AIM_MS;
  if (just(drag.came) || just(drag.rolled) || (just(drag.shifted) && to?.mark?.matches('tr'))) toast('The list moved under the pointer just then, so nothing was done.', 'warn');
  else if (to && !to.no) await sftpDropDragged(drag, to);
  else if (drag.side === 'desktop') toast(SFTP_DROP_WHERE, 'info');
}

/// What a drag released on `target` ({ side, dir, queue }) does - the same actions the menus
/// offer. Resolves once the move ran or the transfers are queued.
async function sftpDropDragged(drag, target) {
  const tab = drag && sftpTab(drag.tabId);
  if (!tab || !sftpPanelVisible(tab) || !target || !arrayOrEmpty(drag.items).length) return;
  const { items } = drag;
  if (drag.side === target.side) await sftpMove(drag, target.dir, { ask: true });
  else if (target.side === 'local') await queueDownloads(drag.tabId, items.map((i) => i.path), target.dir, !!target.queue);
  else {
    const { sessionId } = tab;
    // Onto a folder row whose name passes for another folder, it asks first.
    if (target.dir !== tab.sftpPath && sftpUnusualFolder(target.dir)) {
      if (!(await sftpAskUploadInto(target.dir, items.map((i) => i.name)))) return;
      if (!sftpSameSession(drag.tabId, tab, sessionId)) return;
    }
    await queueUploads(drag.tabId, items.map((i) => ({ local: i.path, remote: sftpJoin(target.dir, i.name) })), undefined, !!target.queue);
  }
}

// ─── files from the desktop ─────────────────────────────────────────────────

const SFTP_DROP_WHERE = 'Drop files on the server side to upload them.';

/// A place in the events of a desktop drag as one of the page. Windows gives it in pixels of the
/// screen. The others give it in those of the window, whatever the screen: only the interface
/// scale is in it.
function sftpDesktopPoint({ x, y }) {
  const by = /^Win/.test(navigator.platform) ? window.devicePixelRatio || 1 : currentUiScale() / 100;
  return [x / by, y / by];
}

let sftpDropWired = false;
/// One handler for the window, for the tab that is on screen at the time. Only onto a file panel
/// that the user can see: dropped while Keys, Settings or a dialog was in front, a file (a private
/// key, say) used to be uploaded to the active tab's server without a cue. And only while a folder
/// of the server is open to take it.
function wireSftpDrop() {
  if (sftpDropWired) return;
  sftpDropWired = true;
  const win = sftpWindow && sftpWindow.getCurrentWindow ? sftpWindow.getCurrentWindow() : null;
  if (!win || !win.onDragDropEvent) return;
  let drag = null;
  let place = []; // of the newest event
  let timer = 0;
  const hide = () => {
    if (drag) sftpClearDropMarks();
    for (const h of document.querySelectorAll('.sftp-drop-hint.dragover')) h.classList.remove('dragover');
  };
  const end = () => { hide(); clearInterval(timer); timer = 0; drag = null; };
  const over = (x, y, beat) => {
    const tab = state.sessions.get(state.activeTabId);
    // What is on the screen after that came by itself (sftpDragDrop).
    if (!sftpPanelOnScreen(tab) || !sftpUploadDir(tab)) { hide(); drag.came = performance.now(); return false; }
    if (drag.tabId !== tab.tabId) {
      hide();
      if (drag.tabId) drag.came = performance.now();
      drag.tabId = tab.tabId;
    }
    const { ok, says } = sftpDragOver(drag, x, y, beat);
    const hint = document.querySelector(`#sftpPanel-${tab.tabId} .sftp-drop-hint`);
    sftpSay(hint, ok ? `${says} (${sftpDragLabel(drag)})` : SFTP_DROP_WHERE);
    hint.classList.add('dragover');
    return true;
  };
  win.onDragDropEvent(async ({ payload: { type, paths, position } }) => {
    if (type === 'leave') { end(); return; }
    // The servers over the files make way for a file that is dragged in.
    if (type !== 'drop' && !sftpDialogOpen()) setServerDrawer(false);
    if (paths?.length || !drag) {
      drag = Object.assign(drag || {}, { side: 'desktop', items: arrayOrEmpty(paths).map((path) => ({ path, name: sftpLocalName(path) || 'file' })) });
    }
    const [x, y] = place = sftpDesktopPoint(position);
    const open = over(x, y);
    if (type !== 'drop') {
      timer ||= setInterval(() => over(...place, true), DRAG_BEAT_MS);
      return;
    }
    const dropped = drag;
    end();
    if (open) await sftpDragDrop(dropped, x, y);
    // The question has come by itself, maybe while the user was choosing the files.
    else if (sftpQuestion && dropped.items.length) toast('Nothing was added, because a question is open. Answer it, then drop the files again.', 'warn');
  });
}

// ─── moving ─────────────────────────────────────────────────────────────────

/// Move what was picked ({ tabId, side, sessionId, items }) into the folder `dest` of its side: a
/// drag onto a folder, Move to..., or a path typed as a new name, which that item has as `to`.
/// `ask` asks first - a drop can land on the wrong row; Move to... has the folder typed out
/// already. On the server only over the session the items were listed in: the question is modal,
/// not frozen, and the tab can reconnect or close meanwhile. Resolves to true when all were moved.
async function sftpMove({ tabId, side, sessionId, items }, dest, { ask } = {}) {
  const tab = sftpTab(tabId);
  if (!tab) return;
  const local = side === 'local';
  sessionId ||= tab.sessionId;
  const spell = local ? sftpLocalInText : sftpInText;
  const key = (path) => sftpFolderKey(path, local);
  const into = items.filter((i) => i.isDir && (key(dest) + '/').startsWith(key(i.path) + '/'));
  if (into.length) {
    toast(`"${sftpInText(into[0].name)}" cannot be moved into itself.`, 'err');
    return;
  }
  const moves = items.map((i) => ({ to: (local ? joinPlatformPath : sftpJoin)(dest, i.name), ...i })).filter((m) => m.to !== m.path);
  if (!moves.length) return;
  if (ask) {
    const what = moves.length === 1 ? `"${sftpInText(moves[0].name)}"` : `${moves.length} items (${sftpNameList(moves.map((m) => m.name))})`;
    const go = await confirmModal(moves.length === 1 ? 'Move item' : 'Move items', `Move ${what} ${sftpIntoFolder(dest, local)}${local ? ' on this computer' : ''}?`, 'Move', { danger: false });
    if (!go) return;
  }
  if (local ? sftpTab(tabId) !== tab : !sftpSameSession(tabId, tab, sessionId)) return;
  let ok = 0;
  const errors = [];
  const gone = [];
  for (const { path: from, to } of moves) {
    // As for a local delete: the user or a lock closed the tab, and the rest stays.
    if (local && sftpTab(tabId) !== tab) { errors.push('The tab was closed.'); continue; }
    try {
      if (local) await sftpCall('sftp_local_rename', { from, to, moves: true });
      else await sftpCall('sftp_rename', { sessionId, from, to });
      sftpLog(tabId, `Moved ${spell(from)} to ${spell(to)}`, 'ok');
      gone.push(from);
      ok++;
    } catch (e) {
      errors.push(errSpelled(e));
      sftpLog(tabId, `Could not move ${spell(from)}: ${errSpelled(e)}`, 'error');
    }
  }
  // The folders the items left and the one they went to changed; a moved
  // folder's old subtree is stale wherever it was cached.
  if (local) {
    tab._localTree.changed(dest);
    await sftpAfterLocalChange(tabId, sftpLocalParent(moves[0].path), [], gone.map(sftpLocalName));
  } else {
    await sftpAfterRemoteChange(tabId, tab, {
      dirs: [dest, ...moves.map((m) => sftpParent(m.path))],
      gone,
      trees: moves.map((m) => m.path),
    });
  }
  if (errors.length) toast((moves.length > 1 ? `${ok} moved, ${errors.length} failed: ` : '') + errors[0], 'err');
  else if (ok > 1) toast(`Moved ${ok} items ${sftpIntoFolder(dest, local)}.`, 'ok');
  return !errors.length;
}

/// Where a move goes, said so a look-alike cannot pass for another folder (a
/// folder named with two ONE DOT LEADERs read as ".." inside one long path):
/// the folder by its own name, then the folder it is in - into the folder
/// "docs" inside /home/u. Text only.
function sftpIntoFolder(dest, local) {
  if (local ? !sftpLocalHasParent(dest) : dest === '/') return `into the top folder, ${local ? sftpLocalInText(dest) : dest}`;
  const [name, dir] = local ? [sftpLocalName(dest), sftpLocalInText(sftpLocalParent(dest))]
    : [dest.split('/').filter(Boolean).pop() || dest, sftpInText(sftpParent(dest))];
  return `into the folder "${sftpInText(name)}" inside ${dir}`;
}

/// Whether the folder `dir` has a name the listing flags (sftpUnusualName).
function sftpUnusualFolder(dir) {
  const name = String(dir || '').split('/').filter(Boolean).pop();
  return name !== undefined && sftpUnusualName(name);
}

/// Before an upload into such a folder: a file dropped on " .." or on two
/// U+A4F8 - the parent folder, at a glance - would land somewhere else than
/// it seems. Resolves true to go ahead.
function sftpAskUploadInto(dir, names) {
  const what = names.length === 1 ? `"${sftpInText(names[0])}"` : `${names.length} items`;
  const name = dir.split('/').filter(Boolean).pop();
  return confirmModal('Upload into an unusual folder',
    `Upload ${what} ${sftpIntoFolder(dir)}? ${sftpUnusualNote(name)}`, 'Upload', { danger: false });
}

/// Move to... (the menu of a row and of a folder in a tree): the same move as a drag onto a folder,
/// with the destination typed - for a single pointer, no dragging (SC 2.5.7). `picked`: sftpPick.
function sftpMoveToPrompt(picked) {
  if (!picked) return;
  const { dir, items } = picked;
  const local = picked.side === 'local';
  const title = items.length === 1 ? `Move "${sftpInText(items[0].name)}"` : `Move ${items.length} items`;
  promptModal(title, `Move to this folder on ${local ? 'this computer' : 'the server'}:`, dir, (input) => {
    const typed = String(input || '').trim();
    const dest = local ? sftpNormalizeLocalPath(typed, dir) : sftpUiNormalizeRemotePath(typed)?.path;
    if (!dest) { toast(local ? 'Type the folder\'s full path.' : 'Type the folder\'s full path, starting with /.', 'err'); return; }
    if (sftpFolderKey(dest, local) !== sftpFolderKey(dir, local)) sftpMove(picked, dest);
  });
}

// ─── comparing the two lists ────────────────────────────────────────────────
//
// While a tab compares (tab.compare, 'size' or 'mtime'), its lists stand side by side with
// equal names on one line (sftpListsBeside), and a file that differs has a mark. The tab begins
// with the mode used last, the setting sftpCmpMode; '' is off.

/// Times that are no further apart are the same: a server may leave out the seconds.
const SFTP_SAME_TIME_MS = 60 * 1000;

/// What the entry `e` is beside the one of the same name on the other side (SFTP_MARKS). Of
/// folders and links only the name counts: the time of a folder is that of the last change of
/// its list of names, and what a link leads to is not known.
function sftpKindBySize(e, other) {
  if (!other) return 'only';
  if (e.isLink || other.isLink || (e.isDir && other.isDir)) return '';
  return !e.isDir && !other.isDir && e.size === other.size ? 'same' : 'diff';
}
/// The same by time. The size tells of files with the same time, or when a side does not know one.
function sftpKindByTime(e, other) {
  const kind = sftpKindBySize(e, other);
  if (!['same', 'diff'].includes(kind) || e.isDir || other.isDir || !e.modifiedMs || !other.modifiedMs) return kind;
  const later = e.modifiedMs - other.modifiedMs;
  return Math.abs(later) <= SFTP_SAME_TIME_MS ? kind : later > 0 ? 'newer' : 'older';
}

const sftpCmpModeOf = (tabId) => sftpTab(tabId)?.compare || null;

/// Compare the lists of a tab from now on, or no more, as `tab.compare` has it: not before both
/// are there.
function sftpCompare(tabId) {
  const tab = sftpTab(tabId);
  const now = tab.compare && tab.dualPane && tab._entries && tab._localLoaded;
  tab._beside?.(now ? { kind: tab.compare === 'size' ? sftpKindBySize : sftpKindByTime, hideSame: !!sftpLayout.closed.same } : null);
}

/// Off, by size, by time, off: the button and Ctrl+O.
async function sftpCmpToggle(tabId) {
  const tab = sftpTab(tabId);
  if (!tab) return;
  if (!tab.dualPane) {
    toast('Open the local files first (Local): comparing needs both lists.', 'info');
    return;
  }
  const was = tab.compare;
  const next = !was ? 'size' : was === 'size' ? 'mtime' : null;
  const show = (mode) => {
    tab.compare = mode;
    sftpPaintToolbar(tabId);
    sftpCompare(tabId);
  };
  show(next);
  const says = (mode) => (mode ? `Comparing the two lists by ${mode === 'size' ? 'size' : 'time'}` : 'Comparison off');
  sftpLog(tabId, says(next));
  // One that cannot be saved is taken back, with a message (sftpSaveSetting).
  sftpSaveSetting('sftpCmpMode', next || '', () => {
    if (sftpTab(tabId) !== tab || tab.compare !== next) return;
    show(was);
    sftpLog(tabId, `Could not save the comparison setting. ${says(was)} again`, 'error');
  });
}

/// The saved mode, for a tab whose two sides show: when its panel is built, and when the local
/// side opens (toggleDualPane).
function sftpCmpApplyPersisted(tabId) {
  const tab = sftpTab(tabId);
  const saved = state.settings?.sftpCmpMode;
  tab.compare = tab.dualPane && ['size', 'mtime'].includes(saved) ? saved : null;
  sftpPaintToolbar(tabId);
  sftpCompare(tabId);
}

/// Hide the identical files of compared lists, or show them. A tab in the background takes it
/// over when it is shown (applySftpDualChrome).
function sftpToggleSame(tabId) {
  sftpLayout.closed.same = !sftpLayout.closed.same;
  sftpKeepLayout();
  sftpCompare(tabId);
}

// ─── synchronized browsing ──────────────────────────────────────────────────
//
// While it is on, a folder that is opened on one side opens on the other too, and so does the way
// up: by the name of the folder from where the two sides are, not by a mapping of paths. For a
// folder that one side does not have, it asks whether to make it (sftpSyncMake).

const sftpSyncTabs = new Set(); // tabIds with synchronized browsing ON

function sftpSyncIsOn(tabId) {
  return sftpSyncTabs.has(tabId);
}

async function sftpSyncToggle(tabId) {
  const tab = sftpTab(tabId);
  if (!tab) return;
  if (!tab.dualPane) {
    toast('Open the local files first (Local): synchronized browsing needs both lists.', 'info');
    return;
  }
  if (sftpSyncTabs.has(tabId)) {
    sftpSyncTabs.delete(tabId);
    sftpLog(tabId, 'Synchronized browsing off');
  } else {
    // Not by the paths: the folder in which a side should begin can be gone.
    if (!tab._localLoaded || !tab._entries) {
      toast('Both panes must finish loading before enabling sync.', 'info');
      return;
    }
    sftpSyncTabs.add(tabId);
    // The local folder spelled out too: a download keeps the name the server
    // gave it.
    sftpLog(tabId, `Synchronized browsing on: ${sftpLocalInText(tab.localPath)} with ${sftpInText(tab.sftpPath)}`);
  }
  sftpPaintToolbar(tabId);
}

/// True if sync should mirror this tab right now (pane open, both sides
/// loaded, sync enabled).
function sftpSyncActive(tabId) {
  const tab = sftpTab(tabId);
  return !!(tab && tab.dualPane && sftpSyncTabs.has(tabId) && tab.localPath && tab.sftpPath);
}

/// With synchronized browsing a folder was opened that `side` does not have: ask whether to make
/// it, `path`. True once it is there, or synchronized browsing was switched off for it. Else both
/// sides stay where they are. No question comes when the user has gone to another tab or view by
/// then: it would seem to be about the server that is in front.
async function sftpSyncMake(tabId, side, path) {
  const tab = sftpTab(tabId);
  if (!sftpPanelInView(tab)) return false;
  const local = side === 'local';
  const { sessionId } = tab;
  const dir = local ? tab.localPath : tab.sftpPath;
  const folder = local ? sftpLocalInText(path) : sftpInText(path);
  const go = await confirmModal('Create the folder?', `There is no folder ${folder} on ${local ? 'this computer' : 'the server'}. Create it and open it on both sides?`,
    'Create folder', { danger: false, other: 'Open without Sync' });
  if (!go || !sftpSameSession(tabId, tab, sessionId)) return false;
  if (go === 'other') {
    if (sftpSyncIsOn(tabId)) sftpSyncToggle(tabId);
    return true;
  }
  try {
    await (local ? sftpCall('sftp_local_mkdir', { path }) : sftpCall('sftp_mkdir', { sessionId, path }));
  } catch (e) {
    sftpFailed(tabId, `Could not create folder ${folder}`, e);
    return false;
  }
  sftpLog(tabId, `Created folder ${folder}`, 'ok');
  if (!local) sftpCacheInvalidate(tab, dir);
  (local ? tab._localTree : tab._remoteTree).changed(dir);
  return true;
}

/// Open the remote folder `to.path` and, with it, `to.localPath`, both called `name`. The local
/// one is looked for first. Neither side moves unless both can, nor when the user went elsewhere
/// meanwhile (`overtaken`).
async function sftpSyncRemoteNav(tabId, name, to, overtaken) {
  const tab = sftpTab(tabId);
  try {
    await sftpCall('sftp_local_list', { path: to.localPath });
  } catch (e) {
    if (overtaken()) return;
    if (tab._localEntries.some((x) => x.name === name)) { // it is there: a file, or not to be read
      sftpListingFailed(tabId, sftpLocalInText(to.localPath), e);
      return;
    }
    if (!(await sftpSyncMake(tabId, 'local', to.localPath))) return;
  }
  if (!overtaken()) return refreshSftpPanel(tabId, sftpSyncIsOn(tabId) ? to : { path: to.path }); // it may have been switched off
}

/// The folder `name` of the local list is opened: with synchronized browsing the remote one of that
/// name too, which is looked for in the remote list. False when the local side is to go alone.
async function sftpSyncLocalNav(tabId, name, overtaken) {
  if (!sftpSyncActive(tabId)) return false;
  const tab = sftpTab(tabId);
  const [path, localPath] = [sftpJoin(tab.sftpPath, name), joinPlatformPath(tab.localPath, name)];
  if (!(tab._entries || []).some((e) => e.name === name) && !(await sftpSyncMake(tabId, 'remote', path))) return true;
  if (overtaken()) return true;
  if (!sftpSyncIsOn(tabId)) return false;
  refreshSftpPanel(tabId, { path, localPath });
  return true;
}

/// What the end of the tab's session stops besides its shell, in words for the question
/// before Disconnect, Restart or the close of the tab, or ''. A lock can have left files of
/// the server on a connection without a tab: they stop with the last tab of that server.
function sftpCutOff(tab) {
  const last = ![...state.sessions.values()].some((t) => t !== tab && t.serverId === tab.serverId && window.tabSessionLive(t.tabId));
  const ours = (j) => sftpQueueEnds(j).some(([server, session]) => session === tab.sessionId || (last && server === tab.serverId));
  const moving = [...queueJobs.values()].filter((j) => (sftpQueueIsGoing(j) || j.state === 'asking') && ours(j)).length;
  const open = tab._edits ? tab._edits.size : 0;
  return [moving && `${plural(moving, 'transfer')} will pause until you resume ${moving === 1 ? 'it' : 'them'}`,
    open && `${plural(open, 'file')} open for editing will no longer be saved to the server`].filter(Boolean).join(', and ');
}

// ─── exports ────────────────────────────────────────────────────────────────

window.toggleSshSftpMode = toggleSshSftpMode;
window.refreshSftpPanel = refreshSftpPanel;
window.showSshForTab = showSshForTab;
window.showSftpForTab = showSftpForTab;
window.showSplitForTab = showSplitForTab;
window.setSessionMode = setSessionMode;
window.clearSplit = clearSplit;
window.sftpCutOff = sftpCutOff;
window.sftpLocalStart = sftpLocalStart;
window.sftpSayDropped = sftpSayDropped;
window.sftpFocusList = sftpFocusList;
window.sftpPaintConnection = sftpPaintConnection;
window.sftpQueueDownloads = queueDownloads;
window.renderQueuePanel = renderQueuePanel;
window.sftpQuestionForget = sftpQuestionForget;
window.sftpLog = sftpLog;
window.sftpCmpToggle = sftpCmpToggle;
window.sftpApplyHidden = sftpApplyHidden;
window.sftpApplyLayout = sftpApplyLayout;
window.sftpSyncToggle = sftpSyncToggle;
sftpLayout = sftpReadLayout();
