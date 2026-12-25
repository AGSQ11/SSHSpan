#!/usr/bin/env node
/*
 * SFTP file browser regression checks, driven through the REAL page
 * (index.html and every script it loads) in headless Chromium against a stub
 * Tauri IPC (scripts/lib/renderer-harness.js) plus the fake remote and local
 * file systems installed below.
 *
 * Nothing here re-implements production logic: the stub answers invoke() the
 * way the Rust commands do (sftp_list_dir echoes the path it was given, a
 * missing folder fails like read_dir, sftp_queue_list answers by EMITTING the
 * queue snapshot as emit_queue does) and every assertion is about what the
 * page shows or which IPC commands it sends.
 *
 * What it pins (flaw audit 2026-10-09, unit JU1 - finding ids in each title):
 *   - navigation is transactional and sequenced: a failed or overtaken listing
 *     never moves the tab; the path box follows; `.`/`..` are resolved;
 *   - the selection is only ever what is on screen in the current folder;
 *   - the transfer queue patches rows in place (a click survives progress),
 *     never loops on sftp_queue_list, never hides running jobs and has a
 *     bucket for cancelled ones;
 *   - local-pane paths on Windows, conflict handling, the chmod dialog, the
 *     delete prompts, focus, keyboard shortcuts, OS drops, background tabs,
 *     search ids and edit-in-editor sync reporting;
 * and (unit JU6b):
 *   - the layout at 880x560, 1100x720 and 1600x1000: rows on screen with an
 *     empty queue, a queue whose actions stay reachable (on any fonts), Split
 *     inside its column, the items of More, working splitters, single-line
 *     rows;
 *   - pointer-event drag and drop (HTML5 drops never reach the page on
 *     Windows - A3-23), Escape to cancel, and the menu alternatives;
 *   - one sftp_open per tab, the edit-conflict prompt, settings that revert
 *     when they cannot be saved, caches dropped for the folder that changed;
 * and both file lists (sftp-list.js), with real keys, clicks and drags: moving
 * and selecting, the '..' row, sorting, sending the selection, links, a folder
 * of 20,000 files, and what assistive tools are told. What both lists do is
 * checked by one scenario that runs on either side (PANES);
 * and the screen of Files and Split ("files screen: ..."), mostly with real
 * sessions: its frame, the servers as a drawer, the rail, the toolbar, the path
 * boxes with their folders, the status lines, how much of the lists is on screen,
 * and that every control can be reached, from 440x280 to 1600x1000;
 * and the table of transfers ("transfers: ..."): its order, what an event changes,
 * clicks and focus while rows move, the counts, the message at the end, long paths,
 * that it fits in every window, and work with several transfers at once: selecting,
 * the menu, Delete, Cancel all and Retry all;
 * and the files of a server whose connection ends, comes back or is only being made
 * ("connection: ..."): "Open files", the line with Reconnect, that nothing goes to the
 * server without a session, the local side, the focus, and the last folders of a
 * server, which are stored, and can be gone;
 * and the message log ("message log: ..."): what is said of a connection, a folder, a
 * transfer and an action that fails, and reading, selecting and copying it while lines
 * come;
 * and the layout ("layout: ..."): that the borders, what is switched off and the order of
 * the lists are the same after a restart, in a smaller window and in another tab, and what
 * damaged values and a refused save do;
 * and the columns ("columns: ..."): their borders, their menu, the keys for them, which are
 * shown in a window of any width, the types and the icons, and what is there after a restart.
 *
 * Run with `npm run test:sftp`. Needs playwright (see check-renderer-ui.js);
 * without it this skips with exit 0. `--only <text>` runs the scenarios whose
 * title contains <text>; SSHSPAN_RENDERER_DIR points the run at another copy
 * of the renderer (a pristine `git archive` of an older commit, to watch these
 * checks fail where they should).
 */
'use strict';

const {
  failures, check, yes, loadChromium, rendererDir, serve, part, delay, PASSWORD, SERVER, pauseClockAhead, nextPicture,
  withApp, waitVisible, focusIs, answerConfirm, openLiveTab, afterScheduledTimers, toasts, hold, letGo,
  emulateWindowsDragDrop, mouseDrag, centreOf, hitAt,
} = require('./lib/renderer-harness');

const chromium = loadChromium();
if (!chromium) {
  console.log('playwright not installed - skipping the SFTP checks.');
  process.exit(0);
}

// ─── the fake file systems (run inside the page) ────────────────────────────

/// Installed after boot, because functions cannot travel through
/// addInitScript's argument. `spec.remote` / `spec.local` map a folder to its
/// entries: a string is a file, a string ending in '/' a folder, an object is
/// taken as it is. window.__fs stays live, so a test can change a listing, slow
/// a path down (delays), hold it until it is let go (holdPath) or make it fail
/// (errors) halfway through.
function installFs(spec) {
  const clone = (v) => JSON.parse(JSON.stringify(v));
  const F = (name, extra) => Object.assign({
    name, isDir: false, isLink: false, size: 10, modifiedMs: 1700000000000,
    permissions: 0o100644, uid: 1000, gid: 1000,
  }, extra || {});
  const D = (name, extra) => F(name, Object.assign({ isDir: true, size: 0, permissions: 0o40755 }, extra || {}));
  const entry = (e) => (typeof e !== 'string' ? e : e.endsWith('/') ? D(e.slice(0, -1)) : F(e));
  const tree = (t) => Object.fromEntries(Object.entries(t || {}).map(([p, list]) => [p, list.map(entry)]));
  const fs = window.__fs = {
    remote: tree(spec.remote), local: tree(spec.local), home: spec.home || '/home/me',
    delays: {}, errors: {}, holds: {}, modes: Object.assign({}, spec.modes), queue: [], entry,
  };
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  const R = window.__replies;
  R.sftp_list_dir = async (a) => {
    if (fs.delays[a.path]) await wait(fs.delays[a.path]);
    if (fs.holds[a.path]) await fs.holds[a.path].promise;
    if (fs.errors[a.path]) throw fs.errors[a.path];
    if (!fs.remote[a.path]) throw `List failed: No such file (${a.path})`;
    return { ok: true, entries: clone(fs.remote[a.path]), path: a.path };
  };
  R.sftp_local_list = async (a) => {
    const p = a.path || fs.home;
    if (fs.delays[p]) await wait(fs.delays[p]);
    if (fs.holds[p]) await fs.holds[p].promise;
    if (fs.errors[p]) throw fs.errors[p];
    if (!fs.local[p]) throw 'read_dir failed: The system cannot find the path specified. (os error 3)';
    return { ok: true, path: p, home: fs.home, entries: clone(fs.local[p]) };
  };
  R.sftp_queue_add = (a) => ({ ok: true, added: (a.items || []).length, warnings: [] });
  // emit_queue: the answer is an EVENT carrying the whole snapshot, delivered
  // after the command returned.
  R.sftp_queue_list = () => {
    setTimeout(() => window.__emit('sftp-queue', { jobs: clone(fs.queue) }), 0);
    return { ok: true };
  };
  R.sftp_bookmarks_list = { ok: true, bookmarks: [] };
  R.sftp_fs_info = { ok: true, supported: false };
  R.sftp_get_permissions = (a) => {
    if (fs.modes[a.path] == null) throw `stat failed: Permission denied (${a.path})`;
    return { ok: true, mode: fs.modes[a.path] };
  };
  R.sftp_chmod = { ok: true, changed: 1, failed: [], failedCount: 0, skippedLinks: 0 };
  R.sftp_search = { ok: true };
  R.sftp_search_cancel = { ok: true, cancelled: true };
  for (const c of ['sftp_queue_cancel', 'sftp_queue_cancel_all', 'sftp_queue_remove', 'sftp_queue_pause', 'sftp_queue_resume', 'sftp_queue_resume_all',
    'sftp_queue_retry', 'sftp_queue_pause_all', 'sftp_queue_clear_finished', 'sftp_remove', 'sftp_rename',
    'sftp_mkdir', 'sftp_touch', 'sftp_local_remove', 'sftp_local_mkdir', 'sftp_local_rename',
    'sftp_close_edit', 'sftp_close', 'sftp_keepalive_start', 'system_open_external']) {
    R[c] = { ok: true };
  }
}

// ─── helpers ────────────────────────────────────────────────────────────────

/// A fresh app with the fake file systems in place.
async function withFiles(browser, server, spec, title, fn) {
  const o = spec.app || {};
  await withApp(browser, server, Object.assign({ dragDrop: true }, o, { settings: Object.assign({ sftpDualPane: '0' }, o.settings) }), title, async (app) => {
    await app.page.evaluate(installFs, spec);
    await fn(app);
  });
}

/// A session tab on its file surface, built and listed the way the app does it
/// (setSessionMode: queue events wired, activateSessionSurface -> showSftpForTab,
/// then the first listing).
async function openFilesTab(page, o = {}) {
  const [opened, frame] = await page.evaluate(async (opt) => {
    const tabId = opt.tabId || 't1';
    const tab = Object.assign({
      tabId, sessionId: 'sess-' + tabId, serverId: 'srv-' + tabId, serverName: 'host-' + tabId,
      host: '10.0.0.1', port: 22, mode: 'sftp', sftpReady: true, sftpPath: '/home/u', ended: false,
    }, opt.tab || {});
    if (tab._startPath === undefined) tab._startPath = tab.sftpPath; // the folder that sftp_open says
    state.sessions.set(tabId, tab);
    if (state.view !== 'connect') await switchView('connect');
    wireQueueEvents();
    activateSessionSurface(tabId);
    const files = (opt.tab && opt.tab.mode) !== 'ssh';
    if (files) await refreshSftpPanel(tabId);
    return [tabId, document.getElementById('app').classList.contains('files-mode') === files];
  }, o);
  if (!frame) throw new Error('openFilesTab: #app has the class files-mode for the shell, or not for the files');
  return opened;
}

const rowNames = (page, tabId) => page.evaluate((t) =>
  [...document.querySelectorAll(`#sftpTbody-${t} tr.sftp-entry`)].map((r) => r.dataset.name), tabId || 't1');
const localRowNames = (page, tabId) => page.evaluate((t) =>
  [...document.querySelectorAll(`#sftpLocalTbody-${t} tr.sftp-entry`)].map((r) => r.dataset.name), tabId || 't1');
/// The path as the box of a side shows it.
const pathOf = (page, side) => page.inputValue(side === 'local' ? '#sftpLocalPath-t1' : '#sftpPath-t1');
/// Whether a button of the toolbar is pressed. A button that is missing, or has
/// no such state, is an error.
const pressed = (page, name, tabId) => page.evaluate((s) => {
  const is = document.querySelector(s).getAttribute('aria-pressed');
  if (is !== 'true' && is !== 'false') throw new Error(`${s}: aria-pressed is ${is}`);
  return is === 'true';
}, `#sftpPanel-${tabId || 't1'} .sftp-tb-${name}`);
const tabField = (page, field, tabId) => page.evaluate(({ f, t }) => {
  const v = state.sessions.get(t)[f];
  return v instanceof Set ? [...v].sort() : v;
}, { f: field, t: tabId || 't1' });
const menuItems = (page) => page.evaluate(() => {
  const m = document.getElementById('keyConnectMenu');
  return m ? [...m.querySelectorAll('.ctx-item')].map((b) => b.textContent.trim()) : null;
});
const clickMenuItem = (page, label) => page.evaluate((l) => {
  const b = [...document.querySelectorAll('#keyConnectMenu .ctx-item')].find((x) => x.textContent.trim() === l);
  if (!b) return false;
  b.click();
  return true;
}, label);
/// The items of More, as they read at first.
const MORE = ['Upload files...', 'New folder on the server...', 'New file on the server...', 'Keep file times when files are transferred',
  'Columns... of the remote list', 'Speed limit... in Settings', 'Search keys, servers and actions...'];
const moreItems = async (page) => { await page.click('#sftpPanel-t1 .sftp-tb-more'); return menuItems(page); };
/// Choose an item of More; false when there is no such item.
const chooseMore = async (page, label) => { await moreItems(page); return clickMenuItem(page, label); };
const clearToasts = (page) => page.evaluate(() => { for (const t of document.querySelectorAll('#toast .toast-item')) t.remove(); });
/// Fire a pointer gesture at a row through the page (it bubbles to the
/// delegated listeners exactly like a real one).
const rowEvent = (page, type, name, o) => page.evaluate(({ type: ty, name: n, o: opt }) => {
  const sel = `#${opt.local ? 'sftpLocalTbody-' : 'sftpTbody-'}${opt.tab || 't1'} tr.sftp-entry`;
  const row = [...document.querySelectorAll(sel)].find((r) => r.dataset.name === n);
  if (!row) return false;
  row.dispatchEvent(new MouseEvent(ty, Object.assign({ bubbles: true, cancelable: true, clientX: 300, clientY: 300 }, opt.init || {})));
  return true;
}, { type, name, o: o || {} });
const queueAdds = async (app) => (await app.calls('sftp_queue_add')).map((c) => c.args);
/// The activity log's lines (of tab t1 unless named), without their times.
const logOf = (page, tabId) => page.evaluate((t) => (state.sessions.get(t).log || []).map((l) => l.textContent.replace(/^\S+ /, '')), tabId || 't1');
/// A name the way a sentence quotes it: spelled out, between U+2068 and U+2069.
const inText = (shown) => '\u2068' + shown + '\u2069';
const settle = (page, ms) => page.waitForTimeout(ms || 120);

// ─── scenarios ──────────────────────────────────────────────────────────────

const REMOTE_TREE = {
  '/': ['etc/', 'home/', 'srv/', 'var/'],
  '/home/u': ['secret/', 'slow/', 'fast/', 'notes.txt'],
  '/home/u/secret': ['private.key'],
  '/home/u/slow': ['file-in-slow.txt'],
  '/home/u/fast': ['file-in-fast.txt'],
  '/srv': ['api/', 'in-srv.txt'],
  '/srv/api': ['releases/'],
  '/srv/api/releases': ['v1.tar'],
  '/etc': ['nginx/'],
  '/etc/nginx': ['in-nginx.txt'],
  '/var': ['www/', 'in-var.txt'],
  '/var/www': ['index.html'],
  '/a/c/d': ['deep.txt'],
};
const HOME_ONLY = { '/home/me': [] };

/// Type a path into the remote path field and press Enter, as a user does.
async function typePath(page, value, tabId) {
  const t = tabId || 't1';
  await page.fill(`#sftpPath-${t}`, value);
  await page.press(`#sftpPath-${t}`, 'Enter');
}

/// A3-04 / A3-09 / A3-15 / A3-16: the tab only moves to a folder whose listing
/// arrived, the newest request wins, and the path box follows.
async function scenarioNavigation(browser, server) {
  const spec = { remote: REMOTE_TREE, local: HOME_ONLY };

  await withFiles(browser, server, spec, 'A3-04 failed folder open', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.evaluate(() => { window.__fs.errors['/home/u/secret'] = 'List failed: Permission denied'; });
    await rowEvent(page, 'dblclick', 'secret');
    await settle(page, 200);
    check('A3-04 a folder that cannot be listed leaves the tab where it was', await tabField(page, 'sftpPath'), '/home/u');
    check('A3-04 the rows are still that folder\'s', await rowNames(page), ['fast', 'secret', 'slow', 'notes.txt']);
    check('A3-04 and so is the path', await pathOf(page), '/home/u');
    yes('A3-04 the reason is shown', (await toasts(page)).some((t) => /Permission denied/.test(t)));
    await rowEvent(page, 'dblclick', 'notes.txt');
    await settle(page, 900); // a download opens the local pane first
    check('A3-04 a download afterwards takes the file from the folder on screen',
      (await queueAdds(app)).map((a) => a.items.map((i) => i.remote)), [['/home/u/notes.txt']]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'A3-09 listing race', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.evaluate(() => { window.__fs.delays['/home/u/slow'] = 400; window.__fs.delays['/home/u/fast'] = 30; });
    await rowEvent(page, 'dblclick', 'slow');
    await settle(page, 100);
    await typePath(page, '/home/u/fast');
    await settle(page, 700);
    check('A3-09 a slower, older listing does not overwrite the newer navigation', await tabField(page, 'sftpPath'), '/home/u/fast');
    check('A3-09 the rows are the newer folder\'s', await rowNames(page), ['file-in-fast.txt']);
    check('A3-09 so is the path', await pathOf(page), '/home/u/fast');
    check('no page errors', app.errors, []);
  });

  // A plain refresh of the current folder - what a finished transfer, a
  // mkdir/rename/delete or showing the tab again does - must not overtake a
  // navigation that is still waiting for its listing.
  await withFiles(browser, server, spec, 'A3-09 refresh during a pending navigation', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const listedSince = async (n) => (await app.calls('sftp_list_dir')).slice(n).map((c) => c.args.path);
    await page.evaluate(() => { window.__fs.delays['/home/u/slow'] = 600; });
    let from = await app.count('sftp_list_dir');
    await rowEvent(page, 'dblclick', 'slow');
    await settle(page, 100);
    await page.evaluate(() => refreshSftpPanel('t1', { forceFresh: true }));
    await settle(page, 1500);
    check('A3-09 a refresh while a folder is opening does not cancel the opening', await tabField(page, 'sftpPath'), '/home/u/slow');
    check('A3-09 the rows are the opened folder\'s', await rowNames(page), ['file-in-slow.txt']);
    check('A3-09 the held-back refresh runs afterwards, on the opened folder', await listedSince(from), ['/home/u/slow', '/home/u/slow']);
    // The real trigger: a transfer finishing while the next folder opens (the
    // 1.5 s transfer-done ticker refreshes the tab on screen).
    await page.evaluate(() => { window.__fs.delays['/home/u/fast'] = 2000; });
    from = await app.count('sftp_list_dir');
    await typePath(page, '/home/u/fast');
    await emitJobs(page, [JOB(77, 'x.bin', 'done', { kind: 'upload', remotePath: '/home/u/slow/x.bin', bytesDone: 1000 })]);
    await page.waitForTimeout(2600);
    check('A3-09 a transfer finishing while a folder opens does not cancel the opening', await tabField(page, 'sftpPath'), '/home/u/fast');
    check('A3-09 nothing re-listed the folder being left', (await listedSince(from)).filter((p) => p !== '/home/u/fast'), []);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, {
    remote: REMOTE_TREE, local: { '/home/me': ['big/', 'x.txt'], '/home/me/big': ['inside.txt'] },
  }, 'A3-09 local refresh during a pending local navigation', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await page.evaluate(() => { window.__fs.delays['/home/me/big'] = 600; });
    await rowEvent(page, 'dblclick', 'big', { local: true });
    await settle(page, 100);
    // A remote refresh in dual mode re-lists the local pane too.
    await page.evaluate(() => refreshSftpPanel('t1', { forceFresh: true }));
    await settle(page, 1500);
    check('A3-09 a refresh while a local folder is opening does not cancel the opening', await tabField(page, 'localPath'), '/home/me/big');
    check('A3-09 the local rows are the opened folder\'s', await localRowNames(page), ['inside.txt']);
    check('no page errors', app.errors, []);
  });

  // The session dies while a folder is opening; the tab is reconnected and
  // opened again. The dead request must not hold the new session's first
  // listing (it would wait for the old request's timeout), nor speak up.
  await withFiles(browser, server, spec, 'A3-09 pending listing of a closed session', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.evaluate(() => { window.__fs.delays['/home/u/slow'] = 1500; });
    await rowEvent(page, 'dblclick', 'slow');
    await settle(page, 100);
    await page.evaluate(() => { window.__fs.errors['/home/u/slow'] = 'Session closed.'; });
    const applied = await page.evaluate(async () => {
      window.onSessionClosed('t1');
      // Reconnected (a new session id) and back on Files, as setSessionMode does.
      const t = state.sessions.get('t1');
      Object.assign(t, { sessionId: 'sess-t1-new', ended: false, sftpReady: true, mode: 'sftp', sftpPath: '/home/u' });
      activateSessionSurface('t1');
      return refreshSftpPanel('t1');
    });
    check('A3-09 the first listing after a reconnect is not held behind the dead session\'s request', applied, true);
    check('A3-09 it lists through the new session',
      (await app.calls('sftp_list_dir')).filter((c) => c.args.sessionId === 'sess-t1-new').map((c) => c.args.path), ['/home/u']);
    await page.waitForTimeout(1700);
    check('A3-09 the dead request\'s error is not shown', (await toasts(page)).filter((t) => /Session closed/.test(t)), []);
    check('A3-09 and the tab stays on the folder it reopened', await tabField(page, 'sftpPath'), '/home/u');
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'A3-15 the path box', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tab: { sftpPath: '/srv/api/releases' } });
    check('the path box starts at the tab\'s folder', await pathOf(page), '/srv/api/releases');
    await page.click(REMOTE.before);
    yes('(set-up) its drop-down has the folders above', await clickMenuItem(page, '/srv'));
    await settle(page);
    check('A3-15 a folder chosen above the present one is in the box', await pathOf(page), '/srv');
    check('A3-15 next to the right rows', await rowNames(page), ['api', 'in-srv.txt']);
    await typePath(page, '/etc/nginx');
    await settle(page);
    check('A3-15 so is one that was typed', [await pathOf(page), await rowNames(page)], ['/etc/nginx', ['in-nginx.txt']]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'A3-16 dot segments', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    check('A3-16 the path parser resolves . and ..',
      await page.evaluate(() => ['/a/b/../c/./d', '/var/www/..', '/../..', '/a/./'].map((p) => (sftpUiNormalizeRemotePath(p) || {}).path)),
      ['/a/c/d', '/var', '/', '/a']);
    await typePath(page, '/var/www/..');
    await settle(page);
    check('A3-16 a typed /var/www/.. lands in /var', await tabField(page, 'sftpPath'), '/var');
    check('A3-16 and lists /var itself', (await app.calls('sftp_list_dir')).pop().args.path, '/var');
    check('A3-16 with a path free of dots', await pathOf(page), '/var');
    await page.focus(REMOTE.list);
    await page.keyboard.press('Backspace');
    await settle(page);
    check('A3-16 Up from there goes to the real parent', await tabField(page, 'sftpPath'), '/');
    await typePath(page, '/a/b/../c/./d');
    await settle(page);
    check('A3-16 mixed segments resolve before listing', await tabField(page, 'sftpPath'), '/a/c/d');
    check('no page errors', app.errors, []);
  });
}

/// A3-05: the selection is only ever what is on screen, in this folder.
async function scenarioSelection(browser, server) {
  const remote = {
    '/home/u': ['.ssh/', '.bashrc', 'a.txt', 'b.txt', 'c.txt', 'd.txt'],
    '/a': ['index.html', 'other.html'],
    '/b': ['index.html'],
  };
  const hiddenBtn = '#sftpPanel-t1 .sftp-toolbar .sftp-tb-hidden';

  await withFiles(browser, server, { remote, local: HOME_ONLY }, 'A3-05 hidden files and the filter bar', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    check('dotfiles are listed until they are hidden', await rowNames(page), ['.ssh', '.bashrc', 'a.txt', 'b.txt', 'c.txt', 'd.txt']);
    await rowEvent(page, 'contextmenu', 'a.txt');
    await clickMenuItem(page, 'Select all');
    check('Select all takes every listed row', await tabField(page, 'sftpSelected'),
      ['.bashrc', '.ssh', 'a.txt', 'b.txt', 'c.txt', 'd.txt']);
    await page.click(hiddenBtn);
    await settle(page);
    check('A3-05 hiding dotfiles drops them from the selection', await tabField(page, 'sftpSelected'),
      ['a.txt', 'b.txt', 'c.txt', 'd.txt']);
    check('A3-05 the status line counts what is selected on screen', await statusOf(page), '4 files selected. Total size: 40 B');
    await rowEvent(page, 'contextmenu', 'a.txt');
    check('A3-05 the menu offers to delete the four visible files', (await menuItems(page) || []).filter((l) => /^Delete/.test(l)), ['Delete 4 items']);
    await clickMenuItem(page, 'Delete 4 items');
    yes('the delete prompt opens', await waitVisible(page, '#deleteModal'));
    const msg = await page.textContent('#deleteMessage');
    yes('A3-05 the delete prompt names the first items and counts the rest',
      /a\.txt/.test(msg) && /b\.txt/.test(msg) && /c\.txt/.test(msg) && /1 more/.test(msg) && !/\.ssh|\.bashrc/.test(msg), msg);
    await page.click('#deleteCancelBtn');
    check('Cancel deletes nothing', await app.count('sftp_remove'), 0);
    // The filter bar narrows the view; the selection narrows with it.
    await page.click('#sftpTbody-t1 tr.sftp-entry[data-name="b.txt"]');
    await rowEvent(page, 'contextmenu', 'b.txt');
    await clickMenuItem(page, 'Select all');
    await filterBy(page, REMOTE, 'a');
    check('the filter bar shows the matching row', await rowNames(page), ['a.txt']);
    check('A3-05 rows it hides leave the selection', await tabField(page, 'sftpSelected'), ['a.txt']);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, { remote, local: HOME_ONLY }, 'A3-05 folder change', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tab: { sftpPath: '/a' } });
    await rowEvent(page, 'click', 'index.html');
    check('a click selects the row', await tabField(page, 'sftpSelected'), ['index.html']);
    await typePath(page, '/b');
    await settle(page);
    check('A3-05 the selection does not follow a name into another folder', await tabField(page, 'sftpSelected'), []);
    check('A3-05 and no row there is highlighted',
      await page.evaluate(() => document.querySelectorAll('#sftpTbody-t1 tr.selected').length), 0);
    check('no page errors', app.errors, []);
  });
}

/// A3-07: a refresh puts the focus back on a row only when it was in the list.
async function scenarioFocus(browser, server) {
  const remote = { '/home/u': ['a.txt', 'b.txt'] };
  await withFiles(browser, server, { remote, local: HOME_ONLY }, 'A3-07 focus', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.click('#sftpTbody-t1 tr.sftp-entry[data-name="a.txt"]');
    check('a click puts the focus in the list, on that row', await focusedName(page), 'a.txt');
    await page.focus('#sftpPath-t1');
    await focusIs(page, 'sftpPath-t1');
    await page.evaluate(() => refreshSftpPanel('t1', { forceFresh: true }));
    await settle(page);
    check('A3-07 a refresh leaves the focus in the path field', await app.focused(), 'sftpPath-t1');
    await page.keyboard.press('Escape');
    await page.evaluate(() => promptModal('Rename', 'New name:', 'x', () => {}));
    await focusIs(page, 'promptInput');
    await page.evaluate(() => refreshSftpPanel('t1', { forceFresh: true }));
    await settle(page);
    check('A3-07 a refresh leaves the focus in an open dialog', await app.focused(), 'promptInput');
    await page.keyboard.press('Escape');
    // A transfer finishing in the background refreshes the listing.
    await page.focus('#sftpPath-t1');
    await focusIs(page, 'sftpPath-t1');
    await page.evaluate(() => window.__emit('sftp-queue', { jobs: [{
      id: 900, kind: 'upload', sessionId: 'sess-t1', serverId: 'srv-t1', serverName: 'host-t1',
      localPath: '/home/me/b.txt', remotePath: '/home/u/b.txt', size: 1, bytesDone: 1, state: 'done',
    }] }));
    await page.waitForTimeout(1800);
    check('A3-07 a finished transfer does not pull the focus into the list', await app.focused(), 'sftpPath-t1');
    await page.keyboard.press('Escape');
    await page.click('#sftpTbody-t1 tr.sftp-entry[data-name="b.txt"]');
    await page.evaluate(() => refreshSftpPanel('t1', { forceFresh: true }));
    await settle(page);
    check('a keyboard user in the list keeps their row across a refresh', await focusedName(page), 'b.txt');
    check('no page errors', app.errors, []);
  });
}

const WIN_LOCAL = {
  'C:\\Users\\u': ['Documents/', 'Application Data/', 'client-work/', 'notes.txt'],
  'C:\\Users\\u\\Documents': ['Projects/'],
  'C:\\Users\\u\\Documents\\Projects': ['x.txt'],
  'C:\\Users': ['u/'],
  'C:\\': ['Users/'],
};

/// Open the local pane with the Local button of the toolbar.
const openDual = async (page, tabId) => {
  const t = tabId || 't1';
  await page.click(`#sftpPanel-${t} .sftp-tb-local`);
  await settle(page, 200);
  if (!(await page.isVisible(`#sftpLocalPane-${t}`))) throw new Error('openDual: the local pane is not open');
};
const localUp = async (page) => {
  await page.focus(LOCAL.list);
  await page.keyboard.press('Backspace'); // nothing at a root, which has no ".."
  await settle(page, 150);
};

/// A3-17 / A3-18 / A3-29: the local pane on Windows and its delete prompt.
async function scenarioLocalPane(browser, server) {
  const remote = { '/home/u': ['a.txt', 'b.txt'] };

  await withFiles(browser, server, { remote, local: WIN_LOCAL, home: 'C:\\Users\\u' }, 'A3-17 Windows paths', async (app) => {
    const { page } = app;
    check('A3-17 the parent of a Windows path keeps the drive and both separators count',
      await page.evaluate(() => (typeof sftpLocalParent !== 'function' ? 'missing' : [
        'C:\\Users\\u', 'C:\\Users', 'C:\\', 'C:\\Users\\u/Documents', 'C:/Users/u', '\\\\nas\\share\\dir',
        '/home/u', '/home', '/',
      ].map((p) => sftpLocalParent(p)))),
      ['C:\\Users', 'C:\\', 'C:\\', 'C:\\Users\\u', 'C:\\Users', '\\\\nas\\share\\', '/home', '/', '/']);
    // Typed into the path box, in a folder of Linux and in one of Windows.
    const typed = ['//home/x', 'C:', 'C:/a/../b', '\\\\nas\\share\\x\\..', '/a/..', '/home/we\\ird', '/a/./b//c/', 'a\\b', 'a/b', '..', '\\\\nas'];
    const resolved = (here) => page.evaluate(([list, h]) => list.map((p) => sftpNormalizeLocalPath(p, h)), [typed, here]);
    check('a typed local path is resolved, and one that is not a full path is refused', await resolved('/home/me'),
      ['/home/x', 'C:\\', 'C:\\b', '\\\\nas\\share\\', '/', '/home/we\\ird', '/a/b/c', null, null, null, null]);
    check('two slashes begin a share on Windows only', (await resolved('C:\\Users'))[0], '\\\\home\\x\\');
    await openFilesTab(page);
    await openDual(page);
    check('the local pane opens at home', await tabField(page, 'localPath'), 'C:\\Users\\u');
    await rowEvent(page, 'dblclick', 'Documents', { local: true });
    await settle(page, 150);
    check('A3-17 a double-click descends with the path\'s own separator', await tabField(page, 'localPath'), 'C:\\Users\\u\\Documents');
    await rowEvent(page, 'dblclick', 'Projects', { local: true });
    await settle(page, 150);
    const ups = [];
    for (let i = 0; i < 5; i++) { await localUp(page); ups.push(await tabField(page, 'localPath')); }
    check('A3-17 Up walks back to the drive root and stays there', ups,
      ['C:\\Users\\u\\Documents', 'C:\\Users\\u', 'C:\\Users', 'C:\\', 'C:\\']);
    const asked = (await app.calls('sftp_local_list')).map((c) => c.args.path);
    const malformed = (p) => (p.includes('\\') && p.includes('/')) || /^\/[A-Za-z]:/.test(p) || /^[A-Za-z]:$/.test(p);
    check('A3-17 no listing was ever asked for a mixed, slash-prefixed or drive-relative path',
      asked.filter(malformed), []);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, { remote, local: { '/home/me': [], '/home': ['me/'], '/': ['home/'] } }, 'A3-17 POSIX root', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    const ups = [];
    for (let i = 0; i < 3; i++) { await localUp(page); ups.push(await tabField(page, 'localPath')); }
    check('A3-17 on Linux, Up reaches / and stays there instead of jumping home', ups, ['/home', '/', '/']);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, { remote, local: WIN_LOCAL, home: 'C:\\Users\\u' }, 'A3-18 local listing error', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await page.evaluate(() => { window.__fs.errors['C:\\Users\\u\\Application Data'] = 'read_dir failed: Access is denied. (os error 5)'; });
    const before = await app.count('sftp_local_list');
    const rows = await localRowNames(page);
    await rowEvent(page, 'dblclick', 'Application Data', { local: true });
    await settle(page, 200);
    check('A3-18 an unreadable folder keeps the local pane where it was', await tabField(page, 'localPath'), 'C:\\Users\\u');
    check('A3-18 it does not fall back to home', (await app.calls('sftp_local_list')).slice(before).map((c) => c.args.path),
      ['C:\\Users\\u\\Application Data']);
    yes('A3-18 and says why', (await toasts(page)).some((t) => /Access is denied/.test(t)));
    check('the rows are unchanged', await localRowNames(page), rows);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, {
    remote, local: WIN_LOCAL, home: 'C:\\Users\\u', app: { settings: { 'sftpLocalDir:srv-t1': 'D:\\gone' } },
  }, 'A3-18 stale remembered folder', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    check('a remembered folder that no longer exists still opens home', await tabField(page, 'localPath'), 'C:\\Users\\u');
    yes('A3-18 and the log says which folder was missing', (await logOf(page)).some((l) => /D:\\gone.* is not available, showing your home folder instead/.test(l)), JSON.stringify(await logOf(page)));
    yes('A3-18 and so does a message', (await toasts(page)).some((t) => /D:\\gone.* is not available, showing your home folder instead/.test(t)), JSON.stringify(await toasts(page)));
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, { remote, local: WIN_LOCAL, home: 'C:\\Users\\u' }, 'A3-29 delete prompts', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const deleteRemote = async (name) => {
      await rowEvent(page, 'contextmenu', name);
      await clickMenuItem(page, 'Delete');
    };
    await deleteRemote('a.txt');
    yes('a remote delete asks', await waitVisible(page, '#deleteModal'));
    yes('A3-29 the opt-out names the remote side', /remote/i.test(await page.textContent('#deleteModal label')),
      await page.textContent('#deleteModal label'));
    // The option is the app's toggle chip (A1-33): the box itself is hidden,
    // the chip is what is clicked.
    await page.click('#deleteModal .toggle-chip');
    yes('the opt-out is ticked', await page.isChecked('#deleteSkipSession'));
    await page.click('#deleteYesBtn');
    await settle(page, 200);
    check('the remote file is deleted', (await app.calls('sftp_remove')).map((c) => c.args.path), ['/home/u/a.txt']);
    await openDual(page);
    await rowEvent(page, 'contextmenu', 'client-work', { local: true });
    await clickMenuItem(page, 'Delete');
    yes('A3-29 a local delete still asks after "don\'t ask again" on a remote one', await waitVisible(page, '#deleteModal'));
    yes('A3-29 and its opt-out names the local side', /local/i.test(await page.textContent('#deleteModal label')),
      await page.textContent('#deleteModal label'));
    await page.click('#deleteCancelBtn');
    await settle(page);
    check('A3-29 nothing local was removed', await app.count('sftp_local_remove'), 0);
    await deleteRemote('b.txt');
    await settle(page, 200);
    yes('the remote opt-out still holds for remote deletes', !(await app.open('deleteModal')));
    check('so the second remote file went at once', (await app.calls('sftp_remove')).map((c) => c.args.path), ['/home/u/a.txt', '/home/u/b.txt']);
    check('no page errors', app.errors, []);
  });
}

/// A3-06 / A3-19 / A5-47 and the missing-dialog leftover: transfer conflicts.
async function scenarioConflicts(browser, server) {
  const remote = { '/home/u': ['a.txt', 'Readme.md'], '/srv': ['a.txt', 'a (1).txt'] };

  await withFiles(browser, server, { remote, local: { '/home/me': ['a.txt', 'a (1).txt'] } }, 'A3-06 rename picks a free name', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tab: { sftpPath: '/srv' } });
    await page.evaluate(() => { window.__q = queueUploads('t1', [{ local: '/tmp/a.txt', remote: '/srv/a.txt' }]); });
    yes('an existing target asks', await waitVisible(page, '#conflictModal'));
    await page.check('#conflict-0-rename');
    await page.click('#conflictApplyBtn');
    await settle(page, 200);
    check('A3-06 Rename skips a name that is already taken in the folder',
      (await queueAdds(app)).map((a) => a.items.map((i) => i.remote)), [['/srv/a (2).txt']]);
    await page.evaluate(() => { state.settings.sftpConflictUpload = 'rename'; });
    await page.evaluate(() => queueUploads('t1', [
      { local: '/tmp/x/a.txt', remote: '/srv/a.txt' },
      { local: '/tmp/y/a.txt', remote: '/srv/a.txt' },
      { local: '/tmp/a (2).txt', remote: '/srv/a (2).txt' },
    ]));
    await settle(page, 200);
    check('A3-06 renames in one batch avoid each other and the batch\'s own new files',
      (await queueAdds(app)).pop().items, [
        { local: '/tmp/x/a.txt', remote: '/srv/a (3).txt', onExists: 'ask' },
        { local: '/tmp/y/a.txt', remote: '/srv/a (4).txt', onExists: 'ask' },
        { local: '/tmp/a (2).txt', remote: '/srv/a (2).txt', onExists: 'ask' },
      ]);
    await page.evaluate(() => { state.settings.sftpConflictDownload = 'rename'; });
    await openDual(page);
    await page.evaluate(() => queueDownloads('t1', ['/srv/a.txt']));
    await settle(page, 300);
    check('A3-06 a renamed download skips the names already in the local folder',
      (await queueAdds(app)).pop().items, [{ remote: '/srv/a.txt', onExists: 'ask', localName: 'a (2).txt' }]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, { remote, local: { 'C:\\dl': ['README.md'] }, home: 'C:\\dl' }, 'A3-19 / A5-47 Windows case', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await page.evaluate(() => { window.__d = queueDownloads('t1', ['/home/u/Readme.md']); });
    yes('A3-19 a download that differs only in case from a local file asks first on Windows',
      await waitVisible(page, '#conflictModal'));
    check('A5-47 every conflicting file starts on Skip',
      await page.evaluate(() => [...document.querySelectorAll('#conflictList input[type="radio"]:checked')].map((r) => r.value)), ['skip']);
    yes('A5-47 Cancel has the focus', await focusIs(page, 'conflictCancelBtn'));
    await page.keyboard.press('Enter');
    await settle(page, 200);
    yes('A5-47 a reflexive Enter cancels the batch', !(await app.open('conflictModal')));
    check('A5-47 and nothing is queued', await queueAdds(app), []);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, { remote, local: { '/home/me/dl': ['README.md'] }, home: '/home/me/dl' }, 'A3-19 Linux case', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await page.evaluate(() => queueDownloads('t1', ['/home/u/Readme.md']));
    await settle(page, 300);
    yes('a Linux folder keeps Readme.md and README.md apart (no prompt)', !(await app.open('conflictModal')));
    check('and the download is queued', (await queueAdds(app)).map((a) => a.items.map((i) => i.remote)), [['/home/u/Readme.md']]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, { remote, local: HOME_ONLY }, 'conflict dialog missing', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tab: { sftpPath: '/srv' } });
    await page.evaluate(() => document.getElementById('conflictModal').remove());
    await page.evaluate(() => queueUploads('t1', [{ local: '/tmp/a.txt', remote: '/srv/a.txt' }]));
    await settle(page, 200);
    check('with the conflict dialog missing nothing is overwritten', await queueAdds(app), []);
    yes('and the user is told the transfer was cancelled', (await toasts(page)).some((t) => /cancel/i.test(t)));
    check('no page errors', app.errors, []);
  });
}

/// A3-20: the permissions dialog.
async function scenarioChmod(browser, server) {
  const remote = { '/srv': ['shared/', 'other/', 'a.txt', 'b.sh', 'nostat.txt'] };
  const modes = { '/srv/shared': 0o42775, '/srv/other': 0o40755, '/srv/a.txt': 0o100644, '/srv/b.sh': 0o100755 };
  await withFiles(browser, server, { remote, modes, local: HOME_ONLY }, 'A3-20 chmod dialog', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tab: { sftpPath: '/srv' } });
    const open = async (paths) => {
      await page.evaluate((p) => openChmodDialog('t1', p, { name: p[0].split('/').pop() }), paths);
      await waitVisible(page, '#chmodModal');
      await settle(page, 150);
    };
    const lastChmod = async () => (await app.calls('sftp_chmod')).map((c) => c.args);
    const apply = async () => { await page.click('#chmodApplyBtn'); await settle(page, 200); };

    await open(['/srv/shared']);
    check('A3-20 setuid/setgid/sticky bits show in the numeric value', await page.inputValue('#chmodOctal'), '2775');
    yes('A3-20 the dialog says that three typed digits clear them', /three digits/i.test(await page.textContent('#chmodModal')));
    await apply();
    check('A3-20 and are kept when applying', (await lastChmod()).pop().mode, 0o2775);

    // Recursive: the backend applies ONE mode to everything it walks, so the
    // folder's setgid must reach the folders only, never the files.
    let since = (await lastChmod()).length;
    await open(['/srv/shared']);
    await page.click('#chmodModal label:has(#chmodRecurse)'); // the input itself takes no pointer events
    await apply();
    // Folders first: that call is what restores traversal of a tree the owner
    // cannot enter (a 2664 folder), so the files call can then reach the files.
    check('A3-20 a recursive chmod gives setgid to the folders, then plain bits to the files',
      (await lastChmod()).slice(since).map((a) => [a.path, a.mode, a.recursive, a.applyTo]),
      [['/srv/shared', 0o2775, true, 'dirs'], ['/srv/shared', 0o775, true, 'files']]);

    since = (await lastChmod()).length;
    await open(['/srv/shared']);
    await page.click('#chmodModal label:has(#chmodRecurse)');
    await page.selectOption('#chmodApplyTo', 'files');
    await apply();
    check('A3-20 files only: no special bits at all',
      (await lastChmod()).slice(since).map((a) => [a.mode, a.recursive, a.applyTo]), [[0o775, true, 'files']]);
    await open(['/srv/other']);
    check('A3-20 Recurse starts unticked every time', await page.isChecked('#chmodRecurse'), false);
    check('A3-20 and Apply-to starts at files and directories', await page.inputValue('#chmodApplyTo'), 'all');
    await apply();
    const last = (await lastChmod()).pop();
    check('A3-20 so a later chmod is not silently recursive', { recursive: last.recursive, applyTo: last.applyTo }, { recursive: false, applyTo: 'all' });

    const before = (await lastChmod()).length;
    await open(['/srv/a.txt', '/srv/b.sh']);
    check('A3-20 with mixed modes an owner-execute box is indeterminate',
      await page.evaluate(() => document.getElementById('chmod-owner-x').indeterminate), true);
    await apply();
    check('A3-20 applying untouched mixed bits keeps each file\'s own mode',
      (await lastChmod()).slice(before).map((a) => [a.path, a.mode]), [['/srv/a.txt', 0o644], ['/srv/b.sh', 0o755]]);

    await open(['/srv/nostat.txt']);
    check('A3-20 when the current mode cannot be read, Apply is disabled instead of offering 644',
      await page.evaluate(() => document.getElementById('chmodApplyBtn').disabled), true);
    yes('A3-20 and the dialog says why', /Permission denied/.test(await page.textContent('#chmodModal')));
    await page.keyboard.press('Escape');

    await page.evaluate(() => {
      window.__replies.sftp_chmod = { ok: true, changed: 3, failed: ['/srv/shared/x: Permission denied'], failedCount: 1, skippedLinks: 0 };
    });
    await open(['/srv/shared']);
    await page.click('#chmodModal label:has(#chmodRecurse)'); // the input itself takes no pointer events
    await apply();
    // Two calls (folders, then files), each reporting 3 changed and 1 refused.
    yes('a partly failed recursive chmod is reported as a failure, with the reason',
      (await toasts(page)).includes('6 updated, 2 failed: /srv/shared/x: Permission denied'), JSON.stringify(await toasts(page)));
    check('no page errors', app.errors, []);
  });

  // A server that leaves the file-type bits out of the mode. sftp_chmod walks
  // only a path its own stat calls a folder; anything else gets a root-only
  // change whatever applyTo says. So the folders-then-files split would set
  // the full mode and then the plain bits on the SAME path, stripping the
  // special bits that were meant to stay: one full-mode call instead, whatever
  // the listing says the path is.
  await withFiles(browser, server, { remote, modes: { '/srv/shared': 0o2775, '/srv/b.sh': 0o4755 }, local: HOME_ONLY },
    'A3-20 chmod without type bits', async (app) => {
      const { page } = app;
      await openFilesTab(page, { tab: { sftpPath: '/srv' } });
      const sent = async (n) => (await app.calls('sftp_chmod')).slice(n).map((c) => [c.args.path, c.args.mode, c.args.recursive, c.args.applyTo]);
      const recursiveApply = async (p) => {
        await page.evaluate((x) => openChmodDialog('t1', [x], { name: x.split('/').pop() }), p);
        await waitVisible(page, '#chmodModal');
        await settle(page, 150);
        await page.click('#chmodModal label:has(#chmodRecurse)');
        await page.click('#chmodApplyBtn');
        await settle(page, 200);
      };
      let n = await app.count('sftp_chmod');
      await recursiveApply('/srv/shared');
      check('A3-20 a folder whose type the server did not report gets ONE full-mode call (its special bits stay)',
        await sent(n), [['/srv/shared', 0o2775, true, 'all']]);
      n = await app.count('sftp_chmod');
      await recursiveApply('/srv/b.sh');
      check('A3-20 a setuid file is never split: it keeps its own bits', await sent(n), [['/srv/b.sh', 0o4755, true, 'all']]);
      check('no page errors', app.errors, []);
    });
}

/// One job as the queue snapshot carries it (sftp/queue.rs TransferJob::snapshot).
const JOB = (id, name, state, extra) => Object.assign({
  id, kind: 'download', sessionId: 'sess-t1', serverId: 'srv-t1', serverName: 'host-t1',
  localPath: '/home/me/' + name, remotePath: '/home/u/' + name, size: 1000, bytesDone: 0,
  state, error: null, speed: null, targetSessionId: null, targetServerName: null,
  targetServerId: null, attempts: 0, retryAt: null, startedAt: null, endedAt: null, verify: false,
}, extra || {});
const emitJobs = async (page, jobs) => {
  await page.evaluate((j) => window.__emit('sftp-queue', { jobs: j }), jobs);
  await nextPicture(page);
};
const queueRowNames = (page) => page.evaluate(() =>
  [...document.querySelectorAll('#sftpQueueList .sftp-queueitem .q-to .q-file')].map((n) => n.textContent.trim()));
const showQueueTab = async (page, t) => { await page.click(`.sftp-queuetab[data-tab="${t}"]`); await settle(page, 80); };

/// A3-02 / A3-03 / A3-12 / A3-33 / A3-21 / A3-34: the transfer queue panel.
async function scenarioQueue(browser, server) {
  const spec = { remote: { '/home/u': ['a.txt'] }, local: HOME_ONLY };

  await withFiles(browser, server, spec, 'A3-02 no list loop', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await settle(page, 200);
    check('A3-02 the queue snapshot is asked for once when the queue is wired', await app.count('sftp_queue_list'), 1);
    check('an empty queue is only the last line of its panel', await page.evaluate(() =>
      document.getElementById('sftpQueuePanel').classList.contains('empty')), true);
    const before = await app.count('sftp_queue_list');
    await page.evaluate(() => { for (let i = 0; i < 5; i++) renderQueuePanel(); });
    await settle(page, 600);
    check('A3-02 drawing an empty queue again does not ask for it', (await app.count('sftp_queue_list')) - before, 0);
    await emitJobs(page, [JOB(1, 'a.txt', 'done')]);
    await showQueueTab(page, 'done');
    await page.evaluate(() => {
      window.__replies.sftp_queue_clear_finished = () => { window.__emit('sftp-queue', { seq: 1, all: true, jobs: [] }); return { ok: true }; };
    });
    await page.click('#sftpQueuePanel .sftp-queueall button:has-text("Clear finished")');
    await settle(page, 600);
    check('A3-02 nor does Clear finished, which empties it', [await page.evaluate(() => queueJobs.size), (await app.count('sftp_queue_list')) - before], [0, 0]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'A3-03 rows patched in place', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await emitJobs(page, [JOB(7, 'big.iso', 'active', { bytesDone: 100, speed: 2048 })]);
    await settle(page);
    await page.evaluate(() => { window.__row = document.querySelector('#sftpQueueList .sftp-queueitem'); });
    await emitJobs(page, [JOB(7, 'big.iso', 'active', { bytesDone: 300, speed: 2048 })]);
    await settle(page, 60);
    check('A3-03 a progress event updates the row in place (same element)',
      await page.evaluate(() => document.querySelector('#sftpQueueList .sftp-queueitem') === window.__row), true);
    check('A3-03 with the new numbers', await page.evaluate(() => {
      const cell = document.querySelector('#sftpQueueList .sftp-queueitem .q-prog');
      return [cell.textContent, cell.title];
    }), ['30%', '300 B of 1000 B']);
    const box = await page.locator('#sftpQueueList .sftp-queueitem button[title="Cancel"]').boundingBox();
    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
    await page.mouse.down();
    for (let i = 1; i <= 3; i++) {
      await emitJobs(page, [JOB(7, 'big.iso', 'active', { bytesDone: 300 + i * 100, speed: 2048 })]);
      await page.waitForTimeout(60);
    }
    await page.mouse.up();
    await settle(page);
    check('A3-03 a Cancel click held across progress events reaches the queue',
      (await app.calls('sftp_queue_cancel')).map((c) => c.args), [{ jobIds: [7], remove: false }]);
    // The list's structure changing under the press (another job arriving)
    // must not detach the row either.
    const pause = await page.locator('#sftpQueueList .sftp-queueitem button[title="Pause"]').boundingBox();
    await page.mouse.move(pause.x + pause.width / 2, pause.y + pause.height / 2);
    await page.mouse.down();
    await emitJobs(page, [JOB(70, 'zz-late.bin', 'queued')]);
    await page.waitForTimeout(60);
    await emitJobs(page, [JOB(7, 'big.iso', 'active', { bytesDone: 800, speed: 2048 })]);
    await page.waitForTimeout(60);
    await page.mouse.up();
    await settle(page);
    check('A3-03 a Pause click held while another job arrives reaches the queue',
      (await app.calls('sftp_queue_pause')).map((c) => c.args), [{ jobIds: [7] }]);
    check('and the new job is listed after it', await queueRowNames(page), ['big.iso', 'zz-late.bin']);
    // Every state still renders, in the right tab.
    await emitJobs(page, [JOB(7, 'big.iso', 'paused', { bytesDone: 600 })]);
    await settle(page);
    // This tab has no live shell, so Resume is the disabled "Reconnect to ..."
    // form (scenario A3-21 covers a connected server).
    check('a paused row offers Resume and Cancel',
      await page.evaluate(() => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem')]
        .filter((r) => r.querySelector('.q-to .q-file').textContent.trim() === 'big.iso')
        .flatMap((r) => [...r.querySelectorAll('button')])
        .map((b) => (/^(Resume$|Reconnect)/.test(b.title) ? 'resume' : b.title))),
      ['resume', 'Cancel']);
    await emitJobs(page, [JOB(7, 'big.iso', 'failed', { bytesDone: 600, error: 'connection reset' })]);
    await settle(page);
    check('a failed job leaves the Queued tab', (await queueRowNames(page)).includes('big.iso'), false);
    await showQueueTab(page, 'failed');
    check('and shows under Failed', await queueRowNames(page), ['big.iso']);
    await emitJobs(page, [JOB(8, 'small.txt', 'done', { bytesDone: 1000 })]);
    await showQueueTab(page, 'done');
    check('a finished job shows under Successful', await queueRowNames(page), ['small.txt']);
    // The backend answers with an event: the list that is left.
    const late = JOB(70, 'zz-late.bin', 'queued');
    await page.evaluate((left) => {
      window.__replies.sftp_queue_clear_finished = ({ list }) => { window.__emit('sftp-queue', left[list]); return { ok: true }; };
    }, { done: { seq: 1, all: true, jobs: [late, JOB(7, 'big.iso', 'failed')] }, failed: { seq: 2, all: true, jobs: [late] } });
    await page.click('#sftpQueuePanel .sftp-queueall button:has-text("Clear finished")');
    await settle(page);
    check('Clear finished empties Successful', await queueRowNames(page), []);
    await showQueueTab(page, 'failed');
    check('and leaves Failed as it is', await queueRowNames(page), ['big.iso']);
    await page.click('#sftpQueuePanel .sftp-queueall button:has-text("Clear failed")');
    await settle(page);
    check('Clear failed empties that one', await queueRowNames(page), []);
    check('each names its list to the backend', (await app.calls('sftp_queue_clear_finished')).map((c) => c.args), [{ list: 'done' }, { list: 'failed' }]);
    await showQueueTab(page, 'queued');
    check('what waits is still there, with buttons of its own', [await queueRowNames(page), await page.evaluate(() =>
      [...document.querySelectorAll('#sftpQueuePanel .sftp-queueall button')].filter((b) => b.getClientRects().length).map((b) => b.textContent))],
      [['zz-late.bin'], ['Pause all', 'Resume all', 'Cancel all']]);
    check('no page errors', app.errors, []);
  });

  // The backend numbers its queue events, because an older one can arrive last. A
  // list with every transfer says so: one that is not in it was cleared.
  await withFiles(browser, server, spec, 'a queue event that arrives late', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const emit = (seq, ...jobs) => page.evaluate((p) => window.__emit('sftp-queue', p), { seq, all: false, jobs });
    const emitAll = (seq, ...jobs) => page.evaluate((p) => window.__emit('sftp-queue', p), { seq, all: true, jobs });
    const shown = async () => {
      const rows = {};
      for (const t of ['queued', 'failed', 'done']) { await showQueueTab(page, t); rows[t] = await queueRowNames(page); }
      return rows;
    };
    // endedAt: the last one to end is on top.
    const [a, b, c, d, e] = ['a.txt', 'b.txt', 'c.txt', 'd.txt', 'e.txt'].map((name, i) => (state) => JOB(i + 1, name, state, { endedAt: i }));
    await emitAll(1, a('queued'), b('queued'), c('paused'));
    await emit(4, a('done'));
    await emitAll(3, a('active'), b('failed'), c('paused'), d('active'));
    check('a late list does not undo a finished file, and brings what is new of the others',
      await shown(), { queued: ['d.txt', 'c.txt'], failed: ['b.txt'], done: ['a.txt'] });
    // d.txt fails after the backend has cleared the finished ones, and before its
    // answer is here.
    await page.evaluate((events) => {
      window.__replies.sftp_queue_clear_finished = () => {
        for (const ev of events) window.__emit('sftp-queue', ev);
        return { ok: true };
      };
    }, [{ seq: 6, all: true, jobs: [b('failed'), c('paused'), d('active')] }, { seq: 7, all: false, jobs: [d('failed')] }]);
    await page.click('#sftpQueuePanel .sftp-queueall button:has-text("Clear finished")');
    await settle(page);
    const cleared = { queued: ['c.txt'], failed: ['d.txt', 'b.txt'], done: [] };
    check('Clear finished leaves the failed files, also one that failed after it', await shown(), cleared);
    await emitAll(5, a('done'), b('failed'), c('paused'), d('active'));
    await emit(2, b('active'));
    check('an event from before does not bring a cleared file back', await shown(), cleared);
    // c.txt goes on, and fails. It is cleared before the page has heard of that.
    await emit(8, c('active'));
    check('a file that goes on counts for the lock question', await page.evaluate(() => liveWorkText()), 'pauses 1 transfer');
    const now = async () => [await shown(), await page.evaluate(() => liveWorkText())];
    await emitAll(10, e('paused'));
    check('a file that was cleared at once is not left as active', await now(), [{ queued: ['e.txt'], failed: [], done: [] }, '']);
    await emit(9, c('failed'));
    check('nor listed when its last event is late', await now(), [{ queued: ['e.txt'], failed: [], done: [] }, '']);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'A3-12 long queue', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const jobs = [JOB(1, 'ACTIVE-ONE.bin', 'active', { bytesDone: 500 }), JOB(2, 'ACTIVE-TWO.bin', 'active', { bytesDone: 500 })];
    for (let i = 0; i < 150; i++) jobs.push(JOB(100 + i, `queued-${String(i).padStart(3, '0')}.bin`, 'queued'));
    await emitJobs(page, jobs);
    await settle(page, 200);
    const names = await queueRowNames(page);
    yes('A3-12 the running jobs are listed however long the queue is', names.includes('ACTIVE-ONE.bin') && names.includes('ACTIVE-TWO.bin'));
    yes('A3-12 so are the next ones to run', names.includes('queued-000.bin'));
    yes('A3-12 the list stays bounded', names.length <= 100, `${names.length} rows`);
    check('A3-12 and says how many it left out', await page.textContent('#sftpQueueList .sftp-queuenote'), '+ 52 more paused or queued transfers not shown.');
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'A3-12 many paused jobs', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const jobs = [JOB(1, 'ACTIVE-ONE.bin', 'active', { bytesDone: 500 })];
    for (let i = 0; i < 300; i++) jobs.push(JOB(200 + i, `paused-${String(i).padStart(3, '0')}.bin`, 'paused', { bytesDone: 10 }));
    await emitJobs(page, jobs);
    await settle(page, 300);
    const names = await queueRowNames(page);
    yes('A3-12 the running job is listed beside hundreds of paused ones', names.includes('ACTIVE-ONE.bin'));
    yes('A3-12 paused jobs count against the row cap too (Pause all, a restart)', names.length <= 100, `${names.length} rows`);
    check('A3-12 and the ones left out are counted', await page.textContent('#sftpQueueList .sftp-queuenote'), '+ 201 more paused or queued transfers not shown.');
    check('no page errors', app.errors, []);
  });

  // Paused jobs only run after Resume: they are the tail. The next job to run
  // must stay visible (and cancellable) however many are paused.
  await withFiles(browser, server, spec, 'A3-12 queued jobs behind many paused ones', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const jobs = [JOB(1, 'ACTIVE-ONE.bin', 'active', { bytesDone: 500 })];
    for (let i = 0; i < 150; i++) jobs.push(JOB(300 + i, `paused-${String(i).padStart(3, '0')}.bin`, 'paused', { bytesDone: 10 }));
    for (let i = 0; i < 3; i++) jobs.push(JOB(600 + i, `queued-${String(i).padStart(3, '0')}.bin`, 'queued'));
    await emitJobs(page, jobs);
    await settle(page, 300);
    const names = await queueRowNames(page);
    yes('A3-12 the next job to run is listed even behind 150 paused ones', names.includes('queued-000.bin'));
    yes('A3-12 so are the other queued jobs', ['queued-001.bin', 'queued-002.bin'].every((n) => names.includes(n)));
    yes('A3-12 the paused ones are the tail that is cut', /\+ 54 more\b/.test(await page.textContent('#sftpQueueList')) && names.length <= 100,
      `${names.length} rows`);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'A3-03 queued to active', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const cancelButton = () => page.evaluate(() => {
      const row = [...document.querySelectorAll('#sftpQueueList .sftp-queueitem')]
        .find((r) => r.querySelector('.q-to .q-file').textContent.trim() === 'later.bin');
      const b = row && row.querySelector('button[title="Cancel"]');
      if (!window.__cancelBtn) window.__cancelBtn = b;
      return !!b && b === window.__cancelBtn;
    });
    await emitJobs(page, [JOB(80, 'later.bin', 'queued')]);
    await settle(page);
    yes('a queued job offers Cancel', await cancelButton());
    await emitJobs(page, [JOB(80, 'later.bin', 'active', { bytesDone: 1, speed: 100 })]);
    await settle(page);
    check('A3-03 a queued job that starts keeps its Pause/Cancel buttons (a click on them survives)',
      await cancelButton(), true);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'A3-33 cancelled jobs', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await emitJobs(page, [JOB(40, 'half.iso', 'cancelled', { bytesDone: 400 })]);
    await settle(page);
    await showQueueTab(page, 'failed');
    check('A3-33 a cancelled job is listed under Failed', await queueRowNames(page), ['half.iso']);
    yes('A3-33 the summary counts it', /cancelled/.test(await page.textContent('#sftpQueueSummary')),
      await page.textContent('#sftpQueueSummary'));
    await page.click('#sftpQueueList .sftp-queueitem button[title="Retry"]');
    await settle(page);
    check('A3-33 and its Retry button works', (await app.calls('sftp_queue_retry')).map((c) => c.args), [{ jobIds: [40] }]);
    await emitJobs(page, [JOB(41, 'broken.bin', 'failed', { error: 'disk full' })]);
    await settle(page);
    yes('A3-33 the summary counts failed and cancelled jobs together',
      /1 failed/.test(await page.textContent('#sftpQueueSummary')) && /1 cancelled/.test(await page.textContent('#sftpQueueSummary')),
      await page.textContent('#sftpQueueSummary'));
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'A3-21 resumable by server', async (app) => {
    const { page } = app;
    await openLiveTab(app); // server s1, a live shell with a NEW session id
    await openFilesTab(page);
    await emitJobs(page, [JOB(31, 'restored.iso', 'paused', {
      sessionId: 'OLD-SESSION', serverId: 's1', serverName: 'web-1', bytesDone: 400, error: 'Restored from a previous session',
    })]);
    await settle(page);
    const resume = '#sftpQueueList .sftp-queueitem button[title="Resume"]';
    /// What each row says of its transfer, with the tooltip, and the summary.
    const says = () => page.evaluate(() => [[...document.querySelectorAll('#sftpQueueList .q-status:not(th)')].map((n) => [n.textContent, n.title]),
      document.getElementById('sftpQueueSummary').textContent]);
    yes('A3-21 a paused job of a connected server can be resumed although its old session is gone',
      await page.evaluate((s) => { const b = document.querySelector(s); return !!b && !b.disabled; }, resume));
    const restored = ['Paused', 'Restored from a previous session'];
    check('A3-21 it is only paused, and its tooltip says why', await says(), [[restored], '1 paused']);
    await page.click(resume);
    await settle(page);
    check('A3-21 Resume goes to the backend, which rebinds the session', (await app.calls('sftp_queue_resume')).map((c) => c.args), [{ jobIds: [31] }]);
    await page.click('#sftpQueuePanel .sftp-queueall button:has-text("Resume all")');
    await settle(page);
    check('Resume all is one sftp_queue_resume_all call', await app.count('sftp_queue_resume_all'), 1);
    await emitJobs(page, [JOB(32, 'elsewhere.iso', 'paused', { sessionId: 'OLD-2', serverId: 'srv-gone', serverName: 'gone-1', error: 'Reconnect to "gone-1" to resume.' })]);
    await settle(page);
    check('A3-21 a job whose server is not connected waits for a reconnect',
      await page.evaluate(() => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem')]
        .filter((r) => r.textContent.includes('elsewhere.iso'))
        .map((r) => { const b = r.querySelector('button[title^="Reconnect"]'); return !!b && b.disabled; })), [true]);
    check('and its row and the summary say so', await says(), [[restored, ['Paused, not connected', 'Reconnect to "gone-1" to resume.']], '1 not connected \u00B7 1 paused']);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'A3-34 queue log and speed', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    for (let i = 0; i < 4; i++) {
      await emitJobs(page, [JOB(50, 'broken.bin', 'failed', { error: 'disk full', endedAt: 1 })]);
      await settle(page, 40);
    }
    check('A3-34 a failed job is logged once, not once per snapshot',
      await page.evaluate(() => state.sessions.get('t1').log.filter((l) => / failed: /.test(l.textContent)).length), 1);
    await emitJobs(page, [JOB(51, 'fast.bin', 'active', { bytesDone: 10, size: 1e9, speed: 10 * 1024 * 1024 })]);
    await showQueueTab(page, 'queued');
    check('A3-34 a fast transfer shows its speed in MB/s',
      await page.evaluate(() => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem')]
        .filter((r) => r.textContent.includes('fast.bin')).map((r) => r.querySelector('.q-status').textContent)), ['10.0 MB/s, 1:36 left']);
    yes('A3-34 so does the summary', /10\.0 MB\/s/.test(await page.textContent('#sftpQueueSummary')), await page.textContent('#sftpQueueSummary'));
    check('no page errors', app.errors, []);
  });

  // A finished file can have a note without being skipped.
  await withFiles(browser, server, spec, 'the message when all transfers are over', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const names = ['sent.txt', 'there.txt', 'owner.txt', 'refused.txt'];
    await emitJobs(page, names.map((name, i) => JOB(i + 1, name, 'queued')));
    const done = (await toasts(page)).length;
    await emitJobs(page, [JOB(1, names[0], 'done'), JOB(2, names[1], 'done', { error: 'Skipped - it already exists.' }),
      JOB(3, names[2], 'done', { error: 'Replaced, but the server did not keep the old file\'s owner (0:0).' })]);
    check('nothing is said while one still waits', (await toasts(page)).length, done);
    await emitJobs(page, [JOB(4, names[3], 'failed', { error: 'Permission denied' })]);
    check('only a file that was skipped counts as skipped', (await toasts(page)).slice(done), ['Transfers finished: 4 files, 1 skipped, 1 failed.']);
    check('no page errors', app.errors, []);
  });
}

// ─── the transfer queue: names a server chooses ─────────────────────────────
//
// A job's remote path is named by the server's owner, like any name in the
// listing, and the queue shows it the way the listing does (sftpSpell): the
// folders and the file in its row and the row's tooltips, on both sides, and the
// path in the activity log when a transfer fails. sftp_queue_add's notes
// quote the paths they are about (what it skipped or renamed), so they are
// spelled out in their toast and log lines (spellOut).

async function scenarioQueueNames(browser, server) {
  const RLO = 'invoice\u202Etxt.exe'; // reads as "invoiceexe.txt"
  const ZWSP = 'a\u200Bb.txt';
  const PADDED = ' padded.txt ';
  const LISU = '\uA4F8\uA4F8'; // LISU LETTER TONE MYA TI, twice: reads as ".."
  const GAPS = 'two  spaces';
  const spec = { remote: { '/home/u': ['a.txt'] }, local: HOME_ONLY };
  /// The rows from the top: of the local and of the remote path the folders, the
  /// name and the tooltip.
  const listed = (page) => page.evaluate(() => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem')].map((row) =>
    [...row.querySelectorAll('.q-path')].map((cell) => [cell.querySelector(':is(.q-folder, .q-root)').textContent, cell.querySelector('.q-file').textContent, cell.title])));

  await withFiles(browser, server, spec, 'queue names spelled out', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    // A path, and its folders and its name as they are shown: spelled out one by one.
    const PATHS = [
      ['/home/u/' + RLO, '/home/u/', 'invoice<U+202E>txt.exe'],
      ['/home/u/' + ZWSP, '/home/u/', 'a<U+200B>b.txt'],
      ['/home/u/' + PADDED, '/home/u/', '<U+0020>padded.txt<U+0020>'],
      ['/home/u/notes.txt', '/home/u/', 'notes.txt'],
      [`/home/u/${LISU}/app.conf`, '/home/u/<U+A4F8><U+A4F8>/', 'app.conf'],
      [`/srv/${GAPS}/x.txt`, '/srv/two<U+0020><U+0020>spaces/', 'x.txt'],
      ['/data/docs /sub/y.txt', '/data/docs<U+0020>/sub/', 'y.txt'],
      [`/var/${LISU}/www/z.txt`, '/var/<U+A4F8><U+A4F8>/www/', 'z.txt'],
      // These two folders read the same.
      ['/home/u/\u202Eabc/f2.txt', '/home/u/<U+202E>abc/', 'f2.txt'],
      ['/home/u/<U+202E>abc/f1.txt', '/home/u/<U+202E>abc/', 'f1.txt'],
      ['/<img src=x onerror=alert(1)>', '/', '<img src=x onerror=alert(1)>'],
      // A "\" is a letter like any other in a path with "/", and parts the folders of a
      // Windows path.
      ['/home/u/a\\b.txt', '/home/u/', 'a\\b.txt'],
      [`C:\\Users\\me\\${LISU}\\w.txt`, 'C:\\Users\\me\\<U+A4F8><U+A4F8>\\', 'w.txt', '/home/u/w.txt'],
    ];
    await emitJobs(page, PATHS.map(([path, , , remotePath = path], i) => JOB(i + 1, '', i ? 'queued' : 'active', { localPath: path, remotePath })));
    await settle(page);
    check('the folders and the name of a file are spelled out in both paths and in their tooltips, in the order of the queue', await listed(page),
      PATHS.map(([, folder, name, remote]) => [[folder, name, folder + name],
        remote ? ['/home/u/', 'w.txt', `${remote} on ${inText('host-t1')}`] : [folder, name, `${folder}${name} on ${inText('host-t1')}`]]));
    await emitJobs(page, [JOB(1, RLO, 'failed', { bytesDone: 10, endedAt: 1, error: `write failed: /home/u/${RLO}` })]);
    await settle(page);
    check('a failed transfer\'s path is spelled out in the activity log, and so is the backend\'s reason',
      (await logOf(page)).filter((l) => l.startsWith('Download failed')),
      [`Download failed: ${inText('/home/u/invoice<U+202E>txt.exe')} - write failed: /home/u/invoice<U+202E>txt.exe`]);
    check('no page errors', app.errors, []);
  });

  // A job without a note (null from the backend while it runs, or none at
  // all), a server name or a local path: spellOut (app.js) gives "" for null and
  // undefined.
  await withFiles(browser, server, spec, 'queue fields a job does not have', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    check('a job without a server name, a note or a local path shows none, never "null" or "undefined"', await page.evaluate(() => {
      const bare = (id, state, extra) => Object.assign({ id, kind: 'download', sessionId: 'sess-t1', remotePath: `/home/u/${id}.txt`, size: 10, bytesDone: 0, state }, extra);
      return [
        bare('q', 'queued', { serverName: null, error: null }),
        bare('a', 'active'),
        bare('c', 'cancelled'),
        bare('s', 'queued', { kind: 'serverCopy', targetServerName: 'host-b', targetRemotePath: '/srv/s.txt' }),
      ].map((j) => {
        const row = sftpQueueBuildRow(j);
        sftpQueueFillRow(row, j, sftpQueuePlace(j));
        return ['.q-from', '.q-to', '.q-server', '.q-status'].flatMap((s) => { const n = row.querySelector(s); return [n.textContent, n.title]; });
      });
    }), [
      ['', '', '/home/u/q.txt', '/home/u/q.txt', '', '', 'Queued', 'Queued'],
      ['', '', '/home/u/a.txt', '/home/u/a.txt', '', '', 'Starting', 'Starting'],
      ['', '', '/home/u/c.txt', '/home/u/c.txt', '', '', 'Cancelled', 'Cancelled'],
      [':/home/u/s.txt', '/home/u/s.txt', 'host-b:/srv/s.txt', `/srv/s.txt on ${inText('host-b')}`, 'host-b', 'host-b', 'Queued', 'Queued'],
    ]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'queue notes spelled out', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    // What sftp_queue_add skipped or renamed, in its words.
    const UNUSABLE = `skipped /home/u/dir/${RLO}: its name cannot be used as a local file name`;
    const RENAMED = `${ZWSP} was saved as a\u200Bb (2).txt: another download of this batch has the same local name`;
    await page.evaluate((w) => {
      window.__replies.sftp_queue_add = (a) => ({ ok: true, added: a.items.length, warnings: w });
    }, [UNUSABLE, RENAMED]);
    await openDual(page);
    await page.evaluate(() => queueDownloads('t1', ['/home/u/dir']));
    await settle(page);
    const unusable = 'skipped /home/u/dir/invoice<U+202E>txt.exe: its name cannot be used as a local file name';
    const renamed = 'a<U+200B>b.txt was saved as a<U+200B>b (2).txt: another download of this batch has the same local name';
    yes('a download\'s notes are spelled out in the toast', (await toasts(page)).includes(`${unusable} (and 1 more - see the activity log)`),
      JSON.stringify(await toasts(page)));
    check('and in the activity log, every one', (await logOf(page)).filter((l) => l.startsWith('Note: ')),
      [`Note: ${unusable}`, `Note: ${renamed}`]);
    // The files Upload... picked (sftpReportPickedUploads): a folder queued
    // with a note, and a file that was not queued, with why.
    const LINK = 'skipped /home/me/proj/\u202Eknil: it is a link to a folder';
    const FIFO = 'skipped /home/me/fi\u200Bfo: it is not a regular file';
    await page.evaluate(({ link, fifo }) => {
      window.__replies.system_pick_files = { canceled: false, paths: ['/home/me/proj', '/home/me/fifo'] };
      window.__replies.sftp_queue_add = { ok: true, added: 2, warnings: [link, fifo], items: [
        { path: '/home/me/proj', status: 'queued', added: 2, warnings: [link] },
        { path: '/home/me/fifo', status: 'queued', added: 0, warnings: [fifo] },
      ] };
    }, { link: LINK, fifo: FIFO });
    await page.evaluate(() => sftpUploadSelected('t1'));
    await settle(page);
    yes('an upload pick\'s notes are spelled out in the toast',
      (await toasts(page)).includes('1 of 2 files queued - skipped /home/me/fi<U+200B>fo: it is not a regular file'), JSON.stringify(await toasts(page)));
    check('and in the activity log', (await logOf(page)).slice(-2), [
      'Note: skipped /home/me/proj/<U+202E>knil: it is a link to a folder',
      'Not queued: skipped /home/me/fi<U+200B>fo: it is not a regular file',
    ]);
    yes('no toast or log line holds the override or the zero-width space as they are',
      ![...await toasts(page), ...await logOf(page)].some((t) => /[\u202E\u200B]/.test(t)));
    check('no page errors', app.errors, []);
  });

  // When nothing could be queued the call is refused with the backend's
  // reason for each item, each quoting its path; a "Send to" the same way.
  await withFiles(browser, server, spec, 'queue refusals spelled out', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    const refuse = (cmd, msg) => page.evaluate(({ c, m }) => { window.__replies[c] = { $reject: m }; }, { c: cmd, m: msg });
    const unknown = (n) => `Could not tell whether /home/u/${n} is a file or a folder (the server does not say), so it was not queued.`;
    await refuse('sftp_queue_add', unknown(RLO));
    await page.evaluate((n) => queueDownloads('t1', ['/home/u/' + n]), RLO);
    await settle(page);
    yes('a download refused outright says why, its path spelled out', (await toasts(page)).includes(unknown('invoice<U+202E>txt.exe')),
      JSON.stringify(await toasts(page)));
    const gone = (n) => `/home/me/${n}: could not be read (gone).`;
    await refuse('sftp_queue_add', gone(ZWSP));
    await page.evaluate((n) => queueUploads('t1', [{ local: '/home/me/' + n, remote: '/home/u/' + n }]), ZWSP);
    await settle(page);
    yes('so does an upload', (await toasts(page)).includes(gone('a<U+200B>b.txt')), JSON.stringify(await toasts(page)));
    await openFilesTab(page, { tabId: 't2' });
    const stat = (n) => `stat /home/u/${n}: No such file`;
    await refuse('sftp_server_copy', stat(RLO));
    await page.evaluate((n) => sftpSendTo('t1', '/home/u/' + n, state.sessions.get('t2')), RLO);
    await settle(page);
    yes('and so does a "Send to"', (await toasts(page)).includes(stat('invoice<U+202E>txt.exe')), JSON.stringify(await toasts(page)));
    check('no page errors', app.errors, []);
  });
}

// ─── the activity log: names a server chooses ───────────────────────────────
//
// The activity log shows a remote name the way the listing does (sftpSpell),
// and keeps each name in a line to itself (sftpInText): the folder that
// opened, what New folder and New file made, a rename, the size of a
// folder, a search and the folder it looked in, a bookmark, the two folders
// synchronized browsing starts in - the local one as well, as a
// download keeps the name the server gave it - and the edit flow. The
// Upload... picker names its folder the same way in its title. The names the
// backend acts on are still sent as they are, and a bookmark keeps its name
// as it is.

async function scenarioLogNames(browser, server) {
  const RLO = 'reports\u202Efdp.exe'; // a folder that reads as "reportsexe.pdf"
  const LISU = '\uA4F8\uA4F8'; // LISU LETTER TONE MYA TI, twice: reads as ".."
  const GAPS = 'two  spaces';
  const PADDED = ' padded.txt ';
  const HERE = '/home/u/' + RLO;
  const SHOWN = '/home/u/reports<U+202E>fdp.exe';
  // A Windows folder on this computer with names a server chose (a download
  // keeps them): an override, and two U+A4F8 that read as "..".
  const LOCAL = 'C:\\Users\\me\\\u202Edl\\\uA4F8\uA4F8';
  const spec = {
    remote: { '/home/u': [RLO + '/'], [HERE]: [LISU + '/', GAPS + '/', PADDED, 'notes.txt'], [HERE + '/' + LISU]: [], [HERE + '/' + GAPS]: [] },
    local: { [LOCAL]: [] },
    home: LOCAL,
  };
  /// Where the activity log draws each of `parts`, looked for in that order
  /// in the line that starts with `start`: the left edge of its first
  /// character. Null when there is no such line, or a part is not in it.
  const drawnAt = (page, start, parts) => page.evaluate(({ s, ps }) => {
    const log = document.getElementById('sftpLog-t1');
    log.hidden = false;
    const line = [...log.children].find((l) => l.textContent.replace(/^\S+ /, '').startsWith(s));
    if (!line) return null;
    const text = line.firstChild;
    const lefts = [];
    let at = 0;
    for (const p of ps) {
      at = text.data.indexOf(p, at);
      if (at < 0) return null;
      const r = document.createRange();
      r.setStart(text, at);
      r.setEnd(text, at + 1);
      lefts.push(r.getBoundingClientRect().left);
      at += p.length;
    }
    return lefts;
  }, { s: start, ps: parts });
  /// Whether `lefts` (drawnAt) run from left to right.
  const leftToRight = (lefts) => Array.isArray(lefts) && lefts.every((x, i) => i === 0 || lefts[i - 1] < x);
  /// The lines of a tab's activity log that start with `start`.
  const lines = async (page, start, tabId) => (await logOf(page, tabId)).filter((l) => l.startsWith(start));
  /// OK on the prompt that is open, with `value` typed in, or with what it
  /// offers.
  const answer = async (page, value) => {
    await waitVisible(page, '#promptModal');
    if (value !== undefined) await page.fill('#promptInput', value);
    await page.click('#promptOkBtn');
    await settle(page, 250);
  };

  await withFiles(browser, server, spec, 'the first folder, spelled out', async (app) => {
    const { page } = app;
    await page.evaluate(() => switchView('connect'));
    const tabId = await openLiveTab(app);
    await page.evaluate((cwd) => { window.__replies.sftp_open = { ok: true, cwd }; }, HERE);
    await page.click('#termModeSeg .seg-btn[data-mode="sftp"]');
    await settle(page, 400);
    check('the first folder is spelled out in the activity log and kept to itself', await lines(page, 'Opened ', tabId), [`Opened ${inText(SHOWN)}: 2 files and 2 folders. Total size: 20 B`]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'activity log names spelled out', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tab: { sftpPath: HERE } });
    await page.evaluate(() => sftpMkdirPrompt('t1'));
    await answer(page, 'new\u200Bdir');
    await page.evaluate(() => sftpTouchPrompt('t1'));
    await answer(page, 'x\u202Etxt.exe');
    check('New folder and New file: the path is spelled out in the log and kept to itself', (await logOf(page)).filter((l) => l.startsWith('Created ')),
      [`Created folder ${inText(SHOWN + '/new<U+200B>dir')}`, `Created file ${inText(SHOWN + '/x<U+202E>txt.exe')}`]);
    check('and made as it is', [...await app.calls('sftp_mkdir'), ...await app.calls('sftp_touch')].map((c) => c.args.path),
      [HERE + '/new\u200Bdir', HERE + '/x\u202Etxt.exe']);

    // A file used for nothing else: the fake server keeps listing a name it
    // was asked to rename.
    await page.evaluate((n) => sftpRenamePrompt('t1', state.sessions.get('t1')._entryMap.get(n)), PADDED);
    await answer(page, 'up\u200B');
    check('a rename: the old name and the new, spelled out, each kept to itself', await lines(page, 'Renamed '),
      [`Renamed ${inText(SHOWN + '/<U+0020>padded.txt<U+0020>')} to ${inText('up<U+200B>')}`]);
    check('and renamed as they are', (await app.calls('sftp_rename')).map((c) => [c.args.from, c.args.to]), [[HERE + '/' + PADDED, HERE + '/up\u200B']]);

    await page.evaluate(() => { window.__replies.sftp_dir_size = { ok: true, bytes: 2048, files: 2, dirs: 1, truncated: false }; });
    await page.evaluate((n) => sftpCalcDirSize('t1', n), GAPS);
    check('the size of a folder: its name spelled out and kept to itself', await lines(page, 'Size of '),
      [`Size of ${inText(SHOWN + '/two<U+0020><U+0020>spaces')}: 2.0 KB in 2 files and 1 folder`]);

    const QUERY = 'in\u202Evoice';
    await page.evaluate((q) => runSearch('t1', q), QUERY);
    check('a search: what it looks for and the folder it looks in, each spelled out and kept to itself', await lines(page, 'Searching '),
      [`Searching for "${inText('in<U+202E>voice')}" in ${inText(SHOWN)}`]);
    check('and it looks for the text as it is, in the folder as it is', (await app.calls('sftp_search')).map((c) => [c.args.query, c.args.rootPath]), [[QUERY, HERE]]);

    // A bookmark is offered the folder's own name.
    await page.evaluate(() => openBookmarkMenu({ currentTarget: [...document.querySelectorAll('#sftpPanel-t1 button')].find((b) => b.title === 'Bookmarks') }, 't1'));
    await settle(page, 80);
    await clickMenuItem(page, 'Bookmark this directory...');
    await answer(page);
    check('a bookmark: its name and its folder, each spelled out and kept to itself', await lines(page, 'Bookmark '),
      [`Bookmark "${inText('reports<U+202E>fdp.exe')}" saved for ${inText(SHOWN)}`]);
    check('and saved as they are', (await app.calls('sftp_bookmarks_save')).map((c) => c.args.bookmarks.map((b) => [b.name, b.remotePath])), [[[RLO, HERE]]]);

    await page.evaluate(() => { window.__replies.system_pick_files = { canceled: true, paths: [] }; });
    await page.evaluate(() => sftpUploadSelected('t1'));
    check('the Upload... picker names the folder in its title, spelled out', (await app.calls('system_pick_files')).map((c) => c.args.title), [`Upload to ${SHOWN}`]);

    await openDual(page);
    await page.evaluate(() => sftpSyncToggle('t1'));
    check('synchronized browsing: the two folders it starts in, spelled out - the Windows one name by name - each kept to itself',
      await lines(page, 'Synchronized browsing on'),
      [`Synchronized browsing on: ${inText('C:\\Users\\me\\<U+202E>dl\\<U+A4F8><U+A4F8>')} with ${inText(SHOWN)}`]);
    // A folder with no mirror on this computer: the remote side goes in, and
    // synchronized browsing stops.
    yes('(set-up) the folder is listed, to double-click', await rowEvent(page, 'dblclick', LISU));
    await settle(page, 250);
    check('and when it stops, the folder with no mirror kept to itself', await lines(page, 'Synchronized browsing off'),
      [`Synchronized browsing off: there is no local folder "${inText('<U+A4F8><U+A4F8>')}"`]);
    // A failed transfer with no remote path is named by its local one, spelled
    // out name by name as well.
    await emitJobs(page, [JOB(1, 'f.txt', 'failed', { remotePath: '', localPath: LOCAL + '\\f.txt', error: 'gone', endedAt: 1 })]);
    await settle(page);
    check('a failed transfer named by its local path: spelled out name by name and kept to itself', await lines(page, 'Download failed'),
      [`Download failed: ${inText('C:\\Users\\me\\<U+202E>dl\\<U+A4F8><U+A4F8>\\f.txt')} - gone`]);
    check('a drive root and a UNC path are left as they are', await page.evaluate(() => [sftpSpellLocal('C:\\'), sftpSpellLocal('\\\\srv\\share')]),
      ['C:\\', '\\\\srv\\share']);
    yes('no line of the log holds an override, a zero-width space or a look-alike dot as it is',
      !(await logOf(page)).some((l) => /[\u202E\u200B\uA4F8]/.test(l)), JSON.stringify(await logOf(page)));
    check('no page errors', app.errors, []);
  });

  // The edit flow's lines name the file the same way.
  await withFiles(browser, server, { remote: { '/home/u': [RLO] }, local: HOME_ONLY }, 'the edit flow in the activity log', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const edit = (reused) => page.evaluate(({ p, n, r }) => {
      window.__replies.sftp_open_for_edit = { ok: true, localPath: '/tmp/edit/' + n, reused: r };
      return sftpOpenForEdit('t1', p, n);
    }, { p: HERE, n: RLO, r: reused });
    const sync = (x) => page.evaluate((e) => window.__emit('sftp-edit-sync', e), Object.assign({ sessionId: 'sess-t1', editId: 'e1', remote: HERE }, x));
    await edit(false);
    await edit(true);
    await sync({ ok: true });
    await sync({ ok: true, reloaded: true });
    await sync({ ok: false, error: 'write failed: disk full' });
    await page.evaluate((p) => sftpStopEdit('t1', p), HERE);
    await settle(page);
    check('editing, the same copy again, a save, a reload, a failed save and Stop editing: the file kept to itself',
      (await logOf(page)).slice(1), [
        `Editing ${inText(SHOWN)}: each save goes to the server`,
        `Opened the same copy of ${inText(SHOWN)} again: it is open for editing already`,
        `Saved ${inText(SHOWN)} to the server`,
        `Reloaded ${inText(SHOWN)} from the server`,
        `Could not save ${inText(SHOWN)} to the server: write failed: disk full`,
        `Stopped editing ${inText(SHOWN)}`,
      ]);
    await sync({ ok: false, conflict: true, conflictId: 'c1', reason: 'changed', error: 'It changed on the server.', remoteSize: 9, remoteModifiedMs: 1700000000000 });
    await settle(page);
    check('and a change on the server meanwhile', await lines(page, 'Not saved yet'), [`Not saved yet: ${inText(SHOWN)} was changed on the server since you opened it`]);
    check('no page errors', app.errors, []);
  });

  // Two right-to-left names with a word between them. Loose, the bidi
  // algorithm can take what stands between into one right-to-left run with
  // them, as it did when that was an arrow: a rename was drawn as a rename the other way round, and so was a move into a
  // right-to-left folder. A number after such a name was drawn in front of
  // it. Each name kept to itself, a line keeps its own order.
  const SHALOM = '\u05E9\u05DC\u05D5\u05DD';
  const OLAM = '\u05E2\u05D5\u05DC\u05DD';
  const RTL = { remote: { '/home/u': [SHALOM + '/'], ['/home/u/' + SHALOM]: [], ['/' + OLAM]: [] }, local: HOME_ONLY };
  await withFiles(browser, server, RTL, 'right-to-left names in the activity log', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.evaluate((n) => sftpRenamePrompt('t1', state.sessions.get('t1')._entryMap.get(n)), SHALOM);
    await answer(page, OLAM);
    const renamed = await drawnAt(page, 'Renamed ', [SHALOM, ' to ', OLAM]);
    yes('a rename between two right-to-left names is drawn in order: the old name, "to", the new one',
      leftToRight(renamed), JSON.stringify(renamed));
    await page.evaluate(({ n, to }) => sftpMoveRemote('t1', [{ name: n, path: '/home/u/' + n, isDir: true }], to), { n: SHALOM, to: '/' + OLAM });
    await settle(page, 250);
    const moved = await drawnAt(page, 'Moved ', [SHALOM, ' to ', OLAM]);
    yes('so is a move into a right-to-left folder: what moved, "to", where it went',
      leftToRight(moved), JSON.stringify(moved));
    await page.evaluate(() => { window.__replies.sftp_dir_size = { ok: true, bytes: 2048, files: 2, dirs: 1, truncated: false }; });
    await page.evaluate((n) => sftpCalcDirSize('t1', n), SHALOM);
    await settle(page);
    const sized = await drawnAt(page, 'Size of ', [SHALOM, '2.0 KB']);
    yes('and the size of a right-to-left folder is drawn after its name, not in front of it', leftToRight(sized), JSON.stringify(sized));
    check('no page errors', app.errors, []);
  });
}

// ─── toasts, questions, lists and errors: names a server chooses ────────────
//
// The rest of what the file browser says about a remote file names it the
// way the listing does (sftpSpell), and inside a sentence keeps it to itself
// (sftpInText): the toasts about a link, a folder's size and synchronized
// browsing; the questions of New folder, New file, a bookmark, the
// permissions dialog and "already exists"; the file menu's Rename, the
// Bookmarks menu and the search results. What the backend says when
// something fails quotes the path it is about, so it is spelled out
// (errSpelled), and so is a path on this computer, which can hold a name a
// server chose (a download keeps it). What is made, renamed, opened or
// stored is still the name as it is.

async function scenarioShownNames(browser, server) {
  const RLO = 'reports\u202Efdp.exe'; // reads as "reportsexe.pdf"
  const SPELLED = 'reports<U+202E>fdp.exe';
  const HERE = '/home/u/' + RLO;
  const SHOWN = '/home/u/' + SPELLED;
  /// A symbolic link, as sftp_list_dir reports one.
  const link = (name) => ({ name, isDir: false, isLink: true, size: 0, modifiedMs: 1700000000000, permissions: 0o120777, uid: 1000, gid: 1000 });
  const GONE = 'gone\u202Eknil';
  const AWAY = 'away\u202Eknil';
  const spec = { remote: { '/home/u': [RLO + '/', 'x.txt', link(GONE), link(AWAY)], [HERE]: ['a.txt'] }, local: HOME_ONLY };
  /// Whether a toast on screen says `text`, word for word.
  const toasted = async (page, text) => (await toasts(page)).includes(text);
  /// OK on the prompt that is open, with `value` typed in.
  const answer = async (page, value) => {
    await waitVisible(page, '#promptModal');
    await page.fill('#promptInput', value);
    await page.click('#promptOkBtn');
    await settle(page, 250);
  };
  /// The menu of the Bookmarks button, open.
  const bookmarkMenu = async (page) => {
    await page.evaluate(() => openBookmarkMenu({ currentTarget: [...document.querySelectorAll('#sftpPanel-t1 button')].find((b) => b.title === 'Bookmarks') }, 't1'));
    await settle(page, 80);
  };
  const noOverride = async (page) => yes('no toast on screen holds the override as it is',
    !(await toasts(page)).some((t) => /\u202E/.test(t)), JSON.stringify(await toasts(page)));

  await withFiles(browser, server, spec, 'toasts that name a remote file', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    // A link whose target is gone, and one the backend could not resolve.
    await page.evaluate(() => {
      window.__replies.sftp_resolve_link = (a) => {
        if (a.path.includes('gone')) return { ok: true, isDir: false, target: null, broken: true };
        throw `readlink failed: No such file (${a.path})`;
      };
    });
    await rowEvent(page, 'dblclick', GONE);
    await settle(page);
    yes('a broken link: its name spelled out and kept to itself',
      await toasted(page, `"${inText('gone<U+202E>knil')}" is a broken symlink - its target doesn't exist.`), JSON.stringify(await toasts(page)));
    await rowEvent(page, 'dblclick', AWAY);
    await settle(page);
    yes('a link that could not be resolved: its name kept to itself, what the backend says spelled out',
      await toasted(page, `Could not resolve "${inText('away<U+202E>knil')}": readlink failed: No such file (/home/u/away<U+202E>knil)`),
      JSON.stringify(await toasts(page)));

    await page.evaluate((m) => { window.__replies.sftp_dir_size = { $reject: m }; }, `List failed: Permission denied (${HERE}/old)`);
    await page.evaluate((n) => sftpCalcDirSize('t1', n), RLO);
    await settle(page);
    yes('a folder whose size could not be worked out: its name kept to itself, what the backend says spelled out',
      await toasted(page, `Size failed for "${inText(SPELLED)}": List failed: Permission denied (${SHOWN}/old)`), JSON.stringify(await toasts(page)));
    check('and its size cell says why on hover, spelled out', await page.evaluate((n) => {
      const tr = [...document.querySelectorAll('#sftpTbody-t1 tr.sftp-entry')].find((r) => r.dataset.name === n);
      return tr ? tr.children[1].title : null;
    }, RLO), `List failed: Permission denied (${SHOWN}/old)`);

    // A folder with no mirror on this computer: synchronized browsing pauses.
    await openDual(page);
    await page.evaluate(() => sftpSyncToggle('t1'));
    await rowEvent(page, 'dblclick', RLO);
    await settle(page, 250);
    yes('synchronized browsing paused: the folder with no mirror kept to itself',
      await toasted(page, `local "${inText(SPELLED)}" doesn't exist - sync paused for this level`), JSON.stringify(await toasts(page)));
    await noOverride(page);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'questions that name a remote folder', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tab: { sftpPath: HERE } });
    /// What the prompt that `open` opens says; then Cancel.
    const asked = async (open) => {
      await page.evaluate(open);
      await waitVisible(page, '#promptModal');
      const text = await page.textContent('#promptMessage');
      await page.click('#promptCancelBtn');
      await settle(page, 80);
      return text;
    };
    check('New folder: the folder it is made in, kept to itself', await asked(() => sftpMkdirPrompt('t1')), `Create a folder in ${inText(SHOWN)}:`);
    check('New file: the same', await asked(() => sftpTouchPrompt('t1')), `Create an empty file in ${inText(SHOWN)}:`);
    await bookmarkMenu(page);
    check('a bookmark: the folder it is for, kept to itself', await asked(() =>
      [...document.querySelectorAll('#keyConnectMenu .ctx-item')].find((b) => b.textContent.trim() === 'Bookmark this directory...').click()),
    `Name for ${inText(SHOWN)}:`);
    await page.evaluate((p) => openChmodDialog('t1', [p], { name: p.split('/').pop() }), HERE);
    await waitVisible(page, '#chmodModal');
    await settle(page, 150);
    check('the permissions dialog names the folder in its title, kept to itself', await page.textContent('#chmodTitle'), `Permissions - ${inText(SPELLED)}`);
    check('and says why it cannot read them: the folder kept to itself, what the backend says spelled out', await page.textContent('#chmodHint'),
      `Could not read the current permissions of ${inText(SHOWN)}: stat failed: Permission denied (${SHOWN})`);
    await page.keyboard.press('Escape');
    await page.evaluate(() => refreshSftpPanel('t1', { path: '/home/u' }));
    await page.evaluate((n) => sftpMoveToPrompt('t1', state.sessions.get('t1')._entryMap.get(n)), RLO);
    await waitVisible(page, '#promptModal');
    check('Move to...: the name in its title kept to itself', await page.textContent('#promptTitle'), `Move "${inText(SPELLED)}"`);
    await page.click('#promptCancelBtn');
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, { remote: { '/home/u': [RLO] }, local: { '/home/me': [RLO] } }, 'the "already exists" question', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    const asking = page.evaluate((p) => queueDownloads('t1', [p]), HERE);
    await waitVisible(page, '#conflictModal');
    await settle(page, 80);
    check('a download onto a local file of the same name: the question names it spelled out', await page.textContent('#conflictList .conflict-name'), SPELLED);
    await page.click('#conflictCancelBtn');
    await asking;
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'lists that name remote files', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.evaluate((names) => {
      const t = state.sessions.get('t1');
      t.sftpSelected.clear();
      for (const n of names) t.sftpSelected.add(n);
    }, [RLO, 'x.txt']);
    await rowEvent(page, 'contextmenu', RLO);
    yes('the menu of two files: its Rename names the first, kept to itself', ((await menuItems(page)) || []).includes(`Rename... (${inText(SPELLED)} +1)`),
      JSON.stringify(await menuItems(page)));
    await page.keyboard.press('Escape');
    await page.evaluate((b) => { window.__replies.sftp_bookmarks_list = { ok: true, bookmarks: [b] }; }, { name: RLO, remotePath: HERE, localPath: null });
    await bookmarkMenu(page);
    check('the Bookmarks menu: the name of a bookmark spelled out', await menuItems(page), [SPELLED, 'Bookmark this directory...']);
    await page.keyboard.press('Escape');
    await page.evaluate(() => runSearch('t1', 'fdp'));
    const searchId = (await app.calls('sftp_search')).pop().args.searchId;
    await page.evaluate(({ id, p }) => window.__emit('sftp-search', { sessionId: 'sess-t1', searchId: id, path: p, isDir: false }), { id: searchId, p: HERE + '/a.txt' });
    await settle(page, 80);
    check('a search result: its path spelled out', await page.evaluate(() =>
      [...document.querySelectorAll('#sftpSearchResults-t1 .sftp-searchitem')].map((n) => n.textContent)), [SHOWN + '/a.txt']);
    await page.evaluate(() => document.querySelector('#sftpSearchResults-t1 .sftp-searchitem').click());
    await settle(page, 250);
    check('and a click on it opens its folder, as it is', await tabField(page, 'sftpPath'), HERE);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, { remote: spec.remote, local: { '/home/me': [RLO] } }, 'what the backend says about a name, spelled out', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const refuse = (cmd, msg) => page.evaluate(({ c, m }) => { window.__replies[c] = { $reject: m }; }, { c: cmd, m: msg });
    const says = async (name, text) => yes(name, await toasted(page, text), JSON.stringify(await toasts(page)));

    await page.evaluate((p) => { window.__fs.errors[p] = `List failed: Permission denied (${p})`; }, HERE);
    await rowEvent(page, 'dblclick', RLO);
    await settle(page, 250);
    await says('a folder that cannot be listed', `Could not open ${inText(SHOWN)}: List failed: Permission denied (${SHOWN})`);
    await refuse('sftp_mkdir', `mkdir failed: File exists (${HERE})`);
    await page.evaluate(() => sftpMkdirPrompt('t1'));
    await answer(page, RLO);
    await says('a folder that cannot be made', `mkdir failed: File exists (${SHOWN})`);
    await refuse('sftp_rename', `rename failed: Permission denied (${HERE})`);
    await page.evaluate((n) => sftpRenamePrompt('t1', state.sessions.get('t1')._entryMap.get(n)), RLO);
    await answer(page, 'new');
    await says('a rename that fails', `rename failed: Permission denied (${SHOWN})`);
    await page.evaluate((d) => sftpMoveRemote('t1', [{ name: 'x.txt', path: '/home/u/x.txt', isDir: false }], d), HERE);
    await settle(page, 250);
    await says('a move that fails', `0 moved, 1 failed: rename failed: Permission denied (${SHOWN})`);
    await refuse('sftp_remove', `remove failed: Permission denied (${HERE})`);
    await rowEvent(page, 'contextmenu', RLO);
    await clickMenuItem(page, 'Delete');
    await waitVisible(page, '#deleteModal');
    await page.click('#deleteYesBtn');
    await settle(page, 250);
    await says('a delete that fails', `0 deleted, 1 failed. remove failed: Permission denied (${SHOWN})`);

    const chmod = async () => {
      await page.evaluate((p) => openChmodDialog('t1', [p], { name: p.split('/').pop() }), HERE);
      await waitVisible(page, '#chmodModal');
      await settle(page, 150);
      await page.click('#chmodApplyBtn');
      await settle(page, 250);
    };
    await page.evaluate((p) => { window.__fs.modes[p] = 0o40755; }, HERE);
    await refuse('sftp_chmod', 'chmod failed: Operation not permitted');
    await chmod();
    await says('a chmod that fails: the path kept to itself', `0 updated, 1 failed: ${inText(SHOWN)}: chmod failed: Operation not permitted`);
    await page.evaluate((f) => { window.__replies.sftp_chmod = { ok: true, changed: 0, failed: [f], failedCount: 1, skippedLinks: 0 }; },
      `${HERE}/old: not changed (nested deeper than 64 levels)`);
    await chmod();
    await says('and what a chmod could not change, spelled out', `0 updated, 1 failed: ${SHOWN}/old: not changed (nested deeper than 64 levels)`);

    await refuse('sftp_search', `walk failed: Permission denied (${HERE})`);
    await page.evaluate(() => runSearch('t1', 'x'));
    await settle(page);
    check('a search that fails says why, spelled out', await page.textContent('#sftpSearchStatus-t1'), `Search failed: walk failed: Permission denied (${SHOWN})`);
    await page.evaluate(() => { window.__replies.system_pick_save_path = { canceled: false, path: '/home/me/x.txt' }; });
    await refuse('sftp_download', `open failed: No such file (${HERE})`);
    await page.evaluate((p) => sftpDownloadTo('t1', p, { name: 'x.txt', size: 1 }), HERE);
    await settle(page);
    await says('a download that fails', `open failed: No such file (${SHOWN})`);

    // The same on this computer, where a download keeps the name it had.
    const LOCAL = '/home/me/' + RLO;
    const LOCAL_SHOWN = '/home/me/' + SPELLED;
    await openDual(page);
    await page.evaluate((p) => { window.__fs.errors[p] = `read_dir failed: Permission denied (${p})`; }, LOCAL);
    await page.evaluate((p) => sftpLocalNavigate('t1', p), LOCAL);
    await settle(page);
    await says('a local folder that cannot be listed', `Could not open ${inText(LOCAL_SHOWN)}: read_dir failed: Permission denied (${LOCAL_SHOWN})`);
    await refuse('sftp_local_mkdir', `create_dir failed: File exists (${LOCAL})`);
    await page.evaluate(() => sftpLocalMkdirPrompt('t1'));
    await answer(page, RLO);
    await says('a local folder that cannot be made', `create_dir failed: File exists (${LOCAL_SHOWN})`);
    await refuse('sftp_local_rename', `rename failed: Access is denied (${LOCAL})`);
    await page.evaluate((n) => sftpLocalRenamePrompt('t1', state.sessions.get('t1')._localEntries.find((e) => e.name === n)), RLO);
    await answer(page, 'new');
    await says('a local rename that fails', `rename failed: Access is denied (${LOCAL_SHOWN})`);
    await refuse('sftp_local_remove', `remove failed: Access is denied (${LOCAL})`);
    await page.evaluate((n) => sftpLocalDelete('t1', [n], null), RLO);
    await waitVisible(page, '#deleteModal');
    await page.click('#deleteYesBtn');
    await settle(page, 250);
    await says('a local delete that fails', `0 deleted, 1 failed: remove failed: Access is denied (${LOCAL_SHOWN})`);
    await refuse('sftp_local_open_folder', `open failed: Access is denied (${LOCAL})`);
    await rowEvent(page, 'contextmenu', RLO, { local: true });
    await clickMenuItem(page, 'Open containing folder');
    await settle(page);
    await says('Open containing folder that fails', `open failed: Access is denied (${LOCAL_SHOWN})`);
    await noOverride(page);
    check('no page errors', app.errors, []);
  });

  // A folder on this computer that a download named: an override in one
  // name, and in the next two U+A4F8 that read as "..", which only a path
  // spelled out name by name shows.
  const DL = 'C:\\Users\\me\\\u202Edl\\\uA4F8\uA4F8';
  const DL_SHOWN = 'C:\\Users\\me\\<U+202E>dl\\<U+A4F8><U+A4F8>';
  await withFiles(browser, server, { remote: { '/home/u': ['x.txt'] }, local: { [DL]: [] }, home: DL }, 'paths on this computer, spelled out', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await page.evaluate(() => queueDownloads('t1', ['/home/u/x.txt']));
    await settle(page);
    check('a download that was queued has no line in the log until it starts', (await logOf(page)).filter((l) => !l.startsWith('Opened ')), []);
    yes('the folder it goes to, spelled out and kept to itself in its toast', await toasted(page, `1 download(s) \u2192 ${inText(DL_SHOWN)}`), JSON.stringify(await toasts(page)));
    await page.evaluate((p) => {
      window.__replies.system_pick_save_path = { canceled: false, path: p };
      window.__replies.sftp_download = { ok: true };
    }, DL + '\\x.txt');
    await page.evaluate(() => sftpDownloadTo('t1', '/home/u/x.txt', { name: 'x.txt', size: 1 }));
    await settle(page);
    yes('Download as...: where the file went', await toasted(page, `Downloaded to ${inText(DL_SHOWN + '\\x.txt')}`), JSON.stringify(await toasts(page)));
    check('and in the log, where it is said with its end', (await logOf(page)).slice(1),
      [`Download started: ${inText('/home/u/x.txt')}`, `Download finished: ${inText('/home/u/x.txt')}, 1 B in 0:01, saved as ${inText(DL_SHOWN + '\\x.txt')}`]);
    // A picked file the backend walked and left out without a word: the
    // reason written here names its path.
    await page.evaluate((p) => {
      window.__replies.system_pick_files = { canceled: false, paths: [p] };
      window.__replies.sftp_queue_add = { ok: true, added: 0, warnings: [], items: [{ path: p, status: 'queued', added: 0, warnings: [] }] };
    }, DL + '\\fifo');
    await page.evaluate(() => sftpUploadSelected('t1'));
    await settle(page);
    check('an upload that queued nothing: the reason names the path name by name, kept to itself',
      (await logOf(page)).filter((l) => l.startsWith('Not queued')), [`Not queued: ${inText(DL_SHOWN + '\\fifo')}: nothing to upload`]);
    yes('and so does its toast', await toasted(page, `0 of 1 files queued - ${inText(DL_SHOWN + '\\fifo')}: nothing to upload`),
      JSON.stringify(await toasts(page)));
    await noOverride(page);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, { remote: { '/home/u': ['x.txt'] }, local: HOME_ONLY, app: { settings: { 'sftpLocalDir:srv-t1': DL } } },
    'a remembered local folder that is gone', async (app) => {
      const { page } = app;
      const GONE = 'read_dir failed: The system cannot find the path specified. (os error 3)';
      await openFilesTab(page);
      await openDual(page);
      const text = `${inText(DL_SHOWN)} is not available, showing your home folder instead - ${GONE}`;
      check('a remembered local folder that is gone: the log and a message say which one, spelled out and kept to itself, and why', [(await logOf(page)).slice(1), await toasts(page)], [[text], [text]]);
      check('no page errors', app.errors, []);
    });
}

/// The whole text of a field is selected (what Ctrl+A in a text field means).
const allSelected = (page, id) => page.evaluate((i) => {
  const n = document.getElementById(i);
  return n.value.length > 0 && n.selectionStart === 0 && n.selectionEnd === n.value.length;
}, id);
const collapseSelection = (page, id) => page.evaluate((i) => document.getElementById(i).setSelectionRange(1, 1), id);

/// A5-46 and the chords leftover: the SFTP shortcuts act on the file list only.
async function scenarioShortcuts(browser, server) {
  const spec = { remote: { '/home/u': ['a.txt', 'b.txt'] }, local: { '/home/me': ['l1.txt'] } };

  await withFiles(browser, server, spec, 'A5-46 Ctrl+A in text fields', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const selected = () => tabField(page, 'sftpSelected');
    await page.focus('#sftpPath-t1');
    await focusIs(page, 'sftpPath-t1');
    await collapseSelection(page, 'sftpPath-t1');
    await page.keyboard.press('Control+A');
    yes('A5-46 Ctrl+A in the path field selects its text', await allSelected(page, 'sftpPath-t1'));
    check('A5-46 and leaves the files alone', await selected(), []);
    await page.keyboard.press('Escape');
    await page.evaluate(() => promptModal('Rename', 'New name:', 'a.log', () => {}));
    await focusIs(page, 'promptInput');
    await collapseSelection(page, 'promptInput');
    await page.keyboard.press('Control+A');
    yes('A5-46 Ctrl+A in the rename prompt selects the name', await allSelected(page, 'promptInput'));
    check('A5-46 not the files behind it', await selected(), []);
    await page.keyboard.press('Escape');
    await page.evaluate(() => switchView('keys'));
    await page.fill('#searchInput', 'abc');
    await collapseSelection(page, 'searchInput');
    await page.keyboard.press('Control+A');
    yes('A5-46 Ctrl+A in the Keys search box selects its text', await allSelected(page, 'searchInput'));
    check('A5-46 the hidden file list is untouched', await selected(), []);
    await page.fill('#searchInput', '');
    await page.evaluate(() => switchView('connect'));
    await settle(page);
    await page.click('#sftpTbody-t1 tr.sftp-entry[data-name="a.txt"]');
    await page.keyboard.press('Control+A');
    check('Ctrl+A in the file list still selects every file', await selected(), ['a.txt', 'b.txt']);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'SFTP chords behind dialogs', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    const cmpWrites = async () => (await app.calls('settings_set')).filter((c) => c.args.key === 'sftpCmpMode').length;
    const syncOn = () => pressed(page, 'sync');
    await page.evaluate(() => { window.__answer = confirmModal('Sure?', 'Something else is being asked', 'OK'); });
    await focusIs(page, 'confirmCancelBtn');
    await page.keyboard.press('Control+O');
    await page.keyboard.press('Control+Y');
    await page.keyboard.press('Control+A');
    await settle(page);
    check('Ctrl+O does not toggle comparison behind a dialog', await cmpWrites(), 0);
    check('Ctrl+Y does not toggle synchronized browsing behind a dialog', await syncOn(), false);
    check('Ctrl+A selects no files behind a dialog', await tabField(page, 'sftpSelected'), []);
    yes('the dialog is still up', await app.open('confirmModal'));
    await page.keyboard.press('Escape');
    await page.evaluate(() => switchView('keys'));
    await page.evaluate(() => document.activeElement && document.activeElement.blur());
    await page.keyboard.press('Control+O');
    await settle(page);
    check('A3-22 Ctrl+O does nothing while the Files view is not on screen', await cmpWrites(), 0);
    await page.evaluate(() => switchView('connect'));
    await page.evaluate(() => document.activeElement && document.activeElement.blur());
    await page.keyboard.press('Control+O');
    await page.keyboard.press('Control+Y');
    await settle(page);
    check('with nothing in the way Ctrl+O works', await cmpWrites(), 1);
    check('and so does Ctrl+Y', await syncOn(), true);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'A3-22 OS file drops', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    yes('the window drop handler is registered', await page.evaluate(() => typeof window.__dragDrop === 'function'));
    const drop = (paths) => page.evaluate((p) => window.__dragDrop({ payload: { type: 'drop', paths: p, position: { x: 5, y: 5 } } }), paths);
    const lists = () => app.count('sftp_list_dir');
    await page.evaluate(() => switchView('keys'));
    const before = await lists();
    await drop(['C:\\Users\\u\\.ssh\\id_ed25519']);
    await settle(page, 300);
    check('A3-22 a file dropped while Keys is on screen is not uploaded', await queueAdds(app), []);
    check('A3-22 not even checked for a conflict', (await lists()) - before, 0);
    await page.evaluate(() => switchView('connect'));
    await page.evaluate(() => promptModal('Rename', 'New name:', 'x', () => {}));
    await drop(['C:\\Users\\u\\.ssh\\id_ed25519']);
    await settle(page, 300);
    check('A3-22 nor while a dialog is open', await queueAdds(app), []);
    await page.keyboard.press('Escape');
    await drop(['C:\\Users\\u\\report.pdf']);
    await settle(page, 300);
    check('a drop onto the visible file list uploads to its folder',
      (await queueAdds(app)).map((a) => a.items.map((i) => [i.local, i.remote])), [[['C:\\Users\\u\\report.pdf', '/home/u/report.pdf']]]);
    check('no page errors', app.errors, []);
  });
}

/// A3-37: a transfer finishing on a background tab refreshes it when it returns.
async function scenarioBackgroundTab(browser, server) {
  const spec = { remote: { '/up': [], '/home/u': [] }, local: HOME_ONLY };
  await withFiles(browser, server, spec, 'A3-37 background tab', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tabId: 'tB', tab: { sftpPath: '/up' } });
    check('tab B starts empty', await rowNames(page, 'tB'), []);
    await openFilesTab(page, { tabId: 'tA', tab: { mode: 'ssh' } });
    await page.evaluate(() => { window.__fs.remote['/up'] = [window.__fs.entry('big-upload.iso')]; });
    await emitJobs(page, [JOB(60, 'big-upload.iso', 'done', { kind: 'upload', sessionId: 'sess-tB', serverId: 'srv-tB', remotePath: '/up/big-upload.iso', bytesDone: 1000 })]);
    await page.waitForTimeout(1800); // longer than the transfer-done ticker
    await page.evaluate(() => activateSessionSurface('tB'));
    await settle(page, 300);
    check('A3-37 returning to the tab shows the file its background transfer delivered', await rowNames(page, 'tB'), ['big-upload.iso']);
    check('no page errors', app.errors, []);
  });
}

/// Task 10 contract: searches carry ids; a stale or superseded walk is ignored.
async function scenarioSearch(browser, server) {
  const spec = { remote: { '/home/u': ['etc/'] }, local: HOME_ONLY };
  await withFiles(browser, server, spec, 'search ids', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.click('#sftpPanel-t1 .sftp-toolbar button[title^="Search"]');
    const search = async (q) => {
      await page.fill('#sftpSearchInput-t1', q);
      await page.press('#sftpSearchInput-t1', 'Enter');
      await settle(page);
      return (await app.calls('sftp_search')).pop().args;
    };
    const ev = (p) => page.evaluate((x) => window.__emit('sftp-search', Object.assign({ sessionId: 'sess-t1' }, x)), p);
    const resultCount = () => page.evaluate(() => document.querySelectorAll('#sftpSearchResults-t1 .sftp-searchitem').length);
    const s1 = await search('conf');
    yes('a search sends an id', typeof s1.searchId === 'string' && s1.searchId.length > 0, JSON.stringify(s1));
    const s2 = await search('nginx');
    yes('the next search gets a new id', typeof s2.searchId === 'string' && s2.searchId !== s1.searchId);
    check('and the previous walk is cancelled', (await app.calls('sftp_search_cancel')).map((c) => c.args),
      [{ sessionId: 'sess-t1', searchId: s1.searchId }]);
    await ev({ searchId: s1.searchId, done: true, cancelled: true, matched: 0, scanned: 3, capped: false });
    await ev({ searchId: s1.searchId, done: false, path: '/home/u/etc/old.conf', name: 'old.conf', isDir: false });
    await settle(page, 60);
    check('a stale walk\'s results and summary are ignored', { rows: await resultCount(), status: await page.textContent('#sftpSearchStatus-t1') },
      { rows: 0, status: 'Searching...' });
    await ev({ searchId: s2.searchId, done: false, path: '/home/u/etc/nginx/nginx.conf', name: 'nginx.conf', isDir: false });
    await ev({ searchId: s2.searchId, done: true, cancelled: false, matched: 1, scanned: 9, capped: false });
    await settle(page, 60);
    check('the current walk\'s results show once', await resultCount(), 1);
    yes('with its summary', /^1 match/.test(await page.textContent('#sftpSearchStatus-t1')), await page.textContent('#sftpSearchStatus-t1'));
    // A3-34: a double Enter (key repeat: both before either search got going)
    // must not leave two listeners behind.
    await page.fill('#sftpSearchInput-t1', 'host');
    await page.evaluate(() => {
      const input = document.getElementById('sftpSearchInput-t1');
      for (let i = 0; i < 2; i++) input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
    });
    await settle(page);
    const s4 = (await app.calls('sftp_search')).pop().args;
    await ev({ searchId: s4.searchId, done: false, path: '/home/u/etc/hosts', name: 'hosts', isDir: false });
    await settle(page, 60);
    check('A3-34 a double Enter still renders each result once', await resultCount(), 1);
    check('no page errors', app.errors, []);
  });
}

/// Task 10 contract: edit-in-editor reports every sync; editing can be stopped.
async function scenarioEditSync(browser, server) {
  const spec = { remote: { '/home/u': ['app.conf'] }, local: HOME_ONLY };
  await withFiles(browser, server, spec, 'edit sync', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.evaluate(() => {
      window.__replies.sftp_open_for_edit = { ok: true, localPath: 'C:\\stage\\app.conf.txt', remote: '/home/u/app.conf' };
    });
    await rowEvent(page, 'contextmenu', 'app.conf');
    await clickMenuItem(page, 'Open with system app');
    await settle(page, 200);
    const sync = (p) => page.evaluate((x) => window.__emit('sftp-edit-sync', Object.assign({ sessionId: 'sess-t1', remote: '/home/u/app.conf' }, x)), p);
    await sync({ ok: false, error: 'Permission denied' });
    await settle(page);
    yes('a failed save-back is reported with its reason',
      (await toasts(page)).some((t) => /app\.conf/.test(t) && /Permission denied/.test(t)), JSON.stringify(await toasts(page)));
    await sync({ ok: true });
    await settle(page);
    yes('a successful one is confirmed', (await toasts(page)).some((t) => /app\.conf/.test(t) && /saved/i.test(t)), JSON.stringify(await toasts(page)));
    await rowEvent(page, 'contextmenu', 'app.conf');
    yes('the file being edited offers Stop editing', (await menuItems(page) || []).includes('Stop editing'));
    await clickMenuItem(page, 'Stop editing');
    await settle(page);
    check('which ends the sync', (await app.calls('sftp_close_edit')).map((c) => c.args), [{ sessionId: 'sess-t1', remote: '/home/u/app.conf' }]);
    await rowEvent(page, 'contextmenu', 'app.conf');
    check('and is gone from the menu afterwards', (await menuItems(page) || []).includes('Stop editing'), false);
    check('no page errors', app.errors, []);
  });
}

/// A3-34: a typo in the filter bar, and a download does not rewrite the layout.
async function scenarioListDetails(browser, server) {
  const spec = { remote: { '/home/u': ['alpha.txt', 'alps.txt', 'beta.txt'] }, local: HOME_ONLY };
  await withFiles(browser, server, spec, 'A3-34 a typo in the filter bar', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.click('#sftpTbody-t1 tr.sftp-entry[data-name="alpha.txt"]');
    await filterBy(page, REMOTE, 'alx');
    check('a typo filters everything away', await rowNames(page), []);
    await page.keyboard.press('Backspace');
    await settle(page, 60);
    check('A3-34 Backspace takes the last character back off the filter', await rowNames(page), ['alpha.txt', 'alps.txt']);
    await page.keyboard.press('Escape');
    await settle(page, 60);
    check('Escape clears it', await rowNames(page), ['alpha.txt', 'alps.txt', 'beta.txt']);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'A3-34 download and the layout', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await rowEvent(page, 'dblclick', 'beta.txt');
    await settle(page, 900);
    check('the download is queued', (await queueAdds(app)).length, 1);
    check('A3-34 opening the local pane for a download does not save the layout preference',
      (await app.calls('settings_set')).filter((c) => c.args.key === 'sftpDualPane').length, 0);
    // Task 10: sftp_queue_add reports what it skipped or renamed.
    await page.evaluate(() => {
      window.__replies.sftp_queue_add = (a) => ({ ok: true, added: a.items.length,
        warnings: ['Skipped symbolic link /home/u/alps.txt', 'Renamed alps.txt to alps (1).txt'] });
    });
    await rowEvent(page, 'dblclick', 'alps.txt');
    await settle(page, 400);
    yes('what the queue skipped or renamed is shown', (await toasts(page)).some((t) => /Skipped symbolic link/.test(t)),
      JSON.stringify(await toasts(page)));
    check('and every warning is logged', await page.evaluate(() =>
      state.sessions.get('t1').log.filter((l) => /Skipped symbolic link|Renamed alps/.test(l.textContent)).length), 2);
    check('no page errors', app.errors, []);
  });
}

/// A3-01 / A5-40 / A1-04: what the panel offers, wired to a panel the app built.
async function scenarioPanel(browser, server) {
  const spec = { remote: { '/home/u': ['docs/', 'a.txt'], '/home/u/docs': [] }, local: { '/home/me': ['l1.txt', 'l2.txt'] } };
  await withFiles(browser, server, spec, 'A3-01 / A5-40 panel controls', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    yes('A3-01 More offers to keep the file times', await chooseMore(page, 'Keep file times when files are transferred'));
    check('A3-01 the toggle saves the preference',
      (await app.calls('settings_set')).filter((c) => c.args.key === 'sftpPreserveTs').map((c) => c.args.value), ['1']);
    check('and says that it is on', (await moreItems(page))[3], 'Do not keep file times when files are transferred');
    await page.keyboard.press('Escape');
    // Dragged with the mouse (Task 16): the HTML5 drop this test used to fire
    // never reaches the page on Windows (A3-23), so the drop is a pointer one.
    await emulateWindowsDragDrop(page);
    await openDual(page);
    await mouseDrag(page, '#sftpLocalTbody-t1 tr.sftp-entry[data-name="l1.txt"]', '#sftpTbody-t1 tr.sftp-entry[data-name="docs"]');
    await settle(page, 300);
    check('A3-01 a local file dropped on a remote folder row is uploaded into that folder',
      (await queueAdds(app)).map((a) => a.items), [[{ local: '/home/me/l1.txt', remote: '/home/u/docs/l1.txt', onExists: 'ask' }]]);
    await rowEvent(page, 'dblclick', 'a.txt');
    await settle(page, 900);
    check('A3-01 a download then keeps the remote timestamps', (await queueAdds(app)).pop().preserveTs, true);

    check('Upload for a tab that is gone does nothing (no exception)',
      await page.evaluate(() => { try { sftpUploadSelected('no-such-tab'); return 'ok'; } catch (e) { return String(e); } }), 'ok');
    // Upload opens the native picker for several files and queues the picks
    // into the folder on screen with one call (A5-40, JU5); the per-file
    // report and the refusals are pinned in check-servers-ui.js.
    await page.evaluate(() => {
      window.__replies.system_pick_files = { canceled: false, paths: ['/home/me/l1.txt', '/home/me/l2.txt'] };
    });
    const adds = (await queueAdds(app)).length;
    yes('A5-40 More has Upload', await chooseMore(page, 'Upload files...'));
    await settle(page, 300);
    check('A5-40 Upload asks for files with the native picker', (await app.calls('system_pick_files')).map((c) => c.args.multiple), [true]);
    check('A5-40 and sends the picked files to the remote folder in one batch',
      (await queueAdds(app)).slice(adds).map((a) => a.items.map((i) => [i.local, i.remote])),
      [[['/home/me/l1.txt', '/home/u/l1.txt'], ['/home/me/l2.txt', '/home/u/l2.txt']]]);
    await page.evaluate(() => { window.__replies.system_pick_files = { canceled: true, paths: [] }; });
    const before = (await queueAdds(app)).length;
    await chooseMore(page, 'Upload files...');
    await settle(page);
    check('A5-40 a cancelled pick uploads nothing', (await queueAdds(app)).length, before);
    await page.evaluate(() => document.querySelector('#sftpPanel-t1 .sftp-remote .sftp-tablewrap')
      .dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: 600, clientY: 600 })));
    await settle(page, 60);
    check('A5-40 right-clicking empty space in the remote list opens a folder menu', await menuItems(page), REMOTE.folderMenu);
    await clickMenuItem(page, 'New folder...');
    yes('A5-40 whose New folder asks for a name', await waitVisible(page, '#promptModal'));
    check('in the remote folder', await page.textContent('#promptTitle'), 'New folder');
    await page.keyboard.press('Escape');
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'A1-04 menus stay on screen', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    const onScreen = () => page.evaluate(() => {
      const m = document.getElementById('keyConnectMenu');
      if (!m) return 'no menu';
      const r = m.getBoundingClientRect();
      return r.left >= 0 && r.top >= 0 && r.right <= window.innerWidth && r.bottom <= window.innerHeight;
    });
    await page.evaluate(() => openSftpFileMenu(window.innerWidth - 4, window.innerHeight - 4, 't1', state.sessions.get('t1')._entryMap.get('a.txt')));
    check('A1-04 the remote file menu opened in the corner stays on screen', await onScreen(), true);
    await page.evaluate(() => openSftpLocalMenu(window.innerWidth - 4, window.innerHeight - 4, 't1', null));
    check('A1-04 so does the local pane menu', await onScreen(), true);
    await page.evaluate(() => document.querySelector('#sftpPanel-t1 .sftp-remote .sftp-tablewrap').dispatchEvent(
      new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: window.innerWidth - 4, clientY: window.innerHeight - 4 })));
    await settle(page, 60);
    check('A1-04 and the empty-space folder menu', await onScreen(), true);
    await page.evaluate(() => {
      const b = document.createElement('button');
      b.id = 'cornerAnchor';
      b.style.cssText = 'position:fixed; right:0; bottom:0; width:40px; height:20px';
      document.body.appendChild(b);
      return openBookmarkMenu({ currentTarget: b }, 't1');
    });
    await settle(page, 60);
    check('A1-04 and the bookmarks menu anchored at the bottom edge', await onScreen(), true);
    check('no page errors', app.errors, []);
  });
}

// ─── JU6b: layout (A1-01 A5-07 A1-02 A1-03) ─────────────────────────────────

const MANY = (n) => Array.from({ length: n }, (_, i) => `file-${String(i).padStart(2, '0')}.txt`);
const LONG_NAME = 'a-really-long-file-name-that-goes-on-and-on-and-on-and-on-and-on-and-on-forever.tar.gz';
const LAYOUT_SPEC = {
  remote: { '/home/u': ['docs/', 'src/', LONG_NAME, ...MANY(27)], '/home/u/docs': ['in-docs.txt'] },
  local: { '/home/me': ['Documents/', 'l1.txt', 'l2.txt'] },
};
const LAYOUT_JOBS = [
  JOB(1, 'big-backup.tar.gz', 'active', { bytesDone: 400000, size: 1000000, speed: 204800 }),
  JOB(2, 'next-in-line.txt', 'queued'),
  JOB(3, 'held.iso', 'paused', { bytesDone: 10000, error: 'Paused by you' }),
];

/// Measured rects of the file surface (CSS px). Rows count as visible when
/// they sit wholly inside the list, below its sticky header.
const layoutOf = (page, tabId) => page.evaluate((t) => {
  const R = (n) => (n ? n.getBoundingClientRect() : null);
  const panel = document.getElementById('sftpPanel-' + t);
  const wrap = panel.querySelector('.sftp-remote .sftp-tablewrap');
  const wr = R(wrap);
  const head = wrap.querySelector('thead');
  const headH = head ? R(head).height : 0;
  const rows = [...wrap.querySelectorAll('tr.sftp-up, tr.sftp-entry')].map(R);
  const body = document.getElementById('sftpBody');
  const q = document.getElementById('sftpQueuePanel');
  const list = document.getElementById('sftpQueueList');
  const lr = R(list);
  const acts = [...document.querySelectorAll('#sftpQueueList .sftp-queueitem .q-act')];
  const firstBtn = acts.length ? acts[0].querySelector('button') : null;
  const fb = R(firstBtn);
  const topAt = fb ? document.elementFromPoint(fb.left + fb.width / 2, fb.top + fb.height / 2) : null;
  // The least the list needs: its column titles and one job.
  const [titles, jobRow] = ['thead', '.sftp-queueitem'].map((s) => list && list.querySelector(s));
  const surface = document.getElementById('sessionSurface');
  const col = document.querySelector('.terminal-col');
  const panes = panel.querySelector('.sftp-panes');
  const shownPanes = [...panes.children].filter((c) => c.getClientRects().length > 0);
  const summary = document.getElementById('sftpQueueSummary');
  const lineH = summary ? parseFloat(getComputedStyle(summary).lineHeight) || 16 : 16;
  // A row counts when it is wholly on screen: inside the list below its
  // header, and inside the panel's own box (the panel scrolls when even the
  // list's floor does not fit - a row below that fold is not on screen).
  const pr = R(panel);
  const top = Math.max(wr.top + headH, pr.top);
  const bottom = Math.min(wr.bottom, pr.bottom, innerHeight);
  return {
    visibleRows: rows.filter((b) => b.height > 0 && b.top >= top - 1 && b.bottom <= bottom + 1).length,
    panelOverflowY: panel.scrollHeight - panel.clientHeight,
    summaryW: summary && summary.getClientRects().length ? Math.round(R(summary).width) : null,
    bodyH: Math.round(R(body).height),
    bodyOverflowX: body.scrollWidth - body.clientWidth,
    queueH: q && q.getClientRects().length ? Math.round(R(q).height) : null,
    queueOverflowX: list && list.getClientRects().length ? list.scrollWidth - list.clientWidth : 0,
    actsInside: acts.length > 0 && acts.every((a) => {
      const r = R(a);
      return r.width > 0 && r.right <= innerWidth && r.left >= lr.left - 1 && r.right <= lr.right + 1;
    }),
    firstActOnTop: !!(firstBtn && topAt && firstBtn.contains(topAt)),
    listH: lr ? Math.round(lr.height * 10) / 10 : null,
    titlesAndRowH: jobRow ? Math.round((R(titles).height + R(jobRow).height) * 10) / 10 : null,
    // For a failure note: where the button is, the list's box, what is on top.
    firstAct: fb ? [Math.round(fb.top), Math.round(fb.bottom)] : null,
    list: lr ? [Math.round(lr.top), Math.round(lr.bottom)] : null,
    onTop: topAt ? `${topAt.tagName.toLowerCase()}.${String(topAt.className && topAt.className.baseVal !== undefined ? topAt.className.baseVal : topAt.className).split(' ').join('.')}` : null,
    summaryLines: summary && summary.textContent ? Math.round(R(summary).height / lineH) : 0,
    surfaceOverflowX: surface.scrollWidth - surface.clientWidth,
    bodyRight: Math.round(R(body).right),
    colRight: Math.round(R(col).right),
    panesW: Math.round(R(panes).width),
    panesSum: Math.round(shownPanes.reduce((s, c) => s + R(c).width, 0)),
  };
}, tabId || 't1');

/// Put a Files tab into Split (as setSessionMode does once SFTP is open).
const toSplit = (page, tabId) => page.evaluate((t) => {
  state.sessions.get(t).mode = 'split';
  activateSessionSurface(t);
}, tabId || 't1');

/// A1-02: the job list keeps room for its titles and a whole job, so the first
/// one's Pause, Cancel and Retry can be used without scrolling. In CI on Linux,
/// where fonts are wider, it was once 0px high.
function jobListKeepsARow(at, how, m) {
  yes(`A1-02 ${at}: ${how}the job list keeps room for its titles and one whole job row`, m.titlesAndRowH !== null && m.listH + 0.5 >= m.titlesAndRowH, JSON.stringify(m));
}

/// Wider and taller text than the fonts of any platform give, so the layout is
/// checked past what CI found, on whatever fonts the machine has.
const LARGER_TEXT = '#sftpQueuePanel * { letter-spacing: 1px !important; line-height: calc(1em + 8px) !important; }';

async function scenarioLayout(browser, server) {
  for (const [w, h] of [[880, 560], [1100, 720], [1600, 1000]]) {
    const at = `${w}x${h}`;
    await withFiles(browser, server, LAYOUT_SPEC, `A1-01 / A1-02 / A1-03 layout at ${at}`, async (app) => {
      const { page } = app;
      await page.setViewportSize({ width: w, height: h });
      await openFilesTab(page);
      await settle(page, 250);
      let m = await layoutOf(page);
      yes(`A1-01 ${at}: the empty transfer panel is only its last line`, m.queueH !== null && m.queueH <= 48, JSON.stringify(m));
      yes(`A1-02 ${at}: the SFTP body does not scroll sideways`, m.bodyOverflowX <= 0, JSON.stringify(m));

      await emitJobs(page, LAYOUT_JOBS);
      await settle(page, 200);
      m = await layoutOf(page);
      yes(`A1-01 ${at}: the panel opens for the first job`, m.queueH !== null && m.queueH > 70, JSON.stringify(m));
      yes(`A1-01 ${at}: and takes at most about 35% of the surface`, m.queueH <= m.bodyH * 0.35 + 2, JSON.stringify(m));
      yes(`A1-02 ${at}: every job's Pause/Cancel/Retry sits inside the window and the list`, m.actsInside, JSON.stringify(m));
      yes(`A1-02 ${at}: the first job's buttons are not covered`, m.firstActOnTop, JSON.stringify(m));
      jobListKeepsARow(at, '', m);
      yes(`A1-02 ${at}: the job list does not scroll sideways`, m.queueOverflowX <= 0, JSON.stringify(m));
      check(`A1-02 ${at}: the summary stays on one line`, m.summaryLines, 1);
      yes(`A1-02 ${at}: still no sideways scroll of the SFTP body`, m.bodyOverflowX <= 0, JSON.stringify(m));
      yes(`L5 ${at}: with jobs listed the file panel needs no scrolling of its own`, m.panelOverflowY <= 1, JSON.stringify(m));

      await openDual(page);
      m = await layoutOf(page);
      yes(`A1-15 ${at}: the two panes and the splitter fill the pane area exactly`, Math.abs(m.panesSum - m.panesW) <= 1, JSON.stringify(m));
      yes(`A1-02 ${at}: no sideways scroll with both panes`, m.bodyOverflowX <= 0, JSON.stringify(m));
      yes(`A1-02 ${at}: with both panes the first job's buttons are not covered`, m.firstActOnTop, JSON.stringify(m));
      jobListKeepsARow(at, 'with both panes ', m);

      await toSplit(page);
      await settle(page, 250);
      m = await layoutOf(page);
      yes(`A1-03 ${at}: Split stays inside its column`, m.surfaceOverflowX <= 0 && m.bodyRight <= m.colRight + 1, JSON.stringify(m));
      yes(`A1-02 ${at}: no sideways scroll of the SFTP body in Split`, m.bodyOverflowX <= 0, JSON.stringify(m));
      // Review L4: in Split the summary was squeezed to about one character.
      yes(`L4 ${at}: in Split the transfer summary keeps a readable width (6em or more)`, m.summaryW !== null && m.summaryW >= 66, JSON.stringify(m));
      check(`L4 ${at}: and stays on one line`, m.summaryLines, 1);
      yes(`A1-02 ${at}: in Split the first job's buttons are not covered`, m.firstActOnTop, JSON.stringify(m));
      jobListKeepsARow(at, 'in Split ', m);
      check('no page errors', app.errors, []);
    });
  }

  // The CI failure, on any machine's fonts. Past it, the panel may take room
  // from the file list (which scrolls) - the job list keeps its row.
  for (const [w, h] of [[880, 560], [1100, 720], [1600, 1000]]) {
    const at = `${w}x${h}`;
    await withFiles(browser, server, LAYOUT_SPEC, `A1-02 larger text at ${at}`, async (app) => {
      const { page } = app;
      await page.setViewportSize({ width: w, height: h });
      await page.addStyleTag({ content: LARGER_TEXT });
      await openFilesTab(page);
      await emitJobs(page, LAYOUT_JOBS);
      await settle(page, 250);
      let m = await layoutOf(page);
      yes(`A1-02 ${at}: with larger text every job's Pause/Cancel/Retry sits inside the window and the list`, m.actsInside, JSON.stringify(m));
      yes(`A1-02 ${at}: with larger text the first job's buttons are not covered`, m.firstActOnTop, JSON.stringify(m));
      jobListKeepsARow(at, 'with larger text ', m);
      yes(`A1-02 ${at}: with larger text nothing scrolls sideways`, m.bodyOverflowX <= 0 && m.queueOverflowX <= 0, JSON.stringify(m));
      check(`A1-02 ${at}: with larger text the summary stays on one line`, m.summaryLines, 1);

      await toSplit(page);
      await settle(page, 250);
      m = await layoutOf(page);
      yes(`A1-02 ${at}: with larger text in Split the first job's buttons are not covered`, m.firstActOnTop, JSON.stringify(m));
      jobListKeepsARow(at, 'with larger text in Split ', m);
      yes(`A1-02 ${at}: with larger text in Split nothing scrolls sideways`, m.bodyOverflowX <= 0 && m.queueOverflowX <= 0, JSON.stringify(m));
      check('no page errors', app.errors, []);
    });
  }

  await withFiles(browser, server, LAYOUT_SPEC, 'A5-07 what More offers', async (app) => {
    const { page } = app;
    await page.setViewportSize({ width: 1100, height: 720 });
    await openFilesTab(page);
    check('A5-07 the rare actions, in this order', await moreItems(page), MORE);
    check('its button says that the menu is open', await page.getAttribute('#sftpPanel-t1 .sftp-tb-more', 'aria-expanded'), 'true');
    await page.keyboard.press('Escape');
    check('Escape closes it and leaves the focus on the button', [await menuItems(page), await page.evaluate(() => document.activeElement.matches('.sftp-tb-more'))], [null, true]);

    await chooseMore(page, 'Upload files...');
    await settle(page);
    check('Upload files... opens the native picker', await app.count('system_pick_files'), 1);
    for (const [item, title] of [['New folder on the server...', 'New folder'], ['New file on the server...', 'New file']]) {
      await chooseMore(page, item);
      await waitVisible(page, '#promptModal');
      check(`${item} asks for its name, in the folder shown`, [await page.textContent('#promptTitle'), /in \/home\/u:$/.test(plain(await page.textContent('#promptMessage')))], [title, true]);
      await page.keyboard.press('Escape');
      await settle(page);
    }
    const saved = async () => (await app.calls('settings_set')).map((c) => [c.args.key, c.args.value]);
    await chooseMore(page, 'Keep file times when files are transferred');
    await settle(page);
    check('the switch is saved', await saved(), [['sftpPreserveTs', '1']]);
    check('and says what the next click does', (await moreItems(page))[3], 'Do not keep file times when files are transferred');
    await page.keyboard.press('Escape');
    await chooseMore(page, 'Search keys, servers and actions...');
    yes('Search keys, servers and actions... opens the command palette', await waitVisible(page, '#paletteModal'));
    await page.keyboard.press('Escape');
    await settle(page);
    await chooseMore(page, 'Speed limit... in Settings');
    await settle(page, 200);
    check('Speed limit... goes to its row in Settings', [await page.evaluate(() => state.view), await app.focused(), await page.isVisible('#settingsBpsUnlimited')], ['settings', 'settingsBpsUnlimited', true]);
    check('no page errors', app.errors, []);
  });
}

// ─── JU6b: splitters (A1-15) ────────────────────────────────────────────────

const separatorOf = (page, sel) => page.evaluate((s) => {
  const n = document.querySelector(s);
  if (!n) return null;
  return {
    role: n.getAttribute('role'), orientation: n.getAttribute('aria-orientation'), tabIndex: n.tabIndex,
    label: !!n.getAttribute('aria-label'), now: n.getAttribute('aria-valuenow') === null ? null : Number(n.getAttribute('aria-valuenow')),
    min: n.getAttribute('aria-valuemin'), max: n.getAttribute('aria-valuemax'),
  };
}, sel);

async function scenarioSplitters(browser, server) {
  await withFiles(browser, server, LAYOUT_SPEC, 'A1-15 the dual-pane splitter', async (app) => {
    const { page } = app;
    await page.setViewportSize({ width: 1600, height: 1000 });
    await openFilesTab(page);
    await openDual(page);
    const sp = '#sftpSplitter-t1';
    const widths = () => page.evaluate(() => {
      const r = (s) => document.querySelector(s).getBoundingClientRect().width;
      const panes = document.querySelector('#sftpPanel-t1 .sftp-panes');
      return {
        local: Math.round(r('#sftpLocalPane-t1')), splitter: Math.round(r('#sftpSplitter-t1')),
        remote: Math.round(r('#sftpPanel-t1 .sftp-remote')), panes: Math.round(panes.getBoundingClientRect().width),
        overflow: panes.scrollWidth - panes.clientWidth,
      };
    });
    const fits = (w) => Math.abs(w.local + w.splitter + w.remote - w.panes) <= 2 && w.overflow <= 0;
    const s0 = await separatorOf(page, sp);
    check('A1-15 the splitter is a separator the keyboard can reach',
      s0 && [s0.role, s0.orientation, s0.tabIndex, s0.label, s0.now !== null], ['separator', 'vertical', 0, true, true]);
    const w0 = await widths();
    yes('A1-15 at rest the panes fill the row exactly', fits(w0), JSON.stringify(w0));
    const box = await page.locator(sp).boundingBox();
    await mouseDrag(page, sp, { x: box.x + box.width / 2 + 200, y: box.y + box.height / 2 });
    await settle(page, 80);
    const w1 = await widths();
    yes('A1-15 dragging it right widens the local pane', w1.local > w0.local + 150, JSON.stringify([w0, w1]));
    yes('A1-15 and the remote pane takes exactly what is left (one percentage)', fits(w1), JSON.stringify(w1));
    const s1 = await separatorOf(page, sp);
    yes('A1-15 aria-valuenow follows the drag', s1.now > s0.now, JSON.stringify([s0, s1]));
    await mouseDrag(page, sp, { x: box.x - 900, y: box.y + box.height / 2 });
    await settle(page, 80);
    const w2 = await widths();
    yes('A1-15 a drag far past the edge stops at a minimum width', w2.local >= w2.panes * 0.19 && fits(w2), JSON.stringify(w2));
    await page.focus(sp);
    const k0 = (await separatorOf(page, sp)).now;
    await page.keyboard.press('ArrowRight');
    await page.keyboard.press('ArrowRight');
    const k1 = (await separatorOf(page, sp)).now;
    yes('A1-15 ArrowRight moves it', k1 > k0, JSON.stringify([k0, k1]));
    await page.keyboard.press('ArrowLeft');
    const k2 = (await separatorOf(page, sp)).now;
    yes('A1-15 ArrowLeft moves it back', k2 < k1, JSON.stringify([k1, k2]));
    yes('A1-15 and the panes still fill the row', fits(await widths()), JSON.stringify(await widths()));
    check('no page errors', app.errors, []);
  });

  for (const [w, h] of [[880, 560], [1100, 720], [1600, 1000]]) {
    await withFiles(browser, server, LAYOUT_SPEC, `A1-15 the terminal/files splitter at ${w}x${h}`, async (app) => {
      const { page } = app;
      await page.setViewportSize({ width: w, height: h });
      await openFilesTab(page);
      await toSplit(page);
      await settle(page, 200);
      const sp = '#surfaceSplitter';
      const now = async () => (await separatorOf(page, sp)).now;
      /// The heights of the files and of the terminal below them.
      const heights = () => page.evaluate(() => ['sftpBody', 'terminalBody'].map((id) => Math.round(document.getElementById(id).getBoundingClientRect().height)));
      const s0 = await separatorOf(page, sp);
      check('A1-15 the Split splitter is a separator the keyboard can reach',
        s0 && [s0.role, s0.orientation, s0.tabIndex, s0.label, s0.now !== null], ['separator', 'horizontal', 0, true, true]);
      const fits = async (what) => {
        const m = await layoutOf(page);
        yes(`A1-03 ${what}, Split fits its column`, m.surfaceOverflowX <= 0 && m.bodyRight <= m.colRight + 1, JSON.stringify(m));
      };
      const [, t0] = await heights();
      const box = await page.locator(sp).boundingBox();
      const at = { x: box.x + box.width / 2, y: box.y + box.height / 2 };
      await mouseDrag(page, sp, { x: at.x, y: at.y + 100 });
      await settle(page, 120);
      const [, t1] = await heights();
      yes('A1-15 dragging it down makes the terminal smaller, by as much', Math.abs(t0 - t1 - 100) <= 1, JSON.stringify([t0, t1]));
      yes('A1-15 aria-valuenow follows', (await now()) < s0.now, JSON.stringify([s0.now, await now()]));
      await fits('after it');
      await mouseDrag(page, sp, { x: at.x, y: 2 });
      await settle(page, 120);
      const [files] = await heights();
      yes('A1-03 a drag far up leaves the files 240 px', Math.abs(files - 240) <= 1, String(files));
      await fits('there too');
      await mouseDrag(page, sp, { x: at.x, y: h - 2 });
      await settle(page, 120);
      const [, term] = await heights();
      yes('A1-03 and one far down leaves the terminal 96 px', Math.abs(term - 96) <= 1, String(term));
      await page.focus(sp);
      const k0 = await now();
      await press(page, 'ArrowUp', 'ArrowUp');
      const k1 = await now();
      await press(page, 'ArrowDown');
      const k2 = await now();
      yes('A1-15 Up makes the terminal larger, Down smaller', k1 > k0 && k2 < k1, JSON.stringify([k0, k1, k2]));
      check('no page errors', app.errors, []);
    });
  }
}

// ─── JU6b: table cells, styles, dialog bits (A1-16 A1-17 A1-31 A1-28 A1-34) ─

async function scenarioTableCells(browser, server) {
  const LINK = (name) => ({ name, isDir: false, isLink: true, size: 0, modifiedMs: 1700000000000, permissions: 0o120777, uid: 0, gid: 0 });
  const spec = {
    remote: { '/home/u': ['docs/', LONG_NAME, 'notes.txt', LINK('current'), LINK('dangling')], '/srv': ['a.txt'] },
    local: { '/home/me': ['Documents/', 'l1.txt'] },
  };
  await withFiles(browser, server, spec, 'A1-16 / A1-17 / A1-31 rows and their cells', async (app) => {
    const { page } = app;
    await page.setViewportSize({ width: 1100, height: 720 });
    await openFilesTab(page);
    await settle(page, 150);
    const cells = await page.evaluate((longName) => {
      const rows = [...document.querySelectorAll('#sftpTbody-t1 tr.sftp-entry')];
      const row = rows.find((r) => r.dataset.name === longName);
      const td = row.querySelector('td');
      const name = td.querySelector('.sftp-name');
      const cs = (n) => getComputedStyle(n);
      return {
        display: cs(td).display,
        wrapper: !!td.querySelector('.sftp-namewrap'),
        title: name ? name.title : null,
        clip: name ? [cs(name).whiteSpace, cs(name).textOverflow, cs(name).overflowX] : null,
        nowrap: [...new Set([...row.querySelectorAll('td')].slice(1).map((c) => cs(c).whiteSpace))],
        heights: [...new Set(rows.map((r) => Math.round(r.getBoundingClientRect().height)))],
      };
    }, LONG_NAME);
    check('A1-16 the name cell stays a table cell', cells.display, 'table-cell');
    check('A1-16 icon and name sit in a nested wrapper', cells.wrapper, true);
    check('A1-16 a long name is cut with an ellipsis and shown whole on hover', [cells.title, cells.clip], [LONG_NAME, ['nowrap', 'ellipsis', 'hidden']]);
    check('A1-16 size, modified, permissions and owner never wrap', cells.nowrap, ['nowrap']);
    yes('A1-16 every row is one line of the same height', cells.heights.length === 1 && cells.heights[0] <= 40, JSON.stringify(cells.heights));

    const badge = (name) => page.evaluate((n) => {
      const i = document.querySelector(`#sftpTbody-t1 tr[data-name="${n}"] .sftp-eicon`);
      const a = getComputedStyle(i, '::after');
      return { content: a.content, display: a.display, color: a.color };
    }, name);
    const linkBadge = await badge('current');
    yes('A1-17 a symbolic link carries a visible badge', !['none', 'normal'].includes(linkBadge.content) && linkBadge.display !== 'none', JSON.stringify(linkBadge));
    check('A1-17 a plain file does not', (await badge('notes.txt')).content, 'none');
    await page.evaluate(() => {
      window.__replies.sftp_resolve_link = (a) => (a.path.endsWith('/dangling') ? { ok: true, broken: true } : { ok: true, broken: false, isDir: true });
    });
    await rowEvent(page, 'dblclick', 'dangling');
    await settle(page, 150);
    const brokenBadge = await badge('dangling');
    yes('A1-17 a broken link looks different from a working one',
      !['none', 'normal'].includes(brokenBadge.content) && (brokenBadge.color !== linkBadge.color || brokenBadge.content !== linkBadge.content),
      JSON.stringify([linkBadge, brokenBadge]));

    await hold(page, 'sftp_dir_size');
    await rowEvent(page, 'contextmenu', 'docs');
    await clickMenuItem(page, 'Calculate size');
    await settle(page, 80);
    const spin = await page.evaluate(() => {
      const s = document.querySelector('#sftpTbody-t1 tr[data-name="docs"] .sftp-spinner');
      if (!s) return null;
      const c = getComputedStyle(s);
      const r = s.getBoundingClientRect();
      return { w: Math.round(r.width), h: Math.round(r.height), animation: c.animationName, border: c.borderTopStyle };
    });
    yes('A1-17 a folder being sized shows a turning spinner', !!spin && spin.w >= 8 && spin.h >= 8 && spin.animation !== 'none' && spin.border !== 'none', JSON.stringify(spin));
    await letGo(page, 'sftp_dir_size');
    await settle(page, 80);

    const wrapH = () => page.evaluate(() => Math.round(document.querySelector('#sftpPanel-t1 .sftp-remote .sftp-tablewrap').getBoundingClientRect().height));
    const h0 = await wrapH();
    await filterBy(page, REMOTE, 'not');
    const bar = await page.evaluate((sel) => {
      const n = document.querySelector(sel);
      if (!n) return null;
      const [r, above] = [n, n.previousElementSibling].map((x) => x.getBoundingClientRect());
      return { position: getComputedStyle(n).position, under: r.top >= above.bottom - 0.5, list: n.previousElementSibling.matches('.sftp-tablewrap'), height: Math.round(r.height) };
    }, REMOTE.bar);
    check('A1-17 the filter bar is under the list, not over it', bar && [bar.position, bar.under, bar.list], ['static', true, true]);
    const lost = h0 - (await wrapH());
    yes('A1-17 and takes its height from the list', !!bar && bar.height > 20 && Math.abs(lost - bar.height) <= 1, `${lost}, ${bar && bar.height}`);
    await page.keyboard.press('Escape');
    check('which has it back when the bar is closed', await wrapH(), h0);

    await openDual(page);
    const local = await page.evaluate(() => ({
      head: document.querySelectorAll('#sftpLocalPane-t1 thead th').length,
      shownHead: [...document.querySelectorAll('#sftpLocalPane-t1 thead th')].filter((th) => th.getClientRects().length > 0).length,
      cells: [...new Set([...document.querySelectorAll('#sftpLocalTbody-t1 tr.sftp-entry')].map((r) => r.children.length))],
    }));
    check('A1-31 the local table has only the columns its rows fill', [local.head, local.shownHead, local.cells], [4, 4, [4]]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'A1-28(c) / A1-34 dialog close buttons and the search box', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tab: { sftpPath: '/srv' } });
    await page.evaluate(() => { window.__q = queueUploads('t1', [{ local: '/tmp/a.txt', remote: '/srv/a.txt' }]); });
    await waitVisible(page, '#conflictModal');
    const close = await page.evaluate(() => {
      const b = document.getElementById('conflictCloseBtn');
      return { icon: !!b.querySelector('svg'), label: b.getAttribute('aria-label') };
    });
    check('A1-28(c) the conflict dialog\'s close button shows its icon and has a name', close, { icon: true, label: 'Close' });
    await page.click('#conflictCloseBtn');
    await settle(page, 150);
    check('and closing it that way cancels the batch', [await app.open('conflictModal'), (await queueAdds(app)).length], [false, 0]);

    await page.evaluate(() => { window.__fs.modes['/srv/a.txt'] = 0o100644; openChmodDialog('t1', ['/srv/a.txt'], { name: 'a.txt' }); });
    await waitVisible(page, '#chmodModal');
    check('the permissions dialog\'s X has a name', await page.getAttribute('#chmodModal .modal-header .icon-btn', 'aria-label'), 'Close');
    await page.click('#chmodModal .modal-header .icon-btn');
    await settle(page, 80);
    check('and closes the dialog', await app.open('chmodModal'), false);

    await page.click('#sftpPanel-t1 .sftp-toolbar button[title^="Search"]');
    const box = await page.evaluate(() => {
      const i = document.getElementById('sftpSearchInput-t1');
      const described = (i.getAttribute('aria-describedby') || '').split(/\s+/).filter(Boolean);
      return {
        label: !!(i.getAttribute('aria-label') || (i.labels && i.labels.length)),
        spellcheck: i.spellcheck, autocomplete: i.getAttribute('autocomplete'),
        described: described.length > 0 && described.every((id) => !!document.getElementById(id)),
      };
    });
    check('A1-34 the search box has a name, a hint and no spellcheck or autofill', box,
      { label: true, spellcheck: false, autocomplete: 'off', described: true });
    check('no page errors', app.errors, []);
  });
}

// ─── JU6b: pointer drag and drop (Task 16, A3-23, SC 2.5.7) ─────────────────

const DND_SPEC = {
  remote: { '/home/u': ['docs/', 'a.txt', 'b.txt'], '/home/u/docs': [] },
  local: { '/home/me': ['Downloads/', 'l1.txt'], '/home/me/Downloads': [] },
};
const remoteRow = (n) => `#sftpTbody-t1 tr.sftp-entry[data-name="${n}"]`;
const localRow = (n) => `#sftpLocalTbody-t1 tr.sftp-entry[data-name="${n}"]`;
/// What a drag shows while it is held: the ghost, where it is, what is lit.
const dragView = (page, at) => page.evaluate((p) => {
  const g = document.querySelector('.drag-ghost');
  const r = g && g.getBoundingClientRect();
  return {
    ghost: g ? g.textContent : null,
    near: !!r && Math.abs(r.left - p.x) < 80 && Math.abs(r.top - p.y) < 80,
    rows: [...document.querySelectorAll('tr.sftp-entry.drop-target')].map((t) => t.dataset.name),
    panes: [...document.querySelectorAll('.sftp-pane.drag-over')].map((t) => (t.classList.contains('sftp-local') ? 'local' : 'remote')),
  };
}, at);
const dragLeftovers = (page) => page.evaluate(() =>
  document.querySelectorAll('.drag-ghost, .drop-target, .drag-over, .sftp-dragging').length);
/// A text as read, without the bidi isolates (U+2068 ... U+2069) a name is
/// wrapped in inside a sentence.
const plain = (s) => String(s || '').replace(/[\u2068\u2069]/g, '');
/// The centre of a row, for a press or release made by hand.
const centre = async (page, sel) => {
  const b = await page.locator(sel).boundingBox();
  return { x: b.x + b.width / 2, y: b.y + b.height / 2 };
};

async function scenarioPointerDnd(browser, server) {
  await withFiles(browser, server, DND_SPEC, 'A3-23 a file dragged onto a folder', async (app) => {
    const { page } = app;
    await emulateWindowsDragDrop(page);
    await openFilesTab(page);
    const seen = await mouseDrag(page, remoteRow('a.txt'), remoteRow('docs'), { during: (at) => dragView(page, at) });
    yes('A3-23 a ghost of the dragged file follows the pointer', !!seen && /a\.txt/.test(seen.ghost || '') && seen.near, JSON.stringify(seen));
    check('A3-23 the folder under the pointer is lit as the drop target', seen && seen.rows, ['docs']);
    yes('A3-23 the move still asks first', await waitVisible(page, '#confirmModal'));
    const msg = plain(await page.textContent('#confirmMessage'));
    // Review F4: the target as a folder inside a folder, not one path a
    // look-alike name can pass for another's.
    check('naming what goes where: into the folder, inside the folder it is in', msg, 'Move "a.txt" into the folder "docs" inside /home/u?');
    await page.click('#confirmOkBtn');
    await settle(page, 250);
    check('A3-23 releasing over the folder moves the file into it',
      (await app.calls('sftp_rename')).map((c) => c.args), [{ sessionId: 'sess-t1', from: '/home/u/a.txt', to: '/home/u/docs/a.txt' }]);
    check('the ghost and the highlights are gone', await dragLeftovers(page), 0);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, DND_SPEC, 'A3-23 Escape mid-drag', async (app) => {
    const { page } = app;
    await emulateWindowsDragDrop(page);
    await openFilesTab(page);
    await page.click(remoteRow('b.txt'));
    const seen = await mouseDrag(page, remoteRow('a.txt'), remoteRow('docs'), { escape: true, during: (at) => dragView(page, at) });
    await settle(page, 250);
    yes('(set-up) a drag was under way', !!seen && !!seen.ghost, JSON.stringify(seen));
    check('A3-23 Escape mid-drag posts nothing', [await app.count('sftp_rename'), await app.open('confirmModal'), (await queueAdds(app)).length], [0, false, 0]);
    check('A3-23 and leaves no ghost or highlight behind', await dragLeftovers(page), 0);
    check('the release after Escape does not change the selection', await tabField(page, 'sftpSelected'), ['b.txt']);
    await page.click(remoteRow('a.txt'));
    check('a plain click (no drag) still selects', await tabField(page, 'sftpSelected'), ['a.txt']);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, DND_SPEC, 'A3-23 dragged between the panes', async (app) => {
    const { page } = app;
    await emulateWindowsDragDrop(page);
    await openFilesTab(page);
    await openDual(page);
    const seen = await mouseDrag(page, localRow('l1.txt'), remoteRow('b.txt'), { during: (at) => dragView(page, at) });
    await settle(page, 300);
    check('A3-23 over the remote list (not on a folder) the remote pane is the target', seen && [seen.rows, seen.panes], [[], ['remote']]);
    check('A3-23 a local file dropped on the remote pane uploads into the remote folder',
      (await queueAdds(app)).map((a) => [a.direction, a.items]), [['upload', [{ local: '/home/me/l1.txt', remote: '/home/u/l1.txt', onExists: 'ask' }]]]);
    await mouseDrag(page, localRow('l1.txt'), remoteRow('docs'));
    await settle(page, 300);
    check('A3-23 dropped on a remote folder it uploads into that folder',
      (await queueAdds(app)).slice(1).map((a) => a.items), [[{ local: '/home/me/l1.txt', remote: '/home/u/docs/l1.txt', onExists: 'ask' }]]);
    await mouseDrag(page, remoteRow('b.txt'), localRow('l1.txt'));
    await settle(page, 400);
    check('A3-23 a remote file dropped on the local pane downloads into the local folder',
      (await queueAdds(app)).slice(2).map((a) => [a.direction, a.destDir, a.items.map((i) => i.remote)]), [['download', '/home/me', ['/home/u/b.txt']]]);
    await mouseDrag(page, remoteRow('b.txt'), localRow('Downloads'));
    await settle(page, 400);
    check('A3-23 dropped on a local folder it downloads into that folder',
      (await queueAdds(app)).slice(3).map((a) => [a.direction, a.destDir, a.items.map((i) => i.remote)]), [['download', '/home/me/Downloads', ['/home/u/b.txt']]]);
    check('no page errors', app.errors, []);
  });

  // A drop on the local side goes through the "already exists" question like
  // every download: the folder-drop path used to queue straight away and
  // replace a local file of the same name.
  const CLASH = { remote: { '/home/u': ['a.txt'] }, local: { '/home/me': ['Downloads/', 'a.txt'], '/home/me/Downloads': [] } };
  await withFiles(browser, server, CLASH, 'A3-23 a drop that would replace a local file', async (app) => {
    const { page } = app;
    await emulateWindowsDragDrop(page);
    await openFilesTab(page);
    await openDual(page);
    await mouseDrag(page, remoteRow('a.txt'), localRow('a.txt'));
    yes('A3-23 a drop that would replace a local file asks first', await waitVisible(page, '#conflictModal'));
    check('and nothing is queued before the answer', (await queueAdds(app)).length, 0);
    await page.click('#conflictCancelBtn');
    await settle(page, 200);
    check('Cancel queues nothing', (await queueAdds(app)).length, 0);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, DND_SPEC, 'SC 2.5.7 the same without dragging', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await rowEvent(page, 'contextmenu', 'a.txt');
    const items = (await menuItems(page)) || [];
    check('SC 2.5.7 the remote file menu offers Download and Move to...', ['Download', 'Move to...'].filter((x) => items.includes(x)), ['Download', 'Move to...']);
    await clickMenuItem(page, 'Move to...');
    yes('SC 2.5.7 Move to... asks for the folder', await waitVisible(page, '#promptModal'));
    check('starting from the folder on screen', await page.inputValue('#promptInput'), '/home/u');
    await page.fill('#promptInput', '/home/u/docs');
    await page.click('#promptOkBtn');
    await settle(page, 300);
    check('SC 2.5.7 and moves the file there without a drag',
      (await app.calls('sftp_rename')).map((c) => c.args), [{ sessionId: 'sess-t1', from: '/home/u/a.txt', to: '/home/u/docs/a.txt' }]);
    await openDual(page);
    await rowEvent(page, 'contextmenu', 'l1.txt', { local: true });
    yes('SC 2.5.7 the local file menu offers Upload', ((await menuItems(page)) || []).includes('Upload'), JSON.stringify(await menuItems(page)));
    check('no page errors', app.errors, []);
  });

  // Review L1: a press that ends a double-click and then drags - its release
  // is not a double-click (that downloads a remote file, uploads a local one).
  await withFiles(browser, server, DND_SPEC, 'L1 a drag is not a double-click', async (app) => {
    const { page } = app;
    await emulateWindowsDragDrop(page);
    await openFilesTab(page);
    await openDual(page);
    for (const [side, sel] of [['remote', remoteRow('a.txt')], ['local', localRow('l1.txt')]]) {
      const p = await centre(page, sel);
      await page.mouse.click(p.x, p.y);
      await page.mouse.move(p.x, p.y);
      await page.mouse.down({ clickCount: 2 });
      await page.mouse.move(p.x + 60, p.y + 4, { steps: 4 });
      await page.mouse.move(p.x, p.y, { steps: 4 });
      await page.mouse.up({ clickCount: 2 });
      await settle(page, 700);
      check(`L1 the release of a ${side} drag that began as a double-click transfers nothing`,
        [(await queueAdds(app)).length, await app.count('sftp_rename'), await app.open('confirmModal')], [0, 0, false]);
    }
    check('no page errors', app.errors, []);
  });

  // Review L1 / L7: a drag the window lost (blur) or the system took back
  // (pointercancel) ends there - no drop on the release, no click either.
  for (const [how, cancel] of [
    ['the window losing focus', () => window.dispatchEvent(new Event('blur'))],
    ['a pointercancel', () => window.dispatchEvent(new PointerEvent('pointercancel', { pointerId: 1, bubbles: true }))],
  ]) {
    await withFiles(browser, server, DND_SPEC, `L7 a drag cut short by ${how}`, async (app) => {
      const { page } = app;
      await emulateWindowsDragDrop(page);
      await openFilesTab(page);
      await page.click(remoteRow('b.txt'));
      const seen = await mouseDrag(page, remoteRow('a.txt'), remoteRow('docs'), {
        during: async (at) => {
          const before = await dragView(page, at);
          await page.evaluate(cancel);
          return { before, after: await dragView(page, at) };
        },
      });
      await settle(page, 250);
      yes('(set-up) a drag was under way', !!seen && !!seen.before.ghost, JSON.stringify(seen));
      check(`L7 ${how} ends the drag at once: no ghost, nothing lit`, seen && [seen.after.ghost, seen.after.rows], [null, []]);
      check(`L7 after ${how} the release drops nothing`, [await app.count('sftp_rename'), await app.open('confirmModal')], [0, false]);
      check(`L1 and is not a click on the list (the selection stays)`, await tabField(page, 'sftpSelected'), ['b.txt']);
      await page.click(remoteRow('a.txt'));
      check('a later click still selects', await tabField(page, 'sftpSelected'), ['a.txt']);
      check('no page errors', app.errors, []);
    });
  }

  // Review F4: a folder named with look-alike dots (U+2024 ONE DOT LEADER
  // twice) poses as the parent, and a name with a line break adds sentences
  // of its own to a question.
  const DOTS = '\u2024\u2024';
  const BREAK = 'x\nThen everything is deleted';
  const ODD = {
    remote: { '/home/u': [DOTS + '/', BREAK + '/', 'a.txt'], ['/home/u/' + DOTS]: [], ['/home/u/' + BREAK]: [] },
    local: HOME_ONLY,
  };
  /// The centre of the remote row of `name` (an attribute selector cannot
  /// hold a line break).
  const rowAt = (page, name) => page.evaluate((n) => {
    const tr = [...document.querySelectorAll('#sftpTbody-t1 tr.sftp-entry')].find((r) => r.dataset.name === n);
    const b = tr.getBoundingClientRect();
    return { x: b.left + b.width / 2, y: b.top + b.height / 2 };
  }, name);
  await withFiles(browser, server, ODD, 'F4 look-alike and multi-line names', async (app) => {
    const { page } = app;
    await emulateWindowsDragDrop(page);
    await openFilesTab(page);
    const cell = (name) => page.evaluate((n) => {
      const tr = [...document.querySelectorAll('#sftpTbody-t1 tr.sftp-entry')].find((r) => r.dataset.name === n);
      return tr && { text: tr.querySelector('.sftp-name').textContent, flagged: !!tr.querySelector('.sftp-name-flag'), title: tr.title };
    }, name);
    const dots = await cell(DOTS);
    check('F4 a name of look-alike dots is shown with its characters spelled out', dots && dots.text, '<U+2024><U+2024>');
    yes('F4 and flagged in the listing', !!dots && dots.flagged && /unusual/i.test(dots.title), JSON.stringify(dots));
    const lines = await cell(BREAK);
    check('F4 a line break in a name is shown as \\n', lines && lines.text, 'x\\nThen everything is deleted');
    check('a plain name is shown as it is, unflagged', await cell('a.txt').then((c) => c && [c.text, c.flagged]), ['a.txt', false]);
    await mouseDrag(page, remoteRow('a.txt'), await rowAt(page, DOTS));
    yes('(set-up) the move asks', await waitVisible(page, '#confirmModal'));
    check('F4 the question spells the look-alike out and says where that folder is',
      plain(await page.textContent('#confirmMessage')), 'Move "a.txt" into the folder "<U+2024><U+2024>" inside /home/u?');
    await page.click('#confirmCancelBtn');
    await settle(page, 150);
    await mouseDrag(page, remoteRow('a.txt'), await rowAt(page, BREAK));
    yes('(set-up) the move asks again', await waitVisible(page, '#confirmModal'));
    const q = await page.textContent('#confirmMessage');
    check('F4 a name with a line break adds no line to the question', [q.includes('\n'), plain(q)],
      [false, 'Move "a.txt" into the folder "x\\nThen everything is deleted" inside /home/u?']);
    await page.click('#confirmCancelBtn');
    check('nothing was moved', await app.count('sftp_rename'), 0);
    check('no page errors', app.errors, []);
  });
}

// ─── JU6b: one sftp_open per tab (A5-12 b) ──────────────────────────────────

async function scenarioSessionMode(browser, server) {
  await withFiles(browser, server, { remote: { '/home/u': ['a.txt'], '/': ['home/'] }, local: HOME_ONLY }, 'A5-12(b) Files while SFTP opens', async (app) => {
    const { page } = app;
    await page.evaluate(() => switchView('connect'));
    await openLiveTab(app);
    await page.evaluate(() => { window.__replies.sftp_open = { ok: true, cwd: '/home/u' }; });
    const seg = () => page.evaluate(() => {
      const s = document.getElementById('termModeSeg');
      return { busy: s.getAttribute('aria-busy') === 'true', pending: [...s.querySelectorAll('.seg-btn.pending')].map((b) => b.dataset.mode) };
    });
    await hold(page, 'sftp_open');
    await page.click('#termModeSeg .seg-btn[data-mode="sftp"]');
    await settle(page, 80);
    check('A5-12(b) the Shell/Files/Split control shows that the file browser is opening', await seg(), { busy: true, pending: ['sftp'] });
    await page.click('#termModeSeg .seg-btn[data-mode="split"]');
    await page.click('#termModeSeg .seg-btn[data-mode="split"]');
    await settle(page, 80);
    check('A5-12(b) more Files/Split clicks while it opens send no second sftp_open', await app.count('sftp_open'), 1);
    check('the control follows the latest choice', await seg(), { busy: true, pending: ['split'] });
    await letGo(page, 'sftp_open');
    await settle(page, 400);
    check('one sftp_open in all', await app.count('sftp_open'), 1);
    check('A5-12(b) once open, the last click is what the tab shows', await page.evaluate(() => state.sessions.get(state.activeTabId).mode), 'split');
    check('A5-12(b) and the control is no longer busy', await seg(), { busy: false, pending: [] });
    check('no page errors', app.errors, []);
  });
}

// ─── JU6b: the edit-conflict prompt (A7-19, RU6a contract) ──────────────────

const CONFLICT = (id, reason) => ({
  ok: false, conflict: true, conflictId: id, reason,
  error: reason === 'deleted'
    ? 'app.conf was deleted on the server since you opened it - choose Overwrite to put your copy back, or close it.'
    : 'app.conf changed on the server since you opened it - choose Overwrite or Reload.',
  remoteSize: reason === 'deleted' ? null : 2048,
  remoteModifiedMs: reason === 'deleted' ? null : 1700000000000,
});
const shownButtons = (page, sel) => page.evaluate((s) =>
  [...document.querySelectorAll(s)].filter((b) => b.getClientRects().length > 0).map((b) => b.textContent.trim()), sel);
/// Overwrite and Reload take no click for this long after the prompt appears
/// or changes (review H1), plus a margin.
const EDIT_ARM_MS = 850;

/// The scenarios about that moment run with the page's clock installed (the
/// app option below) and running; around a step that must land inside the
/// moment they hold it still - no timer of the page fires, the moment's end
/// included, until the test moves the clock on. On a loaded machine a step
/// alone took longer than the moment, and a check meant for inside it ran
/// after it (review round 2).
const CLOCK_APP = { app: { clock: true } };
const clockRuns = (page) => page.clock.resume();
const clockHolds = (page) => pauseClockAhead(page, 1);
const clockPasses = (page, ms) => page.clock.runFor(ms);
/// A dialog's entrance animation (popIn, 0.16 s) runs in real time - the
/// held clock does not stop it - and a position read during it is a few
/// pixels off: wait until it has finished.
const animationsDone = (page, id) => page.waitForFunction((i) =>
  document.getElementById(i).getAnimations({ subtree: true }).every((a) => a.playState !== 'running'), id, { polling: 25 });

async function scenarioEditConflict(browser, server) {
  const spec = { remote: { '/home/u': ['app.conf'] }, local: HOME_ONLY };
  const sync = (page, p) => page.evaluate((x) => window.__emit('sftp-edit-sync',
    Object.assign({ sessionId: 'sess-t1', editId: 'e1', remote: '/home/u/app.conf' }, x)), p);
  const resolves = async (app) => (await app.calls('sftp_edit_resolve')).map((c) => c.args);

  await withFiles(browser, server, Object.assign({}, spec, CLOCK_APP), 'A7-19 a remote change while editing', async (app) => {
    const { page } = app;
    await clockRuns(page);
    await openFilesTab(page);
    await page.evaluate((fresh) => {
      let n = 0;
      // The first Overwrite meets ANOTHER change on the server: the backend
      // answers with a fresh conflict (and emits it); the second goes through.
      window.__replies.sftp_edit_resolve = (a) => (++n === 1 ? fresh
        : { ok: true, editId: a.editId, action: a.action, remoteSize: 9, remoteModifiedMs: 1700000001000 });
    }, CONFLICT('c2', 'changed'));
    await sync(page, CONFLICT('c1', 'changed'));
    yes('A7-19 a remote change while editing asks what to do', await waitVisible(page, '#editConflictModal'));
    const msg = (await page.textContent('#editConflictMessage')) || '';
    yes('A7-19 saying the file changed on the server since it was opened', /app\.conf changed on the server since you opened it/.test(msg), msg);
    check('A7-19 with Overwrite, Reload and Cancel', await shownButtons(page, '#editConflictModal .modal-footer button'), ['Cancel', 'Reload', 'Overwrite']);
    yes('Cancel has the focus (both other answers replace something)', await focusIs(page, 'editConflictCancelBtn'));
    await page.click('#editConflictOverwriteBtn');
    await settle(page, 250);
    check('A7-19 Overwrite answers that conflict', await resolves(app), [{ editId: 'e1', conflictId: 'c1', action: 'overwrite' }]);
    await sync(page, CONFLICT('c2', 'changed')); // the same fresh conflict, as the event
    await settle(page, 120);
    check('A7-19 a fresh conflict replaces the prompt - never two of them',
      await page.evaluate(() => [document.querySelectorAll('#editConflictModal').length, modalStack.filter((m) => m.node.id === 'editConflictModal').length]), [1, 1]);
    yes('and the prompt is still up', await app.open('editConflictModal'));
    await page.click('#editConflictOverwriteBtn');
    await settle(page, 250);
    check('A7-19 the next answer uses the NEW conflict id', (await resolves(app)).map((a) => a.conflictId), ['c1', 'c2']);
    yes('the prompt closes once it is settled', !(await app.open('editConflictModal')));
    await sync(page, { ok: true });
    yes('and the upload is confirmed', (await toasts(page)).some((t) => /Saved "app\.conf"/.test(plain(t))), JSON.stringify(await toasts(page)));

    await sync(page, CONFLICT('c3', 'changed'));
    await waitVisible(page, '#editConflictModal');
    await page.click('#editConflictReloadBtn');
    await settle(page, 250);
    check('A7-19 Reload answers with action reload', (await resolves(app)).pop(), { editId: 'e1', conflictId: 'c3', action: 'reload' });
    await sync(page, { ok: true, reloaded: true });
    yes('a reload is reported', (await toasts(page)).some((t) => /app\.conf/.test(t) && /server's version/.test(t)), JSON.stringify(await toasts(page)));

    await sync(page, CONFLICT('c4', 'deleted'));
    await waitVisible(page, '#editConflictModal');
    const gone = (await page.textContent('#editConflictMessage')) || '';
    yes('A7-19 a file deleted on the server says so', /app\.conf was deleted on the server/.test(gone), gone);
    await clockHolds(page);
    await clockPasses(page, EDIT_ARM_MS);
    // Disabled, not hidden (review H1): with Reload gone Cancel took its place,
    // so a click aimed at one prompt's Reload landed on the next one's Cancel.
    check('A7-19 and Reload is offered disabled - nothing to reload - with every button where it was',
      await page.evaluate(() => [...document.querySelectorAll('#editConflictModal .modal-footer button')]
        .map((b) => [b.textContent.trim(), b.getClientRects().length > 0, b.disabled])),
      [['Cancel', true, false], ['Reload', true, true], ['Overwrite', true, false]]);
    await clockRuns(page);
    const before = (await resolves(app)).length;
    await page.click('#editConflictCancelBtn');
    await settle(page, 120);
    check('Cancel settles nothing and closes the prompt', [(await resolves(app)).length - before, await app.open('editConflictModal')], [0, false]);
    await sync(page, CONFLICT('c5', 'changed'));
    await waitVisible(page, '#editConflictModal');
    await page.keyboard.press('Escape');
    await settle(page, 120);
    check('Escape is Cancel', [(await resolves(app)).length - before, await app.open('editConflictModal')], [0, false]);

    const FAIL = 'Could not check app.conf on the server before syncing (timeout), so your save was not uploaded. Save again to retry.';
    await sync(page, { ok: false, error: FAIL });
    await settle(page, 80);
    const t = await toasts(page);
    yes('A7-19 a failed save shows the backend message as it is', t.some((x) => x.includes(FAIL)), JSON.stringify(t));
    check('A7-19 with no doubled period anywhere', t.filter((x) => /[^.]\.\.(?!\.)/.test(x)), []);
    check('a conflict was never toasted as a failed save', t.filter((x) => /changed on the server/.test(x)), []);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'A7-19 a refused answer', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const WHY = 'Could not check app.conf on the server (timeout); nothing was uploaded.';
    await page.evaluate((w) => { window.__replies.sftp_edit_resolve = { $reject: w }; }, WHY);
    await sync(page, CONFLICT('c1', 'changed'));
    await waitVisible(page, '#editConflictModal');
    await page.click('#editConflictOverwriteBtn');
    await settle(page, 200);
    check('A7-19 a refused answer is shown in the prompt, in the backend\'s words', (await page.textContent('#editConflictError') || '').trim(), WHY);
    yes('and the prompt stays to choose again', await app.open('editConflictModal'));
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'RU6a opening a file already being edited', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.evaluate(() => {
      window.__replies.sftp_open_for_edit = { ok: true, localPath: 'C:\\stage\\app.conf', remote: '/home/u/app.conf', editId: 'e1', reused: true };
    });
    await rowEvent(page, 'contextmenu', 'app.conf');
    await clickMenuItem(page, 'Open with system app');
    await settle(page, 200);
    yes('RU6a a file already open for editing says so (same copy)', (await toasts(page)).some((x) => /already/i.test(x)), JSON.stringify(await toasts(page)));
    check('no page errors', app.errors, []);
  });
}

// ─── JU6b fix round: one question per file, in turn (review H1 L2 F3 L7) ────

async function scenarioEditConflictQueue(browser, server) {
  const RLO = 'report\u202Egnp.exe';
  const spec = { remote: { '/home/u': ['a.conf', 'b.conf', RLO] }, local: HOME_ONLY };
  const ev = (page, editId, remote, p) => page.evaluate((x) => window.__emit('sftp-edit-sync', x),
    Object.assign({ sessionId: 'sess-t1', editId, remote }, p));
  const resolves = async (app) => (await app.calls('sftp_edit_resolve')).map((c) => c.args);
  const prompt = (page) => page.evaluate(() => {
    const q = document.getElementById('editConflictQueue');
    return {
      open: !document.getElementById('editConflictModal').hidden,
      title: document.getElementById('editConflictTitle').textContent,
      message: document.getElementById('editConflictMessage').textContent,
      queue: q && !q.hidden ? q.textContent : '',
      disabled: ['editConflictCancelBtn', 'editConflictReloadBtn', 'editConflictOverwriteBtn'].map((id) => document.getElementById(id).disabled),
    };
  });
  /// A click made by hand at the button's centre - it goes to whatever is
  /// there, enabled or not (page.click would wait for it to be enabled).
  const press = async (page, id) => {
    const b = await page.locator('#' + id).boundingBox();
    await page.mouse.click(b.x + b.width / 2, b.y + b.height / 2);
  };
  const okReply = (page) => page.evaluate(() => {
    window.__replies.sftp_edit_resolve = (a) => ({ ok: true, editId: a.editId, action: a.action, remoteSize: 1, remoteModifiedMs: 1 });
  });

  await withFiles(browser, server, Object.assign({}, spec, CLOCK_APP), 'H1 conflicts on two files are asked one at a time', async (app) => {
    const { page } = app;
    await clockRuns(page);
    await openFilesTab(page);
    await okReply(page);
    await clockHolds(page);
    await ev(page, 'ea', '/home/u/a.conf', CONFLICT('a1', 'changed'));
    await clockPasses(page, 30);
    let s = await prompt(page);
    yes('H1 the prompt names the file in its title', /a\.conf/.test(s.title), s.title);
    check('H1 Overwrite and Reload take no click for a moment after the prompt appears', s.disabled, [false, true, true]);
    await press(page, 'editConflictOverwriteBtn');
    await settle(page, 80);
    check('H1 a click in that moment does nothing', (await resolves(app)).length, 0);
    // Nor does an answer that does not come through the (disabled) button.
    await page.evaluate(() => sftpAnswerEditConflict('overwrite'));
    await settle(page, 80);
    check('H1 the prompt itself refuses an answer before it is ready', (await resolves(app)).length, 0);
    await clockPasses(page, EDIT_ARM_MS);
    await ev(page, 'eb', '/home/u/b.conf', CONFLICT('b1', 'changed'));
    s = await prompt(page);
    yes('H1 a conflict on another file does not take the place of the question on screen',
      /a\.conf/.test(s.message) && !/b\.conf/.test(s.message + s.title), JSON.stringify(s));
    check('H1 it waits its turn, and the prompt says so', s.queue, '1 more file needs an answer after this one.');
    check('H1 the question on screen stays answerable', s.disabled, [false, false, false]);
    await press(page, 'editConflictOverwriteBtn');
    await settle(page, 200);
    check('H1 the answer goes to the file it was asked about', await resolves(app), [{ editId: 'ea', conflictId: 'a1', action: 'overwrite' }]);
    s = await prompt(page);
    yes('H1 then the next file is asked about', s.open && /b\.conf/.test(s.message) && /b\.conf/.test(s.title), JSON.stringify(s));
    check('H1 with no file left waiting', s.queue, '');
    await press(page, 'editConflictOverwriteBtn');
    await settle(page, 80);
    check('H1 its buttons too take no click for a moment', (await resolves(app)).length, 1);
    await clockPasses(page, EDIT_ARM_MS);
    await press(page, 'editConflictOverwriteBtn');
    await settle(page, 200);
    check('H1 and its answer names its own file', (await resolves(app)).pop(), { editId: 'eb', conflictId: 'b1', action: 'overwrite' });
    yes('the prompt closes when no question is left', !(await prompt(page)).open);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, Object.assign({}, spec, CLOCK_APP), 'H1 a deleted file, then another file', async (app) => {
    const { page } = app;
    await clockRuns(page);
    await openFilesTab(page);
    await okReply(page);
    const rects = () => page.evaluate(() => ['editConflictCancelBtn', 'editConflictReloadBtn', 'editConflictOverwriteBtn']
      .map((id) => { const r = document.getElementById(id).getBoundingClientRect(); return [Math.round(r.left), Math.round(r.top)]; }));
    await clockHolds(page);
    await ev(page, 'ea', '/home/u/a.conf', CONFLICT('a1', 'deleted'));
    await clockPasses(page, EDIT_ARM_MS);
    await animationsDone(page, 'editConflictModal');
    const where = await rects();
    await ev(page, 'eb', '/home/u/b.conf', CONFLICT('b1', 'changed'));
    check('(set-up) a.conf is asked about, b.conf waits', [(await prompt(page)).message.includes('a.conf'), (await prompt(page)).queue],
      [true, '1 more file needs an answer after this one.']);
    await press(page, 'editConflictCancelBtn');
    await settle(page, 80);
    const s = await prompt(page);
    yes('H1 Cancel leaves a.conf as it is and asks about b.conf', s.open && /b\.conf/.test(s.message), JSON.stringify(s));
    check('H1 every button is where it was on the deleted file\'s prompt', await rects(), where);
    // A second click where the last prompt's Cancel was - it is this one's
    // Cancel now, and must not dismiss b.conf unseen (review round 2, N2).
    await press(page, 'editConflictCancelBtn');
    await settle(page, 80);
    const t = await prompt(page);
    check('H1 a click that was aimed at the last prompt\'s Cancel does nothing on this one',
      [t.open && /b\.conf/.test(t.title), (await resolves(app)).length], [true, 0]);
    await clockPasses(page, EDIT_ARM_MS);
    await press(page, 'editConflictReloadBtn');
    await settle(page, 200);
    check('H1 once armed, Reload answers b.conf\'s conflict', await resolves(app), [{ editId: 'eb', conflictId: 'b1', action: 'reload' }]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, Object.assign({}, spec, CLOCK_APP), 'H1 a newer question about the same file', async (app) => {
    const { page } = app;
    await clockRuns(page);
    await openFilesTab(page);
    await okReply(page);
    await clockHolds(page);
    await ev(page, 'ea', '/home/u/a.conf', CONFLICT('a1', 'changed'));
    await clockPasses(page, EDIT_ARM_MS);
    await ev(page, 'ea', '/home/u/a.conf', CONFLICT('a2', 'changed'));
    const s = await prompt(page);
    check('H1 a newer conflict of the file on screen replaces the question, and takes no click for a moment', [s.queue, s.disabled], ['', [false, true, true]]);
    yes('H1 and the change is announced', /newer/i.test(await page.textContent('#editConflictLive')), await page.textContent('#editConflictLive'));
    await press(page, 'editConflictOverwriteBtn');
    await settle(page, 80);
    check('H1 a click meant for the replaced question does nothing', (await resolves(app)).length, 0);
    await clockPasses(page, EDIT_ARM_MS);
    await press(page, 'editConflictOverwriteBtn');
    await settle(page, 200);
    check('H1 the answer settles the newer conflict', await resolves(app), [{ editId: 'ea', conflictId: 'a2', action: 'overwrite' }]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, Object.assign({}, spec, CLOCK_APP), 'L7 a late answer', async (app) => {
    const { page } = app;
    await clockRuns(page);
    await openFilesTab(page);
    await okReply(page);
    await hold(page, 'sftp_edit_resolve');
    await clockHolds(page);
    await ev(page, 'ea', '/home/u/a.conf', CONFLICT('a1', 'changed'));
    await clockPasses(page, EDIT_ARM_MS);
    await press(page, 'editConflictOverwriteBtn');
    await settle(page, 80);
    await ev(page, 'ea', '/home/u/a.conf', CONFLICT('a2', 'changed'));
    await letGo(page, 'sftp_edit_resolve');
    await settle(page, 200);
    const s = await prompt(page);
    yes('L7 the answer to a replaced question does not close the newer one', s.open, JSON.stringify(s));
    await clockPasses(page, EDIT_ARM_MS);
    await press(page, 'editConflictOverwriteBtn');
    await settle(page, 200);
    check('L7 which is still answered on its own', (await resolves(app)).map((a) => a.conflictId), ['a1', 'a2']);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, Object.assign({}, spec, CLOCK_APP), 'L2 settled elsewhere', async (app) => {
    const { page } = app;
    await clockRuns(page);
    await openFilesTab(page);
    await ev(page, 'ea', '/home/u/a.conf', CONFLICT('a1', 'changed'));
    await ev(page, 'eb', '/home/u/b.conf', CONFLICT('b1', 'changed'));
    await ev(page, 'eb', '/home/u/b.conf', { ok: true, reloaded: true });
    check('L2 a waiting file whose edit was settled meanwhile is not asked about', (await prompt(page)).queue, '');
    await ev(page, 'ea', '/home/u/a.conf', { ok: true });
    check('L2 the prompt closes when the file on screen is saved meanwhile', (await prompt(page)).open, false);
    check('and nothing was answered for it', await app.count('sftp_edit_resolve'), 0);
    await clockHolds(page);
    await ev(page, 'ea', '/home/u/a.conf', CONFLICT('a3', 'unverifiable'));
    await clockPasses(page, EDIT_ARM_MS);
    const s = await prompt(page);
    yes('L7 a file the server cannot compare is asked about as such', /could not be checked/.test(s.message), s.message);
    check('L7 with Reload and Overwrite both offered', s.disabled, [false, false, false]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'F3 a file name with a direction override', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await ev(page, 'er', '/home/u/' + RLO, CONFLICT('r1', 'changed'));
    const s = await page.evaluate(() => ({
      text: document.getElementById('editConflictTitle').textContent + ' ' + document.getElementById('editConflictMessage').textContent,
      isolated: [...document.querySelectorAll('#editConflictTitle bdi, #editConflictMessage bdi')].map((b) => b.textContent),
    }));
    check('F3 the override is shown, not obeyed', [s.text.includes('\u202E'), s.text.includes('report<U+202E>gnp.exe')], [false, true]);
    check('F3 and the name is kept to itself (bdi)', s.isolated, ['report<U+202E>gnp.exe', 'report<U+202E>gnp.exe']);
    await page.click('#editConflictCancelBtn');
    await ev(page, 'er', '/home/u/' + RLO, { ok: true });
    await ev(page, 'er', '/home/u/' + RLO, { ok: false, error: 'Permission denied' });
    const t = (await toasts(page)).filter((x) => /report/.test(x));
    check('F3 the save toasts show it too, never obey it', t.map((x) => [x.includes('\u202E'), x.includes('report<U+202E>gnp.exe')]), [[false, true], [false, true]]);
    check('no page errors', app.errors, []);
  });
}

// ─── JU6b: settings that cannot be saved, caches after a change (JU1/JU2) ───

async function scenarioSettingsRevert(browser, server) {
  await withFiles(browser, server, { remote: { '/home/u': ['a.txt'] }, local: HOME_ONLY }, 'JU2 leftover: the dual pane when its setting fails', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.evaluate(() => {
      window.__replies.settings_set = (a) => {
        if (a.key === 'sftpDualPane') throw 'Could not save the setting: the database is read-only.';
        return { ok: true };
      };
    });
    await page.click('#sftpPanel-t1 .sftp-tb-local'); // openDual wants the pane to stay open
    await settle(page, 200);
    const shown = Object.assign(await page.evaluate(() => ({
      dual: state.sessions.get('t1').dualPane,
      pane: !document.getElementById('sftpLocalPane-t1').hidden,
      saved: state.sftpDualPane === true,
    })), { button: await pressed(page, 'local') });
    check('JU2 a local pane that could not be saved as open is closed again', shown, { dual: false, pane: false, saved: false, button: false });
    yes('JU2 and the backend says why', (await toasts(page)).includes('Could not save the setting: the database is read-only.'), JSON.stringify(await toasts(page)));
    check('no page errors', app.errors, []);
  });
}

/// Nothing is replaced that nobody was asked about: what the page sends when
/// it saw nothing in the way, the answers for one batch, folders, "Send to",
/// and the row of a transfer the backend held back.
async function scenarioNothingReplacedUnasked(browser, server) {
  const remote = { '/srv': ['a.txt', 'b.txt', 'c.txt', 'site/', { name: 'link.txt', isDir: false, isLink: true, size: 3, modifiedMs: 1 }], '/home/u': ['site/', 'new.txt'] };
  const local = { '/home/me': ['site/', 'other.txt'] };
  await withFiles(browser, server, { remote, local }, 'exists: only an answer replaces', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tab: { sftpPath: '/srv' } });
    const up = (names, dir = '/srv') => page.evaluate(([n, d]) => { window.__q = queueUploads('t1', n.map((x) => ({ local: '/tmp/' + x, remote: d + '/' + x }))); }, [names, dir]);
    const last = async () => (await queueAdds(app)).pop().items.map((i) => [i.remote, i.onExists]);

    await up(['new.txt']);
    await settle(page, 200);
    check('a free name is sent as "ask"', await last(), [['/srv/new.txt', 'ask']]);

    await page.evaluate(() => { window.__fs.errors['/locked'] = 'Permission denied'; });
    await up(['a.txt'], '/locked');
    await settle(page, 200);
    check('a folder that cannot be listed: "ask" too, never overwrite', await last(), [['/locked/a.txt', 'ask']]);

    await up(['a.txt', 'b.txt', 'c.txt', 'd.txt']);
    await waitVisible(page, '#conflictModal');
    check('the tick box is about this batch', await page.textContent('#conflictAlwaysLabel'), 'Use the first answer for all 3');
    await page.check('#conflict-0-overwrite');
    await page.click('#conflictModal label:has(#conflictAlways)');
    await page.click('#conflictApplyBtn');
    await settle(page, 200);
    check('and applies to it', await last(), [['/srv/a.txt', 'overwrite'], ['/srv/b.txt', 'overwrite'], ['/srv/c.txt', 'overwrite'], ['/srv/d.txt', 'ask']]);
    check('nothing is saved as a default', await app.count('settings_set'), 0);
    await up(['a.txt']);
    yes('the next batch asks again', await waitVisible(page, '#conflictModal'));
    await page.click('#conflictCancelBtn');
    await up(['link.txt']);
    await waitVisible(page, '#conflictModal');
    yes('a link is said to be one', (await page.textContent('#conflictList .conflict-cmp')).includes('a link: Overwrite replaces the file it leads to'));
    await page.check('#conflict-0-overwrite');
    await page.click('#conflictApplyBtn');
    await settle(page, 200);
    check('and its own answer covers it', await last(), [['/srv/link.txt', 'overwriteLink']]);
    for (const [order, sent] of [
      [['a.txt', 'link.txt'], [['/srv/a.txt', 'overwrite'], ['/srv/link.txt', 'overwrite']]],
      [['link.txt', 'a.txt'], [['/srv/link.txt', 'overwriteLink'], ['/srv/a.txt', 'overwrite']]],
    ]) {
      await up(order);
      await waitVisible(page, '#conflictModal');
      const hint = await page.textContent('#conflictHint');
      await page.check('#conflict-0-overwrite');
      await page.click('#conflictModal label:has(#conflictAlways)');
      await page.click('#conflictApplyBtn');
      await settle(page, 200);
      check(`"first answer for all" covers a link only when it is the first (${order.join(', ')})`, await last(), sent);
      check('and the question says so when a later one is a link', hint.includes('does not cover links after the first file'), order[1] === 'link.txt');
    }
    await up(['a.txt', 'link.txt', 'site']);
    await waitVisible(page, '#conflictModal');
    const [hintH, ...buttonsH] = await page.evaluate(() => ['conflictHint', 'conflictCancelBtn', 'conflictApplyBtn']
      .map((id) => document.getElementById(id).getBoundingClientRect().height));
    yes('the buttons keep their height while the hint wraps', hintH >= 48 && buttonsH.every((h) => h < 48),
      JSON.stringify({ hintH, buttonsH }));
    await page.click('#conflictCancelBtn');
    // "resume" replaced the whole file unless a partial file of ours was there.
    await page.evaluate(() => {
      state.settings.sftpConflictUpload = 'resume';
      window.__replies.settings_get = { sftpConflictUpload: 'resume' };
    });
    await up(['a.txt']);
    yes('a stored "resume" reads as "ask"', await waitVisible(page, '#conflictModal'));
    check('and is no answer', await page.$$eval('#conflictList input[type="radio"]', (r) => r.map((x) => x.value)),
      ['overwrite', 'newer', 'sizeDiffers', 'newerOrSize', 'skip', 'rename']);
    await page.click('#conflictCancelBtn');
    await page.evaluate(() => switchView('settings'));
    const rows = page.locator('#settingsRows .settings-row', { hasText: 'would overwrite a file' });
    const offered = ['Ask every time', 'Overwrite', 'Overwrite if newer', 'Overwrite if size differs',
      'Overwrite if newer or size differs', 'Skip', 'Rename (auto)'];
    check('the settings do not offer it, and show "ask" for it',
      [await rows.locator('option').allTextContents(), await rows.first().locator('select').inputValue()],
      [[...offered, ...offered], 'ask']);
    await page.evaluate(() => { state.settings.sftpConflictUpload = 'overwrite'; });
    await up(['link.txt']);
    await settle(page, 200);
    check('nor does the saved default', await last(), [['/srv/link.txt', 'overwrite']]);
    await page.evaluate(() => { delete state.settings.sftpConflictUpload; });
    await up(['a.txt']);
    await waitVisible(page, '#conflictModal');
    yes('one file: no "all"', await page.evaluate(() => !document.getElementById('conflictAlways').offsetParent));
    await page.click('#conflictCancelBtn');

    await up(['site']);
    await waitVisible(page, '#conflictModal');
    await page.click('#conflictApplyBtn');
    await settle(page, 200);
    check('Skip on a folder merges it: its existing files are skipped', await last(), [['/srv/site', 'skip']]);

    // A link can lead to a folder anywhere: a folder sent with "skip" would
    // put its new files there.
    const before = (await queueAdds(app)).length;
    await up(['link.txt']);
    await waitVisible(page, '#conflictModal');
    await page.click('#conflictApplyBtn');
    await settle(page, 200);
    check('Skip on a link sends nothing', (await queueAdds(app)).length, before);
    await page.evaluate(() => { state.settings.sftpConflictUpload = 'skip'; });
    await up(['link.txt']);
    await settle(page, 200);
    check('nor does a saved default "skip"', [await app.open('conflictModal'), (await queueAdds(app)).length], [false, before]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, { remote, local }, 'exists: a renamed folder download, Send to, and the held-back row', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await page.evaluate(() => { window.__d = queueDownloads('t1', ['/home/u/site']); });
    await waitVisible(page, '#conflictModal');
    await page.check('#conflict-0-rename');
    await page.click('#conflictApplyBtn');
    await settle(page, 200);
    check('Rename of a folder download names the folder', (await queueAdds(app)).pop().items, [{ remote: '/home/u/site', onExists: 'ask', localName: 'site (1)' }]);

    const send = (name) => page.evaluate((n) => {
      window.__s = sftpSendTo('t1', '/home/u/' + n, { sessionId: 'sess-2', serverName: 'two', sftpPath: '/srv' }, { name: n, size: 1, modifiedMs: 1 });
    }, name);
    const sent = async () => (await app.calls('sftp_server_copy')).map((c) => [c.args.targetName, c.args.onExists]);
    await send('new.txt');
    await settle(page, 200);
    check('Send to a free name', await sent(), [[null, 'ask']]);
    await send('site');
    yes('Send to asks when the name is taken there', await waitVisible(page, '#conflictModal'));
    check('and sends nothing before the answer', (await sent()).length, 1);
    check('and says where the file is that would be replaced', await page.textContent('#conflictSummary'),
      `${inText('site')} already exists in ${inText('/srv')} on ${inText('two')}. Choose what to do:`);
    await page.check('#conflict-0-rename');
    await page.click('#conflictApplyBtn');
    await settle(page, 200);
    check('its Rename sends the new name', (await sent()).pop(), ['site (1)', 'ask']);
    await send('site');
    await waitVisible(page, '#conflictModal');
    await page.click('#conflictCancelBtn');
    await settle(page, 200);
    check('Cancel sends nothing', (await sent()).length, 2);
    for (const [name, saved] of [['a.txt', false], ['link.txt', false], ['a.txt', true]]) {
      await clearToasts(page);
      if (saved) await page.evaluate(() => { state.settings.sftpConflictUpload = 'skip'; });
      await send(name);
      if (!saved) {
        await waitVisible(page, '#conflictModal');
        await page.click('#conflictApplyBtn');
      }
      await settle(page, 200);
      check(`Skip sends nothing and says so (${name}${saved ? ', saved default' : ''})`, [(await sent()).length, await toasts(page)],
        [2, [`Not sent: ${inText(name)} already exists on ${inText('two')}.`]]);
    }

    const held = (job) => page.evaluate((j) => {
      queueTab = 'failed';
      window.__emit('sftp-queue', { jobs: [{ sessionId: 'sess-t1', serverName: 'one', size: 5, bytesDone: 0, state: 'failed', ...j }] });
    }, job);
    await held({ id: 7, kind: 'upload', localPath: '/tmp/a.txt', remotePath: '/srv/a.txt', exists: true, error: 'Not replaced: /srv/a.txt already exists.' });
    await held({ id: 8, kind: 'download', localPath: '/home/me/b.txt', remotePath: '/srv/b.txt', exists: true, error: 'Not replaced: /home/me/b.txt already exists.' });
    await held({ id: 9, kind: 'serverCopy', localPath: '', remotePath: '/srv/c.txt', targetServerName: 'two', targetRemotePath: '/dst/c.txt', exists: true, error: 'Not replaced: /dst/c.txt already exists.' });
    await held({ id: 10, kind: 'upload', localPath: '/tmp/z.txt', remotePath: '/srv/z.txt', error: 'Permission denied' });
    await settle(page, 200);
    const replaceBtn = (name) => page.locator('#sftpQueueList .sftp-queueitem', { hasText: name }).locator('button[title="Replace the existing file"]');
    const retried = async () => (await app.calls('sftp_queue_retry')).map((c) => c.args);
    check('only a held-back transfer offers to replace', await replaceBtn('z.txt').count(), 0);
    check('with a line icon no other button has', await page.evaluate(() => {
      const shown = [...document.querySelectorAll('#sftpQueueList button[title="Replace the existing file"] svg')].map((x) => x.outerHTML);
      const twins = Object.keys(ICONS).filter((k) => k !== 'replace' && ICONS[k] === ICONS.replace);
      const probe = document.createElement('i');
      probe.innerHTML = ico('replace');
      return [shown.length, shown.every((x) => x === probe.innerHTML && x.includes('stroke="currentColor"')), twins];
    }), [3, true, []]);
    for (const [name, target, id] of [
      ['a.txt', `${inText('/srv/a.txt')} on ${inText('one')}`, 7],
      ['b.txt', `${inText('/home/me/b.txt')} on this computer`, 8],
      ['c.txt', `${inText('/dst/c.txt')} on ${inText('two')}`, 9],
    ]) {
      const before = (await retried()).length;
      await replaceBtn(name).click();
      await waitVisible(page, '#confirmModal');
      check(`it asks once, naming the file (${name})`, await page.textContent('#confirmMessage'), `Replace ${target}? Its present content is lost.`);
      await page.click('#confirmCancelBtn');
      await settle(page, 100);
      check('Cancel replaces nothing', (await retried()).length, before);
      await replaceBtn(name).click();
      await waitVisible(page, '#confirmModal');
      await page.click('#confirmOkBtn');
      await settle(page, 100);
      check('Replace sends "overwrite", which follows no link', (await retried()).slice(before), [{ jobIds: [id], onExists: 'overwrite' }]);
      check('and asks nothing more', await app.open('confirmModal'), false);
    }
    await page.locator('#sftpQueueList .sftp-queueitem', { hasText: 'a.txt' }).locator('button[title="Retry"]').click();
    check('Retry chooses nothing', (await retried()).pop(), { jobIds: [7] });
    check('no page errors', app.errors, []);
  });
}

/// "Overwrite" only if newer, if the size differs, or either: the words that
/// reach the backend from real clicks in the lists and in the dialog, the saved
/// settings, and what the dialog says about it.
async function scenarioExistsRules(browser, server) {
  const RULES = [['If newer', 'newer'], ['If size differs', 'sizeDiffers'], ['If newer or size differs', 'newerOrSize']];
  const LINK = { name: 'link.txt', isDir: false, isLink: true, size: 3, modifiedMs: 1700000000000, permissions: 0o120777, uid: 0, gid: 0 };
  const names = ['site/', 'a.txt', 'b.txt', 'c.txt'];
  const spec = {
    remote: { '/home/u': [...names, 'remote-only.txt'], '/srv': [...names, LINK] },
    local: { '/home/me': [...names, 'link.txt', 'local-only.txt'] },
  };
  const answer = (page, i, label) => page.locator('#conflictList .conflict-item').nth(i).locator('.conflict-action').getByText(label, { exact: true }).click();
  const go = async (page) => { await page.click('#conflictApplyBtn'); await settle(page, 200); };
  const row = (page, side, name) => page.locator(`#${side === 'local' ? 'sftpLocalTbody-t1' : 'sftpTbody-t1'} tr.sftp-entry[data-name="${name}"]`);
  const lastItems = async (app) => { const a = (await queueAdds(app)).pop(); return a && [a.direction, ...a.items.map((i) => [i.remote.split('/').pop(), i.onExists])]; };

  await withFiles(browser, server, spec, 'exists rules: the words that are sent', async (app) => {
    const { page } = app;
    await page.setViewportSize({ width: 1600, height: 1000 });
    await openFilesTab(page);
    await openDual(page);
    /// Send rows of a list with the mouse and the keyboard.
    const send = async (side, picked) => {
      await row(page, side, picked[0]).click();
      for (const name of picked.slice(1)) await row(page, side, name).click({ modifiers: ['Control'] });
      if (picked.length > 1) await page.keyboard.press('Enter');
      else await row(page, side, picked[0]).dblclick();
      await waitVisible(page, '#conflictModal');
    };
    for (const [side, direction] of [['local', 'upload'], ['remote', 'download']]) {
      for (const [label, word] of RULES) {
        await send(side, ['a.txt']);
        await answer(page, 0, label);
        await go(page);
        check(`${direction}, one file, "${label}"`, await lastItems(app), [direction, ['a.txt', word]]);
      }
      await send(side, ['a.txt', 'b.txt', 'c.txt', 'site', side === 'local' ? 'local-only.txt' : 'remote-only.txt']);
      const order = await page.$$eval('#conflictList .conflict-name', (n) => n.map((x) => x.textContent));
      const said = Object.fromEntries(order.map((name, i) => [name, [...RULES, RULES[0]][i]]));
      for (const [i, name] of order.entries()) await answer(page, i, said[name][0]);
      await go(page);
      const items = (await queueAdds(app)).pop().items;
      check(`${direction}, an answer for each, a folder among them`, Object.fromEntries(items.map((i) => [i.remote.split('/').pop(), i.onExists])),
        Object.assign(Object.fromEntries(order.map((name) => [name, said[name][1]])), { [side === 'local' ? 'local-only.txt' : 'remote-only.txt']: 'ask' }));
      for (const [label, word] of RULES) {
        await send(side, ['a.txt', 'site', 'b.txt']);
        await answer(page, 0, label);
        await page.click('#conflictModal label:has(#conflictAlways)');
        await go(page);
        check(`${direction}, "${label}" for all, the folder too`, (await lastItems(app)).slice(1).map((i) => i[1]), [word, word, word]);
      }
    }
    check('nothing is saved as a default', (await app.calls('settings_set')).filter((c) => c.args.key.startsWith('sftpConflict')), []);

    // "Send to", from the file's menu.
    await page.evaluate(() => {
      state.sessions.set('t2', { tabId: 't2', sessionId: 'sess-t2', serverId: 'srv-t2', serverName: 'host-t2', host: '10.0.0.2', port: 22, mode: 'sftp', sftpReady: true, sftpPath: '/srv', _startPath: '/srv', ended: false });
      window.createTabTerminal('t2');
      window.setTabSession('t2', 'sess-t2');
      activateSessionSurface('t1');
    });
    for (const [name, [label, word]] of [['a.txt', RULES[0]], ['b.txt', RULES[1]], ['c.txt', RULES[2]], ['site', RULES[0]]]) {
      await row(page, 'remote', name).click(); // alone: the menu of several has no "Send to"
      await row(page, 'remote', name).click({ button: 'right' });
      await page.locator('#keyConnectMenu .ctx-item', { hasText: 'Send to' }).click();
      await waitVisible(page, '#conflictModal');
      await answer(page, 0, label);
      await go(page);
      const sent = (await app.calls('sftp_server_copy')).pop().args;
      check(`"Send to", ${name}, "${label}"`, [sent.remote, sent.targetName, sent.onExists], ['/home/u/' + name, null, word]);
    }
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'exists rules: links, and what the question says', async (app) => {
    const { page } = app;
    await page.setViewportSize({ width: 1600, height: 1000 });
    await openFilesTab(page, { tab: { sftpPath: '/srv' } });
    await openDual(page);
    const UNKNOWN = 'If a time or size it needs is unknown, an "If" answer holds the file back.';
    await row(page, 'local', 'link.txt').dblclick();
    await waitVisible(page, '#conflictModal');
    const cell = await page.textContent('#conflictList .conflict-cmp');
    yes('a link: the row says what each answer does with it', cell.includes('a link: Overwrite replaces the file it leads to, an "If" answer holds it back'), cell);
    await answer(page, 0, 'If newer');
    await go(page);
    check('a rule given for a link does not become the answer that follows it', await lastItems(app), ['upload', ['link.txt', 'newer']]);

    await row(page, 'local', 'a.txt').dblclick();
    await waitVisible(page, '#conflictModal');
    check('a rule on its own is read out in full',
      await page.$$eval('#conflictList input[aria-label]', (r) => r.map((x) => x.getAttribute('aria-label'))), RULES.map(([label]) => 'Overwrite if' + label.slice(2)));
    let hint = await page.textContent('#conflictHint');
    yes('the question says what happens without a time or size', hint.includes(UNKNOWN), hint);
    await page.click('#conflictCancelBtn');
    await row(page, 'local', 'site').click({ button: 'right' });
    await page.locator('#keyConnectMenu .ctx-item', { hasText: 'Upload' }).click();
    await waitVisible(page, '#conflictModal');
    hint = await page.textContent('#conflictHint');
    yes('a folder: what a rule means for the files in it',
      hint.includes('an "If" answer compares each file') && hint.includes('Overwrite replaces') && hint.includes('Skip keeps') && hint.includes(UNKNOWN), hint);
    await page.click('#conflictCancelBtn');

    // The note beside the times goes by whole seconds, like the rule.
    const note = async (source, target) => {
      await page.evaluate(([s, t]) => {
        window.__fs.local['/home/me'].find((e) => e.name === 'a.txt').modifiedMs = s;
        window.__fs.remote['/srv'].find((e) => e.name === 'a.txt').modifiedMs = t;
      }, [source, target]);
      await row(page, 'local', 'a.txt').dblclick();
      await waitVisible(page, '#conflictModal');
      await settle(page, 150);
      const said = await page.$$eval('#conflictList .conflict-note', (n) => n.map((x) => x.textContent));
      await page.click('#conflictCancelBtn');
      return said;
    };
    check('the same second is not "newer"', await note(1700000000900, 1700000000000), []);
    check('one second later is', await note(1700000001000, 1700000000000), ['Source is newer']);
    check('and one earlier is older', await note(1699999999900, 1700000000000), ['Source is older']);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'exists rules: a saved setting applies silently', async (app) => {
    const { page } = app;
    await page.setViewportSize({ width: 1600, height: 1000 });
    const rows = page.locator('#settingsRows .settings-row', { hasText: 'would overwrite a file' });
    await openFilesTab(page);
    await openDual(page);
    for (const [word, words] of [['newer', 'overwrite if newer'], ['sizeDiffers', 'overwrite if size differs'], ['newerOrSize', 'overwrite if newer or size differs']]) {
      await page.evaluate(() => switchView('settings'));
      for (const [i, key] of ['sftpConflictUpload', 'sftpConflictDownload'].entries()) {
        await rows.nth(i).locator('select').selectOption({ label: words[0].toUpperCase() + words.slice(1) });
        await settle(page, 100);
        check(`Settings saves "${words}" (${key})`, (await app.calls('settings_set')).pop().args, { key, value: word });
      }
      await page.evaluate(() => switchView('connect'));
      for (const [side, direction] of [['local', 'upload'], ['remote', 'download']]) {
        await row(page, side, 'a.txt').click();
        await row(page, side, 'site').click({ modifiers: ['Control'] });
        await page.keyboard.press('Enter');
        await settle(page, 250);
        check(`${direction}: "${words}" is applied without a question, to a folder too`,
          [await app.open('conflictModal'), (await lastItems(app)).slice(1).map((i) => i[1])], [false, [word, word]]);
        const log = (await logOf(page)).filter((l) => l.includes('as set in Settings')).pop();
        check('and the log says which rule in words', log, `2 items already on the other side: ${words}, as set in Settings`);
      }
    }
    check('the settings say when a rule holds a file back',
      (await rows.locator('.settings-row-sub').allTextContents()).map((t) => t.includes('hold a file back when a time or size they need is unknown.')), [true, true]);
    const cut = await page.evaluate(() => switchView('settings')).then(() => rows.locator('select').evaluateAll((all) => all.map((sel) => {
      const c = document.createElement('canvas').getContext('2d');
      const cs = getComputedStyle(sel);
      c.font = `${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`;
      const text = Math.max(...[...sel.options].map((o) => c.measureText(o.text).width));
      return text > sel.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight);
    })));
    check('the longest choice fits its box', cut, [false, false]);
    check('no page errors', app.errors, []);
  });

  // The dialog: nothing cut, one line for a file's answers where there is room,
  // the buttons on screen, Skip preselected and the focus on Cancel.
  const thirty = Array.from({ length: 30 }, (_, i) => `file-${String(i + 1).padStart(2, '0')}.txt`);
  const big = { remote: { '/home/u': [...thirty, 'site/', LINK] }, local: { '/home/me': [...thirty, 'site/', 'link.txt'] } };
  for (const [w, h] of [[880, 560], [1100, 720], [1600, 1000]]) {
    await withFiles(browser, server, big, `exists rules: the dialog at ${w}x${h}`, async (app) => {
      const { page } = app;
      await page.setViewportSize({ width: w, height: h });
      await openFilesTab(page);
      const up = (list) => page.evaluate((n) => { window.__q = queueUploads('t1', n.map((x) => ({ local: '/home/me/' + x, remote: '/home/u/' + x }))); }, list);
      for (const [what, list] of [['one file', thirty.slice(0, 1)], ['thirty', thirty], ['a folder, a link and thirty', ['site', ...thirty, 'link.txt']]]) {
        await up(list);
        await waitVisible(page, '#conflictModal');
        await settle(page, 200);
        const m = await page.evaluate(() => {
          const box = (el) => el.getBoundingClientRect();
          const modal = box(document.querySelector('#conflictModal .modal'));
          const listEl = document.getElementById('conflictList');
          const inside = (r, o) => r.left >= o.left - 0.5 && r.right <= o.right + 0.5;
          const items = [...listEl.querySelectorAll('.conflict-item')];
          const labels = [...listEl.querySelectorAll('.conflict-action')];
          const text = (l) => {
            const range = document.createRange();
            range.selectNodeContents(l.lastChild);
            return range.getClientRects();
          };
          const tops = (item) => new Set([...item.querySelectorAll('.conflict-action')].map((l) => Math.round(box(l).top))).size;
          return {
            names: [...items[0].querySelectorAll('.conflict-action')].map((l) => l.textContent),
            cut: labels.filter((l) => l.scrollWidth > l.clientWidth || text(l).length !== 1
              || !inside(text(l)[0], box(l)) || !inside(box(l), box(l.closest('.conflict-item')))).length,
            lines: Math.max(...items.map(tops)),
            onScreen: modal.top >= 0 && modal.bottom <= innerHeight && modal.left >= 0 && modal.right <= innerWidth,
            footer: ['conflictHint', 'conflictCancelBtn', 'conflictApplyBtn'].every((id) => {
              const r = box(document.getElementById(id));
              return inside(r, modal) && r.bottom <= modal.bottom && r.height > 0;
            }),
            sideways: listEl.scrollWidth > listEl.clientWidth,
            listHeight: box(listEl).height,
            first: box(items[0]).height,
            skip: items.every((i) => i.querySelector('input:checked').value === 'skip'),
          };
        });
        const at = `${w}x${h}, ${what}`;
        check(`${at}: the answers in order, Overwrite beside its three rules`, m.names, ['Overwrite', 'If newer', 'If size differs', 'If newer or size differs', 'Skip', 'Rename']);
        check(`${at}: no label is cut, nothing scrolls sideways`, [m.cut, m.sideways], [0, false]);
        check(`${at}: the answers of a file stand on one line`, m.lines, 1);
        check(`${at}: the dialog, its hint and its buttons are on screen`, [m.onScreen, m.footer], [true, true]);
        yes(`${at}: at least one whole file shows`, m.listHeight >= m.first, JSON.stringify(m));
        yes(`${at}: every file starts on Skip`, m.skip);
        yes(`${at}: Cancel has the focus`, await focusIs(page, 'conflictCancelBtn'));
        await page.keyboard.press('Enter');
        await settle(page, 150);
        check(`${at}: Enter cancels and sends nothing`, [await app.open('conflictModal'), (await queueAdds(app)).length], [false, 0]);
      }
      check('no page errors', app.errors, []);
    });
  }
}

/// Item 8 (final review): EVERY switch of the file browser that is saved - the
/// file times, the local side and the comparison - is put back on screen, with the backend's message, when
/// settings_set refuses it. Before, only the message was shown (or nothing),
/// and the screen disagreed with what the next launch would restore.
async function scenarioEverySettingReverts(browser, server) {
  const spec = { remote: { '/home/u': ['a.txt'], '/srv': ['a.txt'] }, local: { '/home/me': ['a.txt'] } };
  await withFiles(browser, server, spec, 'item 8: a refused setting puts every file-browser control back', async (app) => {
    const { page } = app;
    await page.setViewportSize({ width: 1600, height: 1000 });
    await openFilesTab(page);
    await settle(page, 150);
    await page.evaluate(() => {
      window.__replies.settings_set = (a) => { throw `Could not save ${a.key}: the settings store is read-only.`; };
    });
    const looks = async () => {
      const [keepTimes, local, compare] = await page.evaluate(() => {
        const t = state.sessions.get('t1');
        return [!!t.sftpPreserveTs, [!!t.dualPane, !document.getElementById('sftpLocalPane-t1').hidden], sftpCmpModeOf('t1')];
      });
      const offers = (await moreItems(page))[3];
      await page.keyboard.press('Escape');
      return {
        keepTimes: [keepTimes, offers],
        local: [...local, await pressed(page, 'local')], compare: [compare, await pressed(page, 'compare')],
      };
    };
    const saved = () => page.evaluate(() => ['sftpPreserveTs', 'sftpDualPane', 'sftpCmpMode', 'sftpConflictUpload']
      .map((k) => state.settings[k] === undefined ? null : state.settings[k]));
    const savedBefore = await saved();
    // Each refusal is checked as it happens: toasts expire.
    const unsaid = [];
    const said = async (key) => {
      if (!(await toasts(page)).includes(`Could not save ${key}: the settings store is read-only.`)) unsaid.push(key);
    };
    const before = await looks();
    check('(set-up) the file times off, one pane, no comparison', before, {
      keepTimes: [false, MORE[3]], local: [false, false, false], compare: [null, false] });

    await chooseMore(page, MORE[3]);
    await settle(page, 150);
    check('item 8 Keep file times that could not be saved is put back', (await looks()).keepTimes, before.keepTimes);
    await said('sftpPreserveTs');
    await page.click('#sftpPanel-t1 .sftp-tb-local');
    await settle(page, 200);
    check('item 8 and the local side', (await looks()).local, before.local);
    await said('sftpDualPane');
    // Compare needs both panes: opened the way a download opens them (no
    // save) - unless a pane that was not put back is still there.
    await page.evaluate(() => { if (!state.sessions.get('t1').dualPane) toggleDualPane('t1', { persist: false }); });
    await settle(page, 250);
    await page.click('#sftpPanel-t1 .sftp-tb-compare');
    await settle(page, 150);
    check('item 8 Compare that could not be saved is put back', (await looks()).compare, before.compare);
    await said('sftpCmpMode');

    check('item 8 each refusal is said in the backend\'s words', unsaid, []);
    check('item 8 and nothing refused is kept as a setting for this session', await saved(), savedBefore);
    check('no page errors', app.errors, []);
  });
}

async function scenarioMutationCache(browser, server) {
  const remote = { '/home/u': ['docs/', 'a.txt'], '/home/u/docs': ['inside.txt'], '/srv': ['x.txt'] };
  await withFiles(browser, server, { remote, local: HOME_ONLY }, 'JU1 leftover: a change drops the cache of the folder it changed', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await rowEvent(page, 'dblclick', 'docs');
    await settle(page);
    await page.focus(REMOTE.list);
    await page.keyboard.press('Backspace');
    await settle(page);
    check('(set-up) back in /home/u', await tabField(page, 'sftpPath'), '/home/u');
    await rowEvent(page, 'contextmenu', 'docs');
    await clickMenuItem(page, 'Delete');
    await waitVisible(page, '#deleteModal');
    await page.click('#deleteYesBtn');
    await settle(page, 300);
    await page.evaluate(() => {
      delete window.__fs.remote['/home/u/docs'];
      window.__fs.remote['/home/u'] = window.__fs.remote['/home/u'].filter((e) => e.name !== 'docs');
    });
    let n = await app.count('sftp_list_dir');
    await typePath(page, '/home/u/docs');
    await settle(page, 200);
    check('JU1 a deleted folder is not served from the listing cache',
      (await app.calls('sftp_list_dir')).slice(n).map((c) => c.args.path), ['/home/u/docs']);
    check('so the tab stays where it is', await tabField(page, 'sftpPath'), '/home/u');

    // A navigation that lands while the New folder prompt is open.
    await page.evaluate(() => { window.__fs.delays['/srv'] = 500; window.__nav = refreshSftpPanel('t1', { path: '/srv' }); });
    await chooseMore(page, 'New folder on the server...');
    await waitVisible(page, '#promptModal');
    const asked = await page.textContent('#promptMessage');
    await settle(page, 700);
    check('(set-up) the tab moved to /srv meanwhile', await tabField(page, 'sftpPath'), '/srv');
    await page.fill('#promptInput', 'made-here');
    await page.click('#promptOkBtn');
    await settle(page, 250);
    yes('(set-up) the prompt named /home/u', /\/home\/u/.test(asked || ''), asked);
    check('JU1 mkdir goes into the folder the prompt named', (await app.calls('sftp_mkdir')).map((c) => c.args.path), ['/home/u/made-here']);
    n = await app.count('sftp_list_dir');
    await typePath(page, '/home/u');
    await settle(page, 200);
    check('JU1 and that folder is listed afresh when it is shown again', (await app.calls('sftp_list_dir')).slice(n).map((c) => c.args.path), ['/home/u']);
    check('no page errors', app.errors, []);
  });
}

/// Review L7: a move, a recursive chmod and a rename each drop the cached
/// listings they made stale - a folder visited before is listed afresh, not
/// served from the cache (12 s) as it was before the change.
async function scenarioCacheAfterChanges(browser, server) {
  const remote = {
    '/home/u': ['docs/', 'keep/', 'a.txt'], '/home/u/docs': ['in-docs.txt'], '/home/u/keep': ['in-keep.txt'],
  };
  await withFiles(browser, server, { remote, modes: { '/home/u/keep': 0o40755 }, local: HOME_ONLY }, 'L7 the cache after a move, a chmod and a rename', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const visit = async (name) => {
      await rowEvent(page, 'dblclick', name);
      await settle(page);
      await page.focus(REMOTE.list);
      await page.keyboard.press('Backspace');
      await settle(page);
    };
    const listedOnVisit = async (path) => {
      const n = await app.count('sftp_list_dir');
      await typePath(page, path);
      await settle(page, 200);
      const asked = (await app.calls('sftp_list_dir')).slice(n).map((c) => c.args.path);
      await typePath(page, '/home/u');
      await settle(page, 200);
      return asked;
    };
    await visit('docs');
    await visit('keep');
    check('(set-up) a cached folder is not listed again', await listedOnVisit('/home/u/docs'), []);

    await rowEvent(page, 'contextmenu', 'a.txt');
    await clickMenuItem(page, 'Move to...');
    await waitVisible(page, '#promptModal');
    await page.fill('#promptInput', '/home/u/docs');
    await page.click('#promptOkBtn');
    await settle(page, 250);
    check('(set-up) the file was moved', (await app.calls('sftp_rename')).map((c) => c.args.to), ['/home/u/docs/a.txt']);
    check('L7 the folder a file was moved into is listed afresh', await listedOnVisit('/home/u/docs'), ['/home/u/docs']);

    await page.evaluate(() => openChmodDialog('t1', ['/home/u/keep'], { name: 'keep', isDir: true }));
    await waitVisible(page, '#chmodModal');
    await settle(page, 150);
    await page.click('#chmodModal label:has(#chmodRecurse)');
    await page.click('#chmodApplyBtn');
    await settle(page, 250);
    check('L7 a folder whose permissions changed all the way down is listed afresh', await listedOnVisit('/home/u/keep'), ['/home/u/keep']);

    await page.evaluate(() => {
      const fs = window.__fs;
      fs.remote['/home/u/docs2'] = fs.remote['/home/u/docs'];
      fs.remote['/home/u'] = fs.remote['/home/u'].map((e) => (e.name === 'docs' ? Object.assign({}, e, { name: 'docs2' }) : e));
      delete fs.remote['/home/u/docs'];
    });
    await page.evaluate(() => sftpRenamePrompt('t1', state.sessions.get('t1')._entryMap.get('docs')));
    await waitVisible(page, '#promptModal');
    await page.fill('#promptInput', 'docs2');
    await page.click('#promptOkBtn');
    await settle(page, 250);
    const n = await app.count('sftp_list_dir');
    await typePath(page, '/home/u/docs');
    await settle(page, 200);
    check('L7 a renamed folder is not served from the cache under its old name',
      [(await app.calls('sftp_list_dir')).slice(n).map((c) => c.args.path), await tabField(page, 'sftpPath')], [['/home/u/docs'], '/home/u']);
    check('no page errors', app.errors, []);
  });
}

// ─── JU6b fix round 2: the questions, the vault lock and closed tabs ────────

/// The edit-conflict prompt as seen: open, whose title, the "N more" note,
/// and whether Cancel is held (aria-disabled - it keeps the focus).
const conflictPrompt = (page) => page.evaluate(() => {
  const q = document.getElementById('editConflictQueue');
  return {
    open: !document.getElementById('editConflictModal').hidden,
    title: document.getElementById('editConflictTitle').textContent,
    queue: q && !q.hidden ? q.textContent : '',
    cancelHeld: document.getElementById('editConflictCancelBtn').getAttribute('aria-disabled') === 'true',
  };
});

/// Unlock through the gate the lock put up, as a user does.
async function unlockVault(page) {
  await waitVisible(page, '#vaultModal');
  await page.fill('#vaultPassword', PASSWORD);
  await page.click('#vaultPrimary');
  await page.waitForFunction(() => state.unlocked, null, { polling: 25 });
}

/// The ways the vault locks: Ctrl+L (lockNow, asking first when there is live
/// work), the tray's Lock and the idle timer (lockNow as they call it - the
/// timer through its own handler), and the backend watchdog (the vault is
/// locked already when the page hears of it).
const LOCK_PATHS = [
  ['Ctrl+L', (page) => page.keyboard.press('Control+l')],
  // The tray locks the vault first, then tells the page (which only follows).
  ['the tray Lock', (page) => page.evaluate(() => { window.__backend.unlocked = false; window.__emit('vault-lock-requested', {}); })],
  ['the idle auto-lock', (page) => page.evaluate(() => { autoLockDeadline = Date.now() - 1; onAutoLockTimer(); })],
  ['the backend watchdog', (page) => page.evaluate(() => { window.__backend.unlocked = false; window.__emit('vault-locked-by-watchdog', {}); })],
];

async function scenarioEditConflictLock(browser, server) {
  const spec = { remote: { '/home/u': ['a.conf', 'b.conf', 'c.conf'] }, local: HOME_ONLY };
  const ev = (page, editId, name, p, sessionId) => page.evaluate((x) => window.__emit('sftp-edit-sync', x),
    Object.assign({ sessionId: sessionId || 'sess-t1', editId, remote: '/home/u/' + name }, p));
  const twoWaiting = async (page) => {
    await ev(page, 'ea', 'a.conf', CONFLICT('a1', 'changed'));
    await ev(page, 'eb', 'b.conf', CONFLICT('b1', 'changed'));
    const s = await conflictPrompt(page);
    check('(set-up) a.conf is asked about, b.conf waits', [s.open && /a\.conf/.test(s.title), s.queue],
      [true, '1 more file needs an answer after this one.']);
  };
  /// After a lock: unlock, open a tab again (the lock closed every tab) and
  /// see whether a new conflict is asked about - the review's probe found it
  /// queued, for the rest of the session, behind a question the lock had hidden.
  const askedAfterUnlock = async (app, how) => {
    const { page } = app;
    await unlockVault(page);
    await openFilesTab(page);
    await ev(page, 'ec', 'c.conf', CONFLICT('c1', 'changed'));
    const s = await conflictPrompt(page);
    yes(`H1-lock after ${how} and unlocking, a new conflict is asked about`, s.open && /c\.conf/.test(s.title), JSON.stringify(s));
    check('H1-lock and no question from before the lock waits behind it', s.queue, '');
  };

  for (const [how, lock] of LOCK_PATHS) {
    await withFiles(browser, server, spec, `H1-lock two questions, then ${how}`, async (app) => {
      const { page } = app;
      await openFilesTab(page);
      await twoWaiting(page);
      await lock(page);
      await settle(page, 250);
      check(`H1-lock ${how} locks the vault and closes the prompt`,
        [await page.evaluate(() => state.unlocked), await app.open('editConflictModal')], [false, false]);
      // An event still on its way for a session the lock closed.
      await ev(page, 'ed', 'a.conf', CONFLICT('a9', 'changed'));
      check('H1-lock a late conflict of a closed session asks nothing', await app.open('editConflictModal'), false);
      await askedAfterUnlock(app, how);
      check('nothing was answered for the files of before', await app.count('sftp_edit_resolve'), 0);
      check('no page errors', app.errors, []);
    });
  }

  // The lock settles every dialog before its round trip (lockNow), while the
  // vault still reads as unlocked and the tabs are still open: every question
  // goes then - not only once the vault reports locked and the tabs close.
  await withFiles(browser, server, spec, 'H1-lock every question goes as the lock starts', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await twoWaiting(page);
    await hold(page, 'vault_lock');
    await page.keyboard.press('Control+l');
    await settle(page, 150);
    check('H1-lock the prompt closes as the lock starts', await app.open('editConflictModal'), false);
    await ev(page, 'ec', 'c.conf', CONFLICT('c1', 'changed'));
    const s = await conflictPrompt(page);
    check('H1-lock no question from before the lock is left waiting, even before the vault reports locked',
      [s.open && /c\.conf/.test(s.title), s.queue], [true, '']);
    await letGo(page, 'vault_lock');
    await settle(page, 250);
    check('and once the lock is through, that one goes too',
      [await page.evaluate(() => state.unlocked), await app.open('editConflictModal')], [false, false]);
    check('nothing was answered', await app.count('sftp_edit_resolve'), 0);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'H1-lock a closed tab takes its questions along', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tabId: 't2' });
    await openFilesTab(page);
    await ev(page, 'ea', 'a.conf', CONFLICT('a1', 'changed'));
    await ev(page, 'eb', 'b.conf', CONFLICT('b1', 'changed'), 'sess-t2');
    // closeSessionTab and clearConnectView close tabs without onSessionClosed.
    await page.evaluate(() => closeSessionTab('t1', { skipConfirm: true }));
    await settle(page, 150);
    const s = await conflictPrompt(page);
    yes('H1-lock closing a tab drops the question about its file, and the other tab\'s file is asked about',
      s.open && /b\.conf/.test(s.title) && s.queue === '', JSON.stringify(s));
    await page.evaluate(() => clearConnectView());
    await settle(page, 150);
    check('H1-lock closing every tab at once (clearConnectView) leaves no question', (await conflictPrompt(page)).open, false);
    await openFilesTab(page);
    await ev(page, 'ec', 'c.conf', CONFLICT('c1', 'changed'));
    const t = await conflictPrompt(page);
    yes('and a later conflict is asked about', t.open && /c\.conf/.test(t.title) && t.queue === '', JSON.stringify(t));
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'H1-lock a hidden prompt holds no place', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await ev(page, 'ea', 'a.conf', CONFLICT('a1', 'changed'));
    // Hidden without its closer (a lock hides every dialog, a closer that
    // threw included).
    await page.evaluate(() => { document.getElementById('editConflictModal').hidden = true; });
    await settle(page, 50);
    await ev(page, 'eb', 'b.conf', CONFLICT('b1', 'changed'));
    const s = await conflictPrompt(page);
    yes('H1-lock a conflict that comes while the prompt is hidden is asked about, not queued behind it',
      s.open && /b\.conf/.test(s.title), JSON.stringify(s));
    check('and the hidden question is asked again after it', s.queue, '1 more file needs an answer after this one.');
    check('no page errors', app.errors, []);
  });

  // Review N2: Cancel took the next file's question along - the second click
  // of a double-click, a second Enter, a second Escape. The page's clock is
  // held from here on, so "a moment" lasts until the test moves it on.
  const armedPair = async (page) => {
    await clockRuns(page);
    await openFilesTab(page);
    await ev(page, 'ea', 'a.conf', CONFLICT('a1', 'changed'));
    await ev(page, 'eb', 'b.conf', CONFLICT('b1', 'changed'));
    await clockHolds(page);
    await clockPasses(page, EDIT_ARM_MS);
  };
  const pressCancel = async (page) => {
    const c = await centre(page, '#editConflictCancelBtn');
    await page.mouse.click(c.x, c.y);
  };
  for (const [how, act] of [
    ['a double-click on Cancel', async (page) => {
      const c = await centre(page, '#editConflictCancelBtn');
      await page.mouse.dblclick(c.x, c.y);
    }],
    ['Enter twice on Cancel, 40 ms apart', async (page) => {
      await focusIs(page, 'editConflictCancelBtn');
      await page.keyboard.press('Enter');
      await page.waitForTimeout(40);
      await page.keyboard.press('Enter');
    }],
    ['Escape twice, 40 ms apart', async (page) => {
      await page.keyboard.press('Escape');
      await page.waitForTimeout(40);
      await page.keyboard.press('Escape');
    }],
    ['a double-click on the backdrop', (page) => page.mouse.dblclick(8, 8)],
  ]) {
    await withFiles(browser, server, Object.assign({}, spec, CLOCK_APP), `N2 ${how}`, async (app) => {
      const { page } = app;
      await armedPair(page);
      await act(page);
      await settle(page, 120);
      const s = await conflictPrompt(page);
      yes(`N2 ${how} dismisses a.conf only: b.conf is still asked about`, s.open && /b\.conf/.test(s.title), JSON.stringify(s));
      check('N2 Cancel on the next file waits a moment too (aria-disabled, still focusable)', s.cancelHeld, true);
      await clockPasses(page, EDIT_ARM_MS);
      check('then it takes a click', (await conflictPrompt(page)).cancelHeld, false);
      await pressCancel(page);
      await settle(page, 80);
      check('and Cancel dismisses b.conf', (await conflictPrompt(page)).open, false);
      check('nothing was answered', await app.count('sftp_edit_resolve'), 0);
      check('no page errors', app.errors, []);
    });
  }

  await withFiles(browser, server, Object.assign({}, spec, CLOCK_APP), 'N2 a lock while Cancel waits', async (app) => {
    const { page } = app;
    await armedPair(page);
    await pressCancel(page);
    await settle(page, 40);
    const s = await conflictPrompt(page);
    check('(set-up) b.conf is asked about, its Cancel held', [s.open && /b\.conf/.test(s.title), s.cancelHeld], [true, true]);
    await page.keyboard.press('Control+l');
    await settle(page, 250);
    check('N2 a lock in that moment still closes the prompt', await app.open('editConflictModal'), false);
    await clockRuns(page);
    await askedAfterUnlock(app, 'that lock');
    check('no page errors', app.errors, []);
  });
}

// ─── JU6b fix round 2: the transfer panel's height in a small window (N3) ───

async function scenarioQueueHeight(browser, server) {
  const handle = '#sftpQueuePanel .sftp-queuehandle';
  /// The panel's height and what its handle says about it.
  const queueOf = (page) => page.evaluate((sel) => {
    const h = document.querySelector(sel);
    const n = (a) => (h.getAttribute(a) === null ? null : Number(h.getAttribute(a)));
    return {
      h: Math.round(document.getElementById('sftpQueuePanel').getBoundingClientRect().height),
      now: n('aria-valuenow'), min: n('aria-valuemin'), max: n('aria-valuemax'),
    };
  }, handle);
  await withFiles(browser, server, LAYOUT_SPEC, 'N3 the transfer panel with room to grow', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await emitJobs(page, LAYOUT_JOBS);
    for (const [width, height] of [[1100, 720], [880, 560]]) {
      await page.setViewportSize({ width, height });
      await settle(page, 200);
      await page.focus(handle);
      for (let i = 0; i < 25; i++) await page.keyboard.press('ArrowDown');
      await settle(page, 60);
      const low = await queueOf(page);
      await page.keyboard.press('ArrowUp');
      await settle(page, 60);
      const up = await queueOf(page);
      yes(`N3 at ${width}x${height} ArrowUp raises the panel and the handle follows`, up.h > low.h && up.now === up.h, JSON.stringify([low, up]));
      for (let i = 0; i < 25; i++) await page.keyboard.press('ArrowUp');
      await settle(page, 60);
      const top = await queueOf(page);
      check('N3 up to the maximum the handle gives, and no further', [top.h, top.now], [top.max, top.max]);
    }
    check('no page errors', app.errors, []);
  });

  // A1-02 keeps the panel at its head and one job even above those bounds: in
  // Split in the smallest window, with the terminal as large as it can be. The
  // handle must say so and keep no height there: one it kept would change
  // nothing on screen, then make the panel shorter than the default in a larger
  // window.
  await withFiles(browser, server, LAYOUT_SPEC, 'N3 the transfer panel held at its head and one job', async (app) => {
    const { page } = app;
    await page.setViewportSize({ width: 880, height: 560 });
    await openFilesTab(page);
    await toSplit(page);
    await emitJobs(page, LAYOUT_JOBS);
    await page.focus('#surfaceSplitter');
    await page.keyboard.press('End');
    await page.setViewportSize({ width: 1600, height: 1000 });
    await settle(page, 250);
    const roomy = await queueOf(page);
    await page.setViewportSize({ width: 880, height: 560 });
    await settle(page, 250);
    await page.focus(handle);
    const held = await queueOf(page);
    check('N3 in Split at 880x560 the handle says the panel can neither grow nor shrink there',
      [held.now, held.min, held.max], [held.h, held.h, held.h]);
    for (const key of ['ArrowUp', 'ArrowDown', 'ArrowDown']) await page.keyboard.press(key);
    await settle(page, 80);
    check('N3 and the arrows change nothing there', (await queueOf(page)).h, held.h);
    await page.setViewportSize({ width: 1600, height: 1000 });
    await settle(page, 250);
    yes('(set-up) a larger window has more room for it', roomy.h > held.h, JSON.stringify([held, roomy]));
    check('N3 and keep no height: in a larger window the panel is as tall as before', (await queueOf(page)).h, roomy.h);
    check('no page errors', app.errors, []);
  });
}

// ─── JU6b fix round 2: names that pass for dots (review F4, the rest) ───────

async function scenarioDotNames(browser, server) {
  const SPACE_DOTS = ' ..';
  const DOTS_SPACE = '.. ';
  const LISU = '\uA4F8\uA4F8'; // LISU LETTER TONE MYA TI, twice
  const ZEROS = '\u0660\u0660'; // ARABIC-INDIC DIGIT ZERO, twice
  const CATALAN = 'col\u00B7lecci\u00F3.txt'; // a middle dot inside a word
  const YEAR = '\u0662\u0660\u0662\u0664.txt'; // 2024 in Arabic-Indic digits
  const GAPS = 'two  spaces.txt';
  const SPACE = ' ';
  const DOT_GAP = '. .'; // dots once its space is taken out
  const spec = {
    remote: {
      '/home/u': [SPACE_DOTS + '/', DOTS_SPACE + '/', LISU + '/', ZEROS + '/', DOT_GAP + '/', 'docs/', CATALAN, YEAR, GAPS, SPACE],
      ['/home/u/' + SPACE_DOTS]: [], ['/home/u/' + DOTS_SPACE]: [], ['/home/u/' + LISU]: [], ['/home/u/' + ZEROS]: [],
      ['/home/u/' + DOT_GAP]: [], '/home/u/docs': [],
    },
    local: { '/home/me': ['l1.txt'] },
  };
  /// A remote row by name: [name as shown, flagged?].
  const cell = (page, n) => page.evaluate((name) => {
    const tr = [...document.querySelectorAll('#sftpTbody-t1 tr.sftp-entry')].find((r) => r.dataset.name === name);
    return tr ? [tr.querySelector('.sftp-name').textContent, !!tr.querySelector('.sftp-name-flag')] : null;
  }, n);
  /// The centre of the remote row of `name` (an attribute selector would
  /// have to quote its spaces and look-alikes).
  const rowAt = (page, n) => page.evaluate((name) => {
    const tr = [...document.querySelectorAll('#sftpTbody-t1 tr.sftp-entry')].find((r) => r.dataset.name === name);
    const b = tr.getBoundingClientRect();
    return { x: b.left + b.width / 2, y: b.top + b.height / 2 };
  }, n);
  await withFiles(browser, server, spec, 'F4 names that pass for dots', async (app) => {
    const { page } = app;
    await emulateWindowsDragDrop(page);
    await openFilesTab(page);
    check('F4 a leading space is spelled out, and the name flagged', await cell(page, SPACE_DOTS), ['<U+0020>..', true]);
    check('F4 so is a trailing one', await cell(page, DOTS_SPACE), ['..<U+0020>', true]);
    check('F4 a name of look-alike dots (U+A4F8) is spelled out and flagged', await cell(page, LISU), ['<U+A4F8><U+A4F8>', true]);
    check('F4 so is one of Arabic-Indic zeros, which pass for dots', await cell(page, ZEROS), ['<U+0660><U+0660>', true]);
    check('F4 dots with a single space between are flagged (dots once the space is taken out)', await cell(page, DOT_GAP), [DOT_GAP, true]);
    check('F4 two spaces in a row are spelled out', await cell(page, GAPS), ['two<U+0020><U+0020>spaces.txt', true]);
    check('F4 a name of a space alone is spelled out and flagged', await cell(page, SPACE), ['<U+0020>', true]);
    check('F4 an empty name is flagged too', await page.evaluate(() => [sftpUnusualName(''), sftpUnusualNote('')]),
      [true, 'Unusual name: it is empty.']);
    check('F4 a middle dot inside a word is left as it is', await cell(page, CATALAN), [CATALAN, false]);
    check('F4 and so are Arabic-Indic digits in a name', await cell(page, YEAR), [YEAR, false]);

    await openDual(page);
    await mouseDrag(page, localRow('l1.txt'), await rowAt(page, SPACE_DOTS));
    yes('F4 a local file dropped on such a folder asks first', await waitVisible(page, '#confirmModal'));
    const asked = (await page.textContent('#confirmMessage')) || '';
    check('saying which folder that is, spelled out, and why it asks', plain(asked),
      'Upload "l1.txt" into the folder "<U+0020>.." inside /home/u? Unusual name: <U+0020>.. - only dots, or characters that look like dots, so it can read as a way up.');
    yes('the name in that note is kept to itself as well', asked.includes('Unusual name: \u2068<U+0020>..\u2069'), JSON.stringify(asked));
    check('and nothing is queued before the answer', (await queueAdds(app)).length, 0);
    await page.click('#confirmCancelBtn');
    await settle(page, 150);
    check('F4 Cancel uploads nothing', (await queueAdds(app)).length, 0);
    await mouseDrag(page, localRow('l1.txt'), await rowAt(page, LISU));
    yes('(set-up) asked again for the other folder', await waitVisible(page, '#confirmModal'));
    await page.click('#confirmOkBtn');
    await settle(page, 300);
    check('F4 OK uploads into that folder', (await queueAdds(app)).map((a) => a.items.map((i) => i.remote)), [['/home/u/' + LISU + '/l1.txt']]);
    const at = await rowAt(page, DOTS_SPACE);
    // Not awaited: the drop handler waits for the answer.
    await page.evaluate((p) => { window.__dragDrop({ payload: { type: 'drop', paths: ['/home/me/os.txt'], position: p } }); }, at);
    yes('F4 so does a file dropped on it from the system', await waitVisible(page, '#confirmModal'));
    await page.click('#confirmCancelBtn');
    await settle(page, 150);
    check('and Cancel uploads nothing from there either', (await queueAdds(app)).length, 1);
    await mouseDrag(page, localRow('l1.txt'), remoteRow('docs'));
    await settle(page, 300);
    check('a folder with a plain name takes the drop without a question, as before',
      [await app.open('confirmModal'), (await queueAdds(app)).slice(1).map((a) => a.items.map((i) => i.remote))], [false, [['/home/u/docs/l1.txt']]]);

    await typePath(page, '/home/u/' + LISU);
    await settle(page, 250);
    check('F4 inside such a folder, the path above the list spells it out too', [await tabField(page, 'sftpPath'), await pathOf(page)], ['/home/u/' + LISU, '/home/u/<U+A4F8><U+A4F8>']);
    // A path is spelled out name by name: through that folder it does not
    // read as "/home/u/../app.conf".
    await page.evaluate((r) => window.__emit('sftp-edit-sync', Object.assign({ sessionId: 'sess-t1', editId: 'ez', remote: r },
      { ok: false, conflict: true, conflictId: 'z1', reason: 'changed', remoteSize: 1, remoteModifiedMs: 1700000000000 })), '/home/u/' + LISU + '/app.conf');
    yes('F4 a path through such a folder is spelled out in it too',
      (await page.textContent('#editConflictServer')).includes('/home/u/<U+A4F8><U+A4F8>/app.conf'), await page.textContent('#editConflictServer'));
    await page.click('#editConflictCancelBtn');
    check('no page errors', app.errors, []);
  });
}

// ─── "Stop editing" when changes are not on the server ─────────────────────
//
// sftp_close_edit without `force` keeps a local copy holding changes that are
// not on the server and answers { ok: false, unsynced: true, error } - the
// backend knows (a save still in its debounce, a failed or held-back upload,
// a lost watcher event); the page asks in its words, and only a yes sends
// force: true.

const UNSYNCED = 'app.conf has changes that are not on the server. Stop editing and lose them?';
const CLOSE_ARGS = { sessionId: 'sess-t1', remote: '/home/u/app.conf' };
const CHECKING = (name) => `Checking ${inText(name)} for changes that are not on the server\u{2026}`;

async function scenarioStopEditAsks(browser, server) {
  const spec = { remote: { '/home/u': ['app.conf'] }, local: HOME_ONLY };
  const openEdit = async (page) => {
    await page.evaluate(() => {
      window.__replies.sftp_open_for_edit = { ok: true, localPath: 'C:\\stage\\app.conf.txt', remote: '/home/u/app.conf' };
    });
    await rowEvent(page, 'contextmenu', 'app.conf');
    await clickMenuItem(page, 'Open with system app');
    await settle(page, 200);
  };
  const sync = (page, p) => page.evaluate((x) => window.__emit('sftp-edit-sync', Object.assign({ sessionId: 'sess-t1', editId: 'e1', remote: '/home/u/app.conf' }, x)), p);
  const stop = async (page) => {
    await rowEvent(page, 'contextmenu', 'app.conf');
    await clickMenuItem(page, 'Stop editing');
    await settle(page, 150);
  };
  const closes = async (app) => (await app.calls('sftp_close_edit')).map((c) => c.args);
  await withFiles(browser, server, spec, 'stop editing: changes that are not on the server', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openEdit(page);
    await page.evaluate((m) => {
      window.__replies.sftp_close_edit = (a) => (a.force ? { ok: true } : { ok: false, unsynced: true, error: m });
    }, UNSYNCED);
    await stop(page);
    yes('an unsynced answer asks first', await app.open('confirmModal'));
    check('in the backend\'s words', plain(await page.textContent('#confirmMessage')), UNSYNCED);
    check('with Cancel focused', await page.evaluate(() => (document.activeElement || {}).id), 'confirmCancelBtn');
    await page.click('#confirmCancelBtn');
    await settle(page);
    check('Cancel keeps the edit: nothing is forced', await closes(app), [CLOSE_ARGS]);
    await rowEvent(page, 'contextmenu', 'app.conf');
    yes('and the menu still offers Stop editing', (await menuItems(page) || []).includes('Stop editing'));
    await clickMenuItem(page, 'Stop editing');
    await settle(page, 150);
    yes('(set-up) asked again', await app.open('confirmModal'));
    await page.click('#confirmOkBtn');
    await settle(page);
    check('yes stops it, with force', await closes(app), [CLOSE_ARGS, CLOSE_ARGS, { ...CLOSE_ARGS, force: true }]);
    yes('and says so', (await toasts(page)).some((t) => /^Stopped syncing app\.conf/.test(plain(t))), JSON.stringify(await toasts(page)));
    await rowEvent(page, 'contextmenu', 'app.conf');
    yes('then the edit is over', !(await menuItems(page) || []).includes('Stop editing'));
    await page.keyboard.press('Escape');
    check('no page errors', app.errors, []);
  });
  await withFiles(browser, server, spec, 'stop editing: a clean close', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openEdit(page);
    await stop(page);
    check('a clean close asks nothing and forces nothing', [await app.open('confirmModal'), await closes(app)], [false, [CLOSE_ARGS]]);
    // The backend decides: a failed save no longer makes the page ask on its
    // own as well (one question, not two).
    await openEdit(page);
    await sync(page, { ok: false, error: 'Permission denied' });
    await settle(page);
    await stop(page);
    check('after a failed save the page asks only when the backend says so', [await app.open('confirmModal'), (await closes(app)).length], [false, 2]);
    check('no page errors', app.errors, []);
  });
  await withFiles(browser, server, spec, 'stop editing: one check at a time, and an error', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openEdit(page);
    // The backend may take up to 10 s (it waits for a running upload).
    await hold(page, 'sftp_close_edit');
    await stop(page);
    await stop(page);
    check('while the backend checks, a second Stop editing sends nothing more', (await closes(app)).length, 1);
    await letGo(page, 'sftp_close_edit');
    await settle(page);
    await openEdit(page);
    await page.evaluate(() => { window.__replies.sftp_close_edit = { $reject: 'The SFTP session is closed.' }; });
    await stop(page);
    check('an error is said as it is; nothing is asked or forced',
      [await app.open('confirmModal'), (await toasts(page)).includes('The SFTP session is closed.'), (await closes(app)).filter((a) => a.force).length],
      [false, true, 0]);
    check('no page errors', app.errors, []);
  });
  // N2: the vault locks while the backend checks (that can take 10 s). Its
  // answer, arriving after, opens no question - it would sit on the unlock
  // dialog, with the server's file name in it - and nothing more is sent.
  await withFiles(browser, server, spec, 'stop editing: a lock while the backend checks', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openEdit(page);
    await hold(page, 'sftp_close_edit');
    await stop(page);
    await page.evaluate(() => { window.__backend.unlocked = false; window.__emit('vault-lock-requested', {}); });
    await settle(page, 150);
    await page.evaluate((m) => { window.__replies.sftp_close_edit = { ok: false, unsynced: true, error: m }; }, UNSYNCED);
    await letGo(page, 'sftp_close_edit');
    await settle(page, 150);
    check('N2 an answer after the lock asks nothing', await app.open('confirmModal'), false);
    check('N2 and nothing more is sent', await closes(app), [CLOSE_ARGS]);
    check('no page errors', app.errors, []);
  });
  // The lock closes the session tabs as well; the vault's own state is
  // checked too, for an answer that finds the page locked with its tab still
  // there.
  await withFiles(browser, server, spec, 'stop editing: an answer to a locked page', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openEdit(page);
    await hold(page, 'sftp_close_edit');
    await stop(page);
    await page.evaluate((m) => { state.unlocked = false; window.__replies.sftp_close_edit = { ok: false, unsynced: true, error: m }; }, UNSYNCED);
    await letGo(page, 'sftp_close_edit');
    await settle(page, 150);
    check('N2 a page that reads locked asks nothing, though its tab is still there',
      [await app.open('confirmModal'), await page.evaluate(() => !!sftpTab('t1')), (await closes(app)).length], [false, true, 1]);
    await page.evaluate(() => { state.unlocked = true; });
    check('no page errors', app.errors, []);
  });
  // Only { ok: true } closes. { unsynced: true } alone still asks (in the
  // page's own words: it brings none); null, { ok: false } or {} is an error,
  // and the edit goes on.
  await withFiles(browser, server, spec, 'stop editing: answers that are not ok', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openEdit(page);
    await page.evaluate(() => { window.__replies.sftp_close_edit = (a) => (a.force ? { ok: true } : { unsynced: true }); });
    await stop(page);
    yes('{ unsynced: true } alone asks too', await app.open('confirmModal'));
    check('without a text of the backend\'s, in the page\'s words', plain(await page.textContent('#confirmMessage')), UNSYNCED);
    await page.click('#confirmCancelBtn');
    await settle(page);
    for (const [label, reply] of [['null', null], ['{ ok: false }', { ok: false }], ['{}', {}]]) {
      await page.evaluate((r) => { window.__replies.sftp_close_edit = () => r; }, reply);
      await stop(page);
      yes(`an answer of ${label} is said as an error`, (await toasts(page)).includes('Something went wrong, and no reason was given.'), JSON.stringify(await toasts(page)));
      await rowEvent(page, 'contextmenu', 'app.conf');
      yes(`and after ${label} the edit goes on`, (await menuItems(page) || []).includes('Stop editing'));
      await page.keyboard.press('Escape');
      await page.evaluate(() => [...document.querySelectorAll('#toast .toast-item')].forEach((t) => t.remove()));
    }
    check('none of it was forced', (await closes(app)).filter((a) => a.force).length, 0);
    check('no page errors', app.errors, []);
  });
  // The backend's question is spelled out (a direction override in the file
  // name it quotes cannot turn the question around), and the second click of
  // a double-click - the menu item sits under OK, and the answer comes at
  // once - is no yes (N1).
  const RLO_QUESTION = 'invoice\u{202E}fdp.exe has changes that are not on the server. Stop editing and lose them?';
  await withFiles(browser, server, spec, 'stop editing: the question spelled out, a double-click', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openEdit(page);
    await page.evaluate((m) => {
      window.__replies.sftp_close_edit = (a) => (a.force ? { ok: true } : { ok: false, unsynced: true, error: m });
    }, RLO_QUESTION);
    await stop(page);
    const asked = (await page.textContent('#confirmMessage')) || '';
    check('the question is the backend\'s, its direction characters spelled out',
      [asked.includes('\u{202E}'), asked], [false, 'invoice<U+202E>fdp.exe has changes that are not on the server. Stop editing and lose them?']);
    await page.evaluate(() => document.getElementById('confirmOkBtn')
      .dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true, detail: 2 })));
    await settle(page);
    check('N1 the second click of a double-click on OK forces nothing; the question stays',
      [(await closes(app)).filter((a) => a.force).length, await app.open('confirmModal')], [0, true]);
    await page.click('#confirmCancelBtn');
    check('no page errors', app.errors, []);
  });
  // A check that takes longer than a second is said, in a message, until its
  // answer comes.
  await withFiles(browser, server, spec, 'stop editing: a slow check is said', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openEdit(page);
    await clearToasts(page);
    await hold(page, 'sftp_close_edit');
    await stop(page);
    check('within the first second nothing is said yet', await toasts(page), []);
    await page.waitForTimeout(1100);
    check('after a second the wait is said, the name kept to itself', await toasts(page), [CHECKING('app.conf')]);
    await stop(page);
    check('a second Stop editing meanwhile still sends nothing', (await closes(app)).length, 1);
    await page.waitForTimeout(4500); // longer than a message without an end stays
    check('it stays as long as the check', await toasts(page), [CHECKING('app.conf')]);
    await letGo(page, 'sftp_close_edit');
    await settle(page, 400);
    check('the answer takes it away', (await toasts(page)).map(plain), ['Stopped syncing app.conf.']);
    check('no page errors', app.errors, []);
  });
  // J2: the file's edit asked for while its Stop editing still checks is
  // refused, and nothing is sent: the backend would hand out the very edit it
  // is closing, and the stop would then delete the copy just reopened. The
  // backend refuses that too; its refusal, should one come, is shown as it is.
  const CLOSING = 'app.conf is being closed - try again when it has stopped.';
  await withFiles(browser, server, spec, 'stop editing: an edit while it is closing', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openEdit(page);
    await hold(page, 'sftp_close_edit');
    await stop(page);
    const opens = await app.count('sftp_open_for_edit');
    await rowEvent(page, 'contextmenu', 'app.conf');
    await clickMenuItem(page, 'Open with system app');
    await settle(page, 150);
    yes('J2 an edit while it is closing is refused, in words', (await toasts(page)).map(plain).includes(CLOSING), JSON.stringify(await toasts(page)));
    check('J2 and nothing is sent', await app.count('sftp_open_for_edit'), opens);
    await letGo(page, 'sftp_close_edit');
    await settle(page);
    await page.evaluate(() => [...document.querySelectorAll('#toast .toast-item')].forEach((t) => t.remove()));
    await page.evaluate((m) => { window.__replies.sftp_open_for_edit = { $reject: m }; }, CLOSING);
    await rowEvent(page, 'contextmenu', 'app.conf');
    await clickMenuItem(page, 'Open with system app');
    await settle(page, 150);
    yes('J2 the backend\'s own refusal is shown as it is', (await toasts(page)).includes(CLOSING), JSON.stringify(await toasts(page)));
    check('no page errors', app.errors, []);
  });
  // J3: two slow checks at once. Each answer takes its own message away.
  const TWO = { remote: { '/home/u': ['a.conf', 'b.conf'] }, local: HOME_ONLY };
  const editOf = async (page, n) => {
    await page.evaluate((x) => {
      window.__replies.sftp_open_for_edit = { ok: true, localPath: 'C:\\stage\\' + x + '.txt', remote: '/home/u/' + x };
    }, n);
    await rowEvent(page, 'contextmenu', n);
    await clickMenuItem(page, 'Open with system app');
    await settle(page, 150);
  };
  const stopOf = async (page, n) => {
    await rowEvent(page, 'contextmenu', n);
    await clickMenuItem(page, 'Stop editing');
    await settle(page, 100);
  };
  await withFiles(browser, server, TWO, 'stop editing: two slow checks at once', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const checking = async () => (await toasts(page)).filter((t) => t.startsWith('Checking'));
    const answer = (n) => page.evaluate((x) => window.__closing['/home/u/' + x](), n);
    await page.evaluate(() => {
      window.__closing = {};
      window.__replies.sftp_close_edit = (a) => new Promise((res) => { window.__closing[a.remote] = () => res({ ok: true }); });
    });
    for (const [first, last] of [['a.conf', 'b.conf'], ['b.conf', 'a.conf']]) {
      await editOf(page, 'a.conf');
      await editOf(page, 'b.conf');
      await stopOf(page, 'a.conf');
      await page.waitForTimeout(1100);
      await stopOf(page, 'b.conf');
      await page.waitForTimeout(1100);
      check(`(set-up) both checks running, both said (${first} answers first)`, await checking(), [CHECKING('a.conf'), CHECKING('b.conf')]);
      await answer(first);
      await settle(page, 300);
      check(`J3 ${first} answered first: the check still running is said`, await checking(), [CHECKING(last)]);
      await answer(last);
      await settle(page, 300);
      check(`J3 ${last} answered too: nothing is left`, await checking(), []);
    }
    // Two files of one name have one message.
    await page.evaluate(() => { state.sessions.get('t1')._edits = new Map(['/home/u/a.conf', '/srv/a.conf'].map((p) => [p, {}])); });
    for (const path of ['/home/u/a.conf', '/srv/a.conf']) await page.evaluate((p) => { sftpStopEdit('t1', p); }, path);
    await soon('(set-up) two checks of files with one name', async () => (await checking()).map((t) => t.replace(/\u00D7\d/, '')), [CHECKING('a.conf')]);
    await answer('a.conf');
    await settle(page, 300);
    check('one answered: the other is still said', (await checking()).length, 1);
    await page.evaluate(() => window.__closing['/srv/a.conf']());
    await soon('both answered: nothing is left', checking, []);
    check('no page errors', app.errors, []);
  });
  // J3: a lock - no "Checking..." over the locked page, whether the second had
  // passed before it or not.
  for (const [when, wait] of [['within the first second', 0], ['after the wait was said', 1200]]) {
    await withFiles(browser, server, spec, `stop editing: a lock ${when}`, async (app) => {
      const { page } = app;
      await openFilesTab(page);
      await openEdit(page);
      await clearToasts(page);
      await hold(page, 'sftp_close_edit');
      await stop(page);
      await page.waitForTimeout(wait);
      check('(set-up) said, or not yet', await toasts(page), wait ? [CHECKING('app.conf')] : []);
      await page.evaluate(() => { window.__backend.unlocked = false; window.__emit('vault-lock-requested', {}); });
      await settle(page, 400);
      check(`J3 a lock ${when}: no file name over the locked page`, (await toasts(page)).filter((t) => /app\.conf/.test(t)), []);
      await page.waitForTimeout(1200);
      check('J3 nor later', (await toasts(page)).filter((t) => /app\.conf/.test(t)), []);
      await letGo(page, 'sftp_close_edit');
      await settle(page);
      check('no page errors', app.errors, []);
    });
  }
}

// ─── J7: SFTP edit texts from the backend, spelled out ──────────────────────
//
// A backend sentence about an edited file quotes its name (the server chose
// it): every error of opening, stopping, saving back and settling a conflict
// is shown with its direction and invisible characters spelled out, as the
// Stop-editing question is. The R5 refusal is the backend's text; the others
// are made up around a U+202E.

async function scenarioEditSpelled(browser, server) {
  const spec = { remote: { '/home/u': ['app.conf'] }, local: HOME_ONLY };
  const RLO = '\u{202E}';
  const spelled = (t) => t.split(RLO).join('<U+202E>');
  const sync = (page, p) => page.evaluate((x) => window.__emit('sftp-edit-sync', Object.assign({ sessionId: 'sess-t1', editId: 'e1', remote: '/home/u/app.conf' }, x)), p);
  const clear = (page) => page.evaluate(() => [...document.querySelectorAll('#toast .toast-item')].forEach((t) => t.remove()));
  const turned = async (page) => (await toasts(page)).filter((t) => t.includes(RLO));
  const menu = async (page, item) => {
    await rowEvent(page, 'contextmenu', 'app.conf');
    await clickMenuItem(page, item);
    await settle(page, 150);
  };
  const editing = (page) => page.evaluate(() => {
    window.__replies.sftp_open_for_edit = { ok: true, localPath: 'C:\\stage\\app.conf.txt', remote: '/home/u/app.conf' };
  });
  await withFiles(browser, server, spec, 'J7 edit texts from the backend, spelled out', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    // Opening: the backend's own refusal while the file is being closed (R5).
    const CLOSING = `evil${RLO}fnoc.ppa is being closed - try again when it has stopped.`;
    await page.evaluate((m) => { window.__replies.sftp_open_for_edit = { $reject: m }; }, CLOSING);
    await menu(page, 'Open with system app');
    check('J7 the backend\'s refusal to open (R5) is spelled out', [(await toasts(page)).includes(spelled(CLOSING)), await turned(page)], [true, []]);
    // Stopping: an answer that is not ok, then a rejection.
    await clear(page);
    await editing(page);
    await menu(page, 'Open with system app');
    const NOT_CLOSED = `Could not close evil${RLO}fnoc.ppa.`;
    await page.evaluate((m) => { window.__replies.sftp_close_edit = { ok: false, error: m }; }, NOT_CLOSED);
    await clear(page);
    await menu(page, 'Stop editing');
    check('J7 a Stop editing answered not ok: its error spelled out', [(await toasts(page)).includes(spelled(NOT_CLOSED)), await turned(page)], [true, []]);
    const GONE = `The session of evil${RLO}fnoc.ppa is closed.`;
    await page.evaluate((m) => { window.__replies.sftp_close_edit = { $reject: m }; }, GONE);
    await clear(page);
    await menu(page, 'Stop editing');
    check('J7 a Stop editing rejected: its error spelled out', [(await toasts(page)).includes(spelled(GONE)), await turned(page)], [true, []]);
    // Saving back: a failed save, in the toast and the activity log.
    const DENIED = `Permission denied: evil${RLO}fnoc.ppa`;
    await clear(page);
    await sync(page, { ok: false, error: DENIED });
    await settle(page, 100);
    check('J7 a failed save-back: the backend\'s reason spelled out',
      [(await toasts(page)).some((t) => t.includes(`to the server: ${spelled(DENIED)}. The edit is only on this computer.`)), await turned(page)], [true, []]);
    const log = await page.evaluate(() => sftpTab('t1').log.map((l) => l.textContent).join('\n'));
    check('J7 and in the activity log', [log.includes(spelled(DENIED)), log.includes(RLO)], [true, false]);
    // Settling a conflict: the backend's refusal in the prompt.
    const UNCHECKED = `Could not check evil${RLO}fnoc.ppa on the server; nothing was uploaded.`;
    await page.evaluate((m) => { window.__replies.sftp_edit_resolve = { $reject: m }; }, UNCHECKED);
    await sync(page, CONFLICT('c1', 'changed'));
    await waitVisible(page, '#editConflictModal');
    await page.click('#editConflictOverwriteBtn');
    await settle(page, 200);
    check('J7 a refused conflict answer: spelled out in the prompt', (await page.textContent('#editConflictError') || '').trim(), spelled(UNCHECKED));
    await page.click('#editConflictCancelBtn');
    check('no page errors', app.errors, []);
  });
}

// ─── the file menus from the keyboard ───────────────────────────────────────

async function scenarioMenusKeyboard(browser, server) {
  const spec = { remote: { '/home/u': ['docs/', 'notes.txt'] }, local: { '/home/me': ['l1.txt'] } };
  const menu = (page) => page.evaluate(() => {
    const m = document.getElementById('keyConnectMenu');
    const a = document.activeElement;
    return m ? { role: m.getAttribute('role'), label: m.getAttribute('aria-label'), focus: a && m.contains(a) ? a.textContent.trim() : null } : null;
  });
  await withFiles(browser, server, spec, 'A2-50 the SFTP menus take the keyboard', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.click('#sftpTbody-t1 tr.sftp-entry[data-name="notes.txt"]');
    await page.keyboard.press('Shift+F10');
    await settle(page, 80);
    const m1 = await menu(page);
    check('Shift+F10 on a file opens its menu as a menu, the focus on its first item',
      m1 && [m1.role, m1.focus], ['menu', 'Download']);
    await page.keyboard.press('ArrowDown');
    check('ArrowDown moves along it', (await menu(page) || {}).focus, 'Download as...');
    await page.keyboard.press('Escape');
    await settle(page, 60);
    check('Escape closes it and the focus goes back to the file',
      [await menu(page), await focusedName(page)], [null, 'notes.txt']);
    await page.evaluate(() => {
      const wrap = document.getElementById('sftpTbody-t1').closest('.sftp-tablewrap');
      const r = wrap.getBoundingClientRect();
      wrap.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: r.left + 20, clientY: r.bottom - 10 }));
    });
    await settle(page, 80);
    const m2 = await menu(page);
    check('the folder menu (empty space) is a menu too, focused', m2 && [m2.role, m2.focus], ['menu', 'Parent directory']);
    await page.keyboard.press('Escape');
    check('and Escape closes it', await menu(page), null);
    for (const item of ['Rename...', 'File permissions...', 'Delete']) {
      await page.click(remoteRow('notes.txt'));
      await page.keyboard.press('Shift+F10');
      await clickMenuItem(page, item);
      await settle(page);
      yes(`${item} opens its dialog, with the focus in it`, await page.evaluate(() => !!document.activeElement.closest('.modal-backdrop')));
      await page.keyboard.press('Escape');
      await settle(page);
      check('which goes back to the file when it closes', await focusedName(page), 'notes.txt');
    }
    await openDual(page);
    await rowEvent(page, 'contextmenu', 'l1.txt', { local: true });
    await settle(page, 80);
    const m3 = await menu(page);
    check('the local pane\'s menu is a menu too, focused', m3 && [m3.role, m3.focus], ['menu', 'Upload']);
    await page.keyboard.press('Escape');
    check('and Escape closes it', await menu(page), null);
    // The Bookmarks button toggles its menu: a second click closes it (the
    // menu was closed and opened again).
    const clickBookmarks = () => page.evaluate(() => {
      const b = [...document.querySelectorAll('#sftpPanel-t1 button')].find((x) => x.title === 'Bookmarks');
      return openBookmarkMenu({ currentTarget: b }, 't1');
    });
    await clickBookmarks();
    await settle(page, 80);
    check('the Bookmarks button opens its menu', (await menu(page) || {}).label, 'Bookmarks');
    await clickBookmarks();
    await settle(page, 80);
    check('and a second click on it closes the menu', await menu(page), null);
    check('no page errors', app.errors, []);
  });
}

// ─── the search summary and "Send to" say what happened ────────────────────

async function scenarioSearchCapsSendTo(browser, server) {
  const spec = { remote: { '/home/u': ['etc/', 'notes.txt'] }, local: HOME_ONLY };
  await withFiles(browser, server, spec, 'search caps', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.click('#sftpPanel-t1 .sftp-toolbar button[title^="Search"]');
    const run = async (q, done) => {
      await page.fill('#sftpSearchInput-t1', q);
      await page.press('#sftpSearchInput-t1', 'Enter');
      await settle(page);
      const id = (await app.calls('sftp_search')).pop().args.searchId;
      await page.evaluate((x) => window.__emit('sftp-search', Object.assign({ sessionId: 'sess-t1', done: true, cancelled: false }, x)), Object.assign({ searchId: id }, done));
      await settle(page, 60);
      return page.textContent('#sftpSearchStatus-t1');
    };
    check('the result cap is named', await run('a', { matched: 500, scanned: 812, capped: true }),
      '500 match(es) (stopped at 500 matches) · 812 scanned');
    check('so is the entry cap', await run('b', { matched: 3, scanned: 200000, capped: true }),
      '3 match(es) (stopped after scanning 200,000 entries) · 200000 scanned');
    check('and the time cap', await run('c', { matched: 3, scanned: 4567, capped: true }),
      '3 match(es) (stopped after 2 minutes) · 4567 scanned');
    check('an uncapped search says no cap', await run('d', { matched: 3, scanned: 4567, capped: false }), '3 match(es) · 4567 scanned');
    check('no page errors', app.errors, []);
  });
  await withFiles(browser, server, spec, 'send to queues', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    // Another folder: the same one holds a notes.txt, which would be asked about.
    await openFilesTab(page, { tabId: 't2', tab: { sftpPath: '/srv' } });
    await page.evaluate(() => { window.__replies.sftp_server_copy = { ok: true, added: 1 }; });
    await page.evaluate(() => sftpSendTo('t1', '/home/u/notes.txt', state.sessions.get('t2')));
    await settle(page);
    // The file's name and the server's kept to themselves (U+2068 ...
    // U+2069), as in every SFTP sentence.
    yes('"Send to" says the file is queued, not sent', (await toasts(page)).includes('Queued \u2068notes.txt\u2069 for sending to \u2068host-t2\u2069 - see Transfers.'), JSON.stringify(await toasts(page)));
    // A name that is not what it shows: spelled out there too, so the
    // override cannot turn the rest of the sentence around.
    await page.evaluate(() => sftpSendTo('t1', '/home/u/invoice\u202Etxt.exe', state.sessions.get('t2')));
    await settle(page);
    yes('a name with a direction override is spelled out in it', (await toasts(page)).includes('Queued \u2068invoice<U+202E>txt.exe\u2069 for sending to \u2068host-t2\u2069 - see Transfers.'),
      JSON.stringify(await toasts(page)));
    // The file menu's "Send to" item names the server the same way
    // (serverInText, app.js), so a name written right to left cannot pull
    // the characters around it into its own direction. The menu offers only
    // tabs whose shell is live: t2 gets a terminal and a session, as a
    // connect gives it.
    await page.evaluate(() => { window.createTabTerminal('t2'); window.setTabSession('t2', 'sess-t2'); });
    yes('(set-up) t2 is connected', await page.evaluate(() => window.tabSessionLive('t2')));
    await page.evaluate(() => activateSessionSurface('t1'));
    await rowEvent(page, 'contextmenu', 'notes.txt');
    await settle(page, 80);
    const items = (await menuItems(page)) || [];
    check('the file menu\'s "Send to" keeps the server\'s name to itself', items.filter((t) => t.startsWith('Send to ')), ['Send to ' + inText('host-t2')]);
    await page.keyboard.press('Escape');
    await page.evaluate(() => { state.sessions.get('t2').serverName = 'host\u202Ecba'; });
    await rowEvent(page, 'contextmenu', 'notes.txt');
    await settle(page, 80);
    const turned = (await menuItems(page)) || [];
    check('a server name with a direction override is spelled out there too', turned.filter((t) => t.startsWith('Send to ')), ['Send to ' + inText('host<U+202E>cba')]);
    check('and no menu item holds the override as it is', turned.filter((t) => t.includes('\u202E')), []);
    await page.keyboard.press('Escape');
    check('no page errors', app.errors, []);
  });
  // A path picked in the save dialog inside SSHSpan's own program or data
  // folders: the backend refuses it (the same text as for a typed path), and
  // its words are shown as they are.
  const PROGRAM = 'SSHSpan\'s own program and data folders (where it is installed, its caches and the webview\'s profile) are off-limits for SFTP downloads and local changes.';
  await withFiles(browser, server, spec, 'download as onto the program files', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.evaluate((m) => {
      window.__replies.system_pick_save_path = { canceled: false, path: 'C:\\Program Files\\SSHSpan\\version.dll' };
      window.__replies.sftp_download = { $reject: m };
    }, PROGRAM);
    await rowEvent(page, 'contextmenu', 'notes.txt');
    await clickMenuItem(page, 'Download as...');
    await settle(page, 200);
    yes('the refusal of a download onto the program files is shown as it is', (await toasts(page)).includes(PROGRAM), JSON.stringify(await toasts(page)));
    check('no page errors', app.errors, []);
  });
}

// ─── names with no letter or digit (U+2800 BRAILLE PATTERN BLANK) ──────────

async function scenarioBlankNames(browser, server) {
  const BLANK = '\u2800';
  const DOTS_BLANK = '..' + BLANK;
  const DASHES = '--';
  const INSIDE = 'a' + BLANK + 'b.txt';
  // MUSICAL SYMBOL NULL NOTEHEAD: a symbol that shows as nothing.
  const DOTS_NULL = '..\u{1D159}';
  // ".." with a combining mark on its last dot still reads as "..".
  const DOTS_MARK = '..\u{301}';
  // Visible content - emoji, symbols, punctuation, other scripts, accents,
  // digits - is a name like any other; only a name that shows nothing, passes
  // for dots or for the home folder is flagged.
  const VISIBLE = ['\u{1F389}', '\u{1F4C1}', '\u{2605}', '\u{20AC}', '_', '-', '#', DASHES, '\u{6587}\u{4EF6}', 'caf\u{E9}', 'e\u{301}', '2024'];
  const UNUSUAL = [BLANK + BLANK, '\u{3164}', '\u{115F}', '\u{2003}', '\u{A0}', '\u{301}', '\u{200B}', '\u{E0041}', '...', '. .', '\u{A4F8}\u{A4F8}', DOTS_BLANK, '~'];
  const spec = {
    remote: {
      '/home/u': [DOTS_BLANK + '/', BLANK + '/', DASHES + '/', 'docs/', INSIDE, '\u{1F389}', '\u{2605}', '_', '\u{6587}\u{4EF6}', '2024', '~', '...x/', '\u{3164}',
        DOTS_NULL + '/', '\u{93E}', '\u{20DD}', 'report\u{2024}pdf', DOTS_MARK + '/'],
      ['/home/u/' + DOTS_BLANK]: [], ['/home/u/' + BLANK]: [], ['/home/u/' + DASHES]: [], '/home/u/docs': [], '/home/u/...x': [], ['/home/u/' + DOTS_NULL]: [], ['/home/u/' + DOTS_MARK]: [],
    },
    local: { '/home/me': ['l1.txt'] },
  };
  const cell = (page, n) => page.evaluate((name) => {
    const tr = [...document.querySelectorAll('#sftpTbody-t1 tr.sftp-entry')].find((r) => r.dataset.name === name);
    return tr ? [tr.querySelector('.sftp-name').textContent, !!tr.querySelector('.sftp-name-flag')] : null;
  }, n);
  const rowAt = (page, n) => page.evaluate((name) => {
    const tr = [...document.querySelectorAll('#sftpTbody-t1 tr.sftp-entry')].find((r) => r.dataset.name === name);
    const b = tr.getBoundingClientRect();
    return { x: b.left + b.width / 2, y: b.top + b.height / 2 };
  }, n);
  await withFiles(browser, server, spec, 'F4 names that show as dots or as nothing', async (app) => {
    const { page } = app;
    await emulateWindowsDragDrop(page);
    await openFilesTab(page);
    check('".." and U+2800 is spelled out and flagged', await cell(page, DOTS_BLANK), ['..<U+2800>', true]);
    check('U+2800 alone is spelled out and flagged', await cell(page, BLANK), ['<U+2800>', true]);
    check('U+2800 inside a name is spelled out and flagged', await cell(page, INSIDE), ['a<U+2800>b.txt', true]);
    check('a plain name is not', await cell(page, 'docs'), ['docs', false]);
    check('names of emoji, symbols, punctuation, CJK or digits are shown as they are, not flagged',
      await Promise.all([DASHES, '\u{1F389}', '\u{2605}', '_', '\u{6587}\u{4EF6}', '2024'].map((n) => cell(page, n))),
      [DASHES, '\u{1F389}', '\u{2605}', '_', '\u{6587}\u{4EF6}', '2024'].map((n) => [n, false]));
    check('"~" is flagged (it passes for the home folder), and so is a Hangul filler', [await cell(page, '~'), await cell(page, '\u{3164}')],
      [['~', true], ['<U+3164>', true]]);
    check('a name with letters after its dots is not dots only', await cell(page, '...x'), ['...x', false]);
    check('not flagged: emoji-, symbol- and punctuation-only names, CJK, accented, digits',
      await page.evaluate((n) => n.filter((x) => sftpUnusualName(x)), VISIBLE), []);
    check('flagged: blank-only, marks-only, format-only, tag-only, dots-only, "~"',
      await page.evaluate((n) => n.filter((x) => !sftpUnusualName(x)).map((x) => [...x].map((c) => c.codePointAt(0).toString(16)).join(' ')), UNUSUAL), []);
    check('".." and U+1D159 (a null notehead) is spelled out and flagged', await cell(page, DOTS_NULL), ['..<U+1D159>', true]);
    check('J3 ".." with a combining mark: the mark is spelled out, and it is flagged', await cell(page, DOTS_MARK), ['..<U+0301>', true]);
    check('a dot look-alike inside a name is spelled out too (the list made from the shared one keeps them)',
      await cell(page, 'report\u{2024}pdf'), ['report<U+2024>pdf', true]);
    check('a name of a spacing or an enclosing mark alone is spelled out and flagged',
      [await cell(page, '\u{93E}'), await cell(page, '\u{20DD}')], [['<U+093E>', true], ['<U+20DD>', true]]);
    check('what each flag says', await page.evaluate((n) => n.map((x) => sftpUnusualNote(x).replace(/[\u2068\u2069]/g, '')), [DOTS_BLANK, BLANK, '\u{301}', '\u{93E}', '~']), [
      'Unusual name: ..<U+2800> - only dots, or characters that look like dots, so it can read as a way up.',
      'Unusual name: <U+2800> - only blank, mark or format characters, spelled out here.',
      'Unusual name: <U+0301> - only blank, mark or format characters, spelled out here.',
      'Unusual name: <U+093E> - only blank, mark or format characters, spelled out here.',
      'Unusual name: ~ - it can read as your home folder.',
    ]);
    await openDual(page);
    await mouseDrag(page, localRow('l1.txt'), await rowAt(page, DOTS_BLANK));
    yes('a local file dropped on "..<U+2800>" asks first', await waitVisible(page, '#confirmModal'));
    yes('naming the folder spelled out', plain(await page.textContent('#confirmMessage')).includes('"..<U+2800>"'), await page.textContent('#confirmMessage'));
    await page.click('#confirmCancelBtn');
    await settle(page, 150);
    check('Cancel uploads nothing', (await queueAdds(app)).length, 0);
    const at = await rowAt(page, BLANK);
    await page.evaluate((p) => { window.__dragDrop({ payload: { type: 'drop', paths: ['/home/me/os.txt'], position: p } }); }, at);
    yes('a file dropped on U+2800 from the system asks first too', await waitVisible(page, '#confirmModal'));
    await page.click('#confirmCancelBtn');
    await settle(page, 150);
    check('and Cancel uploads nothing from there either', (await queueAdds(app)).length, 0);
    await typePath(page, '/home/u/' + DOTS_BLANK);
    await settle(page, 250);
    check('inside it, the path above the list spells it out', [await tabField(page, 'sftpPath'), await pathOf(page)], ['/home/u/' + DOTS_BLANK, '/home/u/..<U+2800>']);
    check('no page errors', app.errors, []);
  });
}

// ─── refreshing, slow, empty and failed folders ─────────────────────────────

const paneSel = (side) => (side === 'local' ? '#sftpLocalPane-t1' : '#sftpPanel-t1 .sftp-remote');
/// Put a pane's list at `top`, and read where it is.
const scrollList = (page, side, top) => page.evaluate(({ s, t }) => { document.querySelector(s + ' .sftp-tablewrap').scrollTop = t; }, { s: paneSel(side), t: top });
const scrollOf = (page, side) => page.evaluate((s) => Math.round(document.querySelector(s + ' .sftp-tablewrap').scrollTop), paneSel(side));
/// The file the keyboard is on in the list that has the focus.
const focusedName = (page) => page.evaluate(() => {
  const row = document.activeElement.matches('.sftp-tablewrap') && document.getElementById(document.activeElement.getAttribute('aria-activedescendant') || '');
  return row && row.dataset.name ? row.dataset.name : null;
});
/// How often each side was listed since `from` (an earlier answer of this).
const listCounts = async (app, from = { remote: 0, local: 0 }) => ({
  remote: (await app.count('sftp_list_dir')) - from.remote,
  local: (await app.count('sftp_local_list')) - from.local,
});

/// A remote row that is on screen where the list is scrolled to.
const rowInView = (page) => page.evaluate(() => {
  const wrap = document.querySelector('#sftpPanel-t1 .sftp-remote .sftp-tablewrap').getBoundingClientRect();
  return [...document.querySelectorAll('#sftpTbody-t1 tr.sftp-entry')].find((r) => r.getBoundingClientRect().top > wrap.top + 80).dataset.name;
});

/// F5 lists both sides again, and nothing the user set up in them is lost.
async function scenarioRefreshKey(browser, server) {
  const names = MANY(120);
  const spec = { remote: { '/home/u': names }, local: { '/home/me': names } };
  const add = (page) => page.evaluate(() => {
    window.__fs.remote['/home/u'].push(window.__fs.entry('new-on-server.txt'));
    window.__fs.local['/home/me'].push(window.__fs.entry('new-on-disk.txt'));
  });

  await withFiles(browser, server, spec, 'F5 with both panes open', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await page.click(localRow('file-30.txt'));
    await page.click(localRow('file-31.txt'), { modifiers: ['Control'] });
    await page.click(remoteRow('file-40.txt'));
    await page.click(remoteRow('file-41.txt'), { modifiers: ['Control'] });
    await scrollList(page, 'remote', 700);
    await scrollList(page, 'local', 500);
    const was = { remote: await scrollOf(page, 'remote'), local: await scrollOf(page, 'local') };
    check('both lists are scrolled', was, { remote: 700, local: 500 });
    check('a remote row has the focus', await focusedName(page), 'file-41.txt');
    await add(page);
    const before = await listCounts(app);
    await page.keyboard.press('F5');
    await settle(page, 250);
    check('F5 lists the server and the disk once each, the folder just seen included', await listCounts(app, before), { remote: 1, local: 1 });
    yes('what is new on the server shows', (await rowNames(page)).includes('new-on-server.txt'));
    yes('and what is new on this computer', (await localRowNames(page)).includes('new-on-disk.txt'));
    check('the remote selection stays, by name', await tabField(page, 'sftpSelected'), ['file-40.txt', 'file-41.txt']);
    check('and the local one', await tabField(page, 'localSelected'), ['file-30.txt', 'file-31.txt']);
    check('both are drawn', await page.evaluate(() => ['sftpTbody-t1', 'sftpLocalTbody-t1'].map((id) =>
      document.querySelectorAll(`#${id} tr.sftp-entry.selected`).length)), [2, 2]);
    check('both lists stay where they were scrolled to', { remote: await scrollOf(page, 'remote'), local: await scrollOf(page, 'local') }, was);
    check('the row with the focus keeps it', await focusedName(page), 'file-41.txt');

    await page.evaluate(() => { window.__fs.remote['/home/u'] = window.__fs.remote['/home/u'].filter((e) => e.name !== 'file-40.txt'); });
    await page.keyboard.press('F5');
    await settle(page, 250);
    check('a file that is gone leaves the selection', await tabField(page, 'sftpSelected'), ['file-41.txt']);

    await page.evaluate(() => { window.__fs.errors['/home/u'] = 'List failed: Permission denied'; });
    const failing = await listCounts(app);
    await page.keyboard.press('F5');
    await settle(page, 250);
    check('when the server refuses, the disk is listed all the same', await listCounts(app, failing), { remote: 1, local: 1 });
    await page.evaluate(() => { window.__fs.errors = {}; });

    const held = await listCounts(app);
    await page.keyboard.down('F5');
    for (let i = 0; i < 5; i++) await page.keyboard.down('F5'); // the key repeats
    await page.keyboard.up('F5');
    await settle(page, 250);
    check('a held F5 lists once', await listCounts(app, held), { remote: 1, local: 1 });

    const chords = await listCounts(app);
    for (const key of ['Control+F5', 'Shift+F5', 'Control+r', 'Control+Shift+R']) await page.keyboard.press(key);
    await settle(page, 200);
    check('Ctrl+F5, Shift+F5 and Ctrl+R list nothing', await listCounts(app, chords), { remote: 0, local: 0 });

    const button = await listCounts(app);
    await page.click('#sftpPanel-t1 .sftp-toolbar button[title="Refresh (F5)"]');
    await settle(page, 250);
    check('the Refresh button names the key and does the same', await listCounts(app, button), { remote: 1, local: 1 });
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, { remote: { '/home/u': MANY(99).concat(Array.from({ length: 900 }, (_, i) => `g-${1000 + i}.txt`)) }, local: HOME_ONLY },
    'F5 in a long folder', async (app) => {
      const { page } = app;
      await openFilesTab(page);
      await scrollList(page, 'remote', 12000);
      await settle(page, 100);
      const name = await rowInView(page);
      await page.click(remoteRow(name));
      const top = await scrollOf(page, 'remote');
      const before = await listCounts(app);
      await page.keyboard.press('F5');
      await settle(page, 300);
      check('with the local pane closed only the server is listed', await listCounts(app, before), { remote: 1, local: 0 });
      check('the place in a folder of 999 files is kept', await scrollOf(page, 'remote'), top);
      check('so are the focus and the selection', [await focusedName(page), await tabField(page, 'sftpSelected')], [name, [name]]);
      check('no page errors', app.errors, []);
    });

  for (const [n, filter, name] of [[60, '5', 'file-55.txt'], [999, '55', 'file-555.txt']]) {
    await withFiles(browser, server, { remote: { '/home/u': MANY(n) }, local: HOME_ONLY }, `F5 with the filter bar open, in a folder of ${n} files`, async (app) => {
      const { page } = app;
      await openFilesTab(page);
      const place = async () => ({
        filter: await filterOf(page, REMOTE), rows: (await rowNames(page)).length, focus: await focusedName(page),
        selected: await tabField(page, 'sftpSelected'), top: await scrollOf(page, 'remote'),
      });
      await filterBy(page, REMOTE, filter);
      await page.click(remoteRow(name));
      const was = await place();
      check('a filtered row is selected and has the focus', [was.filter && was.filter[0], was.focus, was.selected], [filter, name, [name]]);
      await page.keyboard.press('F5');
      await settle(page, 300);
      check('the filter, the focus, the selection and the scroll position stay', await place(), was);
      if (n === 60) { // narrowed to one row, the list leaves room under it
        await press(page, 'Control+f', 'End');
        await page.keyboard.type('5');
        await settle(page, 100);
        check('the list is narrowed to one row', await filterOf(page, REMOTE), ['55', false, '1 of 60']);
        const under = await page.evaluate(() => {
          const wrap = document.querySelector('#sftpPanel-t1 .sftp-remote .sftp-tablewrap').getBoundingClientRect();
          const rows = [...document.querySelectorAll('#sftpTbody-t1 tr.sftp-entry')];
          const at = { x: wrap.left + wrap.width / 2, y: (rows[rows.length - 1].getBoundingClientRect().bottom + wrap.bottom) / 2 };
          const hit = document.elementFromPoint(at.x, at.y);
          return { ...at, empty: !!hit.closest('.sftp-tablewrap') && !hit.closest('tr.sftp-entry') };
        });
        yes('there is empty area under the filtered rows', under.empty, JSON.stringify(under));
        const before = await listCounts(app);
        await page.mouse.click(under.x, under.y, { button: 'right' });
        await page.click('#keyConnectMenu .ctx-item:has-text("Refresh")');
        await settle(page, 300);
        check('Refresh in the folder menu lists the server again', await listCounts(app, before), { remote: 1, local: 0 });
        check('and keeps the filter', await filterOf(page, REMOTE), ['55', false, '1 of 60']);
        await page.click(remoteRow(name)); // back on a row, for Escape
      }
      await page.keyboard.press('Escape');
      await settle(page, 100);
      check('Escape in the list still takes the filter off', [await filterOf(page, REMOTE), await focusedName(page)], [null, name]);

      // Halfway down a filtered list. The row the keyboard was on stays in view.
      await filterBy(page, REMOTE, 'file');
      await scrollList(page, 'remote', 700);
      await settle(page, 100);
      const low = await rowInView(page);
      await page.click(remoteRow(low));
      const deep = await place();
      check('the filtered list is scrolled', [deep.top, deep.focus], [700, low]);
      await page.keyboard.press('F5');
      await settle(page, 300);
      check('F5 keeps the place in it', await place(), deep);
      await page.evaluate((gone) => { window.__fs.remote['/home/u'] = window.__fs.remote['/home/u'].filter((e) => e.name !== gone); }, low);
      await page.keyboard.press('F5');
      await settle(page, 300);
      check('also when the file with the focus is gone', await scrollOf(page, 'remote'), 700);
      yes('then the list has the focus', await page.evaluate(() => document.activeElement.classList.contains('sftp-tablewrap')));
      check('no page errors', app.errors, []);
    });
  }

  await withFiles(browser, server, { remote: { '/home/u': ['d/', 'a.txt'], '/home/u/d': ['in-d.txt'] }, local: HOME_ONLY }, 'two F5 answered in the wrong order', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    // Each listing is read when it is asked for, and answered when let go.
    await page.evaluate(() => {
      const list = window.__replies.sftp_list_dir;
      window.__late = [];
      window.__replies.sftp_list_dir = async (a) => {
        const r = await list(a);
        if (window.__late) await new Promise((ok) => window.__late.push(ok));
        return r;
      };
    });
    await page.keyboard.press('F5');
    await settle(page, 50);
    await page.evaluate(() => { window.__fs.remote['/home/u'].push(window.__fs.entry('new.txt')); });
    await page.keyboard.press('F5');
    await settle(page, 50);
    for (const i of [1, 0]) {
      await page.evaluate((n) => window.__late[n](), i);
      await settle(page, 80);
      check(i ? 'the newer answer shows' : 'the older one changes nothing', await rowNames(page), ['d', 'a.txt', 'new.txt']);
    }
    await page.evaluate(() => { window.__late = null; });
    await rowEvent(page, 'dblclick', 'd');
    await settle(page);
    check('a subfolder opens', await rowNames(page), ['in-d.txt']);
    await page.evaluate(() => sftpNavigateUp('t1'));
    await settle(page);
    check('and Up is back at the newer listing', await rowNames(page), ['d', 'a.txt', 'new.txt']);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, {
    remote: { '/home/u': [{ name: 'current', isDir: false, isLink: true, size: 1, modifiedMs: 1700000000000, permissions: 0o120777, uid: 0, gid: 0 }], '/home/u/current': ['in.txt'] },
    local: HOME_ONLY,
  }, 'F5 after a broken link was repaired', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.evaluate(() => {
      window.__replies.sftp_resolve_link = async () => {
        const answer = window.__repaired ? { ok: true, broken: false, isDir: true } : { ok: true, broken: true };
        if (window.__slowLink) await new Promise((ok) => { window.__slowLink = ok; });
        return answer;
      };
    });
    await rowEvent(page, 'dblclick', 'current');
    await settle(page);
    check('a broken link says so', (await toasts(page)).pop(), `"${inText('current')}" is a broken symlink - its target doesn't exist.`);
    await page.evaluate(() => { window.__repaired = true; });
    await page.keyboard.press('F5');
    await settle(page);
    await rowEvent(page, 'dblclick', 'current');
    await settle(page);
    check('repaired and refreshed, it opens', [await tabField(page, 'sftpPath'), await rowNames(page)], ['/home/u/current', ['in.txt']]);

    // F5 while the server is still being asked about a link.
    await page.evaluate(() => { state.sessions.get('t1')._linkCache.clear(); window.__slowLink = true; return refreshSftpPanel('t1', { path: '/home/u' }); });
    await rowEvent(page, 'dblclick', 'current');
    await settle(page, 50);
    const said = (await toasts(page)).length;
    await page.keyboard.press('F5');
    await settle(page);
    await page.evaluate(() => window.__slowLink());
    await settle(page);
    check('a link that is being looked up still opens', [await tabField(page, 'sftpPath'), (await toasts(page)).slice(said)], ['/home/u/current', []]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'where F5 lists nothing', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const listsOn = async (press) => {
      const before = await listCounts(app);
      await press();
      await settle(page, 200);
      return (await listCounts(app, before)).remote;
    };
    const f5 = () => page.keyboard.press('F5');
    const blur = () => page.evaluate(() => document.activeElement && document.activeElement.blur());
    await page.focus('#sftpPath-t1');
    await focusIs(page, 'sftpPath-t1');
    await page.fill('#sftpPath-t1', '/half/typed');
    check('F5 in the path field of the file browser lists the folder', await listsOn(f5), 1);
    check('and leaves what is being typed there', await page.inputValue('#sftpPath-t1'), '/half/typed');
    await page.keyboard.press('Escape');
    await page.evaluate(() => { window.__answer = confirmModal('Sure?', 'Something else is being asked', 'OK'); });
    await focusIs(page, 'confirmCancelBtn');
    check('with a dialog open F5 lists nothing', await listsOn(f5), 0);
    yes('and the dialog stays', await app.open('confirmModal'));
    await page.keyboard.press('Escape');
    await page.click(remoteRow('file-00.txt'), { button: 'right' });
    check('nor with a menu open', await listsOn(f5), 0);
    yes('which stays too', (await menuItems(page)) !== null);
    await page.keyboard.press('Escape');
    for (const view of ['keys', 'settings']) {
      await page.evaluate((v) => switchView(v), view);
      await blur();
      check(`nor in ${view}`, await listsOn(f5), 0);
    }
    await page.evaluate(() => switchView('connect'));
    await settle(page, 200);
    await page.evaluate(() => { state.sessions.get('t1').mode = 'ssh'; activateSessionSurface('t1'); });
    await blur();
    check('nor while the tab shows its terminal only', await listsOn(f5), 0);
    check('no page errors', app.errors, []);
  });
}

/// Hold every listing of a folder, remote or local, until letPath().
const holdPath = (page, ...paths) => page.evaluate((list) => {
  for (const p of list) {
    let release;
    window.__fs.holds[p] = { promise: new Promise((r) => { release = r; }), release };
  }
}, paths);
const letPath = (page, ...paths) => page.evaluate((list) => {
  for (const p of list) { window.__fs.holds[p].release(); delete window.__fs.holds[p]; }
}, paths);
/// The busy sign of each side: is it shown, and what assistive tools are told.
const busyOf = (page) => page.evaluate(() => Object.fromEntries(['remote', 'local'].map((side) => {
  const pane = document.querySelector('#sftpPanel-t1 .sftp-' + side);
  const sign = pane && pane.querySelector('.sftp-busy');
  const table = pane && pane.querySelector('.sftp-table');
  return [side, [!!sign && sign.getClientRects().length > 0, !!table && table.getAttribute('aria-busy') === 'true']];
})));
const IDLE = { remote: [false, false], local: [false, false] };
const BUSY = { remote: { remote: [true, true], local: [false, false] }, local: { remote: [false, false], local: [true, true] } };
/// The signs once the short moment has passed for certain.
const busyLater = async (page) => { await settle(page, 300); return busyOf(page); };
/// Run `act` in the page and note, every 10 ms, each change of the sign of a
/// side: [ms since `act`, shown], in window.__busySeen.
const watchBusy = (page, act, side = 'remote') => page.evaluate(([src, pane]) => {
  clearInterval(window.__busyTimer);
  const seen = window.__busySeen = [];
  const start = performance.now();
  window.__busyTimer = setInterval(() => {
    const sign = document.querySelector(pane + ' .sftp-busy');
    const on = !!sign && sign.getClientRects().length > 0;
    if (on !== (seen.length ? seen[seen.length - 1][1] : false)) seen.push([Math.round(performance.now() - start), on]);
  }, 10);
  // The action, given as source: a function does not travel to the page.
  (0, eval)('(' + src + ')')();
}, [String(act), paneSel(side)]);

/// A listing that takes longer than a moment shows it, on its own side.
async function scenarioBusySign(browser, server) {
  const spec = {
    remote: { '/home/u': ['slow/', 'slower/', 'fast/', 'bad/', 'a.txt'], '/home/u/slow': ['in-slow.txt'], '/home/u/slower': ['in-slower.txt'], '/home/u/fast': ['in-fast.txt'] },
    local: { '/home/me': ['slow/', 'bad/', 'l.txt'], '/home/me/slow': ['in-local-slow.txt'] },
  };

  await withFiles(browser, server, spec, 'the busy sign of the remote list', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    check('nothing is busy at rest', await busyOf(page), IDLE);
    await page.evaluate(() => { window.__fs.delays['/home/u/fast'] = 60; });
    await watchBusy(page, () => { refreshSftpPanel('t1', { path: '/home/u/fast' }); });
    await settle(page, 400);
    check('a quick listing shows no sign, not even for a moment', [await rowNames(page), await page.evaluate(() => window.__busySeen)], [['in-fast.txt'], []]);

    await page.evaluate(() => refreshSftpPanel('t1', { path: '/home/u' }));
    await holdPath(page, '/home/u/slow');
    await watchBusy(page, () => { refreshSftpPanel('t1', { path: '/home/u/slow' }); });
    check('a slow one shows it on the remote side only, and says so to assistive tools', await busyLater(page), BUSY.remote);
    const [on] = await page.evaluate(() => window.__busySeen);
    yes('after the short moment, not at once', !!on && on[0] >= 140 && on[0] < 600, JSON.stringify(on));
    check('the old rows stay on screen', await rowNames(page), ['bad', 'fast', 'slow', 'slower', 'a.txt']);
    const sign = await page.evaluate(() => {
      const s = document.querySelector('#sftpPanel-t1 .sftp-remote .sftp-busy');
      const pane = s && s.closest('.sftp-pane').getBoundingClientRect();
      const r = s && s.getBoundingClientRect();
      return s && {
        text: s.textContent, moves: getComputedStyle(s.querySelector('.sftp-spinner')).animationName !== 'none',
        inside: r.left >= pane.left && r.right <= pane.right && r.top >= pane.top && r.bottom <= pane.bottom,
        clicks: getComputedStyle(s).pointerEvents,
      };
    });
    check('it is a word and a turning ring inside the pane, and lets clicks through', sign, { text: 'Loading...', moves: true, inside: true, clicks: 'none' });
    await page.emulateMedia({ reducedMotion: 'reduce' });
    check('with reduced motion the ring stands still and the word stays', await page.evaluate(() => {
      const s = document.querySelector('#sftpPanel-t1 .sftp-remote .sftp-busy');
      return s && [getComputedStyle(s.querySelector('.sftp-spinner')).animationName, s.getClientRects().length > 0];
    }), ['none', true]);
    await page.emulateMedia({ reducedMotion: 'no-preference' });
    await letPath(page, '/home/u/slow');
    await settle(page);
    check('it goes when the listing is there', [await rowNames(page), await busyOf(page)], [['in-slow.txt'], IDLE]);

    // A refresh of the folder on screen is a listing too.
    await holdPath(page, '/home/u/slow');
    await page.keyboard.press('F5');
    check('a slow refresh shows it as well', await busyLater(page), BUSY.remote);
    await letPath(page, '/home/u/slow');
    await settle(page);
    check('until it is done', await busyOf(page), IDLE);

    await holdPath(page, '/home/u/bad');
    await page.evaluate(() => {
      window.__fs.errors['/home/u/bad'] = 'List failed: Permission denied';
      refreshSftpPanel('t1', { path: '/home/u/bad' });
    });
    check('a folder that will fail shows it', await busyLater(page), BUSY.remote);
    await letPath(page, '/home/u/bad');
    await settle(page);
    check('and not after it failed', await busyOf(page), IDLE);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'the busy sign when a newer listing overtakes', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await holdPath(page, '/home/u/slow', '/home/u/slower');
    await page.evaluate(() => { refreshSftpPanel('t1', { path: '/home/u/slow' }); });
    check('the first, slow folder is busy', await busyLater(page), BUSY.remote);
    await page.evaluate(() => refreshSftpPanel('t1', { path: '/home/u/fast' }));
    check('a newer, quick one ends the sign while the first still runs', [await rowNames(page), await busyOf(page)], [['in-fast.txt'], IDLE]);
    await letPath(page, '/home/u/slow');
    check('the late answer of the first changes nothing', [await busyLater(page), await rowNames(page)], [IDLE, ['in-fast.txt']]);

    await holdPath(page, '/home/u/slow');
    await page.evaluate(() => { refreshSftpPanel('t1', { path: '/home/u/slow', forceFresh: true }); });
    await busyLater(page);
    await page.evaluate(() => { refreshSftpPanel('t1', { path: '/home/u/slower' }); });
    await letPath(page, '/home/u/slow');
    check('the answer of an overtaken listing does not end the sign of the newer one', await busyLater(page), BUSY.remote);
    await letPath(page, '/home/u/slower');
    await settle(page);
    check('that one does', [await rowNames(page), await busyOf(page)], [['in-slower.txt'], IDLE]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'the busy sign when F5 waits for a folder that is opening', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    const sides = [
      ['remote', '/home/u/slow', () => { refreshSftpPanel('t1', { path: '/home/u/slow' }); }, 'in-slow.txt', rowNames],
      ['local', '/home/me/slow', () => { sftpLocalNavigate('t1', '/home/me/slow'); }, 'in-local-slow.txt', localRowNames],
    ];
    for (const [side, path, open, name, rows] of sides) {
      await page.evaluate((p) => { window.__fs.delays = { [p]: 600 }; }, path);
      const before = await listCounts(app);
      await watchBusy(page, open, side);
      await settle(page, 300);
      await page.keyboard.press('F5');
      await settle(page, 1300);
      check(`the ${side} folder is listed twice, one after the other`, [(await listCounts(app, before))[side], await rows(page)], [2, [name]]);
      check('and the sign stays up in between', (await page.evaluate(() => window.__busySeen)).map(([, on]) => on), [true, false]);
      check('nothing is busy after it', await busyOf(page), IDLE);
    }
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'the busy sign of the local list', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await holdPath(page, '/home/me/slow', '/home/me/bad');
    await rowEvent(page, 'dblclick', 'slow', { local: true });
    check('a slow local folder shows it on the local side only', await busyLater(page), BUSY.local);
    check('over the old rows', await localRowNames(page), ['bad', 'slow', 'l.txt']);
    await letPath(page, '/home/me/slow');
    await settle(page);
    check('until it is listed', [await localRowNames(page), await busyOf(page)], [['in-local-slow.txt'], IDLE]);
    await page.evaluate(() => { window.__fs.errors['/home/me/bad'] = 'read_dir failed: Permission denied (os error 13)'; sftpLocalNavigate('t1', '/home/me/bad'); });
    check('a local folder that will fail shows it', await busyLater(page), BUSY.local);
    await letPath(page, '/home/me/bad');
    await settle(page);
    check('and not after it failed', await busyOf(page), IDLE);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'the busy sign when the session ends, the tab closes and the vault locks', async (app) => {
    const { page } = app;
    const SLOW = ['/home/u/slow', '/home/me/slow'];
    const BOTH = { remote: [true, true], local: [true, true] };
    const slowBoth = async () => {
      await holdPath(page, ...SLOW);
      await page.evaluate(() => {
        refreshSftpPanel('t1', { path: '/home/u/slow' });
        sftpLocalNavigate('t1', '/home/me/slow');
      });
    };
    // The session ends; reconnected at once and back on Files, in the same panel.
    const endSession = (id) => page.evaluate((next) => {
      window.onSessionClosed('t1');
      Object.assign(state.sessions.get('t1'), { sessionId: next, ended: false, sftpReady: true, mode: 'sftp' });
      activateSessionSurface('t1');
    }, id);
    await openFilesTab(page);
    await openDual(page);
    await slowBoth();
    check('both sides are busy', await busyLater(page), BOTH);
    await endSession('sess-t1-2');
    check('a session that ends takes the remote sign along, and the local listing goes on', await busyOf(page), BUSY.local);
    await letPath(page, ...SLOW);
    await slowBoth();
    await endSession('sess-t1-3'); // within the short moment
    check('and one that was still to come does not come', await busyLater(page), BUSY.local);
    await letPath(page, ...SLOW);

    await slowBoth();
    check('busy again', await busyLater(page), BOTH);
    await page.evaluate(() => closeSessionTab('t1', { skipConfirm: true }));
    check('a closed tab leaves no sign', await page.evaluate(() => document.querySelectorAll('.sftp-busy').length), 0);
    await letPath(page, ...SLOW);
    await openFilesTab(page);
    await page.evaluate(() => { if (!state.sessions.get('t1').dualPane) toggleDualPane('t1'); });
    await settle(page);
    await slowBoth();
    check('and once more', await busyLater(page), BOTH);
    await page.evaluate(() => {
      Object.assign(window.__fs.errors, { '/home/u/slow': 'List failed: Session closed', '/home/me/slow': 'Vault is locked.' });
      return lockNow();
    });
    await settle(page);
    check('nor does a locked vault', await page.evaluate(() => document.querySelectorAll('.sftp-busy').length), 0);
    await letPath(page, ...SLOW);
    await settle(page, 200);
    check('the listings that fail after the lock say nothing', (await toasts(page)).filter((t) => /Session closed|Vault is locked/.test(t)), []);
    check('no page errors', app.errors, []);
  });
}

/// The text row of a list, or null.
const emptyText = (page, side) => page.evaluate((s) => {
  const row = document.querySelector(s + ' .sftp-emptyrow');
  return row ? row.textContent : null;
}, paneSel(side));
const emptyRow = (side) => paneSel(side) + ' .sftp-emptyrow span';

/// A list with nothing in it says why.
async function scenarioEmptyFolder(browser, server) {
  const spec = {
    remote: { '/home/u': ['empty/', 'dots/', 'a.txt', 'b.txt'], '/home/u/empty': [], '/home/u/dots': ['.ssh/', '.bashrc', '.profile'] },
    local: { '/home/me': ['empty/', 'l1.txt'], '/home/me/empty': [], '/home/me/dots': ['.config/'] },
  };
  const hiddenBtn = '#sftpPanel-t1 .sftp-toolbar .sftp-tb-hidden';

  await withFiles(browser, server, spec, 'an empty remote folder', async (app) => {
    const { page } = app;
    await emulateWindowsDragDrop(page);
    await openFilesTab(page);
    await openDual(page);
    check('a folder with files has no text row', await emptyText(page, 'remote'), null);
    await page.click(remoteRow('empty'));
    await page.keyboard.press('Enter');
    await settle(page, 200);
    check('an empty folder says so', await emptyText(page, 'remote'), 'This folder is empty.');
    check('it is no file: not listed, not counted', [await rowNames(page), await statusOf(page), await statusOf(page, LOCAL)], [[], 'Empty folder', '1 file and 1 folder. Total size: 10 B']);
    yes('the list has the focus, so the keyboard still works there', await page.evaluate(() => document.activeElement.classList.contains('sftp-tablewrap')));
    await page.click(emptyRow('remote'));
    await page.keyboard.press('Control+A');
    check('a click and Ctrl+A select nothing', [await tabField(page, 'sftpSelected'), await page.evaluate(() => document.querySelectorAll('#sftpPanel-t1 .selected').length)], [[], 0]);
    check('its text is not marked either', await page.evaluate(() => String(window.getSelection())), '');
    check('it is no stop for the keyboard', await page.evaluate((s) => {
      const row = document.querySelector(s).closest('tr');
      return [row.tabIndex, row.querySelectorAll('a, button, [tabindex]').length];
    }, emptyRow('remote')), [-1, 0]);
    const calls = await app.count();
    await page.dblclick(emptyRow('remote'));
    await page.keyboard.press('F2');
    await settle(page, 100);
    check('a double-click and F2 do nothing', (await app.count()) - calls, 0);
    await page.click(emptyRow('remote'), { button: 'right' });
    check('a right click opens the menu of the folder', await menuItems(page), REMOTE.folderMenu);
    await page.keyboard.press('Escape');

    const seen = await mouseDrag(page, localRow('l1.txt'), emptyRow('remote'), { during: (at) => dragView(page, at) });
    check('a drag over it lights the pane, as over the empty area', [seen.rows, seen.panes], [[], ['remote']]);
    await settle(page, 250);
    check('a local file dropped on it is uploaded into the folder', (await queueAdds(app)).map((a) => a.items.map((i) => [i.local, i.remote])),
      [[['/home/me/l1.txt', '/home/u/empty/l1.txt']]]);
    const at = await centre(page, emptyRow('remote'));
    await page.evaluate((p) => { window.__dragDrop({ payload: { type: 'drop', paths: ['/tmp/os.txt'], position: p } }); }, at);
    await settle(page, 250);
    check('so is one dropped from the system', (await queueAdds(app)).pop().items.map((i) => i.remote), ['/home/u/empty/os.txt']);

    await page.evaluate(() => { window.__fs.remote['/home/u/empty'] = [window.__fs.entry('arrived.txt')]; });
    await page.keyboard.press('F5');
    await settle(page, 200);
    check('the text goes when a file arrives', [await emptyText(page, 'remote'), await rowNames(page)], [null, ['arrived.txt']]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'an empty local folder', async (app) => {
    const { page } = app;
    await emulateWindowsDragDrop(page);
    await openFilesTab(page);
    await openDual(page);
    check('a local folder with files has no text row', await emptyText(page, 'local'), null);
    await rowEvent(page, 'dblclick', 'empty', { local: true });
    await settle(page, 200);
    check('an empty local folder says so', await emptyText(page, 'local'), 'This folder is empty.');
    check('without making the list wider than its pane', await page.evaluate((s) => {
      const wrap = document.querySelector(s + ' .sftp-tablewrap');
      return wrap.scrollWidth - wrap.clientWidth;
    }, paneSel('local')), 0);
    check('it is no file there either', [await localRowNames(page), await statusOf(page, LOCAL), await statusOf(page)],
      [[], 'Empty folder', '2 files and 2 folders. Total size: 20 B']);
    await page.click(emptyRow('local'));
    await page.keyboard.press('Control+A');
    check('a click and Ctrl+A select nothing there', await tabField(page, 'localSelected'), []);
    await page.click(emptyRow('local'), { button: 'right' });
    check('a right click opens the menu of the local folder', await menuItems(page), LOCAL.folderMenu);
    await page.keyboard.press('Escape');
    await mouseDrag(page, remoteRow('a.txt'), emptyRow('local'));
    await settle(page, 250);
    check('a remote file dropped on it is downloaded into the folder',
      (await queueAdds(app)).map((a) => [a.destDir, a.items.map((i) => i.remote)]), [['/home/me/empty', ['/home/u/a.txt']]]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'only hidden items, and a filter that matches nothing', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tab: { sftpPath: '/home/u/dots' } });
    await openDual(page);
    await page.evaluate(() => sftpLocalNavigate('t1', '/home/me/dots'));
    const both = async () => [await emptyText(page, 'remote'), await rowNames(page), await emptyText(page, 'local'), await localRowNames(page)];
    const SHOWN = [null, ['.ssh', '.bashrc', '.profile'], null, ['.config']];
    check('a folder of hidden items shows them', await both(), SHOWN);
    await page.click(hiddenBtn);
    const HIDDEN = ['Only hidden items in this folder: 3.', [], 'Only hidden items in this folder: 1.', []];
    check('hidden, each side says how many there are', await both(), HIDDEN);
    await page.click(hiddenBtn);
    check('shown again, they take its place', await both(), SHOWN);
    await page.click(hiddenBtn);
    // The smallest window, and the pane as narrow as it gets: its columns are
    // wider.
    await page.setViewportSize({ width: 880, height: 560 });
    await narrowPane(page, REMOTE);
    check('the text stays inside a pane narrower than its columns', await page.evaluate((s) => {
      const wrap = document.querySelector('#sftpPanel-t1 .sftp-remote .sftp-tablewrap');
      const [w, r] = [wrap, document.querySelector(s)].map((n) => n.getBoundingClientRect());
      return [wrap.scrollWidth > wrap.clientWidth, r.left >= w.left && r.right <= w.right + 0.5];
    }, emptyRow('remote')), [true, true]);
    await page.setViewportSize({ width: 1400, height: 900 });
    for (let i = 0; i < 15; i++) await press(page, 'ArrowLeft'); // the splitter, back to the middle
    await page.evaluate(() => { refreshSftpPanel('t1', { path: '/home/u' }); return sftpLocalNavigate('t1', '/home/me'); });
    await settle(page);
    for (const [P, count] of [[REMOTE, '0 of 4'], [LOCAL, '0 of 2']]) {
      await filterBy(page, P, 'zz');
      check(`a filter that matches nothing says so, ${P.side}`, [await P.names(page), await emptyText(page, P.side)], [[], 'No name contains "zz".']);
      check('and so does its bar', await filterOf(page, P), ['zz', false, count]);
    }
    await resize(page, 880, 560); // the columns go with the picture of the new size
    const textFits = () => page.evaluate((s) => {
      const span = document.querySelector(s);
      return [span.scrollWidth <= span.clientWidth, span.closest('.sftp-tablewrap').scrollWidth];
    }, emptyRow('remote'));
    const [, width] = await textFits();
    await page.fill(REMOTE.box, 'abcdefghij'.repeat(9));
    check('a long filter without a space wraps inside the pane', await textFits(), [true, width]);
    await page.setViewportSize({ width: 1400, height: 900 });
    await page.fill(REMOTE.box, 'z');
    await press(page, 'Backspace');
    check('an empty box shows every row', [(await rowNames(page)).length, await emptyText(page, 'remote'), await filterOf(page, REMOTE)], [4, null, ['', false, '4 of 4']]);
    check('no page errors', app.errors, []);
  });
}

/// A folder that cannot be listed: which one, why, and in the log as well.
async function scenarioFailedListing(browser, server) {
  const spec = {
    remote: { '/home/u': ['secret/', 'fast/', 'a.txt'], '/home/u/fast': ['in-fast.txt'] },
    local: { '/home/me': ['locked/', 'l.txt'], '/home/me/sub': ['s.txt'] },
  };
  const DENIED = 'List failed: Permission denied';
  const LOCAL_DENIED = 'read_dir failed: Permission denied (os error 13)';
  const listFailures = async (page) => (await logOf(page)).filter((l) => l.startsWith('Could not open '));

  await withFiles(browser, server, spec, 'a remote folder that cannot be listed', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.evaluate((m) => { window.__fs.errors['/home/u/secret'] = m; }, DENIED);
    await rowEvent(page, 'dblclick', 'secret');
    await settle(page, 200);
    check('the message names the folder and the reason', await toasts(page), [`Could not open ${inText('/home/u/secret')}: ${DENIED}`]);
    check('the activity log has it, in the same words', await listFailures(page), [`Could not open ${inText('/home/u/secret')}: ${DENIED}`]);
    yes('on screen too', (await page.textContent('#sftpLog-t1')).includes('Could not open '));
    check('the old list and path stay', [await rowNames(page), await tabField(page, 'sftpPath'), await pathOf(page)], [['fast', 'secret', 'a.txt'], '/home/u', '/home/u']);
    await typePath(page, '/home/u/secret');
    await settle(page, 200);
    await page.focus('#sftpPath-t1');
    check('after a typed path that fails, the path box has the folder on screen', await page.inputValue('#sftpPath-t1'), '/home/u');
    await page.keyboard.press('Escape');

    const n = (await listFailures(page)).length;
    const said = (await toasts(page)).length;
    await holdPath(page, '/home/u/lost');
    await page.evaluate(() => {
      window.__fs.errors['/home/u/lost'] = 'List failed: No such file';
      refreshSftpPanel('t1', { path: '/home/u/lost' });
    });
    await page.evaluate(() => refreshSftpPanel('t1', { path: '/home/u/fast' }));
    await letPath(page, '/home/u/lost');
    await settle(page);
    check('an overtaken listing that fails says nothing', [(await listFailures(page)).length - n, (await toasts(page)).length - said], [0, 0]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'a local folder that cannot be listed', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await page.evaluate((m) => { window.__fs.errors['/home/me/locked'] = m; }, LOCAL_DENIED);
    await rowEvent(page, 'dblclick', 'locked', { local: true });
    await settle(page, 200);
    check('its message names the folder and the reason', await toasts(page), [`Could not open ${inText('/home/me/locked')}: ${LOCAL_DENIED}`]);
    check('and so does the log', await listFailures(page), [`Could not open ${inText('/home/me/locked')}: ${LOCAL_DENIED}`]);
    check('the old list and path stay', [await localRowNames(page), await tabField(page, 'localPath'), await page.inputValue('#sftpLocalPath-t1')],
      [['locked', 'l.txt'], '/home/me', '/home/me']);
    const box = '#sftpLocalPath-t1';
    await page.fill(box, '/home/me/locked');
    await page.press(box, 'Enter');
    await settle(page, 200);
    check('after a typed path that fails, the local path box has the folder on screen', await page.inputValue(box), '/home/me');
    await page.fill(box, ' /home/me/sub ');
    await page.press(box, 'Enter');
    await settle(page, 200);
    check('after one that works, the folder as it was listed', [await page.inputValue(box), await localRowNames(page)], ['/home/me/sub', ['s.txt']]);
    await page.fill(box, '/home/me/never-entered');
    await page.click(remoteRow('a.txt'));
    check('and a path typed but never entered does not stay in it', await page.inputValue(box), '/home/me/sub');

    // The folder on screen goes away under it.
    await page.evaluate(() => { delete window.__fs.local['/home/me/sub']; });
    await page.keyboard.press('F5');
    await settle(page, 200);
    const gone = 'read_dir failed: The system cannot find the path specified. (os error 3)';
    check('a refresh that fails is said the same way', [(await toasts(page)).pop(), (await listFailures(page)).pop()],
      Array(2).fill(`Could not open ${inText('/home/me/sub')}: ${gone}`));
    await page.evaluate((m) => { window.__fs.errors['/home/me'] = m; }, LOCAL_DENIED);
    await page.click(LOCAL.before);
    yes('(set-up) the drop-down of the local path box has the home folder', await clickMenuItem(page, 'Home folder'));
    await settle(page, 200);
    check('Home that fails is named by its path', (await toasts(page)).pop(), `Could not open ${inText('/home/me')}: ${LOCAL_DENIED}`);

    const n = (await listFailures(page)).length;
    const said = (await toasts(page)).length;
    await holdPath(page, '/home/me/locked');
    await page.evaluate(() => {
      window.__fs.local['/home/me/sub'] = [];
      sftpLocalNavigate('t1', '/home/me/locked');
    });
    await page.evaluate(() => sftpLocalNavigate('t1', '/home/me/sub'));
    await letPath(page, '/home/me/locked');
    await settle(page);
    check('an overtaken local listing that fails says nothing', [(await listFailures(page)).length - n, (await toasts(page)).length - said], [0, 0]);
    check('no page errors', app.errors, []);
  });

  const GONE = 'read_dir failed: The system cannot find the path specified. (os error 3)';
  const MISSING = `${inText('/data/gone')} is not available, showing your home folder instead - ${GONE}`;
  const remembered = Object.assign({ app: { settings: { 'sftpLocalDir:srv-t1': '/data/gone' } } }, spec);
  await withFiles(browser, server, remembered, 'a remembered local folder that is gone, and no home folder either', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.evaluate((m) => { window.__fs.errors['/home/me'] = m; }, LOCAL_DENIED);
    await openDual(page);
    const both = [MISSING, `Could not open your home folder: ${LOCAL_DENIED}`];
    check('the log and the messages name both, with the reason', [(await logOf(page)).slice(1), await toasts(page)], [both, both]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, remembered, 'a remembered local folder that is gone, and another one opened meanwhile', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await holdPath(page, '/home/me', '/home/me/sub');
    await openDual(page);
    await page.evaluate((m) => { window.__fs.errors['/home/me'] = m; sftpLocalNavigate('t1', '/home/me/sub'); }, LOCAL_DENIED);
    await letPath(page, '/home/me');
    await settle(page);
    check('the overtaken home folder says nothing', await toasts(page), [MISSING]);
    await letPath(page, '/home/me/sub');
    await settle(page);
    check('and the other one shows', [await localRowNames(page), await toasts(page)], [['s.txt'], [MISSING]]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'a listing that fails after its tab closed', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await holdPath(page, '/home/u/secret', '/home/me/locked');
    await page.evaluate(({ r, l }) => {
      Object.assign(window.__fs.errors, { '/home/u/secret': r, '/home/me/locked': l });
      refreshSftpPanel('t1', { path: '/home/u/secret' });
      sftpLocalNavigate('t1', '/home/me/locked');
    }, { r: DENIED, l: LOCAL_DENIED });
    await page.evaluate(() => closeSessionTab('t1', { skipConfirm: true }));
    await letPath(page, '/home/u/secret', '/home/me/locked');
    await settle(page);
    check('says nothing', await toasts(page), []);
    check('no page errors', app.errors, []);
  });
}

/// Icons and link badges pass under the column titles; the titles stay under
/// what opens over the list. Found by what is on top at a point.
async function scenarioStickyHeader(browser, server) {
  const LINK = (name) => ({ name, isDir: false, isLink: true, size: 0, modifiedMs: 1700000000000, permissions: 0o120777, uid: 0, gid: 0 });
  const names = MANY(40).map((n, i) => (i % 3 === 0 ? n.replace('.txt', '/') : i % 3 === 1 ? LINK(n) : n));
  await withFiles(browser, server, { remote: { '/home/u': names }, local: { '/home/me': names } }, 'the list header over scrolled rows', async (app) => {
    const { page } = app;
    await page.setViewportSize({ width: 1100, height: 720 });
    await openFilesTab(page);
    await openDual(page);
    for (const side of ['remote', 'local']) {
      const seen = await page.evaluate((s) => {
        const wrap = document.querySelector(s + ' .sftp-tablewrap');
        const th = wrap.querySelector('th');
        let points = 0;
        const over = new Set();
        for (let top = 0; top <= wrap.scrollHeight - wrap.clientHeight; top += 7) {
          wrap.scrollTop = top;
          const head = th.getBoundingClientRect();
          for (const icon of wrap.querySelectorAll('.sftp-eicon')) {
            const r = icon.getBoundingClientRect();
            // The middle of the icon, and the corner where a link's badge is.
            for (const [x, y] of [[r.left + r.width / 2, r.top + r.height / 2], [r.right + 1, r.bottom - 1]]) {
              if (y <= head.top + 1 || y >= head.bottom - 1) continue;
              points++;
              const hit = document.elementFromPoint(x, y);
              if (!hit.closest('th')) over.add(hit.closest('.sftp-eicon').className);
            }
          }
        }
        wrap.scrollTop = 0;
        return { looked: points > 20, over: [...over] };
      }, paneSel(side));
      check(`no icon or badge is drawn over the header of the ${side} list`, seen, { looked: true, over: [] });
    }
    const head = await page.evaluate(() => {
      const r = document.querySelector('#sftpPanel-t1 .sftp-remote th').getBoundingClientRect();
      return { x: r.left + 20, y: r.top + r.height / 2 };
    });
    const topAt = (sel) => page.evaluate(({ p, s }) => !!document.elementFromPoint(p.x, p.y).closest(s), { p: head, s: sel });
    await page.evaluate((p) => openSftpDirMenu(p.x - 10, p.y - 10, 't1'), head);
    yes('a menu opens over the header', await topAt('.ctx-menu'));
    await page.keyboard.press('Escape');
    await page.evaluate(() => { confirmModal('Sure?', 'Something is being asked', 'OK'); });
    await waitVisible(page, '#confirmModal');
    yes('so does a dialog', await topAt('.modal-backdrop'));
    await page.keyboard.press('Escape');
    const z = await mouseDrag(page, localRow('file-00'), head, { escape: true, during: () => page.evaluate(() =>
      ['.drag-ghost', '.sftp-drop-hint', '.sftp-remote th'].map((s) => Number(getComputedStyle(document.querySelector(s)).zIndex) || 0)) });
    yes('the drag picture and the drop frame are above it', z[0] > z[2] && z[1] > z[2] && z[2] > 0, JSON.stringify(z));
    check('no page errors', app.errors, []);
  });
}

/// The remote search's results: readable however many there are.
async function scenarioSearchRows(browser, server) {
  await withFiles(browser, server, { remote: { '/home/u': ['a.txt'] }, local: HOME_ONLY }, 'the height of search results', async (app) => {
    const { page } = app;
    await page.setViewportSize({ width: 1100, height: 720 });
    await openFilesTab(page);
    await page.click('#sftpPanel-t1 .sftp-toolbar button[title^="Search"]');
    for (const n of [12, 50]) {
      await page.fill('#sftpSearchInput-t1', 'conf');
      await page.press('#sftpSearchInput-t1', 'Enter');
      await settle(page);
      const searchId = (await app.calls('sftp_search')).pop().args.searchId;
      await page.evaluate(({ id, count }) => {
        for (let i = 0; i < count; i++) window.__emit('sftp-search', { sessionId: 'sess-t1', searchId: id, path: `/home/u/etc/app-${i}/site.conf`, isDir: false });
      }, { id: searchId, count: n });
      const box = await page.evaluate(() => {
        const b = document.getElementById('sftpSearchResults-t1');
        const h = [...b.children].map((c) => c.getBoundingClientRect().height);
        return { rows: h.length, least: Math.min(...h), height: b.clientHeight, scrolls: b.scrollHeight > b.clientHeight };
      });
      yes(`${n} results are at least 20 px high each, and the box scrolls`, box.rows === n && box.least >= 20 && box.height <= 160 && box.scrolls, JSON.stringify(box));
      const last = await page.evaluate(() => {
        const b = document.getElementById('sftpSearchResults-t1');
        b.scrollTop = b.scrollHeight;
        const r = b.lastElementChild.getBoundingClientRect();
        return document.elementFromPoint(r.left + 40, r.top + r.height / 2).closest('.sftp-searchitem') === b.lastElementChild;
      });
      yes(`the last of ${n} can be reached`, last);
    }
    check('no page errors', app.errors, []);
  });
}

// ─── the file lists: keyboard, '..', sorting, sending, long folders ─────────

/// Each list, for the checks of what both do. They run on either side with the
/// same folders, keys and clicks, and want the same answers. What only one side
/// has, its commands and its words, is here.
const PANES = ['local', 'remote'].map((side) => {
  const local = side === 'local';
  const tbody = local ? '#sftpLocalTbody-t1' : '#sftpTbody-t1';
  const args = async (app, cmd, of) => (await app.calls((local ? 'sftp_local_' : 'sftp_') + cmd)).map((c) => of(c.args));
  return {
    side, tbody, other: local ? 'remote' : 'local', otherHome: local ? '/home/u' : '/home/me',
    list: `${paneSel(side)} .sftp-tablewrap`,
    /// Its filter bar, and the text box of it.
    bar: `${paneSel(side)} .sftp-filterbar`,
    box: `${paneSel(side)} .sftp-filterbar input[type="text"]`,
    up: `${tbody} tr.sftp-up`,
    row: local ? localRow : remoteRow,
    otherRow: local ? remoteRow : localRow,
    head: (key) => `${paneSel(side)} th[data-sort="${key}"]`,
    /// The control before the list: the drop-down of the path box.
    before: `${paneSel(side)} .sftp-pathmenu`,
    names: (page) => (local ? localRowNames : rowNames)(page),
    folder: (page) => tabField(page, local ? 'localPath' : 'sftpPath'),
    selected: (page) => tabField(page, local ? 'localSelected' : 'sftpSelected'),
    /// Open a folder, and list the one shown again, as the app does.
    go: (page, path) => page.evaluate(({ l, p }) => (l ? sftpLocalNavigate('t1', p) : refreshSftpPanel('t1', { path: p })), { l: local, p: path }),
    refresh: (page) => page.evaluate((l) => (l ? refreshLocalPane('t1') : refreshSftpPanel('t1', { forceFresh: true })), local),
    typePath: async (page, path) => {
      if (!local) { await typePath(page, path); return; }
      await page.fill('#sftpLocalPath-t1', path);
      await page.press('#sftpLocalPath-t1', 'Enter');
    },
    lists: (app) => app.count(local ? 'sftp_local_list' : 'sftp_list_dir'),
    removed: (app) => args(app, 'remove', (a) => [a.path, a.isDir]),
    renamed: (app) => args(app, 'rename', (a) => [a.from, a.to]),
    made: (app) => args(app, 'mkdir', (a) => a.path),
    /// Each batch sent to the other side: [from, to] of its files, or from only.
    pairs: async (app) => (await queueAdds(app)).map((a) => a.items.map((i) => (local ? [i.local, i.remote] : [i.remote, `${a.destDir}/${i.localName || i.remote.split('/').pop()}`]))),
    sent: async (app) => (await queueAdds(app)).map((a) => a.items.map((i) => (local ? i.local : i.remote))),
    /// The question before a delete.
    asks: (names, isDir) => {
      const list = names.map((n) => `"${n}"`).join(', ');
      if (local) {
        return names.length > 1 ? `Delete these ${names.length} local items (${list})? This cannot be undone.`
          : `Delete the local ${isDir ? `folder ${list} and everything inside it` : `file ${list}`}? This cannot be undone.`;
      }
      return `Are you sure you want to delete ${names.length > 1 ? `these ${names.length} items: ${list}` : isDir ? `the folder ${list} and everything inside it` : list}?`;
    },
    send: local ? 'Upload' : 'Download',
    menuOf: (name) => (local ? 'Local file ' : 'File ') + name,
    folderMenu: local ? ['Parent directory', 'Copy current path', 'New folder...', 'Filter...', 'Refresh']
      : ['Parent directory', 'Copy current path', 'Upload...', 'New folder...', 'New file...', 'Filter...', 'Refresh'],
    label: local ? 'Local files' : 'Remote files',
    columns: local ? 4 : 5,
  };
});
const [LOCAL, REMOTE] = PANES;
/// Run a scenario on each of the two lists.
const onBoth = (fn) => async (browser, server) => {
  for (const P of PANES) {
    console.log(`  the ${P.side} list`);
    await part(`the ${P.side} list`, () => fn(browser, server, P));
  }
};
/// `tree` on the side of `P`, `other` (or a file) on the other side.
const specFor = (P, tree, other, more) => Object.assign({ [P.side]: tree, [P.other]: other || { [P.otherHome]: ['x.txt'] } }, more);

/// A list as the user and assistive tools have it: the row the keyboard is on
/// ('..' for the way up), whether all of that row is in view, what is selected,
/// and whether the list has the focus.
const listAt = async (page, P) => Object.assign(await page.evaluate((sel) => {
  const wrap = document.querySelector(sel);
  const row = document.getElementById(wrap.getAttribute('aria-activedescendant') || '');
  const r = row && row.getBoundingClientRect();
  const top = wrap.querySelector('thead').getBoundingClientRect().bottom;
  return {
    on: !row ? null : row.matches('tr.sftp-up') ? '..' : row.dataset.name,
    seen: !!r && r.top >= top - 1 && r.bottom <= wrap.getBoundingClientRect().top + wrap.clientHeight + 1,
    selected: null,
    focus: document.activeElement === wrap,
  };
}, P.list), { selected: await P.selected(page) });
/// The same in short: the current row and the selection, or 'out of view'.
const listNow = async (page, P) => {
  const at = await listAt(page, P);
  return [at.seen ? at.on : 'out of view: ' + at.on, at.selected];
};
/// Every row a list shows, '..' and the text of an empty folder too.
const listRows = (page, P) => page.evaluate((t) => [...document.querySelectorAll(t + ' tr')].map((r) =>
  (r.matches('.sftp-up') ? '..' : r.matches('.sftp-emptyrow') ? '(empty)' : r.dataset.name)), P.tbody);
/// The filter bar of a side: null while it is closed, else [its text, whether
/// Invert is ticked, its count].
const filterOf = (page, P) => page.evaluate((s) => {
  const bar = document.querySelector(s);
  if (!bar || !bar.getClientRects().length) return null;
  const [box, invert] = bar.querySelectorAll('input');
  return [box.value, invert.checked, bar.querySelector('[role="status"]').textContent];
}, P.bar);
/// Open the filter bar of a side with the key, and type into it.
const filterBy = async (page, P, text) => {
  await page.focus(P.list);
  await page.keyboard.press('Control+f');
  await page.keyboard.type(text);
  await settle(page, 60);
};
const press = async (page, ...keys) => { for (const k of keys) await page.keyboard.press(k); };
/// Make the pane of `P` as narrow as the splitter allows: at the usual window
/// sizes its list then scrolls sideways.
const narrowPane = async (page, P) => { await page.focus('#sftpSplitter-t1'); await press(page, P === LOCAL ? 'Home' : 'End'); };
const fileNo = (from, to) => MANY(to + 1).slice(from);
/// Both panes open, the remote one at `path`, and the focus in the list of `P`.
const openList = async (page, P, path) => {
  await openFilesTab(page, { tab: { sftpPath: path || (P === REMOTE ? '/home/me' : '/home/u') } });
  await openDual(page);
  await page.focus(P.list);
};
/// Changes that are made in the fake file system of their side as well.
const liveDisk = (page) => page.evaluate(() => {
  const at = (side, path) => { const i = path.lastIndexOf('/'); return [window.__fs[side][path.slice(0, i) || '/'], path.slice(i + 1)]; };
  for (const side of ['local', 'remote']) {
    const cmd = side === 'local' ? 'sftp_local_' : 'sftp_';
    window.__replies[cmd + 'remove'] = (a) => { const [list, name] = at(side, a.path); list.splice(list.findIndex((e) => e.name === name), 1); return { ok: true }; };
    window.__replies[cmd + 'rename'] = (a) => { const [list, name] = at(side, a.from); list.find((e) => e.name === name).name = at(side, a.to)[1]; return { ok: true }; };
  }
  for (const [cmd, kind] of [['sftp_mkdir', '/'], ['sftp_touch', '']]) {
    window.__replies[cmd] = (a) => { const [list, name] = at('remote', a.path); list.push(window.__fs.entry(name + kind)); return { ok: true }; };
  }
});
/// Change the fake listing of a folder on the side of `P`: take out names, add
/// entries.
const relist = (page, P, path, { without = [], add = [] }) => page.evaluate(({ side, p, out, more }) => {
  const list = window.__fs[side][p].filter((e) => !out.includes(e.name));
  window.__fs[side][p] = [...list, ...more.map(window.__fs.entry)];
}, { side: P.side, p: path, out: without, more: add });
const statusOf = (page, P = REMOTE) => page.textContent(`${paneSel(P.side)} .sftp-status-text`);

const KEYS_TREE = { '/home/me': ['docs/', ...MANY(60)], '/home/me/docs': ['in-docs.txt'], '/home': ['alex/', 'me/', 'zoe/'], '/': ['etc/', 'home/', 'usr/'] };

/// Moving, extending and toggling with the keyboard.
async function scenarioListKeys(browser, server, P) {
  await withFiles(browser, server, specFor(P, KEYS_TREE), 'moving in the list', async (app) => {
    const { page } = app;
    await openList(page, P);
    await page.focus(P.before);
    await press(page, 'Tab');
    check('Tab reaches the list, on its first row, with nothing selected', await listAt(page, P), { on: '..', seen: true, selected: [], focus: true });
    await press(page, 'Tab');
    check('the next Tab leaves it: one stop for the whole list', await page.evaluate((s) => !document.activeElement.closest(s), P.list), true);
    await press(page, 'Shift+Tab');
    check('and Shift+Tab comes back', (await listAt(page, P)).focus, true);
    const asked = async () => [await P.lists(app), await app.count('sftp_queue_add')];
    const before = await asked();

    await press(page, 'ArrowDown');
    check('Down selects the next row', await listNow(page, P), ['docs', ['docs']]);
    await press(page, 'ArrowDown', 'ArrowDown');
    check('and only that', await listNow(page, P), ['file-01.txt', ['file-01.txt']]);
    await press(page, 'ArrowUp');
    check('Up goes back', await listNow(page, P), ['file-00.txt', ['file-00.txt']]);
    await press(page, 'End');
    check('End is the last row, scrolled into view', await listNow(page, P), ['file-59.txt', ['file-59.txt']]);
    await press(page, 'ArrowDown');
    check('Down stops there', await listNow(page, P), ['file-59.txt', ['file-59.txt']]);
    await press(page, 'Home');
    check('Home is the first row, which is never selected', await listNow(page, P), ['..', []]);
    await press(page, 'ArrowUp');
    check('Up stops there', await listNow(page, P), ['..', []]);

    const rows = ['..', 'docs', ...MANY(60)];
    const visible = await page.evaluate((s) => {
      const wrap = document.querySelector(s);
      return Math.floor((wrap.clientHeight - wrap.querySelector('thead').offsetHeight) / wrap.querySelector('tbody tr').getBoundingClientRect().height);
    }, P.list);
    await press(page, 'PageDown');
    const page1 = await listAt(page, P);
    const step = rows.indexOf(page1.on);
    yes('PageDown goes one screen of rows down', step >= visible - 2 && step <= visible && page1.seen, `${step} of ${visible} visible, ${JSON.stringify(page1)}`);
    check('and selects the row it lands on', page1.selected, [page1.on]);
    await press(page, 'PageDown', 'PageUp');
    check('PageUp goes the same way back', (await listNow(page, P))[0], page1.on);
    await press(page, 'End', 'PageUp');
    check('PageUp from the end', (await listNow(page, P))[0], rows[rows.length - 1 - step]);
    await press(page, 'PageDown', 'PageDown');
    check('PageDown stops at the last row', (await listNow(page, P))[0], 'file-59.txt');

    await press(page, 'Home');
    const lost = [];
    for (const [key, times] of [['ArrowDown', 61], ['ArrowUp', 61]]) {
      for (let i = 0; i < times; i++) {
        await press(page, key);
        const at = await listAt(page, P);
        const want = rows[key === 'ArrowDown' ? i + 1 : 60 - i];
        if (at.on !== want || !at.seen) lost.push([key, want, at.on, at.seen]);
      }
    }
    check('the current row is in view after every single step, down and up', lost, []);

    // Shift
    await page.click(P.row('file-05.txt'));
    await press(page, 'Shift+ArrowDown', 'Shift+ArrowDown', 'Shift+ArrowDown');
    check('Shift+Down extends the selection', await listNow(page, P), ['file-08.txt', fileNo(5, 8)]);
    await press(page, 'Shift+ArrowUp');
    check('Shift+Up takes the last row back out', await listNow(page, P), ['file-07.txt', fileNo(5, 7)]);
    await press(page, 'Shift+ArrowUp', 'Shift+ArrowUp', 'Shift+ArrowUp', 'Shift+ArrowUp');
    check('and past the start it extends the other way', await listNow(page, P), ['file-03.txt', fileNo(3, 5)]);
    await press(page, 'Shift+End');
    check('Shift+End selects to the end', await listNow(page, P), ['file-59.txt', fileNo(5, 59)]);
    await press(page, 'Shift+Home');
    check('Shift+Home to the top, without the way up', await listNow(page, P), ['docs', ['docs', ...fileNo(0, 5)]]);
    await press(page, 'Shift+PageDown');
    check('Shift+PageDown selects a screen of rows', [(await listAt(page, P)).selected.length, (await listAt(page, P)).seen], [Math.abs(step + 1 - 7) + 1, true]);
    await press(page, 'Home', 'Shift+ArrowDown', 'Shift+ArrowDown');
    check('a range begun on ".." does not hold it', await listNow(page, P), ['file-00.txt', ['docs', 'file-00.txt']]);
    await press(page, 'Shift+ArrowUp', 'Shift+ArrowUp');
    check('and taken back it ends there, with nothing selected', await listNow(page, P), ['..', []]);
    await press(page, 'Shift+ArrowUp', 'Shift+Home');
    check('above which there is nothing to select', await listNow(page, P), ['..', []]);

    // Ctrl
    await page.click(P.row('file-05.txt'));
    await press(page, 'Control+ArrowDown', 'Control+ArrowDown');
    check('Ctrl+Down moves the current row and selects nothing', await listNow(page, P), ['file-07.txt', ['file-05.txt']]);
    await press(page, 'Control+Space');
    check('Ctrl+Space adds it', await listNow(page, P), ['file-07.txt', ['file-05.txt', 'file-07.txt']]);
    await press(page, 'Control+ArrowUp', 'Control+ArrowUp', 'Control+Space');
    check('Ctrl+Space on a selected row takes it out', await listNow(page, P), ['file-05.txt', ['file-07.txt']]);
    await press(page, 'Control+End');
    check('Ctrl+End moves too', await listNow(page, P), ['file-59.txt', ['file-07.txt']]);
    await press(page, 'Control+PageUp');
    check('so does Ctrl+PageUp', await listNow(page, P), [rows[rows.length - 1 - step], ['file-07.txt']]);
    await press(page, 'Control+Home', 'Control+Space');
    check('Ctrl+Home reaches "..", which Ctrl+Space does not select', await listNow(page, P), ['..', ['file-07.txt']]);

    await press(page, 'Control+A');
    const all = await listAt(page, P);
    check('Ctrl+A selects every entry, not the way up, and moves nothing', [all.selected.length, all.on, all.seen], [61, '..', true]);
    check('the status line counts them', await statusOf(page, P), '60 files and 1 folder selected. Total size: 600 B');
    check('they are drawn as selected, and ".." is not', await page.evaluate((t) => [
      document.querySelectorAll(t + ' tr.selected').length, document.querySelectorAll(t + ' tr.sftp-up.selected').length], P.tbody), [61, 0]);
    check('the other side is left alone', await PANES.find((o) => o !== P).selected(page), []);
    check('none of these keys listed or sent anything', await asked(), before);

    // The mouse and the keyboard share the current row and the start of a range.
    await page.click(P.row('file-04.txt'));
    await page.click(P.row('file-06.txt'), { modifiers: ['Shift'] });
    check('Shift+click selects a range', await listNow(page, P), ['file-06.txt', fileNo(4, 6)]);
    await page.click(P.row('file-08.txt'), { modifiers: ['Shift'] });
    await page.click(P.row('file-05.txt'), { modifiers: ['Shift'] });
    check('nearer to its start it selects fewer', await listNow(page, P), ['file-05.txt', fileNo(4, 5)]);
    await page.click(P.row('file-06.txt'), { modifiers: ['Shift'] });
    await press(page, 'Shift+ArrowDown');
    check('which Shift+Down goes on with', await listNow(page, P), ['file-07.txt', fileNo(4, 7)]);
    await page.click(P.row('file-02.txt'), { modifiers: ['Control'] });
    check('Ctrl+click adds a row and moves there', await listNow(page, P), ['file-02.txt', ['file-02.txt', ...fileNo(4, 7)]]);
    await page.click(P.row('file-02.txt'), { modifiers: ['Control'] });
    check('and takes it out again', await listNow(page, P), ['file-02.txt', fileNo(4, 7)]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, specFor(P, { '/home/me': [], '/home': ['me/'] }), 'the keys in an empty folder', async (app) => {
    const { page } = app;
    await openList(page, P);
    await press(page, 'ArrowDown', 'Shift+End', 'Control+A', 'Control+Space', 'Delete', 'F2');
    check('there is only ".." to stand on', [await listNow(page, P), await app.openIds()], [['..', []], []]);
    await press(page, 'Enter');
    await settle(page);
    check('and Enter goes up', await P.folder(page), '/home');
    check('no page errors', app.errors, []);
  });
}

/// Keys that open, rename, delete and show the menu.
async function scenarioListActKeys(browser, server, P) {
  await withFiles(browser, server, specFor(P, KEYS_TREE), 'opening and going up by key', async (app) => {
    const { page } = app;
    await openList(page, P);
    await press(page, 'ArrowDown', 'Enter');
    await settle(page);
    check('Enter opens a folder', [await P.folder(page), await listRows(page, P)], ['/home/me/docs', ['..', 'in-docs.txt']]);
    check('and stands on its first row, nothing selected', await listAt(page, P), { on: '..', seen: true, selected: [], focus: true });
    await press(page, 'Backspace');
    await settle(page);
    check('Backspace goes to the parent folder, back on the folder left', [await P.folder(page), await listAt(page, P)],
      ['/home/me', { on: 'docs', seen: true, selected: [], focus: true }]);
    await press(page, 'Enter');
    await settle(page);
    check('Enter opens the current row when nothing is selected', await P.folder(page), '/home/me/docs');
    await press(page, 'Alt+ArrowUp');
    await settle(page);
    check('Alt+Up goes up as well', [await P.folder(page), (await listAt(page, P)).on], ['/home/me', 'docs']);
    await press(page, 'Home', 'Enter');
    await settle(page);
    check('Enter on ".." goes up', [await P.folder(page), (await listAt(page, P)).on], ['/home', 'me']);
    await press(page, 'Backspace', 'Backspace');
    await settle(page);
    check('up to the root, which has no ".."', [await P.folder(page), await listRows(page, P), (await listAt(page, P)).on], ['/', ['etc', 'home', 'usr'], 'home']);
    const lists = await P.lists(app);
    await press(page, 'Backspace', 'Alt+ArrowUp');
    await settle(page);
    check('where Backspace and Alt+Up have nowhere to go', [await P.folder(page), (await P.lists(app)) - lists], ['/', 0]);

    // A key held down repeats: open the folder, not the folder and then "..".
    await P.go(page, '/home/me');
    await page.focus(P.list);
    await page.evaluate(() => { const t = state.sessions.get('t1'); if (t._dirCache) t._dirCache.clear(); });
    await press(page, 'ArrowDown');
    const opened = await P.lists(app);
    await page.keyboard.down('Enter');
    for (let i = 0; i < 4; i++) { await settle(page, 60); await page.keyboard.down('Enter'); }
    await page.keyboard.up('Enter');
    await settle(page);
    check('a held Enter opens one folder', [await P.folder(page), (await P.lists(app)) - opened], ['/home/me/docs', 1]);
    check('nothing was sent to the other side', await queueAdds(app), []);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, specFor(P, KEYS_TREE), 'F2', async (app) => {
    const { page } = app;
    await openList(page, P);
    await liveDisk(page);
    await page.click(P.row('file-03.txt'));
    await press(page, 'F2');
    yes('F2 opens the rename prompt', await waitVisible(page, '#promptModal'));
    check('with the name in it', await page.inputValue('#promptInput'), 'file-03.txt');
    await press(page, 'Escape');
    await settle(page);
    check('Escape renames nothing, and the list has the focus again', [await P.renamed(app), (await listAt(page, P)).focus], [[], true]);
    await press(page, 'F2');
    await waitVisible(page, '#promptModal');
    await page.fill('#promptInput', 'file-55-b.txt');
    await press(page, 'Enter');
    await settle(page);
    check('a new name renames it', await P.renamed(app), [['/home/me/file-03.txt', '/home/me/file-55-b.txt']]);
    check('and the current row follows the file to its new place', [(await listNow(page, P))[0], (await listAt(page, P)).focus], ['file-55-b.txt', true]);
    await press(page, 'Home', 'F2');
    await settle(page);
    check('F2 on ".." does nothing', await app.openIds(), []);

    // The folder a slow listing opens meanwhile is not the one renamed in.
    await page.evaluate(() => { window.__fs.delays['/home/me/docs'] = 400; });
    await press(page, 'ArrowDown', 'Enter', 'ArrowDown', 'F2');
    await waitVisible(page, '#promptModal');
    await settle(page, 600);
    check('another folder opened under the prompt', await P.folder(page), '/home/me/docs');
    await page.fill('#promptInput', 'late.txt');
    await press(page, 'Enter');
    await settle(page);
    check('the rename is of the file it named', (await P.renamed(app)).pop(), ['/home/me/file-00.txt', '/home/me/late.txt']);
    await page.evaluate(() => { window.__fs.delays = {}; });
    await P.go(page, '/home/me');
    await page.evaluate(() => { const t = state.sessions.get('t1'); if (t._dirCache) t._dirCache.clear(); });
    await holdPath(page, '/home/me/docs');
    await press(page, 'Enter', 'Home', 'Shift+F10');
    await clickMenuItem(page, 'New folder...');
    await waitVisible(page, '#promptModal');
    await letPath(page, '/home/me/docs');
    await settle(page);
    check('another folder opened under the New folder prompt', await P.folder(page), '/home/me/docs');
    await page.fill('#promptInput', 'made-here');
    await press(page, 'Enter');
    await settle(page);
    check('the new folder is made where it was asked for', await P.made(app), ['/home/me/made-here']);

    // A slow rename leaves alone what the user went on to meanwhile.
    await P.go(page, '/home/me');
    await page.evaluate((cmd) => {
      const rename = window.__replies[cmd];
      window.__replies[cmd] = async (a) => { await new Promise((r) => { window.__letRename = r; }); return rename(a); };
    }, P === LOCAL ? 'sftp_local_rename' : 'sftp_rename');
    await page.click(P.row('file-10.txt'));
    await press(page, 'F2');
    await waitVisible(page, '#promptModal');
    await page.fill('#promptInput', 'zz.txt');
    await press(page, 'Enter');
    await page.click(P.row('file-08.txt'));
    await page.evaluate(() => window.__letRename());
    await settle(page);
    yes('a slow rename is done in the end', (await P.names(page)).includes('zz.txt'));
    await press(page, 'Shift+ArrowUp');
    check('and the keyboard is still where the user went meanwhile', await listNow(page, P), ['file-07.txt', fileNo(7, 8)]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, specFor(P, KEYS_TREE), 'Delete', async (app) => {
    const { page } = app;
    await openList(page, P);
    await liveDisk(page);
    const removed = () => P.removed(app);
    await page.click(P.row('file-05.txt'));
    await press(page, 'Delete');
    yes('Delete asks first', await waitVisible(page, '#deleteModal'));
    check('naming the file', plain(await page.textContent('#deleteMessage')), P.asks(['file-05.txt']));
    await focusIs(page, 'deleteCancelBtn');
    await press(page, 'Enter');
    await settle(page);
    check('Enter there is Cancel: nothing is deleted, and the list has the focus', [await removed(), (await listAt(page, P)).focus], [[], true]);
    await press(page, 'Shift+ArrowDown', 'Shift+ArrowDown', 'Delete');
    await waitVisible(page, '#deleteModal');
    check('a selection is counted and named', plain(await page.textContent('#deleteMessage')), P.asks(fileNo(5, 7)));
    await page.click('#deleteYesBtn');
    await settle(page, 250);
    check('Yes deletes just those', await removed(), [['/home/me/file-05.txt', false], ['/home/me/file-06.txt', false], ['/home/me/file-07.txt', false]]);
    check('the list keeps the focus and stands on the row that took their place', await listAt(page, P), { on: 'file-08.txt', seen: true, selected: [], focus: true });
    await press(page, 'Enter');
    await settle(page, 250);
    check('which Enter does not send: nobody chose it', await queueAdds(app), []);
    await page.click(P.row('file-20.txt'));
    const gone = (await removed()).length;
    await page.evaluate(async () => {
      const key = (k) => document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: k, bubbles: true, cancelable: true }));
      key('Delete');
      await Promise.resolve();
      key('Enter');
    });
    await settle(page, 250);
    check('Enter typed before the question has the focus does nothing behind it', [await app.openIds(), await queueAdds(app), (await removed()).length - gone],
      [['deleteModal'], [], 0]);
    await press(page, 'Escape');
    await settle(page);
    await press(page, 'End', 'Delete');
    await waitVisible(page, '#deleteModal');
    await page.click('#deleteYesBtn');
    await settle(page, 250);
    check('after the last row, on the one before it', await listNow(page, P), ['file-58.txt', []]);
    await press(page, 'Home', 'Delete');
    await settle(page);
    check('".." cannot be deleted', await app.openIds(), []);
    await press(page, 'ArrowDown', 'Delete');
    await waitVisible(page, '#deleteModal');
    check('a folder is named as one', plain(await page.textContent('#deleteMessage')), P.asks(['docs'], true));
    await press(page, 'Escape');
    await settle(page);

    // "Don't ask again" is for the menu. A key is pressed by mistake more easily.
    await page.click(P.row('file-10.txt'), { button: 'right' });
    await clickMenuItem(page, 'Delete');
    await waitVisible(page, '#deleteModal');
    yes('the opt-out says what it covers', /from the menu/.test(await page.textContent('#deleteModal label')), await page.textContent('#deleteModal label'));
    await page.click('#deleteModal .toggle-chip');
    await page.click('#deleteYesBtn');
    await settle(page, 250);
    const before = (await removed()).length;
    await press(page, 'Delete');
    yes('the key asks all the same', await waitVisible(page, '#deleteModal'));
    check('without offering the opt-out', await page.isVisible('#deleteModal .toggle-chip'), false);
    check('and has deleted nothing yet', (await removed()).length, before);
    await press(page, 'Escape');
    await settle(page);
    await page.click(P.row('file-12.txt'), { button: 'right' });
    await clickMenuItem(page, 'Delete');
    await settle(page, 250);
    check('the menu does not ask any more', (await removed()).slice(before), [['/home/me/file-12.txt', false]]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, specFor(P, KEYS_TREE), 'the menu keys', async (app) => {
    const { page } = app;
    await openList(page, P);
    const menuAt = () => page.evaluate((s) => {
      const m = document.getElementById('keyConnectMenu');
      const r = m && m.getBoundingClientRect();
      const wrap = document.querySelector(s);
      const row = document.getElementById(wrap.getAttribute('aria-activedescendant') || '');
      const at = row && row.getBoundingClientRect();
      return m ? { label: m.getAttribute('aria-label'), near: !!at && Math.abs(r.left - at.left) < 60 && r.top - at.top > 0 && r.top - at.top < 60 } : null;
    }, P.list);
    await press(page, 'ArrowDown', 'ArrowDown', 'ArrowDown');
    for (const key of ['Shift+F10', 'ContextMenu']) {
      await press(page, key);
      await settle(page, 80);
      check(`${key} opens the menu of the current row, at that row`, await menuAt(), { label: P.menuOf('file-01.txt'), near: true });
      check('with the focus in it', await page.evaluate(() => document.activeElement.textContent.trim()), P.send);
      await press(page, 'Escape');
      check('Escape closes it and the list has the focus again', [await menuAt(), (await listAt(page, P)).focus], [null, true]);
    }
    await press(page, 'Shift+ArrowDown', 'Shift+F10');
    check('it acts on the selection', (await menuItems(page) || [])[0], `${P.send} 2 items`);
    await press(page, 'Escape', 'Control+ArrowDown', 'Control+ArrowDown', 'Shift+F10');
    check('or on the current row when that is not part of it, as a right click does', [(await menuItems(page) || [])[0], await listNow(page, P)], [P.send, ['file-04.txt', ['file-04.txt']]]);
    await press(page, 'Escape');
    await scrollList(page, P.side, 900);
    await settle(page, 80);
    await press(page, 'Shift+F10');
    await settle(page, 80);
    check('a current row scrolled away comes back first', [(await listNow(page, P))[0], await menuAt()], ['file-04.txt', { label: P.menuOf('file-04.txt'), near: true }]);
    await press(page, 'Escape');
    // A pane so narrow that the list is scrolled sideways.
    await page.setViewportSize({ width: 880, height: 560 });
    await narrowPane(page, P);
    await page.focus(P.list);
    await page.evaluate((s) => { document.querySelector(s).scrollLeft = 200; }, P.list);
    await press(page, 'Shift+F10');
    await settle(page, 80);
    yes('scrolled sideways, the menu still opens over the list', await page.evaluate((s) => {
      const wrap = document.querySelector(s);
      const menu = document.getElementById('keyConnectMenu').getBoundingClientRect();
      // Or as near as the window lets it: at the right edge the menu is wider than the pane.
      return wrap.scrollLeft > 20 && menu.left >= Math.min(wrap.getBoundingClientRect().left, innerWidth - menu.width - 7);
    }, P.list));
    await press(page, 'Escape');
    await page.setViewportSize({ width: 1400, height: 900 });
    await press(page, 'Home', 'Shift+F10');
    check('on ".." it is the menu of the folder', await menuItems(page), P.folderMenu);
    await press(page, 'Escape');
    check('no page errors', app.errors, []);
  });
  // What the list uses, it keeps. What it has no use for goes on to the page.
  await withFiles(browser, server, specFor(P, KEYS_TREE), 'keys the page would use too', async (app) => {
    const { page } = app;
    await openList(page, P);
    const maximized = () => page.evaluate(() => document.getElementById('app').classList.contains('term-max'));
    await page.evaluate(() => {
      window.__passed = [];
      document.addEventListener('keydown', (ev) => { window.__passed.push(ev.key); });
      toggleTermMax();
    });
    await page.focus(P.list);
    const passed = async (...keys) => {
      await page.evaluate(() => { window.__passed = []; });
      await press(page, ...keys);
      await settle(page);
      return page.evaluate(() => window.__passed.filter((k) => !['Control', 'Shift', 'Alt'].includes(k)));
    };
    check('no key the list uses gets past it', await passed('ArrowDown', 'ArrowUp', 'End', 'Home', 'PageDown', 'PageUp', 'Shift+ArrowDown',
      'Control+ArrowDown', 'Control+Space', 'Control+A', 'Home', 'Backspace', 'Alt+ArrowUp'), []);
    check('F5 and Ctrl+Y do', await passed('F5', 'Control+y'), ['F5', 'y']);
    await press(page, 'Control+y'); // off again
    check('nor does a character, found or not', await passed('d', 'q', 'Shift+D'), []);
    await press(page, 'Shift+F10', 'Escape');
    yes('Escape in its menu closes the menu only', await maximized());
    await P.go(page, '/home/me');
    const row = await centre(page, P.row('file-00.txt'));
    await mouseDrag(page, row, { x: row.x, y: row.y + 60 }, { escape: true });
    yes('Escape while a row is dragged ends the drag only', await maximized());
    await page.focus(P.list);
    check('Escape with nothing to end is the page\'s: it leaves Maximize', [await passed('Escape'), await maximized()], [['Escape'], false]);
    check('no page errors', app.errors, []);
  });
}

/// '..', the way up.
async function scenarioListUpRow(browser, server, P) {
  const LEADERS = '\u2024\u2024';
  const spec = specFor(P, {
    '/home/me': ['docs/', 'a.txt', 'z.txt', LEADERS + '/', { name: '..', isDir: false, isLink: false, size: 5, modifiedMs: 1700000000000 }],
    ['/home/me/' + LEADERS]: ['trap.txt'], '/home/me/docs': [], '/home': ['me/'], '/': ['home/'],
  }, { [P.otherHome]: ['o.txt', 'docs/'], [P.otherHome + '/docs']: [] });
  await withFiles(browser, server, spec, 'the ".." row', async (app) => {
    const { page } = app;
    await emulateWindowsDragDrop(page);
    await openList(page, P);
    const up = await page.evaluate((s) => {
      const row = document.querySelector(s);
      return row && {
        first: !row.previousElementSibling, text: row.textContent.trim(), name: 'name' in row.dataset, title: row.title,
        entry: row.matches('.sftp-entry'), height: row.getBoundingClientRect().height - row.nextElementSibling.getBoundingClientRect().height,
      };
    }, P.up);
    check('it is the first row, no entry, and as high as the others', up, { first: true, text: '..', name: false, title: 'Parent folder', entry: false, height: 0 });
    check('it is not counted', await statusOf(page, P), '3 files and 2 folders. Total size: 25 B');
    const same = await page.evaluate(({ up: s, t, names }) => names.map((n) => {
      const row = [...document.querySelectorAll(t + ' tr.sftp-entry')].find((r) => r.dataset.name === n);
      return [row.querySelector('.sftp-name').textContent === document.querySelector(s).textContent.trim(), !!row.querySelector('.sftp-name-flag')];
    }), { up: P.up, t: P.tbody, names: [LEADERS, '..'] });
    check('names that look like it are flagged, and the look-alike reads otherwise', same, [[false, true], [true, true]]);

    await page.click(P.row('a.txt'));
    await page.click(P.up);
    check('a click on it clears the selection, as one beside the files does', await listNow(page, P), ['..', []]);
    await page.click(P.row('a.txt'));
    await page.click(P.up, { modifiers: ['Control'] });
    check('Ctrl+click on it selects nothing', await listNow(page, P), ['..', ['a.txt']]);
    await page.click(P.row('a.txt'));
    await page.click(P.up, { modifiers: ['Shift'] });
    check('a Shift range up to it stops below it', (await listAt(page, P)).selected.length, (await listRows(page, P)).indexOf('a.txt'));
    await page.click(P.up, { button: 'right' });
    check('a right click on it opens the menu of the folder', await menuItems(page), P.folderMenu);
    await page.keyboard.press('Escape');
    const ghost = await mouseDrag(page, P.up, P.otherRow('docs'), { during: () => page.evaluate(() => !!document.querySelector('.drag-ghost')) });
    await settle(page, 250);
    check('it cannot be dragged', [ghost, await queueAdds(app)], [false, []]);

    await page.click(P.up);
    await page.keyboard.press('Control+o');
    await settle(page);
    check('a comparison marks the files, not the way up', await page.evaluate(({ t, s }) => [
      document.querySelectorAll(t + ' tr[class*="sftp-cmp-"]').length > 0, /sftp-cmp/.test(document.querySelector(s).className)], { t: P.tbody, s: P.up }), [true, false]);

    // A folder and a file that pass for it.
    await rowEvent(page, 'dblclick', LEADERS, { local: P === LOCAL });
    await settle(page);
    check('a folder that looks like it opens as itself', await P.folder(page), '/home/me/' + LEADERS);
    await page.dblclick(P.up);
    await settle(page);
    check('a double-click on ".." goes up, back on that folder', [await P.folder(page), (await listAt(page, P)).on], ['/home/me', LEADERS]);
    await rowEvent(page, 'click', '..', { local: P === LOCAL });
    await page.focus(P.list);
    await page.keyboard.press('Enter');
    await settle(page, 250);
    check('a file named ".." is a file: Enter sends it', [await P.sent(app), await P.folder(page)],
      [[['/home/me/..']], '/home/me']);
    check('no page errors', app.errors, []);
  });

  const names = Array.from({ length: 500 }, (_, i) => `d-${String(i).padStart(3, '0')}/`);
  const deep = Object.assign({ home: P === LOCAL ? '/data/w' : '/srv/w' },
    specFor(P, { '/': ['data/'], '/data': ['w/'], '/data/w': names, '/data/w/d-250': [] }, { '/srv': ['w/'], '/srv/w': ['d-250/'], '/srv/w/d-250': [] }));
  await withFiles(browser, server, deep, 'back on the folder the user came from', async (app) => {
    const { page } = app;
    await openList(page, P, P === LOCAL ? '/srv/w/d-250' : '/data/w/d-250');
    const ways = [
      ['Backspace', async () => { await page.focus(P.list); await press(page, 'Backspace'); }],
      ['Alt+Up', async () => { await page.focus(P.list); await press(page, 'Alt+ArrowUp'); }],
      ['a double-click on ".."', () => page.dblclick(P.up)],
      ['the drop-down of the path box', async () => { await page.click(P.before); await clickMenuItem(page, '/data/w'); }],
      ['a typed path', () => P.typePath(page, '/data/w')],
      ['the folder menu', async () => { await page.click(emptyRow(P.side), { button: 'right' }); await clickMenuItem(page, 'Parent directory'); }],
    ];
    for (const [title, up] of ways) {
      await P.go(page, '/data/w/d-250');
      await up();
      await settle(page, 200);
      check(`${title}: in view among 500 folders, not selected`, [await P.folder(page), await listNow(page, P)], ['/data/w', ['d-250', []]]);
    }
    const O = PANES.find((o) => o !== P);
    await O.go(page, '/srv/w/d-250');
    await P.go(page, '/data/w/d-250');
    await page.evaluate(() => sftpSyncToggle('t1'));
    await page.focus(P.list);
    await press(page, 'Backspace');
    await settle(page, 250);
    check('with synchronized browsing both sides go up', [await O.folder(page), await listNow(page, P)], ['/srv/w', ['d-250', []]]);
    await P.go(page, '/data');
    check('into another folder the list starts at its top', [await listNow(page, P), await scrollOf(page, P.side)], [['w', []], 0]);
    await press(page, 'Enter');
    await settle(page, 250);
    check('also when the last one was scrolled', [await listNow(page, P), await scrollOf(page, P.side)], [['..', []], 0]);
    check('no page errors', app.errors, []);
  });
}

/// Which local folders have a parent, on Windows.
async function scenarioLocalUpWindows(browser, server) {
  await withFiles(browser, server, { remote: { '/home/u': ['a.txt'] }, local: WIN_LOCAL, home: 'C:\\Users\\u' }, 'where a Windows path has a ".."', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    const has = async (path) => {
      await page.evaluate((p) => { window.__fs.local[p] = window.__fs.local[p] || [window.__fs.entry('x.txt')]; return sftpLocalNavigate('t1', p); }, path);
      return (await page.locator(LOCAL.up).count()) === 1;
    };
    const seen = {};
    for (const p of ['C:\\Users\\u', 'C:\\Users', 'C:\\', 'C:/', '\\\\nas\\share\\dir', '\\\\nas\\share\\', '\\\\nas\\share']) seen[p] = await has(p);
    check('a folder has one; a drive and a share, however written, do not', seen,
      { 'C:\\Users\\u': true, 'C:\\Users': true, 'C:\\': false, 'C:/': false, '\\\\nas\\share\\dir': true, '\\\\nas\\share\\': false, '\\\\nas\\share': false });
    check('no page errors', app.errors, []);
  });
}

/// Ways up that lead elsewhere than expected, or nowhere.
async function scenarioLocalUpOdd(browser, server) {
  const spec = {
    remote: { '/home/u': ['a.txt'], '/home': ['u/'] },
    local: { '/home/me': ['a/', 'a\\b/'], '/home/me/a': ['trap.txt'], '/home/me/a\\b': ['x.txt'], '/home': ['me/'], '/': ['home/'] },
  };
  await withFiles(browser, server, spec, 'a folder with a backslash in its name', async (app) => {
    const { page } = app;
    await openList(page, LOCAL);
    for (const key of ['Enter', 'Backspace', 'Alt+ArrowUp']) {
      await page.evaluate(() => sftpLocalNavigate('t1', '/home/me/a\\b'));
      await press(page, key);
      await settle(page);
      check(`${key} goes to the folder it is in, back on it`, [await tabField(page, 'localPath'), (await listAt(page, LOCAL)).on], ['/home/me', 'a\\b']);
    }
    check('no page errors', app.errors, []);
  });
}

/// At the root there is no way up, for the other side neither.
async function scenarioListRootSync(browser, server, P) {
  const O = PANES.find((o) => o !== P);
  await withFiles(browser, server, specFor(P, { '/': ['home/'] }, { '/home/me': ['x.txt'], '/home/u': ['x.txt'], '/home': ['me/', 'u/'] }, { home: P === LOCAL ? '/' : '/home/me' }), 'the root, with synchronized browsing', async (app) => {
    const { page } = app;
    await openList(page, P, P === LOCAL ? '/home/u' : '/');
    await page.evaluate(() => sftpSyncToggle('t1'));
    await press(page, 'Backspace', 'Alt+ArrowUp');
    await settle(page, 200);
    check('neither side goes anywhere', [await P.folder(page), await O.folder(page)], ['/', P.otherHome]);
    check('no page errors', app.errors, []);
  });
}

/// Sorting a list by its column headers.
async function scenarioListSort(browser, server, P) {
  const F = (name, size, day, isDir) => ({ name, isDir: !!isDir, isLink: false, size, modifiedMs: Date.UTC(2023, 10, day) });
  const spec = specFor(P, {
      '/home/me': [F('image10.png', 30, 4), F('image2.png', 10, 9), F('Image1.png', 30, 2), F('beta', 0, 3, true), F('Alpha', 0, 8, true), F('zeta.txt', 5, 7), F('alpha.txt', 200, 1)],
      '/home/me/beta': [F('b10.txt', 1, 1), F('b9.txt', 2, 2)],
      '/home': ['me/'],
  }, { [P.otherHome]: ['b.txt', 'a.txt', 'docs/'] });
  await withFiles(browser, server, spec, 'sorting', async (app) => {
    const { page } = app;
    await openList(page, P);
    const heads = () => page.evaluate((s) => Object.fromEntries(['name', 'size', 'modified'].map((key) => [key, document.querySelector(`${s} th[data-sort="${key}"]`)]).map(([key, th]) => [key, [
      th.getAttribute('aria-sort'), getComputedStyle(th, '::after').content.replace(/[" ]/g, '')]])), P.list);
    const ASC = ['ascending', '\u2191'], DESC = ['descending', '\u2193'], NONE = [null, 'none'];
    check('names in natural order, without regard to case, folders first', await listRows(page, P),
      ['..', 'Alpha', 'beta', 'alpha.txt', 'Image1.png', 'image2.png', 'image10.png', 'zeta.txt']);
    check('the header says so', await heads(), { name: ASC, size: NONE, modified: NONE });
    await page.click(P.row('image2.png'));
    await page.click(P.head('name'));
    check('the same header again reverses, with the folders last and ".." first', await listRows(page, P),
      ['..', 'zeta.txt', 'image10.png', 'image2.png', 'Image1.png', 'alpha.txt', 'beta', 'Alpha']);
    check('and says that', await heads(), { name: DESC, size: NONE, modified: NONE });
    await page.click(P.head('size'));
    check('another header keeps the direction; names break ties', await listRows(page, P),
      ['..', 'alpha.txt', 'image10.png', 'Image1.png', 'image2.png', 'zeta.txt', 'beta', 'Alpha']);
    check('it is the one marked', await heads(), { name: NONE, size: DESC, modified: NONE });
    await page.click(P.head('size'));
    check('size, smallest first', await listRows(page, P), ['..', 'Alpha', 'beta', 'zeta.txt', 'image2.png', 'Image1.png', 'image10.png', 'alpha.txt']);
    await page.click(P.head('modified'));
    check('the time, oldest first', await listRows(page, P), ['..', 'beta', 'Alpha', 'alpha.txt', 'Image1.png', 'image10.png', 'zeta.txt', 'image2.png']);
    check('the same header marked for it', (await heads()).modified, ASC);
    check('the selection, the current row and the focus outlast it all', await listAt(page, P), { on: 'image2.png', seen: true, selected: ['image2.png'], focus: true });
    await press(page, 'ArrowUp');
    check('the keyboard follows the order on screen', await listNow(page, P), ['zeta.txt', ['zeta.txt']]);

    await page.click(P.head('name'));
    await relist(page, P, '/home/me', { add: [F('image3.png', 1, 1)] });
    await press(page, 'F5');
    await settle(page, 250);
    check('a new file is sorted in', (await listRows(page, P)).slice(4), ['Image1.png', 'image2.png', 'image3.png', 'image10.png', 'zeta.txt']);
    await page.click(P.head('name'));
    await rowEvent(page, 'dblclick', 'beta', { local: P === LOCAL });
    await settle(page);
    check('the next folder is sorted the same way', [await listRows(page, P), (await heads()).name], [['..', 'b10.txt', 'b9.txt'], DESC]);
    check('the other list has its own order', await (P === LOCAL ? rowNames : localRowNames)(page), ['docs', 'a.txt', 'b.txt']);
    const lists = await P.lists(app);
    await page.click(P.head('size'));
    await page.click(P.head('name'));
    check('sorting lists nothing', (await P.lists(app)) - lists, 0);
    // The order belongs to the tab: a file panel that is built again has it.
    await page.evaluate(() => {
      document.getElementById('sftpPanel-t1').remove();
      activateSessionSurface('t1');
      return refreshSftpPanel('t1');
    });
    await settle(page, 200);
    check('a panel that is built again sorts as before', [await listRows(page, P), (await heads()).name], [['..', 'b10.txt', 'b9.txt'], DESC]);
    check('no page errors', app.errors, []);
  });

  const photos = Array.from({ length: 400 }, (_, i) => `IMG_20240101_${i * 7 % 400}.jpg`);
  const words = photos.map((n, i) => `${'abcdefgh'[i % 8]}${n}`);
  await withFiles(browser, server, specFor(P, { '/home/me': ['1\uff11.txt', '10.txt', '2.txt'], '/photos': photos, '/words': words }), 'the order of names', async (app) => {
    const { page } = app;
    await openList(page, P);
    check('digits of another script count as digits', await P.names(page), ['2.txt', '10.txt', '1\uff11.txt']);
    // The Collator is what makes a long folder slow.
    await page.evaluate(() => {
      const compare = sftpNameCollator.compare;
      window.__compared = 0;
      Object.defineProperty(sftpNameCollator, 'compare', { value: (a, b) => { window.__compared++; return compare(a, b); } });
    });
    const compared = async (act) => { await page.evaluate(() => { window.__compared = 0; }); await act(); await settle(page, 200); return page.evaluate(() => window.__compared); };
    const count = await compared(() => P.go(page, '/photos'));
    check('names that differ in a later number are not looked up', [count, (await P.names(page)).slice(0, 3)], [0, ['IMG_20240101_0.jpg', 'IMG_20240101_1.jpg', 'IMG_20240101_2.jpg']]);
    yes('(set-up) others are', (await compared(() => P.go(page, '/words'))) > 0);
    await page.focus(P.list);
    for (const [what, act] of [['a header', () => page.click(P.head('name'))], ['F5', () => press(page, 'F5')], ['a filter', () => filterBy(page, P, '9')]]) {
      check(`${what} does not work the order out again`, await compared(act), 0);
    }
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, specFor(P, KEYS_TREE), 'a sort brings the current row into view', async (app) => {
    const { page } = app;
    await openList(page, P);
    await press(page, 'End');
    await page.click(P.head('name'));
    check('from the end of the list to its top', await listNow(page, P), ['file-59.txt', ['file-59.txt']]);
    await page.click(P.head('name'));
    check('and back', await listNow(page, P), ['file-59.txt', ['file-59.txt']]);
    check('no page errors', app.errors, []);
  });
}

/// Enter and a double-click send what is selected.
async function scenarioListSend(browser, server, P) {
  const spec = specFor(P, { '/home/me': ['docs/', 'a.txt', 'b.txt', 'c.txt', 'd.txt', 'e.txt', ...MANY(60)], '/home/me/docs': ['in-docs.txt'] },
    { [P.otherHome]: ['c.txt', 'other.txt'] });
  const batches = P.pairs;
  const pair = (n) => ['/home/me/' + n, `${P.otherHome}/${n}`];
  const pick = async (page, ...names) => {
    await page.click(P.row(names[0]));
    for (const n of names.slice(1)) await page.click(P.row(n), { modifiers: ['Control'] });
  };

  await withFiles(browser, server, spec, 'Enter sends the selection', async (app) => {
    const { page } = app;
    await openList(page, P);
    await pick(page, 'a.txt', 'b.txt', 'd.txt', 'docs', 'e.txt');
    await press(page, 'Enter');
    await settle(page, 300);
    check('four files and a folder go as one batch', (await batches(app)).map((b) => b.sort()), [['a.txt', 'b.txt', 'd.txt', 'docs', 'e.txt'].map(pair)]);
    check('the folder is not opened', await P.folder(page), '/home/me');
    check('and stays selected with the rest', (await listAt(page, P)).selected.length, 5);

    await press(page, 'End', 'Shift+ArrowUp', 'Control+Home', 'Control+ArrowDown', 'Control+ArrowDown', 'Enter');
    await settle(page, 300);
    check('from a row that is not selected, Enter still sends what is', (await batches(app)).pop().sort(), ['file-58.txt', 'file-59.txt'].map(pair));
    await page.click(P.up);
    await press(page, 'Control+ArrowDown', 'Control+ArrowDown', 'Enter');
    await settle(page, 300);
    check('with nothing selected it sends nothing', [(await listNow(page, P)), (await batches(app)).length], [['a.txt', []], 2]);

    // The selected file goes while the user looks at it: the next is no choice.
    await page.click(P.row('b.txt'));
    await relist(page, P, '/home/me', { without: ['b.txt'] });
    await P.refresh(page);
    await press(page, 'Enter');
    await settle(page, 300);
    check('nor the file a refresh put in the place of the selected one', [(await listNow(page, P)), (await batches(app)).length], [['c.txt', []], 2]);

    await page.click(P.row('docs'));
    await press(page, 'Enter');
    await settle(page);
    check('one folder alone opens', [await P.folder(page), (await batches(app)).length], ['/home/me/docs', 2]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'the file-exists question of a batch', async (app) => {
    const { page } = app;
    await openList(page, P);
    await page.click(P.row('b.txt'));
    await press(page, 'Shift+ArrowDown', 'Shift+ArrowDown', 'Enter');
    yes('a file that exists on the other side asks', await waitVisible(page, '#conflictModal'));
    check('about that one', await page.locator('.conflict-item').count(), 1);
    check('with nothing sent yet', await batches(app), []);
    await press(page, 'Escape');
    await settle(page, 200);
    check('Escape sends none of the batch, and the list has the focus again', [await batches(app), (await listAt(page, P)).focus], [[], true]);
    await press(page, 'Enter');
    await waitVisible(page, '#conflictModal');
    await page.check('#conflict-0-overwrite');
    await page.click('#conflictApplyBtn');
    await settle(page, 300);
    check('an answer sends all three, each with its rule', [await batches(app), (await queueAdds(app)).map((a) => a.items.map((i) => i.onExists))],
      [[['b.txt', 'c.txt', 'd.txt'].map(pair)], [['ask', 'overwrite', 'ask']]]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'a double-click sends the selection', async (app) => {
    const { page } = app;
    await openList(page, P);
    await pick(page, 'a.txt', 'docs', 'd.txt');
    await page.dblclick(P.row('docs'));
    await settle(page, 300);
    check('on a row of the selection: all of it, as one batch, the folder too', (await batches(app)).map((b) => b.sort()), [['a.txt', 'd.txt', 'docs'].map(pair)]);
    check('which stays selected', [await P.folder(page), (await listAt(page, P)).selected], ['/home/me', ['a.txt', 'd.txt', 'docs']]);
    await page.dblclick(P.row('e.txt'));
    await settle(page, 300);
    check('on any other row: that row alone', [(await batches(app)).slice(1), (await listAt(page, P)).selected], [[[pair('e.txt')]], ['e.txt']]);
    await pick(page, 'a.txt', 'b.txt');
    await page.waitForTimeout(700); // past any double-click
    await page.click(P.row('b.txt'));
    check('a single click on a selected row still leaves it alone selected', (await listAt(page, P)).selected, ['b.txt']);
    await page.waitForTimeout(700); // past any double-click
    await page.dblclick(P.row('b.txt'));
    await settle(page, 300);
    check('and a later double-click there sends only that', (await batches(app)).slice(2), [[pair('b.txt')]]);
    await page.dblclick(P.row('docs'));
    await settle(page);
    check('a folder alone opens', [await P.folder(page), (await batches(app)).length], ['/home/me/docs', 3]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'a double-click on a row that is half in view', async (app) => {
    const { page } = app;
    await openList(page, P);
    await scrollList(page, P.side, 40);
    const half = await page.evaluate((s) => {
      const wrap = document.querySelector(s);
      const box = wrap.getBoundingClientRect();
      const floor = box.top + wrap.clientHeight;
      const rowAt = () => [...wrap.querySelectorAll('tr.sftp-entry')].find((r) => r.getBoundingClientRect().bottom > floor + 1);
      // Leave a third of the last row showing.
      const r = rowAt().getBoundingClientRect();
      wrap.scrollTop += r.top - (floor - r.height / 3);
      const row = rowAt();
      return { name: row.dataset.name, x: box.left + 60, y: floor - 5, shows: floor - row.getBoundingClientRect().top };
    }, P.list);
    yes('the last row is cut off by the edge of the list', half.shows > 6 && half.shows < 20, JSON.stringify(half));
    await page.mouse.dblclick(half.x, half.y);
    await settle(page, 300);
    check('the click brings all of it into view', await listNow(page, P), [half.name, [half.name]]);
    check('and the double-click is about it, not about the row that came under the pointer', await batches(app), [[pair(half.name)]]);
    check('no page errors', app.errors, []);
  });
}

/// Two quick clicks of which the first was not on the row, or the row moved.
async function scenarioListClickPairs(browser, server, P) {
  const spec = specFor(P, { '/home/me': ['docs/', 'a.txt', ...MANY(12)], '/home/me/docs': ['a.txt', ...MANY(12)], '/home': ['me/'] });
  const done = async (app) => [await P.folder(app.page), await P.sent(app)];
  const NOTHING = ['/home/me', []];
  /// Longer than any double-click takes, so the next click begins a new pair.
  const pause = (page) => page.waitForTimeout(700);

  await withFiles(browser, server, spec, 'a double-click that is not on a row', async (app) => {
    const { page } = app;
    await openList(page, P);
    for (const [what, row] of [['a file', P.row('a.txt')], ['a folder', P.row('docs')], ['".."', P.up]]) {
      await page.click(row);
      await pause(page);
      await page.dblclick(P.head('size'));
      await settle(page, 250);
      check(`on a header, after a click on ${what}: it only sorts`, await done(app), NOTHING);
      await pause(page);
    }
    await page.click(P.row('a.txt'));
    await press(page, 'Control+A');
    await pause(page);
    await page.dblclick(P.head('name'));
    await settle(page, 250);
    check('also with everything selected', [await done(app), (await listAt(page, P)).selected.length], [NOTHING, 14]);

    // The first click closes what lay over the list, the second one hits a row.
    const under = (at) => page.evaluate(({ x, y }) => { const tr = document.elementFromPoint(x, y).closest('tr'); return tr && tr.dataset.name; }, at);
    await page.click(P.row('a.txt'));
    await pause(page);
    await press(page, 'Delete');
    await waitVisible(page, '#deleteModal');
    const cancel = await centre(page, '#deleteCancelBtn');
    // Lay the list under the button, which a larger window may not do.
    await page.evaluate(({ s, at }) => {
      const wrap = document.querySelector(s);
      Object.assign(wrap.style, { position: 'fixed', left: at.x - 200 + 'px', top: at.y - 160 + 'px', width: '400px', height: '320px', background: '#000', zIndex: 1 });
    }, { s: P.list, at: cancel });
    await page.mouse.dblclick(cancel.x, cancel.y);
    await settle(page, 250);
    yes('(set-up) a row is under the Cancel button', !!(await under(cancel)));
    check('on Cancel of a question: nothing is sent or opened', [await done(app), await app.openIds()], [NOTHING, []]);
    await page.evaluate((l) => { document.querySelector(l).style.cssText = ''; }, P.list);
    await pause(page);
    await page.click(P.row('a.txt'));
    await pause(page);
    await page.click(P.row('a.txt'), { button: 'right' });
    const item = await page.evaluate(() => {
      const r = [...document.querySelectorAll('#keyConnectMenu .ctx-item')].find((b) => b.textContent.trim() === 'Copy path').getBoundingClientRect();
      return { x: r.left + 20, y: r.top + r.height / 2 };
    });
    await page.mouse.dblclick(item.x, item.y);
    await settle(page, 250);
    yes('(set-up) a row is under the menu', !!(await under(item)));
    check('on a menu item: nothing is sent or opened', await done(app), NOTHING);
    await pause(page);
    await page.dblclick(P.row('a.txt'));
    await settle(page, 250);
    check('a real one works after all that', await done(app), ['/home/me', [['/home/me/a.txt']]]);
    check('no page errors', app.errors, []);
  });

  // Between the two clicks a listing arrives.
  const between = async (page, name, meanwhile) => {
    const at = await centre(page, P.row(name));
    await page.mouse.click(at.x, at.y);
    await meanwhile();
    await page.mouse.move(at.x, at.y);
    await page.mouse.down({ clickCount: 2 });
    await page.mouse.up({ clickCount: 2 });
    await settle(page, 250);
  };
  const change = async (page, how) => { await relist(page, P, '/home/me', how); await P.refresh(page); };
  await withFiles(browser, server, spec, 'a listing that arrives within a double-click', async (app) => {
    const { page } = app;
    await openList(page, P);
    await between(page, 'file-03.txt', () => change(page, { add: ['aaa.txt'] }));
    check('a file more above it: the file clicked first is sent', [await done(app), await listNow(page, P)], [['/home/me', [['/home/me/file-03.txt']]], ['file-03.txt', ['file-03.txt']]]);
    await pause(page);
    await between(page, 'file-04.txt', () => change(page, { without: ['file-04.txt', 'aaa.txt'] }));
    check('the file is gone: nothing is sent in its place', (await done(app))[1].length, 1);
    await pause(page);
    await between(page, 'a.txt', () => P.go(page, '/home/me/docs'));
    check('another folder with a file of that name: nor there', [(await done(app))[0], (await done(app))[1].length], ['/home/me/docs', 1]);
    check('no page errors', app.errors, []);
  });
}

/// A slow folder arrives under the open menu of the local list, with a file of
/// the same name.
async function scenarioLocalMenuStale(browser, server) {
  await withFiles(browser, server, specFor(LOCAL, KEYS_TREE), 'a menu over a local folder that was replaced', async (app) => {
    const { page } = app;
    await openList(page, LOCAL);
    await page.evaluate(() => { window.__fs.local['/home/me/docs'].push(window.__fs.entry('file-03.txt')); });
    for (const item of ['Upload', 'Rename...', 'Delete']) {
      await page.evaluate(() => sftpLocalNavigate('t1', '/home/me'));
      await holdPath(page, '/home/me/docs');
      await page.click(localRow('docs'));
      await press(page, 'Enter');
      await page.click(localRow('file-03.txt'));
      await press(page, 'Shift+F10');
      await letPath(page, '/home/me/docs');
      await settle(page);
      await clickMenuItem(page, item);
      await settle(page, 200);
      check(`"${item}" does nothing to it`, [await LOCAL.folder(page), await app.openIds(), await queueAdds(app)], ['/home/me/docs', [], []]);
      yes('and says why', (await toasts(page)).pop().includes('shows another folder now'), JSON.stringify(await toasts(page)));
    }
    check('no page errors', app.errors, []);
  });
}

/// A click beside the rows, and a drop on "..".
async function scenarioListEdges(browser, server, P) {
  const O = PANES.find((o) => o !== P);
  const spec = specFor(P, { '/home/me': ['docs/', 'a.txt', 'b.txt'], '/home/me/docs': [], '/home': ['me/'] }, { [P.otherHome]: ['o.txt'], '/home': ['me/', 'u/'] });
  await withFiles(browser, server, spec, 'a click on the empty area', async (app) => {
    const { page } = app;
    await openList(page, P);
    await page.click(P.row('a.txt'));
    await page.click(P.row('b.txt'), { modifiers: ['Control'] });
    await page.click(O.row('o.txt'));
    const under = await page.evaluate((s) => {
      const wrap = document.querySelector(s);
      const last = wrap.querySelector('tbody tr:last-child').getBoundingClientRect();
      const at = { x: last.left + 60, y: (last.bottom + wrap.getBoundingClientRect().bottom) / 2 };
      return Object.assign(at, { empty: document.elementFromPoint(at.x, at.y) === wrap });
    }, P.list);
    yes('(set-up) there is some under the rows', under.empty, JSON.stringify(under));
    await page.mouse.click(under.x, under.y);
    check('clears the selection', [(await listAt(page, P)).selected, await page.locator(P.tbody + ' tr.selected').count()], [[], 0]);
    check('and the count of it', await statusOf(page, P), '2 files and 1 folder. Total size: 20 B');
    check('on this side only, and the list has the focus', [await O.selected(page), (await listAt(page, P)).focus], [['o.txt'], true]);
    await page.mouse.dblclick(under.x, under.y);
    await settle(page, 200);
    check('a double-click there opens and sends nothing', [await P.folder(page), await queueAdds(app)], ['/home/me', []]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'a drop on ".."', async (app) => {
    const { page } = app;
    await emulateWindowsDragDrop(page);
    await openList(page, P);
    const seen = await mouseDrag(page, O.row('o.txt'), P.up, { during: (at) => dragView(page, at) });
    await settle(page, 300);
    check('it is one on the list: the pane is lit, no row', seen && [seen.rows, seen.panes], [[], [P.side]]);
    check('and the file goes to the folder shown', await O.pairs(app), [[[`${P.otherHome}/o.txt`, '/home/me/o.txt']]]);
    await mouseDrag(page, P.row('a.txt'), P.up);
    await settle(page, 250);
    check('from its own list it goes nowhere', [(await queueAdds(app)).length, await app.count('sftp_rename'), await app.openIds()], [1, 0, []]);
    if (P === REMOTE) {
      const at = await centre(page, P.up);
      await page.evaluate((p) => { window.__dragDrop({ payload: { type: 'drop', paths: ['/tmp/os.txt'], position: p } }); }, at);
      await settle(page, 250);
      check('one from the system is uploaded to the folder shown', (await queueAdds(app)).pop().items.map((i) => i.remote), ['/home/me/os.txt']);
    }
    check('no page errors', app.errors, []);
  });
}

/// What a menu, a question or a prompt of the remote list is about does not
/// change when a slow listing puts another folder under it.
async function scenarioRemoteStays(browser, server) {
  // In docs the same names are other things: the file is a folder.
  const spec = {
    remote: { '/home/u': ['docs/', 'dir/', 'same.txt', 'z.txt'], '/home/u/docs': ['dir/', 'same.txt/', 'z.txt'], '/home/u/docs/same.txt': [], '/home': ['u/'], '/srv': [] },
    local: { '/home/me': [] }, modes: { '/home/u/same.txt': 0o100644, '/home/u/docs/same.txt': 0o40755 },
  };
  const HERE = '/home/u/same.txt';
  /// Open docs, slowly; run `begin` in the folder shown until then; docs arrives.
  const under = async (page, begin) => {
    await page.evaluate(() => { state.sessions.get('t1')._dirCache?.clear(); return refreshSftpPanel('t1', { path: '/home/u' }); });
    await holdPath(page, '/home/u/docs');
    await page.dblclick(remoteRow('docs'));
    await begin();
    await letPath(page, '/home/u/docs');
    await settle(page);
  };
  const menuOn = (page, name) => under(page, () => page.click(remoteRow(name), { button: 'right' }));
  const folderMenu = (page) => under(page, () => page.click('#sftpTbody-t1 tr.sftp-up', { button: 'right' }));
  const last = async (app, cmd) => ((await app.calls(cmd)).pop() || {}).args;

  await withFiles(browser, server, spec, 'a menu over a remote folder that was replaced', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await page.evaluate(() => {
      window.__copied = [];
      navigator.clipboard.writeText = async (t) => { window.__copied.push(t); };
      window.__replies.system_pick_save_path = { canceled: false, path: '/home/me/saved.txt' };
      window.__replies.system_pick_files = { canceled: false, paths: ['/home/me/up.txt'] };
      window.__replies.sftp_download = { ok: true };
      window.__replies.sftp_dir_size = { bytes: 2048, files: 1, dirs: 0 };
    });
    const pick = async (item) => { yes(`(set-up) the menu has "${item}"`, await clickMenuItem(page, item)); await settle(page, 200); };

    await menuOn(page, 'same.txt');
    check('(set-up) the other folder is on screen, under the open menu', [await tabField(page, 'sftpPath'), (await menuItems(page) || [])[0]], ['/home/u/docs', 'Download']);
    await pick('Download');
    check('Download takes the file it was opened on', (await queueAdds(app)).map((a) => a.items.map((i) => i.remote)), [[HERE]]);
    await menuOn(page, 'same.txt');
    await pick('Download as...');
    check('so does Download as...', (await last(app, 'sftp_download')).remote, HERE);
    await menuOn(page, 'same.txt');
    await pick('File permissions...');
    check('File permissions... reads and sets its own', [(await last(app, 'sftp_get_permissions')).path, await page.inputValue('#chmodOctal')], [HERE, '644']);
    await page.click('#chmodApplyBtn');
    await settle(page);
    check('of it alone', (await app.calls('sftp_chmod')).map((c) => c.args.path), [HERE]);
    await menuOn(page, 'same.txt');
    await pick('Rename...');
    await page.fill('#promptInput', 'renamed.txt');
    await press(page, 'Enter');
    await settle(page);
    check('Rename... renames it, in its folder', (await app.calls('sftp_rename')).map((c) => [c.args.from, c.args.to]), [[HERE, '/home/u/renamed.txt']]);
    await menuOn(page, 'same.txt');
    await pick('Move to...');
    check('Move to... begins at its folder', await page.inputValue('#promptInput'), '/home/u');
    await page.fill('#promptInput', '/srv');
    await press(page, 'Enter');
    await settle(page);
    check('and moves it', (await app.calls('sftp_rename')).slice(1).map((c) => [c.args.from, c.args.to]), [[HERE, '/srv/same.txt']]);
    await menuOn(page, 'same.txt');
    await pick('Delete');
    check('Delete asks about it, as the file it is', plain(await page.textContent('#deleteMessage')), 'Are you sure you want to delete "same.txt"?');
    await page.click('#deleteYesBtn');
    await settle(page, 200);
    check('and deletes just that', await REMOTE.removed(app), [[HERE, false]]);
    await menuOn(page, 'same.txt');
    await pick('Copy path');
    check('Copy path copies its path', await page.evaluate(() => window.__copied), [HERE]);
    await menuOn(page, 'dir');
    await pick('Calculate size');
    check('Calculate size sizes its folder', (await last(app, 'sftp_dir_size')).path, '/home/u/dir');
    check('and writes nothing next to the other one of that name', await page.textContent(remoteRow('dir') + ' td:nth-child(2)'), '');
    await menuOn(page, 'same.txt');
    await pick('Select all');
    check('Select all selects nothing in the other folder', await tabField(page, 'sftpSelected'), []);

    await folderMenu(page);
    await pick('New folder...');
    check('New folder... names the folder it was asked for in', plain(await page.textContent('#promptMessage')), 'Create a folder in /home/u:');
    await page.fill('#promptInput', 'made');
    await press(page, 'Enter');
    await settle(page);
    check('and makes it there', await REMOTE.made(app), ['/home/u/made']);
    await folderMenu(page);
    await pick('New file...');
    await page.fill('#promptInput', 'made.txt');
    await press(page, 'Enter');
    await settle(page);
    check('New file... too', (await last(app, 'sftp_touch')).path, '/home/u/made.txt');
    await folderMenu(page);
    await pick('Upload...');
    await settle(page);
    check('and Upload...', (await queueAdds(app)).pop().items.map((i) => i.remote), ['/home/u/up.txt']);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'a question over a remote folder that was replaced', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    for (const [title, names, want] of [['one file', ['same.txt'], [[HERE, false]]],
      ['a selection', ['same.txt', 'dir'], [[HERE, false], ['/home/u/dir', true]]]]) {
      const from = (await REMOTE.removed(app)).length;
      await under(page, async () => {
        for (const n of names) await page.click(remoteRow(n), n === names[0] ? {} : { modifiers: ['Control'] });
        await press(page, 'Delete');
        await waitVisible(page, '#deleteModal');
      });
      check('(set-up) another folder is under the question', [await tabField(page, 'sftpPath'), await app.openIds()], ['/home/u/docs', ['deleteModal']]);
      await page.click('#deleteYesBtn');
      await settle(page, 200);
      check(`Yes deletes ${title} it was asked about, each as what it was`, (await REMOTE.removed(app)).slice(from).sort(), want.sort());
    }
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'Calculate size and a listing that arrives meanwhile', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const cell = () => page.textContent(remoteRow('dir') + ' td:nth-child(2)');
    await page.evaluate(() => { window.__replies.sftp_dir_size = () => new Promise((r) => { window.__sized = () => r({ bytes: 2048, files: 1, dirs: 0 }); }); });
    await page.click(remoteRow('dir'), { button: 'right' });
    await clickMenuItem(page, 'Calculate size');
    yes('it says that it is being worked out', await page.locator(remoteRow('dir') + ' .sftp-spinner').isVisible());
    await press(page, 'F5');
    await settle(page);
    await page.evaluate(() => window.__sized());
    await settle(page);
    check('the size shows, though the folder was listed again', await cell(), '2.0 KB');
    await page.click(REMOTE.head('name'));
    check('and stays when the rows are drawn again', await cell(), '2.0 KB');
    check('no page errors', app.errors, []);
  });

  // The new name was in the list, but not where the menu, the status line and
  // the selection look a name up.
  for (const [title, trouble] of [
    ['never answers', () => { window.__fs.holds['/home/u'] = { promise: new Promise(() => {}) }; }],
    ['fails', () => { window.__fs.errors['/home/u'] = 'List failed: Timeout'; }],
  ]) {
    await withFiles(browser, server, spec, `a rename, and a listing after it that ${title}`, async (app) => {
      const { page } = app;
      await openFilesTab(page);
      await page.click(remoteRow('same.txt'));
      await page.evaluate(trouble);
      await press(page, 'F2');
      await waitVisible(page, '#promptModal');
      await page.fill('#promptInput', 'zz.txt');
      await press(page, 'Enter');
      await settle(page, 200);
      const list = async () => [await rowNames(page), await listNow(page, REMOTE), await statusOf(page)];
      check('the list has the new name in its place, still selected and counted', await list(), [['dir', 'docs', 'z.txt', 'zz.txt'], ['zz.txt', ['zz.txt']], '1 file selected. Total size: 10 B']);
      await page.click(remoteRow('zz.txt'), { button: 'right' });
      check('and its menu', [(await menuItems(page) || [])[0], await page.getAttribute('#keyConnectMenu', 'aria-label')], ['Download', 'File zz.txt']);
      await press(page, 'Escape');
      await page.click(REMOTE.head('name'));
      check('also when the rows are drawn again', await list(), [['zz.txt', 'z.txt', 'docs', 'dir'], ['zz.txt', ['zz.txt']], '1 file selected. Total size: 10 B']);
      check('no page errors', app.errors, []);
    });
  }

  // The rows of a session that ended are not those of the next one's folder.
  await withFiles(browser, server, spec, 'a session that is opened again in another folder', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tab: { sftpPath: '/home/u/docs' } });
    await page.click(remoteRow('same.txt'));
    await page.evaluate(() => { window.onSessionClosed('t1'); });
    await holdPath(page, '/home/u');
    await page.evaluate(() => {
      Object.assign(state.sessions.get('t1'), { sessionId: 'sess-t1-2', ended: false, sftpReady: true, mode: 'sftp', sftpPath: '/home/u' });
      activateSessionSurface('t1');
      refreshSftpPanel('t1');
    });
    await settle(page);
    check('until that is listed no file is shown or selected', [await rowNames(page), await tabField(page, 'sftpSelected')], [[], []]);
    check('and it is not called empty', /empty/.test(await page.textContent('#sftpTbody-t1')), false);
    await page.focus(REMOTE.list);
    await press(page, 'Control+A', 'Delete', 'F2');
    check('so no key can reach one', [await app.openIds(), await queueAdds(app)], [[], []]);
    await letPath(page, '/home/u');
    await settle(page);
    check('then its own files are', await rowNames(page), ['dir', 'docs', 'same.txt', 'z.txt']);
    check('no page errors', app.errors, []);
  });
}

/// A key press the test keyboard has no key for: AltGr characters, other
/// layouts. True when the page took it.
const typeKey = (page, init) => page.evaluate((i) => {
  const ev = new KeyboardEvent('keydown', Object.assign({ bubbles: true, cancelable: true }, i));
  document.activeElement.dispatchEvent(ev);
  return ev.defaultPrevented;
}, init);
/// Past the second after which typed text starts anew.
const pause = (page) => page.waitForTimeout(1080);

/// Typing goes to a name. It hides nothing.
async function scenarioTypeToJump(browser, server, P) {
  const NAMES = ['docs/', 'Pictures/', 'a.txt', 'e.txt', 'ee.txt', 'ef.txt', 'eg.txt', 'index.html', 'my file.txt', 'my-notes.txt',
    'package.json', 'parts.txt', 'Program.cs', 'readme.md', '@home.txt', '{x}.txt', '\u0219ir.txt', '\u0142\u00f3d\u017a.txt', '\u00e9t\u00e9.txt'];
  const spec = specFor(P, { '/home/me': NAMES, '/home/me/docs': ['in-docs.txt'], '/home': ['me/'] });
  await withFiles(browser, server, spec, 'typing goes to a name', async (app) => {
    const { page } = app;
    await openList(page, P);
    const rows = await listRows(page, P);
    const now = () => listNow(page, P);
    await page.keyboard.type('pa');
    check('"pa" goes to package.json, the only one selected', await now(), ['package.json', ['package.json']]);
    check('all rows are still there', await listRows(page, P), rows);
    await page.keyboard.type('r');
    check('more characters within a second extend the text', await now(), ['parts.txt', ['parts.txt']]);
    await pause(page);
    await page.keyboard.type('i');
    check('after a second it starts anew', await now(), ['index.html', ['index.html']]);
    await page.keyboard.type('nd');
    check('a row that still fits stays', await now(), ['index.html', ['index.html']]);
    await page.keyboard.type('zz');
    check('no match changes nothing', await now(), ['index.html', ['index.html']]);
    await pause(page);
    await page.keyboard.type('a');
    check('past the end it goes on at the start', await now(), ['a.txt', ['a.txt']]);

    const steps = async (key, n) => { await press(page, 'Home'); const seen = []; for (let i = 0; i < n; i++) { await press(page, key); seen.push((await now())[0]); } return seen; };
    check('the same letter again steps through its names, whatever their case', await steps('p', 5), ['Pictures', 'package.json', 'parts.txt', 'Program.cs', 'Pictures']);
    check('also through one that begins with it twice', await steps('e', 5), ['e.txt', 'ee.txt', 'ef.txt', 'eg.txt', 'e.txt']);
    await press(page, 'Home', 'p', 'p', 'r');
    check('another letter after that extends it', (await now())[0], 'Program.cs');
    await press(page, 'Home', 'Shift+P');
    check('a capital finds the same', (await now())[0], 'Pictures');
    await page.keyboard.down('p');
    await page.keyboard.down('p');
    await page.keyboard.up('p');
    check('a held letter steps', (await now())[0], 'parts.txt');

    await press(page, 'Home', 'p', 'ArrowDown', 'a');
    check('a key that moves ends the text', (await now())[0], 'a.txt');
    await press(page, 'Home', 'p');
    await page.click(P.row('docs'));
    await press(page, 'a');
    check('so does a click', (await now())[0], 'a.txt');
    await press(page, 'Home', 'p', 'F5');
    await settle(page);
    await press(page, 'a');
    check('a refresh does not', (await now())[0], 'package.json');

    await press(page, 'Home');
    await page.keyboard.type('my f');
    check('a Space belongs to a running text', (await now())[0], 'my file.txt');
    await pause(page);
    const was = await now();
    check('else it is left to the page, and Ctrl+Space toggles', [await typeKey(page, { key: ' ', code: 'Space' }), await now()], [false, was]);
    await press(page, 'Control+Space');
    check('as before', await now(), ['my file.txt', []]);
    await pause(page);
    await press(page, 'Home', '.');
    check('".." is no name to find', await now(), ['..', []]);

    await press(page, 'Home');
    await page.keyboard.type('pack');
    await press(page, 'Shift+ArrowDown');
    check('a Shift range begins at the row found', await now(), ['parts.txt', ['package.json', 'parts.txt']]);
    await press(page, 'Home');
    await page.keyboard.type('read');
    await press(page, 'Enter');
    await settle(page, 300);
    check('Enter sends the file found, as after an arrow key', await P.sent(app), [['/home/me/readme.md']]);
    await page.keyboard.type('doc');
    await press(page, 'Enter');
    await settle(page);
    check('and opens the folder found', await P.folder(page), '/home/me/docs');
    await page.keyboard.type('in');
    await press(page, 'Backspace');
    await settle(page);
    check('Backspace goes up, a running text or not', [await P.folder(page), (await now())[0]], ['/home/me', 'docs']);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'characters typed with AltGr', async (app) => {
    const { page } = app;
    await openList(page, P);
    const on = async (init) => { await press(page, 'Home'); return [await typeKey(page, init), (await listNow(page, P))[0]]; };
    check('a Romanian letter', await on({ key: '\u0219', code: 'KeyS', modifierAltGraph: true }), [true, '\u0219ir.txt']);
    const AS_CTRL_ALT = { ctrlKey: true, altKey: true };
    check('AltGr as Ctrl+Alt, as Windows has it: @', await on({ key: '@', code: 'KeyQ', ...AS_CTRL_ALT }), [true, '@home.txt']);
    check('{', await on({ key: '{', code: 'Digit7', ...AS_CTRL_ALT }), [true, '{x}.txt']);
    check('a Polish letter', await on({ key: '\u0142', code: 'KeyL', ...AS_CTRL_ALT }), [true, '\u0142\u00f3d\u017a.txt']);
    const shortcuts = { 'Ctrl+P': { ctrlKey: true }, 'Cmd+P': { metaKey: true }, 'Alt+P': { altKey: true }, 'Ctrl+Alt+P': AS_CTRL_ALT };
    for (const [name, held] of Object.entries(shortcuts)) check(`${name} is no typed text`, (await on({ key: 'p', code: 'KeyP', ...held }))[1], '..');
    check('nor is Alt with a letter of the layout', (await on({ key: '\u0142', code: 'KeyL', altKey: true }))[1], '..');
    await page.evaluate(() => { Object.defineProperty(navigator, 'platform', { get: () => 'MacIntel', configurable: true }); });
    check('on a Mac Option types it', await on({ key: '\u0142', code: 'KeyL', altKey: true }), [true, '\u0142\u00f3d\u017a.txt']);
    check('and Ctrl+Option does not', (await on({ key: '\u0142', code: 'KeyL', ...AS_CTRL_ALT }))[1], '..');
    await pause(page);
    await press(page, 'Home', 'e');
    check('an accent that is typed after its letter', [await typeKey(page, { key: '\u0301', code: 'KeyX' }), (await listNow(page, P))[0]], [true, '\u00e9t\u00e9.txt']);
    check('no page errors', app.errors, []);
  });

  // "in-ck" is no name: its end alone must not select a file.
  for (const [rest, want] of [['d', ['in-docs.txt', ['in-docs.txt']]], ['ck', ['..', []]]]) {
    await withFiles(browser, server, specFor(P, { '/home/me': ['docs/'], '/home/me/docs': ['ck-1.txt', 'in-docs.txt'], '/home': ['me/'] }), `a folder that opens between "in-" and "${rest}"`, async (app) => {
      const { page } = app;
      await openList(page, P);
      await holdPath(page, '/home/me/docs');
      await page.keyboard.type('doc');
      await press(page, 'Enter');
      await page.keyboard.type('in-');
      await letPath(page, '/home/me/docs');
      await page.waitForSelector(P.row('in-docs.txt'));
      await page.keyboard.type(rest);
      check('the text goes on', await listNow(page, P), want);
      check('no page errors', app.errors, []);
    });
  }
}

/// The filter bar under a list.
async function scenarioFilterBar(browser, server, P) {
  const O = PANES.find((o) => o !== P);
  const spec = specFor(P, { '/home/me': ['alpha/', 'beta/', 'alphabet.txt', 'my file.txt', ...MANY(60)], '/home/me/alpha': ['in-alpha.txt', 'x.txt'], '/home': ['me/', 'zoe/'] });
  const now = (page) => listNow(page, P);
  const bar = (page) => filterOf(page, P);
  const maximized = (page) => page.evaluate(() => document.getElementById('app').classList.contains('term-max'));
  const focusIn = (page) => page.evaluate(({ l, b }) => {
    const a = document.activeElement;
    return a === document.querySelector(l) ? 'list' : a === document.querySelector(b) ? 'box' : a.localName;
  }, { l: P.list, b: P.box });

  await withFiles(browser, server, spec, 'the filter bar', async (app) => {
    const { page } = app;
    await openList(page, P);
    check('it is closed at first, and no badge is left of the old filter', [await bar(page), await page.locator('.sftp-quickfind').count()], [null, 0]);
    const height = () => page.evaluate((s) => document.querySelector(s).clientHeight, P.list);
    const tall = await height();
    await press(page, 'Control+f');
    check('Ctrl+F opens it on this side, with the focus in its box', [await bar(page), await filterOf(page, O), await focusIn(page)], [['', false, '64 of 64'], null, 'box']);
    const at = await page.evaluate((s) => {
      const n = document.querySelector(s);
      const box = n.getBoundingClientRect();
      return [box.top >= n.previousElementSibling.getBoundingClientRect().bottom - 0.5, Math.round(box.height)];
    }, P.bar);
    const lost = tall - (await height());
    yes('it is under the list, whose room it takes', at[0] && Math.abs(lost - at[1]) <= 1, `${at}, ${lost}`);
    yes('one thin line', at[1] > 20 && at[1] < 38, String(at[1]));
    check('its parts have names', await page.evaluate((s) => [...document.querySelectorAll(s + ' input, ' + s + ' button')].map((n) =>
      !!(n.getAttribute('aria-label') || (n.labels && n.labels.length))), P.bar), [true, true, true]);
    check('and are a group that names its list', await page.getByRole('group', { name: `Filter: ${P.label}`, exact: true }).getByRole('checkbox', { name: 'Invert' }).count(), 1);

    await page.keyboard.type('AL');
    check('it narrows at each key, whatever the case, folders and files alike', [await listRows(page, P), await bar(page)], [['..', 'alpha', 'alphabet.txt'], ['AL', false, '2 of 64']]);
    await page.click(P.bar + ' label');
    check('Invert shows the others, and ".." stays', [(await listRows(page, P)).slice(0, 3), await bar(page)], [['..', 'beta', 'file-00.txt'], ['AL', true, '62 of 64']]);
    await page.fill(P.box, 'a');
    check('its count follows', (await bar(page))[2], '61 of 64');
    await page.click(P.bar + ' label');
    await page.fill(P.box, 'file-5');
    await press(page, 'ArrowDown');
    check('Down goes to the list, on the first match', [await focusIn(page), await now(page)], ['list', ['file-50.txt', ['file-50.txt']]]);
    await press(page, 'Shift+End');
    check('Shift+End selects to the last row shown', (await now(page))[1], fileNo(50, 59));
    await press(page, 'Control+f');
    check('Ctrl+F while it is open goes to the box and selects its text', [await focusIn(page), await page.evaluate((s) => {
      const n = document.querySelector(s);
      return [n.selectionStart, n.selectionEnd];
    }, P.box)], ['box', [0, 6]]);
    await press(page, 'End', 'Control+f');
    check('from the box as well', await page.evaluate((s) => document.querySelector(s).selectionStart, P.box), 0);
    await page.keyboard.type('file-51');
    check('a selected row that is hidden is no longer selected', await P.selected(page), ['file-51.txt']);
    await page.fill(P.box, 'file-5');
    await press(page, 'Enter');
    check('Enter in the box goes to the list too', [await focusIn(page), await now(page)], ['list', ['file-50.txt', ['file-50.txt']]]);
    await press(page, 'Control+A');
    check('Ctrl+A selects what is shown', (await now(page))[1], fileNo(50, 59));
    await press(page, 'Delete');
    await waitVisible(page, '#deleteModal');
    yes('Delete asks about that', /these 10 /.test(await page.textContent('#deleteMessage')), await page.textContent('#deleteMessage'));
    await press(page, 'Escape');
    await settle(page);
    check('Escape there leaves the bar alone', await bar(page), ['file-5', false, '10 of 64']);
    await press(page, 'Enter');
    await settle(page, 400);
    check('Enter sends the ten', (await P.sent(app)).map((b) => b.length), [10]);
    await press(page, 'Home');
    await page.keyboard.type('file-53');
    check('typing in the list finds among the rows shown', await now(page), ['file-53.txt', ['file-53.txt']]);
    await page.click(P.bar + ' button');
    check('the close button shows the full list and gives it the focus', [await bar(page), (await P.names(page)).length, await focusIn(page)], [null, 64, 'list']);
    check('on the row it was on, in view', await now(page), ['file-53.txt', ['file-53.txt']]);
    await press(page, 'Control+f');
    check('opened again it is empty', await bar(page), ['', false, '64 of 64']);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'closing the filter bar', async (app) => {
    const { page } = app;
    await openList(page, P);
    await page.evaluate(() => toggleTermMax());
    const hold5 = async () => {
      await page.keyboard.down('Escape');
      for (let i = 0; i < 4; i++) await page.keyboard.down('Escape'); // the key repeats
      await page.keyboard.up('Escape');
    };
    await filterBy(page, P, 'file-4');
    await hold5();
    check('Escape in the box closes it, and does nothing else', [await bar(page), (await P.names(page)).length, await focusIn(page), await maximized(page)], [null, 64, 'list', true]);
    await filterBy(page, P, 'file-4');
    await press(page, 'Enter', 'End');
    await hold5();
    check('so does Escape in the list', [await bar(page), (await P.names(page)).length, await maximized(page)], [null, 64, true]);
    check('the keyboard stays on its row, in view', await now(page), ['file-49.txt', ['file-49.txt']]);
    await filterBy(page, P, 'file-4');
    const OPEN = ['file-4', false, '10 of 64'];
    check('an Escape that repeats in the box, held since before, leaves it open', [await typeKey(page, { key: 'Escape', repeat: true }), await bar(page), await focusIn(page)], [true, OPEN, 'box']);
    await typeKey(page, { key: 'Escape', isComposing: true });
    check('so does one that is for an input method, and Maximize stays', [await bar(page), await maximized(page)], [OPEN, true]);
    await press(page, 'Enter', 'F2');
    await focusIs(page, 'promptInput');
    await hold5();
    check('and one held to leave the rename prompt', [await page.isVisible('#promptModal'), await bar(page), await focusIn(page), await maximized(page)], [false, OPEN, 'list', true]);
    await press(page, 'Escape');
    check('a fresh one closes it', [await bar(page), await maximized(page)], [null, true]);
    await press(page, 'Control+f');
    await page.focus(P.bar + ' input[type="checkbox"]');
    await press(page, 'Escape');
    check('Escape on Invert closes it as well', [await bar(page), await focusIn(page), await maximized(page)], [null, 'list', true]);
    await press(page, 'Escape');
    check('the next Escape is the page\'s', await maximized(page), false);
    check('no page errors', app.errors, []);
  });

  for (const from of ['file-30.txt', '..']) {
    await withFiles(browser, server, spec, `a filter without a match, from ${from}`, async (app) => {
      const { page } = app;
      await openList(page, P);
      if (from !== '..') await page.click(P.row(from));
      await filterBy(page, P, 'zz');
      check('nothing but ".." and the reason are shown', [await listRows(page, P), await emptyText(page, P.side), await bar(page)], [['..', '(empty)'], 'No name contains "zz".', ['zz', false, '0 of 64']]);
      await press(page, 'Enter', 'Enter', 'Delete', 'F2', 'Control+A', 'Alt+ArrowRight', 'Alt+ArrowDown');
      await settle(page);
      check('the keyboard is on no row, so no key does anything', [(await listAt(page, P)).on, await P.folder(page), await app.openIds(), await P.selected(page), await queueAdds(app)], [null, '/home/me', [], [], []]);
      await press(page, 'F5');
      await settle(page);
      await press(page, 'Enter');
      await settle(page);
      check('nor after a refresh', [await P.folder(page), await bar(page)], ['/home/me', ['zz', false, '0 of 64']]);
      await press(page, 'Escape');
      check('Escape brings the keyboard back to where it was', (await now(page))[0], from);
      await filterBy(page, P, 'zz');
      await relist(page, P, '/home/me', { add: ['zz/'] });
      await press(page, 'F5');
      await settle(page);
      await press(page, 'Enter');
      check('a match that a refresh brings is found', await now(page), ['zz', ['zz']]);
      await press(page, 'Control+f');
      await page.click(P.bar + ' label');
      await page.fill(P.box, 't');
      await relist(page, P, '/home/me', { without: ['alpha', 'zz'] });
      await press(page, 'F5');
      await settle(page);
      check('with Invert the reason is another', [await emptyText(page, P.side), (await bar(page))[2]], ['Every name contains "t".', '0 of 63']);
      check('no page errors', app.errors, []);
    });
  }

  await withFiles(browser, server, spec, 'the filter bar in another folder', async (app) => {
    const { page } = app;
    await openList(page, P);
    await filterBy(page, P, 'alpha');
    await press(page, 'Enter', 'Enter');
    await settle(page);
    check('it stays, with its text', [await P.folder(page), await listRows(page, P), await bar(page)], ['/home/me/alpha', ['..', 'in-alpha.txt'], ['alpha', false, '1 of 2']]);
    await press(page, 'Backspace');
    await settle(page);
    check('going up lands on the folder left, as ever', [await P.folder(page), await now(page), (await bar(page))[2]], ['/home/me', ['alpha', []], '2 of 64']);
    await press(page, 'Backspace');
    await settle(page);
    check('a folder without a match can be left again', [await P.folder(page), await emptyText(page, P.side), (await listAt(page, P)).on], ['/home', 'No name contains "alpha".', '..']);
    await press(page, 'Escape');
    check('Escape shows what is there', await listRows(page, P), ['..', 'me', 'zoe']);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, specFor(P, { '/home/me': MANY(999), '/home': ['me/'] }), 'a wrong letter in a long folder', async (app) => {
    const { page } = app;
    await openList(page, P);
    await press(page, 'End');
    const was = await scrollOf(page, P.side);
    await filterBy(page, P, 'q');
    await press(page, 'Escape');
    check('Escape is back at the same place', [await now(page), await scrollOf(page, P.side)], [['file-998.txt', []], was]);
    await filterBy(page, P, 'file');
    check('matches are shown from the first', await scrollOf(page, P.side), 0);
    // A slow listing says so, and covers neither the bar nor its box.
    await holdPath(page, '/home/me');
    await press(page, 'F5');
    await settle(page, 300);
    yes('the busy sign does not cover the bar', await page.evaluate(({ b, s }) => {
      const sign = document.querySelector(s + ' .sftp-busy').getBoundingClientRect();
      return sign.height > 0 && sign.bottom <= document.querySelector(b).getBoundingClientRect().top;
    }, { b: P.bar, s: paneSel(P.side) }));
    await letPath(page, '/home/me');
    await settle(page);
    // The smallest window, also with an interface size of 125 and 150 percent.
    for (const [width, height, room] of [[880, 560, 70], [704, 448, 50], [587, 373, 0]]) {
      await page.setViewportSize({ width, height });
      await settle(page);
      const [box, close, line] = await page.evaluate((b) => {
        const bar = document.querySelector(b);
        const pane = bar.closest('.sftp-pane').getBoundingClientRect();
        const button = bar.querySelector('button').getBoundingClientRect();
        return [Math.round(bar.querySelector('input').getBoundingClientRect().width), button.width > 0 && button.right <= pane.right, Math.round(bar.getBoundingClientRect().height)];
      }, P.bar);
      yes(`at ${width}x${height} its box is ${room} wide or more, and the close button is in the pane`, box >= room && close, `${box}, ${close}`);
      yes('in one line still', line > 20 && line < 38, String(line));
    }
    check('no page errors', app.errors, []);
  });
}

/// Whose filter bar Ctrl+F opens.
async function scenarioFilterWhich(browser, server) {
  const spec = { remote: { '/home/u': ['a.txt'] }, local: { '/home/me': ['l.txt'] } };
  await withFiles(browser, server, spec, 'which filter bar Ctrl+F opens', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const open = async () => {
      await press(page, 'Control+f');
      const is = [await filterOf(page, LOCAL), await filterOf(page, REMOTE)].map((b) => b !== null);
      for (const P of PANES) if (await page.isVisible(P.bar)) await page.click(P.bar + ' button');
      return is[0] === is[1] ? 'both or none' : is[0] ? 'local' : 'remote';
    };
    const onButton = () => page.focus('#sftpPanel-t1 .sftp-toolbar button');
    await onButton();
    check('the remote one when no list was used', await open(), 'remote');
    await openDual(page);
    await page.click(localRow('l.txt'));
    check('the one of the list with the focus', await open(), 'local');
    await onButton();
    check('from elsewhere the one last used', await open(), 'local');
    await page.click(localRow('l.txt'));
    await press(page, 'Control+f');
    await page.click(remoteRow('a.txt'));
    await page.click(LOCAL.box);
    await onButton();
    check('work in a filter bar counts too', await open(), 'local');
    await page.focus(REMOTE.before);
    check('a pane with the focus in its header comes first', await open(), 'remote');
    for (const P of PANES) { await page.click(P.row(P === LOCAL ? 'l.txt' : 'a.txt')); await press(page, 'Control+f'); }
    const filterButton = async () => {
      await page.click('#sftpPanel-t1 .sftp-tb-filter');
      return [await filterOf(page, LOCAL) !== null, await filterOf(page, REMOTE) !== null, await pressed(page, 'filter')];
    };
    check('the Filter button closes both bars', [await filterButton(), (await listAt(page, REMOTE)).focus], [[false, false, false], true]);
    check('and opens the one of the list last used', await filterButton(), [false, true, true]);
    await filterButton();
    await page.click(localRow('l.txt'));
    await page.evaluate(() => { toggleDualPane('t1'); });
    await onButton();
    check('the remote one when the local pane is closed', await open(), 'remote');
    check('no page errors', app.errors, []);
  });
}

/// A refresh of the same folder keeps what the user has set up.
async function scenarioRefreshKeeps(browser, server, P) {
  const spec = { remote: { '/home/me': MANY(80), '/home': ['me/'] }, local: { '/home/me': MANY(80), '/home': ['me/'] } };
  await withFiles(browser, server, spec, 'refreshes during a batch', async (app) => {
    const { page } = app;
    await openList(page, P, '/home/me');
    await filterBy(page, P, 'file');
    await press(page, 'Enter');
    await page.click(P.row('file-20.txt'));
    await press(page, 'Shift+ArrowDown', 'Shift+ArrowDown');
    await scrollList(page, P.side, 400);
    await settle(page);
    const place = async () => [await filterOf(page, P), await P.selected(page), await scrollOf(page, P.side), (await listAt(page, P)).on, (await listAt(page, P)).focus];
    const was = await place();
    check('(set-up) a range below a filter bar, in a scrolled list', was, [['file', false, '80 of 80'], fileNo(20, 22), 400, 'file-22.txt', true]);
    for (const [i, name] of ['new-1.bin', 'new-2.bin'].entries()) {
      const lists = await P.lists(app);
      await relist(page, P, '/home/me', { add: [name] });
      await emitJobs(page, [JOB(80 + i, name, 'done', { kind: P === LOCAL ? 'download' : 'upload', remotePath: '/home/me/' + name })]);
      await page.waitForTimeout(1900); // longer than the transfer-done ticker
      yes(`(set-up) file ${i + 1} of the batch lists the folder again`, (await P.lists(app)) > lists);
      was[0][2] = `80 of ${81 + i}`;
      check('the bar, the selection, the scroll position, the current row and the focus stay', await place(), was);
    }
    await press(page, 'F5');
    await settle(page, 250);
    check('F5 keeps them too', await place(), was);
    await press(page, 'Shift+ArrowUp', 'Shift+ArrowUp', 'Shift+ArrowUp');
    check('and the row where the Shift range began', (await listNow(page, P)), ['file-19.txt', fileNo(19, 20)]);
    await press(page, 'Control+f');
    await page.keyboard.type('file-1');
    await press(page, 'F5');
    await settle(page, 250);
    check('F5 while the box is typed in leaves the text and the focus there', [await filterOf(page, P), await page.evaluate((s) => document.activeElement === document.querySelector(s), P.box)],
      [['file-1', false, '10 of 82'], true]);
    check('no page errors', app.errors, []);
  });
}

/// Hidden files: one switch for both lists of every tab, and one setting.
async function scenarioHiddenSwitch(browser, server) {
  const hiddenBtn = (t) => `#sftpPanel-${t || 't1'} .sftp-toolbar .sftp-tb-hidden`;
  const spec = (app) => ({ remote: { '/home/u': ['.ssh/', '.bashrc', 'a.txt'], '/srv': ['.env', 'index.html'] }, local: { '/home/me': ['.config/', 'l.txt'] }, app });
  const ALL = [['.ssh', '.bashrc', 'a.txt'], ['.config', 'l.txt']];
  const DOTLESS = [['a.txt'], ['l.txt']];
  const lists = async (page, t) => [await rowNames(page, t), await localRowNames(page, t)];
  const lit = (page, t) => pressed(page, 'hidden', t);
  const writes = async (app) => (await app.calls('settings_set')).filter((c) => c.args.key === 'sftpShowHidden').map((c) => c.args.value);
  /// The lists of a tab that is not in front: they follow when it is.
  const listsBehind = async (page, t) => {
    await page.evaluate((id) => activateSessionSurface(id), t);
    await settle(page);
    const is = await lists(page, t);
    await page.evaluate(() => activateSessionSurface('t1'));
    await settle(page);
    return is;
  };
  const inSettings = async (page) => {
    await page.evaluate(() => switchView('settings'));
    const row = page.locator('#settingsRows .settings-row').filter({ has: page.locator('.settings-row-title', { hasText: 'Show hidden files' }) });
    return { on: await row.locator('input').isChecked(), text: await row.locator('.settings-row-sub').textContent(), flip: () => row.locator('.settings-toggle').click() };
  };

  for (const [title, stored, want] of [['not set', {}, ALL], ['set to 1', { sftpShowHidden: '1' }, ALL], ['set to 0', { sftpShowHidden: '0' }, DOTLESS]]) {
    await withFiles(browser, server, spec({ settings: stored }), `the setting is ${title}`, async (app) => {
      const { page } = app;
      await openFilesTab(page);
      await openDual(page);
      await settle(page);
      check('both lists follow it', [await lists(page), await lit(page)], [want, want === ALL]);
      const row = await inSettings(page);
      check('and so does Settings', row.on, want === ALL);
      yes('which says what it covers, and no other default', !/by default|per session/.test(row.text) && /both/.test(row.text), row.text);
      check('no page errors', app.errors, []);
    });
  }

  await withFiles(browser, server, spec(), 'the Hidden button', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tabId: 't2', tab: { sftpPath: '/srv' } });
    await openDual(page, 't2'); // saved, so the next tabs open with it
    await openFilesTab(page);
    await settle(page);
    check('(set-up) two tabs show everything', [await lists(page), await lists(page, 't2')], [ALL, [['.env', 'index.html'], ALL[1]]]);
    await page.click(remoteRow('.bashrc'));
    const listed = await listCounts(app);
    await page.click(hiddenBtn());
    await settle(page);
    check('hides them in both lists of both tabs', [await lists(page), await listsBehind(page, 't2')], [DOTLESS, [['index.html'], ['l.txt']]]);
    check('is lit in neither, saves the setting and lists nothing', [await lit(page), await lit(page, 't2'), await writes(app), await listCounts(app, listed)], [false, false, ['0'], { remote: 0, local: 0 }]);
    check('what is hidden is not selected, nor counted', [await tabField(page, 'sftpSelected'), await statusOf(page)],
      [[], '1 file. Total size: 10 B. Not shown: 2']);
    await openFilesTab(page, { tabId: 't3' });
    check('a new tab follows', await rowNames(page, 't3'), ['a.txt']);
    const row = await inSettings(page);
    check('Settings has it', row.on, false);
    await row.flip();
    await settle(page);
    await page.evaluate(() => switchView('connect'));
    await settle(page, 200);
    check('and turned on there, every list shows them again', [await rowNames(page, 't3'), await listsBehind(page, 't2'), await lists(page), await lit(page), await writes(app)],
      [ALL[0], [['.env', 'index.html'], ALL[1]], ALL, true, ['0', '1']]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, { remote: { '/home/u': ['a.txt'], '/srv': ['.env', ...MANY(400)] }, local: HOME_ONLY }, 'the Hidden button, and a tab that is not in front', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tabId: 't2', tab: { sftpPath: '/srv' } });
    await page.evaluate(() => { document.querySelector('#sftpPanel-t2 .sftp-remote .sftp-tablewrap').scrollTop = 6000; });
    await settle(page);
    await openFilesTab(page);
    await page.click(hiddenBtn());
    await settle(page);
    await page.evaluate(() => activateSessionSurface('t2'));
    await settle(page, 200);
    check('it keeps its place, and shows the rows there', await page.evaluate(() => {
      const wrap = document.querySelector('#sftpPanel-t2 .sftp-remote .sftp-tablewrap');
      const box = wrap.getBoundingClientRect();
      const hit = document.elementFromPoint(box.left + 60, box.top + box.height / 2);
      return [Math.round(wrap.scrollTop), !!hit.closest('tr.sftp-entry')];
    }), [6000, true]);
    check('no page errors', app.errors, []);
  });

  // The rows above the current one go, in a list that cannot be scrolled then.
  for (const n of [60, 2000]) {
    const NAMES = [...Array.from({ length: n / 2 }, (_, i) => `.dot-${i}`), ...MANY(n)];
    const row = `file-${n / 2}.txt`;
    await withFiles(browser, server, { remote: { '/home/u': ['a.txt'], '/srv': NAMES }, local: HOME_ONLY }, `the row the user is on in a tab in the back, one of ${n}`, async (app) => {
      const { page } = app;
      const at = () => page.evaluate(() => {
        const wrap = document.querySelector('#sftpPanel-t2 .sftp-remote .sftp-tablewrap');
        const cur = wrap.querySelector('.sftp-cur');
        const r = (cur || wrap).getBoundingClientRect();
        return [cur && cur.dataset.name, !!cur && r.top >= wrap.querySelector('th').getBoundingClientRect().bottom - 1 && r.bottom <= wrap.getBoundingClientRect().bottom + 1];
      });
      await openFilesTab(page, { tabId: 't2', tab: { sftpPath: '/srv' } });
      await page.focus('#sftpPanel-t2 .sftp-remote .sftp-tablewrap');
      await page.keyboard.type(row);
      await settle(page);
      check('(set-up) it is in view', await at(), [row, true]);
      await openFilesTab(page);
      await page.click(hiddenBtn());
      await settle(page);
      await page.evaluate(() => activateSessionSurface('t2'));
      await settle(page, 200);
      check('it is in view again, still selected', [await at(), await tabField(page, 'sftpSelected', 't2')], [[row, true], [row]]);
      check('no page errors', app.errors, []);
    });
  }

  await withFiles(browser, server, spec(), 'a Hidden switch that cannot be saved', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await settle(page);
    await page.evaluate(() => { window.__replies.settings_set = () => new Promise((_, no) => { setTimeout(() => no('Could not save the setting: the database is read-only.'), 100); }); });
    await page.click(hiddenBtn());
    await page.click(hiddenBtn());
    await settle(page, 400);
    check('nothing changes, clicked twice or not', [await lists(page), await lit(page), await page.evaluate(() => state.settings.sftpShowHidden === undefined)], [ALL, true, true]);
    yes('and said', (await toasts(page)).some((t) => /read-only/.test(t)), JSON.stringify(await toasts(page)));
    check('no page errors', app.errors, []);
  });
}

/// The comparison is one of what the two lists show.
async function scenarioCompareShown(browser, server) {
  const F = (name, size) => ({ name, isDir: false, isLink: false, size, modifiedMs: 1700000000000 });
  const spec = {
    remote: { '/home/u': [F('.env', 1), F('.only', 1), F('app.js', 5), F('app.css', 5), F('new.js', 5), 'dir/'] },
    local: { '/home/me': [F('.env', 2), F('app.js', 5), F('app.css', 9), F('old.js', 5), 'dir/'] },
  };
  const marks = (page) => page.evaluate(() => Object.fromEntries(['sftpLocalTbody-t1', 'sftpTbody-t1'].map((id) => [id === 'sftpTbody-t1' ? 'remote' : 'local',
    Object.fromEntries([...document.querySelectorAll(`#${id} tr.sftp-file`)].map((r) => [r.dataset.name, (/sftp-cmp-(\w+)/.exec(r.className) || [])[1] || null]))])));
  const counted = async (page) => (await logOf(page)).filter((l) => l.startsWith('Comparing '));
  await withFiles(browser, server, spec, 'comparing what is shown', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await page.focus(REMOTE.list);
    await press(page, 'Control+o');
    await settle(page);
    check('switched on, it counts both lists, once', await counted(page), ['Comparing the two lists by size: 1 only local, 2 only remote, 2 different, 1 the same']);
    for (let i = 0; i < 3; i++) { await press(page, 'F5'); await settle(page, 200); }
    check('a refresh writes no more lines', (await counted(page)).length, 1);
    check('and keeps the marks', (await marks(page)).remote, { '.env': 'diff', '.only': 'only', 'app.css': 'diff', 'app.js': 'same', 'new.js': 'only' });

    await page.click('#sftpPanel-t1 .sftp-toolbar .sftp-tb-hidden');
    await filterBy(page, REMOTE, '.js');
    await filterBy(page, LOCAL, '.js');
    check('hidden files and filters change the marks at once, with the bars open', await marks(page), { local: { 'app.js': 'same', 'old.js': 'only' }, remote: { 'app.js': 'same', 'new.js': 'only' } });
    check('without a line in the log', (await counted(page)).length, 1);
    await page.focus(REMOTE.list);
    await press(page, 'Control+o');
    await settle(page);
    check('another mode counts what is shown', (await counted(page)).slice(1), ['Comparing the two lists by time: 1 only local, 1 only remote, 0 different, 1 the same']);
    await press(page, 'Escape');
    check('a filter that is closed brings its rows back marked', (await marks(page)).remote, { 'app.css': 'only', 'app.js': 'same', 'new.js': 'only' });
    await press(page, 'Control+o');
    await settle(page);
    check('switched off nothing is counted or marked', [(await counted(page)).length, Object.values((await marks(page)).remote)], [2, [null, null, null]]);
    check('no page errors', app.errors, []);
  });
}

/// The keys of the panel's switches, and where they are not the panel's.
async function scenarioSwitchKeys(browser, server) {
  const spec = { remote: { '/home/u': ['a.txt', 'b.txt'], '/home': ['u/'] }, local: { '/home/me': ['l1.txt'] } };
  /// What the keys switch: comparison, synchronized browsing, the two calls of
  /// the queue, the filter bars and the search bar.
  const now = async (app) => {
    const { page } = app;
    return Object.assign(await page.evaluate(() => ({
      compare: sftpCmpModeOf('t1'), sync: sftpSyncIsOn('t1'), search: !document.getElementById('sftpSearchBar-t1').hidden,
    })), {
      bars: [await filterOf(page, LOCAL), await filterOf(page, REMOTE)].filter(Boolean).length,
      paused: await app.count('sftp_queue_pause_all'), resumed: await app.count('sftp_queue_resume_all'),
    });
  };
  const OFF = { compare: null, sync: false, search: false, bars: 0, paused: 0, resumed: 0 };
  const held = async (page, chord) => {
    const [key, mod] = chord.split('+').reverse();
    if (mod) await page.keyboard.down(mod);
    for (let i = 0; i < 4; i++) await page.keyboard.down(key);
    await page.keyboard.up(key);
    if (mod) await page.keyboard.up(mod);
    await settle(page);
  };

  await withFiles(browser, server, spec, 'Ctrl+O, Ctrl+Y, Ctrl+P and F3', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await page.click(remoteRow('a.txt'));
    const modes = [];
    for (let i = 0; i < 3; i++) { await press(page, 'Control+o'); await settle(page); modes.push((await now(app)).compare); }
    check('Ctrl+O compares by size, by time, and stops, as the button', modes, ['size', 'mtime', null]);
    await held(page, 'Control+o');
    check('held, it counts once', (await now(app)).compare, 'size');
    await press(page, 'Control+o', 'Control+o');
    await settle(page);
    await press(page, 'Control+y');
    await settle(page);
    check('Ctrl+Y is synchronized browsing, and compares no more', await now(app), { ...OFF, sync: true });
    await held(page, 'Control+y');
    check('held, it counts once', (await now(app)).sync, false);
    await press(page, 'Control+Shift+B');
    await settle(page);
    check('Ctrl+Shift+B does nothing any more', await now(app), OFF);
    await press(page, 'Meta+y', 'Meta+o');
    await settle(page);
    check('Cmd does the same', [(await now(app)).sync, (await now(app)).compare], [true, 'size']);
    await press(page, 'Meta+y', 'Meta+o', 'Meta+o');
    await settle(page);

    await press(page, 'Control+p');
    await settle(page);
    check('Ctrl+P with nothing to pause or resume says what the button says', [await now(app), (await toasts(page)).pop()], [OFF, 'Nothing paused to resume.']);
    for (const [state, pausedBy, resumedBy] of [['active', 1, 0], ['queued', 1, 0], ['paused', 0, 1]]) {
      await emitJobs(page, [JOB(1, 'x.bin', state), JOB(2, 'y.bin', 'paused'), JOB(3, 'z.bin', 'done')]);
      const was = await now(app);
      await held(page, 'Control+p');
      const is = await now(app);
      check(`with a transfer that is ${state} it ${pausedBy ? 'pauses' : 'resumes'} all, held or not`, [is.paused - was.paused, is.resumed - was.resumed], [pausedBy, resumedBy]);
    }

    const inBox = () => page.evaluate(() => document.activeElement.id === 'sftpSearchInput-t1');
    await page.click(localRow('l1.txt'));
    await held(page, 'F3');
    check('F3 opens the search bar, with the focus in its box', [(await now(app)).search, await inBox()], [true, true]);
    await page.keyboard.type('abc');
    await page.click(localRow('l1.txt'));
    await press(page, 'F3');
    check('F3 again goes back to the box and keeps the bar', [(await now(app)).search, await inBox(), await allSelected(page, 'sftpSearchInput-t1')], [true, true, true]);
    await press(page, 'Escape');
    check('Escape closes it, and the list used before has the focus', [(await now(app)).search, (await listAt(page, LOCAL)).focus], [false, true]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'where these keys are not the panel\'s', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await page.evaluate(() => {
      window.__left = [];
      window.addEventListener('keydown', (ev) => { setTimeout(() => { if (!ev.defaultPrevented) window.__left.push(ev.key); }, 0); }, true);
    });
    const nothing = async (title, want = OFF) => {
      await page.evaluate(() => { window.__left = []; });
      await press(page, 'F3', 'Control+p', 'Control+o', 'Control+y', 'Control+f');
      await settle(page);
      check(title, await now(app), want);
      check('and the webview does not search, print or open a file', (await page.evaluate(() => window.__left)).filter((k) => !['Control', 'y'].includes(k)), []);
    };
    await page.focus('#sftpPath-t1');
    await focusIs(page, 'sftpPath-t1');
    await nothing('a path box');
    await page.click(remoteRow('a.txt'));
    await press(page, 'Control+f');
    await nothing('the box of the filter bar', { ...OFF, bars: 1 });
    await press(page, 'Escape');
    await page.evaluate(() => { window.__answer = confirmModal('Sure?', 'Something else is being asked', 'OK'); });
    await focusIs(page, 'confirmCancelBtn');
    await nothing('a dialog');
    await press(page, 'Escape');
    await page.click(remoteRow('a.txt'), { button: 'right' });
    await nothing('a menu');
    yes('which stays open', (await menuItems(page)) !== null);
    await press(page, 'Escape');
    await page.evaluate(() => switchView('keys'));
    await page.evaluate(() => document.activeElement && document.activeElement.blur());
    await nothing('another view');
    await page.evaluate(() => switchView('connect'));
    await page.evaluate(() => {
      state.sessions.get('t1').mode = 'split';
      activateSessionSurface('t1');
      for (const [tag, id] of [['textarea', 'shellStandIn'], ['div', 'shellPart']]) {
        const n = document.createElement(tag);
        n.id = id;
        n.tabIndex = 0;
        document.getElementById('terminalBody').appendChild(n);
      }
    });
    for (const id of ['shellStandIn', 'shellPart']) { await page.focus('#' + id); await nothing('the terminal in Split'); }
    await page.focus('#sftpPanel-t1 .sftp-toolbar button');
    await press(page, 'Control+o', 'Control+y');
    await settle(page);
    check('from a button of the panel they work', [(await now(app)).compare, (await now(app)).sync], ['size', true]);
    await page.evaluate(() => { window.__left = []; });
    await press(page, 'Alt+ArrowLeft', 'Alt+ArrowRight');
    await settle(page);
    check('Alt+Left and Alt+Right are no history keys there', (await page.evaluate(() => window.__left)).filter((k) => k !== 'Alt'), []);
    check('no page errors', app.errors, []);
  });
}

/// Alt with an arrow key, in a list.
async function scenarioListAltKeys(browser, server, P) {
  const L = (name) => ({ name, isDir: false, isLink: true, size: 7, modifiedMs: 1700000000000, permissions: 0o120777, uid: 0, gid: 0 });
  const spec = specFor(P, { '/home/me': ['docs/', L('lnk'), 'a.txt', 'b.txt'], '/home/me/docs': ['in-docs.txt'], '/home/me/lnk': ['in-link.txt'], '/home': ['me/'] });
  await withFiles(browser, server, spec, 'Alt with the arrow keys', async (app) => {
    const { page } = app;
    await openList(page, P);
    await page.evaluate(() => { window.__replies.sftp_resolve_link = { ok: true, isDir: true, broken: false }; });
    await page.click(P.row('a.txt'));
    await press(page, 'Alt+ArrowRight');
    await settle(page);
    check('Alt+Right on a file does nothing', [await P.folder(page), await queueAdds(app)], ['/home/me', []]);
    await page.click(P.row('docs'));
    await page.click(P.row('b.txt'), { modifiers: ['Control'] });
    await press(page, 'Control+Home', 'Control+ArrowDown', 'Alt+ArrowRight');
    await settle(page);
    check('it opens the folder the keyboard is on, whatever is selected', [await P.folder(page), await queueAdds(app)], ['/home/me/docs', []]);
    await press(page, 'Alt+ArrowLeft');
    await settle(page);
    check('Alt+Left goes up, back on that folder', [await P.folder(page), await listNow(page, P)], ['/home/me', ['docs', []]]);
    await page.click(P.row('lnk'));
    await press(page, 'Alt+ArrowRight');
    await settle(page);
    check('Alt+Right opens a link to a folder', await P.folder(page), '/home/me/lnk');
    await page.keyboard.down('Alt');
    for (let i = 0; i < 4; i++) { await page.keyboard.down('ArrowLeft'); await settle(page, 60); }
    await page.keyboard.up('ArrowLeft');
    await page.keyboard.up('Alt');
    await settle(page);
    check('held, Alt+Left goes up once', await P.folder(page), '/home/me');
    await page.click(P.row('a.txt'));
    await press(page, 'Control+Space', 'Alt+ArrowDown');
    await settle(page, 300);
    check('Alt+Down with nothing selected sends nothing, the row the keyboard is on neither', [await listNow(page, P), await queueAdds(app)], [['a.txt', []], []]);
    await page.click(P.row('a.txt'));
    await page.click(P.row('b.txt'), { modifiers: ['Control'] });
    await press(page, 'Alt+ArrowDown');
    await settle(page, 300);
    check('it sends the selection', (await P.sent(app)).map((b) => b.sort()), [['/home/me/a.txt', '/home/me/b.txt']]);
    await page.click(P.row('docs'));
    await press(page, 'Alt+ArrowDown');
    await settle(page, 300);
    check('one folder too, which Enter would open', [(await P.sent(app))[1], await P.folder(page)], [['/home/me/docs'], '/home/me']);
    check('no page errors', app.errors, []);
  });
}

/// Menus and tooltips name the keys.
async function scenarioKeysShown(browser, server) {
  const spec = { remote: { '/home/u': ['docs/', 'a.txt', 'b.txt'], '/home': ['u/'] }, local: { '/home/me': ['ldir/', 'l.txt'], '/home': ['me/'] } };
  /// The keys of the open menu, by item, as they are drawn at the right end.
  const keys = (page) => page.evaluate(() => {
    const menu = document.getElementById('keyConnectMenu');
    return Object.fromEntries([...menu.querySelectorAll('.ctx-item')].map((b) => {
      const drawn = getComputedStyle(b, '::after').content;
      return [b.textContent.trim(), /^"/.test(drawn) ? [/^"([^"]*)"/.exec(drawn)[1], b.getAttribute('aria-keyshortcuts')] : null];
    }).filter(([, k]) => k));
  });
  await withFiles(browser, server, spec, 'the keys in the menus', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    const menuKeys = async (sel) => { await page.click(sel, { button: 'right' }); const k = await keys(page); await press(page, 'Escape'); return k; };
    const SEND = ['Alt+Down', 'Alt+ArrowDown'], F2 = ['F2', 'F2'], DEL = ['Del', 'Delete'], F5 = ['F5', 'F5'], FIND = ['Ctrl+F', 'Control+F'];
    check('a remote file', await menuKeys(remoteRow('a.txt')), { Download: SEND, 'Rename...': F2, Delete: DEL, 'Select all': ['Ctrl+A', 'Control+A'] });
    check('a local folder', await menuKeys(localRow('ldir')), { Open: ['Enter', 'Enter'], 'Upload folder': SEND, 'Rename...': F2, Delete: DEL, Refresh: F5 });
    check('the remote folder shown', await menuKeys(REMOTE.up), { 'Parent directory': ['Backspace', 'Backspace'], 'Filter...': FIND, Refresh: F5 });
    check('the local folder shown', await menuKeys(LOCAL.up), { 'Parent directory': ['Backspace', 'Backspace'], 'Filter...': FIND, Refresh: F5 });
    await page.click(remoteRow('a.txt'));
    await page.click(remoteRow('b.txt'), { modifiers: ['Control'] });
    check('several files: F2 renames one only', Object.keys(await menuKeys(remoteRow('b.txt'))), ['Download 2 items', 'Delete 2 items', 'Select all']);
    for (const P of PANES) {
      await page.click(P.up, { button: 'right' });
      await clickMenuItem(page, 'Filter...');
      const opened = async () => [await filterOf(page, P) !== null, await page.evaluate((s) => document.activeElement === document.querySelector(s), P.box)];
      check(`Filter... opens the bar of the ${P.side} list, with the focus in its box`, await opened(), [true, true]);
      await press(page, 'Escape', 'Home', 'Shift+F10');
      for (let i = (await menuItems(page)).indexOf('Filter...'); i > 0; i--) await press(page, 'ArrowDown');
      for (let i = 0; i < 3; i++) await page.keyboard.down('Enter'); // the key repeats
      await page.keyboard.up('Enter');
      check('chosen with a held Enter too', await opened(), [true, true]);
      await press(page, 'Escape');
    }
    await page.click('#sftpPanel-t1 .sftp-tb-more');
    check('More', await keys(page), { 'Search keys, servers and actions...': ['Ctrl+K', 'Control+K'] });
    await press(page, 'Escape');
    await page.evaluate(() => openMenu({ x: 300, y: 300 }, [{ label: 'Plain', icon: 'x', onSelect: () => {} }], { label: 'Another menu' }));
    check('a menu that names no key is as before', await keys(page), {});
    await press(page, 'Escape');
    // Such a webview drops the second declaration, and would draw no key.
    yes('a webview that knows no text alternative of content draws them too', /\.ctx-item\[data-key\]::after \{\s*content: attr\(data-key\);/.test(
      await page.evaluate(async () => (await fetch('styles.css')).text())));
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'the keys in the tooltips', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await emitJobs(page, [JOB(1, 'x.bin', 'active')]);
    const titles = () => page.evaluate(() => Object.fromEntries([
      ...document.querySelectorAll('#sftpPanel-t1 .sftp-toolbar button, #sftpPanel-t1 .sftp-panehead button, .sftp-queueall button'),
    ].map((b) => [b.textContent.trim(), (/\(((?:Ctrl\+|Alt\+)?\w+)\)/.exec(b.title) || [])[1]]).filter(([, k]) => k)));
    const NAMED = { Refresh: 'F5', Pause: 'Ctrl+P', Filter: 'Ctrl+F', Compare: 'Ctrl+O', Sync: 'Ctrl+Y', Search: 'F3', 'Pause all': 'Ctrl+P' };
    check('the buttons name them', await titles(), NAMED);
    const resume = page.locator('.sftp-queueall button', { hasText: 'Resume all' });
    check('Resume all says when the key is for it', [/\(Ctrl\+P when none runs or waits\)$/.test(await resume.getAttribute('title')), await resume.getAttribute('aria-keyshortcuts')], [true, null]);
    await page.focus(REMOTE.list);
    await press(page, 'Control+o', 'Control+y');
    await settle(page);
    check('(set-up) Compare and Sync are on', [await pressed(page, 'compare'), await pressed(page, 'sync')], [true, true]);
    check('also while they are on', await titles(), NAMED);
    await emitJobs(page, [JOB(1, 'x.bin', 'paused')]);
    check('and on Resume, which Pause has become', (await titles()).Resume, 'Ctrl+P');
    check('no page errors', app.errors, []);
  });
}

/// A rename sends the name as typed, and nothing when it was not changed.
async function scenarioRenameAsTyped(browser, server, P) {
  const spec = specFor(P, { '/home/me': ['tail ', ' head', 'two\nlines', 'a.txt'], '/home': ['me/'] });
  await withFiles(browser, server, spec, 'names with spaces at their ends', async (app) => {
    const { page } = app;
    await openList(page, P);
    const rename = async (from, to) => {
      const n = (await P.renamed(app)).length;
      await rowEvent(page, 'click', from, { local: P === LOCAL });
      await page.focus(P.list);
      await press(page, 'F2');
      await focusIs(page, 'promptInput');
      if (to !== undefined) await page.fill('#promptInput', to);
      await press(page, 'Enter');
      await settle(page);
      return (await P.renamed(app)).slice(n);
    };
    for (const name of ['tail ', ' head', 'two\nlines', 'a.txt']) check(`${JSON.stringify(name)} confirmed as it is sends nothing`, await rename(name), []);
    check('without its last space it is another name', await rename('tail ', 'tail'), [['/home/me/tail ', '/home/me/tail']]);
    check('and a name is sent as it was typed', await rename('a.txt', ' b.txt '), [['/home/me/a.txt', '/home/me/ b.txt ']]);
    check('a name of nothing but spaces is none', await rename(' head', '   '), []);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'a prompt that is open when an earlier rename finishes', async (app) => {
    const { page } = app;
    const cmd = P === LOCAL ? 'sftp_local_rename' : 'sftp_rename';
    await openList(page, P);
    await page.click(P.row('a.txt'));
    await hold(page, cmd);
    await press(page, 'F2');
    await focusIs(page, 'promptInput');
    await page.fill('#promptInput', 'b.txt');
    await press(page, 'Enter', 'F2');
    await focusIs(page, 'promptInput');
    await letGo(page, cmd);
    await settle(page);
    await press(page, 'Enter');
    await settle(page);
    check('confirmed as it is, it sends nothing', await P.renamed(app), [['/home/me/a.txt', '/home/me/b.txt']]);
    check('no page errors', app.errors, []);
  });
}

/// A local rename whose listing fails or never comes: the list has the new name.
async function scenarioLocalRenameShown(browser, server) {
  for (const [title, trouble] of [
    ['never answers', () => { window.__fs.holds['/home/me'] = { promise: new Promise(() => {}) }; }],
    ['fails', () => { window.__fs.errors['/home/me'] = 'read_dir failed: Input/output error (os error 5)'; }],
  ]) {
    await withFiles(browser, server, specFor(LOCAL, { '/home/me': ['a.txt', 'm.txt', 'z.txt'], '/home': ['me/'] }), `a local rename, and a listing after it that ${title}`, async (app) => {
      const { page } = app;
      await openList(page, LOCAL);
      await page.click(localRow('a.txt'));
      await page.evaluate(trouble);
      await press(page, 'F2');
      await waitVisible(page, '#promptModal');
      await page.fill('#promptInput', 'zz.txt');
      await press(page, 'Enter');
      await settle(page, 200);
      check('the list has the new name in its place, still selected', [await localRowNames(page), await listNow(page, LOCAL)], [['m.txt', 'z.txt', 'zz.txt'], ['zz.txt', ['zz.txt']]]);
      await press(page, 'Enter');
      await settle(page, 300);
      check('and the next action is about that file', await LOCAL.sent(app), [['/home/me/zz.txt']]);
      await press(page, 'Delete');
      await waitVisible(page, '#deleteModal');
      check('Delete too', plain(await page.textContent('#deleteMessage')), LOCAL.asks(['zz.txt']));
      check('no page errors', app.errors, []);
    });
  }
}

/// After a folder chosen in the drop-down of the path box the keyboard is in the
/// list.
async function scenarioPathFocus(browser, server) {
  await withFiles(browser, server, { remote: { '/home/u': ['a.txt'], '/home': ['u/'], '/': ['home/'] }, local: HOME_ONLY }, 'the focus after a choice in the drop-down', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const above = async (path) => { await page.click(REMOTE.before); await clickMenuItem(page, path); };
    await above('/home');
    await settle(page);
    check('it is in the list, on the folder the user came from', [await tabField(page, 'sftpPath'), (await listAt(page, REMOTE)).focus, (await listAt(page, REMOTE)).on], ['/home', true, 'u']);
    await page.focus('#sftpPath-t1');
    await press(page, 'Alt+ArrowDown', 'Enter');
    await settle(page);
    check('by key as well', [await tabField(page, 'sftpPath'), (await listAt(page, REMOTE)).focus], ['/', true]);
    await typePath(page, '/nowhere');
    await settle(page);
    check('a typed path leaves it there too, opened or not', [await tabField(page, 'sftpPath'), (await listAt(page, REMOTE)).focus], ['/', true]);
    check('no page errors', app.errors, []);
  });
}

/// The answers of a file in the file-exists dialog are one named group.
async function scenarioExistsGroups(browser, server) {
  await withFiles(browser, server, { remote: { '/home/u': ['a.txt', '\u202Eb.txt'] }, local: { '/home/me': ['a.txt', '\u202Eb.txt'] } }, 'the answers of each file', async (app) => {
    const { page } = app;
    await openList(page, LOCAL, '/home/u');
    await press(page, 'ArrowDown', 'Shift+ArrowDown', 'Enter');
    await waitVisible(page, '#conflictModal');
    const groups = await page.locator('#conflictModal').getByRole('radiogroup').count();
    const named = [];
    for (const name of ['a.txt', '<U+202E>b.txt']) named.push(await page.locator('#conflictModal').getByRole('radiogroup', { name, exact: true }).getByRole('radio').count());
    check('are a group with its name, spelled out', [groups, named], [2, [6, 6]]);
    await press(page, 'Escape');
    check('no page errors', app.errors, []);
  });
}

/// Links on the server: with the folders, and looked up when one is opened.
async function scenarioRemoteLinks(browser, server) {
  const L = (name) => ({ name, isDir: false, isLink: true, size: 7, modifiedMs: 1700000000000, permissions: 0o120777, uid: 0, gid: 0 });
  const spec = {
    remote: {
      '/home/me': ['docs/', 'beta/', L('current'), L('other'), L('conf'), L('gone'), 'a.txt', 'z.txt'], '/home/me/current': ['in-current.txt'], '/home/me/other': [],
      '/home/me/docs': [L('gone')], '/home/me/beta': [], '/home': ['me/'],
    },
    local: { '/home/me': ['current/', 'docs/', 'beta/'], '/home/me/current': [], '/home/me/docs': [], '/home/me/beta': [], '/home': ['me/'] },
  };
  /// What sftp_resolve_link answers; a path in __linkHolds waits until let go.
  const setUp = (page) => page.evaluate(() => {
    window.__linkHolds = {};
    window.__replies.sftp_resolve_link = async (a) => {
      const hold = window.__linkHolds[a.path];
      if (hold) await hold.promise;
      const name = a.path.split('/').pop();
      if (name === 'current' || name === 'other') return { ok: true, isDir: true, broken: false };
      return name === 'conf' ? { ok: true, isDir: false, broken: false } : { ok: true, isDir: false, broken: true };
    };
  });
  const holdLink = (page, name) => page.evaluate((p) => {
    let release;
    window.__linkHolds[p] = { promise: new Promise((r) => { release = r; }), release };
    const cache = state.sessions.get('t1')._linkCache;
    if (cache) cache.clear();
  }, '/home/me/' + name);
  const letLink = (page, name) => page.evaluate((p) => { window.__linkHolds[p].release(); delete window.__linkHolds[p]; }, '/home/me/' + name);
  const enter = async (page, name) => { await page.click(remoteRow(name)); await press(page, 'Enter'); };
  const paths = async (page) => [await tabField(page, 'sftpPath'), await tabField(page, 'localPath')];

  await withFiles(browser, server, { remote: spec.remote, local: HOME_ONLY }, 'links in the remote list', async (app) => {
    const { page } = app;
    await openList(page, REMOTE);
    await setUp(page);
    check('they stand with the folders, marked', [await listRows(page, REMOTE), await page.locator('#sftpTbody-t1 .sftp-eicon.is-link').count()],
      [['..', 'beta', 'conf', 'current', 'docs', 'gone', 'other', 'a.txt', 'z.txt'], 4]);
    await page.click(REMOTE.head('name'));
    check('also when the order is reversed', await listRows(page, REMOTE), ['..', 'z.txt', 'a.txt', 'other', 'gone', 'docs', 'current', 'conf', 'beta']);
    await page.click(REMOTE.head('name'));
    check('none is looked up to draw the list', await app.count('sftp_resolve_link'), 0);

    await page.dblclick(remoteRow('current'));
    await settle(page);
    check('a double-click opens one to a folder', [await tabField(page, 'sftpPath'), await listRows(page, REMOTE)], ['/home/me/current', ['..', 'in-current.txt']]);
    await press(page, 'Backspace');
    await settle(page);
    check('Backspace comes back to the link', [await tabField(page, 'sftpPath'), await listNow(page, REMOTE)], ['/home/me', ['current', []]]);
    await press(page, 'Enter');
    await settle(page);
    check('Enter opens it, though it is not selected', await tabField(page, 'sftpPath'), '/home/me/current');
    await press(page, 'Backspace');
    await settle(page);

    await enter(page, 'conf');
    await settle(page, 250);
    check('Enter downloads one to a file when it is selected', [await REMOTE.sent(app), await tabField(page, 'sftpPath')], [[['/home/me/conf']], '/home/me']);
    await press(page, 'Control+Space', 'Enter');
    await settle(page, 250);
    check('and not when it is not', [await listNow(page, REMOTE), (await queueAdds(app)).length], [['conf', []], 1]);
    yes('which is said', /conf.*leads to a file/.test((await toasts(page)).pop()), JSON.stringify(await toasts(page)));
    await page.dblclick(remoteRow('conf'));
    await settle(page, 250);
    check('a double-click downloads it', (await REMOTE.sent(app)).slice(1), [['/home/me/conf']]);

    await page.dblclick(remoteRow('gone'));
    await settle(page, 250);
    check('one that leads nowhere says so', plain((await toasts(page)).pop()), '"gone" is a broken symlink - its target doesn\'t exist.');
    check('and is marked, and not sent', [await page.locator(remoteRow('gone') + ' .sftp-eicon.broken').count(), (await queueAdds(app)).length], [1, 2]);
    await page.click(remoteRow('current'));
    await page.click(remoteRow('docs'), { modifiers: ['Control'] });
    await page.click(remoteRow('a.txt'), { modifiers: ['Control'] });
    await press(page, 'Enter');
    await settle(page, 250);
    check('in a larger selection it goes along, and nothing is opened', [(await REMOTE.sent(app)).pop().sort(), await tabField(page, 'sftpPath')],
      [['/home/me/a.txt', '/home/me/current', '/home/me/docs'], '/home/me']);
    await page.click(remoteRow('current'), { button: 'right' });
    check('its menu has no Open', (await menuItems(page)).filter((l) => l === 'Open'), []);
    await press(page, 'Escape');
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'a slow link in the remote list, and what is asked for after it', async (app) => {
    const { page } = app;
    await openList(page, REMOTE);
    await setUp(page);
    for (const sync of [false, true]) {
      if (sync) await page.evaluate(() => sftpSyncToggle('t1'));
      const on = sync ? ', with synchronized browsing' : '';
      for (const [what, go, slow, end] of [
        ['a folder', () => enter(page, 'beta'), '/home/me/beta', '/home/me/beta'],
        ['the way up', () => press(page, 'Backspace'), '/home', '/home'],
        ['a typed path', () => typePath(page, '/home/me/docs'), '/home/me/docs', '/home/me/docs'],
      ]) {
        await page.evaluate(() => { state.sessions.get('t1')._dirCache.clear(); return refreshSftpPanel('t1', { path: '/home/me', localPath: '/home/me' }); });
        await settle(page);
        await holdLink(page, 'current');
        await holdPath(page, slow);
        await enter(page, 'current');
        await go();
        await letLink(page, 'current');
        await settle(page);
        await letPath(page, slow);
        await settle(page, 200);
        check(`${what} is where it goes${on}`, await tabField(page, 'sftpPath'), end);
      }
    }
    await page.evaluate(() => refreshSftpPanel('t1', { path: '/home/me', localPath: '/home/me' }));
    await settle(page);
    await page.evaluate(() => sftpSyncToggle('t1'));

    await holdLink(page, 'current');
    await enter(page, 'current');
    await enter(page, 'other');
    await letLink(page, 'current');
    await settle(page, 200);
    check('a second link is', await tabField(page, 'sftpPath'), '/home/me/other');
    await press(page, 'Backspace');
    await settle(page);
    await holdLink(page, 'current');
    await enter(page, 'current');
    await press(page, 'F5');
    await settle(page, 200);
    await letLink(page, 'current');
    await settle(page, 200);
    check('a refresh meanwhile does not call it off', await tabField(page, 'sftpPath'), '/home/me/current');

    // The other way round: the link is the later choice.
    await press(page, 'Backspace');
    await settle(page);
    await page.evaluate(() => state.sessions.get('t1')._dirCache.clear());
    await holdPath(page, '/home/me/docs');
    await holdLink(page, 'current');
    await enter(page, 'docs');
    await enter(page, 'current');
    await letPath(page, '/home/me/docs');
    await settle(page);
    await letLink(page, 'current');
    await settle(page, 200);
    check('a link chosen while a folder opens is where it ends', await tabField(page, 'sftpPath'), '/home/me/current');

    // A file, or a broken link, in a folder that was left.
    await press(page, 'Backspace');
    await settle(page);
    const sent = (await queueAdds(app)).length;
    await holdLink(page, 'conf');
    await enter(page, 'conf');
    await REMOTE.go(page, '/home/me/docs');
    await letLink(page, 'conf');
    await settle(page, 300);
    check('a file it leads to is downloaded from where it was', [(await REMOTE.sent(app)).slice(sent), await tabField(page, 'sftpPath')], [[['/home/me/conf']], '/home/me/docs']);
    await REMOTE.go(page, '/home/me');
    await holdLink(page, 'conf');
    await enter(page, 'conf');
    await LOCAL.go(page, '/home/me/docs');
    await letLink(page, 'conf');
    await settle(page, 300);
    check('and to the folder shown on this computer then', [(await REMOTE.pairs(app)).slice(sent + 1), await tabField(page, 'localPath')], [[[['/home/me/conf', '/home/me/conf']]], '/home/me/docs']);
    await LOCAL.go(page, '/home/me');
    await holdLink(page, 'gone');
    await enter(page, 'gone');
    await REMOTE.go(page, '/home/me/docs');
    await letLink(page, 'gone');
    await settle(page, 200);
    check('a broken one does not mark a link of the same name elsewhere', await page.locator(remoteRow('gone') + ' .sftp-eicon.broken').count(), 0);

    await REMOTE.go(page, '/home/me');
    await holdLink(page, 'current');
    await enter(page, 'current');
    const said = (await toasts(page)).length;
    await page.evaluate(() => { window.__replies.sftp_resolve_link = async () => { throw 'Session closed.'; }; window.onSessionClosed('t1'); });
    await letLink(page, 'current');
    await settle(page, 200);
    check('of a session that ended nothing is opened or said', [await tabField(page, 'sftpPath'), (await toasts(page)).slice(said)], ['/home/me', []]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'a remote link and synchronized browsing', async (app) => {
    const { page } = app;
    await openList(page, REMOTE);
    await setUp(page);
    await page.evaluate(() => sftpSyncToggle('t1'));
    await enter(page, 'current');
    await settle(page, 250);
    check('both sides enter it', await paths(page), ['/home/me/current', '/home/me/current']);
    await press(page, 'Backspace');
    await settle(page, 250);
    check('and come back', [await paths(page), await listNow(page, REMOTE)], [['/home/me', '/home/me'], ['current', []]]);
    // The folder on this computer is looked for first, which can take a while.
    await page.evaluate(() => state.sessions.get('t1')._dirCache.clear());
    await holdPath(page, '/home/me/docs');
    await enter(page, 'docs');
    await enter(page, 'beta');
    await settle(page);
    await letPath(page, '/home/me/docs');
    await settle(page, 250);
    check('a folder chosen after a slow one is where both sides go', await paths(page), ['/home/me/beta', '/home/me/beta']);
    await press(page, 'Backspace');
    await settle(page, 250);
    await enter(page, 'other');
    await settle(page, 250);
    check('without such a folder on this computer only the remote side goes', await paths(page), ['/home/me/other', '/home/me']);
    yes('and the pause is said', (await toasts(page)).some((t) => /sync paused/.test(t)), JSON.stringify(await toasts(page)));
    check('no page errors', app.errors, []);
  });
}

/// What sorting the remote list has over the local one.
async function scenarioRemoteSort(browser, server) {
  const F = (name, o) => Object.assign({ name, isDir: false, isLink: false, size: 1, modifiedMs: 1700000000000, permissions: 0o100644, uid: 1000, gid: 1000 }, o);
  const spec = {
    remote: { '/home/me': [F('b.txt', { permissions: 0o100600, uid: 0, gid: 5 }), F('a.txt', { permissions: 0o100755, uid: 0, gid: 3 }), F('c.txt', { permissions: null, uid: null, gid: null }),
      F('d10', { isDir: true, size: 4096, permissions: 0o40700 }), F('d9', { isDir: true, size: 12288, permissions: 0o40700 }), F('lnk', { isLink: true, size: 0, permissions: 0o120777, uid: 33 })] },
    local: HOME_ONLY,
  };
  await withFiles(browser, server, spec, 'the columns of the remote list', async (app) => {
    const { page } = app;
    await openList(page, REMOTE);
    const by = async (key) => { await page.click(REMOTE.head(key)); return listRows(page, REMOTE); };
    check('by permissions, one that is not known first', await by('permissions'), ['..', 'd9', 'd10', 'lnk', 'c.txt', 'b.txt', 'a.txt']);
    check('by owner: the user, then the group', await by('owner'), ['..', 'lnk', 'd9', 'd10', 'c.txt', 'a.txt', 'b.txt']);
    check('and reversed', await by('owner'), ['..', 'b.txt', 'a.txt', 'c.txt', 'd10', 'd9', 'lnk']);
    check('by size, the folders by name: theirs is not shown', await by('size'), ['..', 'c.txt', 'b.txt', 'a.txt', 'lnk', 'd10', 'd9']);
    const heads = [await keysOf(page, 'remote')];
    for (let i = 0; i < 2; i++) { await onTitleMenu(page, 'remote', 'size', 'Owner'); heads.push(await keysOf(page, 'remote')); }
    check('a hidden column is there to sort by when it comes back', [heads, await by('owner')],
      [[['name', 'size', 'modified', 'permissions', 'owner'], ['name', 'size', 'modified', 'permissions'], ['name', 'size', 'modified', 'permissions', 'owner']], ['..', 'b.txt', 'a.txt', 'c.txt', 'd10', 'd9', 'lnk']]);
    check('no page errors', app.errors, []);
  });

  const deep = { remote: { '/': ['srv/', 'usr/'], '/srv': ['a/', 'b/'], '/srv/b': ['c/'], '/srv/b/c': ['x.txt'] }, local: HOME_ONLY };
  await withFiles(browser, server, deep, 'up more than one folder at once', async (app) => {
    const { page } = app;
    await openList(page, REMOTE, '/srv/b/c');
    const above = async (path) => { await page.click(REMOTE.before); await clickMenuItem(page, path); };
    await above('/srv');
    await settle(page);
    check('from the drop-down: on the folder on the way back', [await tabField(page, 'sftpPath'), await listNow(page, REMOTE)], ['/srv', ['b', []]]);
    await REMOTE.go(page, '/srv/b/c');
    await above('/');
    await settle(page);
    check('at the root as well, which has no ".."', [await listRows(page, REMOTE), await listNow(page, REMOTE)], [['srv', 'usr'], ['srv', []]]);
    await REMOTE.go(page, '/srv/b');
    await REMOTE.go(page, '/usr');
    check('a folder that cannot be opened changes nothing', [await tabField(page, 'sftpPath'), await listNow(page, REMOTE)], ['/srv/b', ['..', []]]);
    check('no page errors', app.errors, []);
  });
}

/// F6 and F7: to the path boxes, and to the other list.
async function scenarioPanelKeys(browser, server) {
  const spec = { remote: { '/home/u': ['a.txt', 'b.txt'], '/home': ['u/'] }, local: { '/home/me': ['l1.txt'] } };
  /// Where the focus is: a list, a path box, or something else.
  const where = (page) => page.evaluate(({ l, r }) => {
    const a = document.activeElement;
    return a === document.querySelector(l) ? 'local list' : a === document.querySelector(r) ? 'remote list'
      : { 'sftpPath-t1': 'remote path', 'sftpLocalPath-t1': 'local path' }[a.id] || a.id || a.localName;
  }, { l: LOCAL.list, r: REMOTE.list });
  const after = async (page, ...keys) => { const seen = []; for (const k of keys) { await press(page, k); seen.push(await where(page)); } return seen; };

  await withFiles(browser, server, spec, 'F7 and F6 with both panes open', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await page.click(remoteRow('b.txt'));
    check('F7 goes to the other list, and back', await after(page, 'F7', 'F7', 'F7'), ['local list', 'remote list', 'local list']);
    check('each keeps its row and selection', [await listNow(page, REMOTE), await listNow(page, LOCAL)], [['b.txt', ['b.txt']], ['..', []]]);
    await page.focus('#sftpPanel-t1 .sftp-toolbar button');
    check('from a button above them F7 goes to the remote one', await after(page, 'F7'), ['remote list']);
    check('F6 goes to the path boxes in turn', await after(page, 'F6', 'F6', 'F6', 'F6'), ['remote path', 'local path', 'remote path', 'local path']);
    await press(page, 'F6');
    check('and to be edited when it is its turn, all of it selected', [await page.inputValue('#sftpPath-t1'), await allSelected(page, 'sftpPath-t1')], ['/home/u', true]);
    check('F7 in a path box goes to the list of the other side', [await after(page, 'F7'), await after(page, 'F6', 'F6', 'F7')], [['local list'], ['remote path', 'local path', 'remote list']]);
    await page.keyboard.down('F7');
    for (let i = 0; i < 3; i++) await page.keyboard.down('F7');
    await page.keyboard.up('F7');
    check('a held F7 counts once', await where(page), 'local list');
    check('with Ctrl, Alt or Shift they are other keys', await after(page, 'Control+F7', 'Alt+F7', 'Shift+F7', 'Control+F6', 'Shift+F6'), Array(5).fill('local list'));
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'F7 and F6 with the remote list alone', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    check('F7 goes to it, and stays there', await after(page, 'F7', 'F7'), ['remote list', 'remote list']);
    check('F6 goes to its path', await after(page, 'F6'), ['remote path']);
    await page.keyboard.type('/half');
    check('and leaves what is typed there', [await after(page, 'F6'), await page.inputValue('#sftpPath-t1')], [['remote path'], '/half']);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'where F6 and F7 do nothing', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    const still = async (title) => {
      const was = await where(page);
      check(title, await after(page, 'F7', 'F6'), [was, was]);
    };
    await page.click(remoteRow('a.txt'));
    await page.evaluate(() => { window.__answer = confirmModal('Sure?', 'Something else is being asked', 'OK'); });
    await focusIs(page, 'confirmCancelBtn');
    await still('under a dialog');
    await press(page, 'Escape');
    await press(page, 'Shift+F10');
    await still('under a menu');
    yes('which stays open', (await menuItems(page)) !== null);
    await press(page, 'Escape');
    await page.evaluate(() => switchView('keys'));
    await page.focus('#searchInput');
    await still('in another view');
    await page.evaluate(() => switchView('connect'));
    await page.evaluate(() => {
      state.sessions.get('t1').mode = 'split';
      activateSessionSurface('t1');
      const shell = document.createElement('textarea');
      shell.id = 'shellStandIn';
      document.getElementById('terminalBody').appendChild(shell);
      shell.focus();
    });
    await still('from the terminal in Split');
    await page.focus('#sftpPanel-t1 .sftp-toolbar button');
    check('but from the rest of it they work', await after(page, 'F7', 'F6'), ['remote list', 'remote path']);
    check('no key of the webview gets through', await page.evaluate(() => ['F6', 'F7'].map((key) => {
      const ev = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true });
      document.activeElement.dispatchEvent(ev);
      return ev.defaultPrevented;
    })), [true, true]);
    check('no page errors', app.errors, []);
  });
}

/// Links on this computer: marked, and entered when they lead to a folder.
async function scenarioLocalLinks(browser, server) {
  const L = (name) => ({ name, isDir: false, isLink: true, size: 7, modifiedMs: 1700000000000, permissions: 0o120777, uid: 0, gid: 0 });
  const spec = {
    remote: { '/home/u': ['current/', 'a.txt'], '/home/u/current': ['on-server.txt'] },
    local: { '/home/me': ['docs/', L('current'), L('conf'), L('locked'), 'z.txt'], '/home/me/current': ['in-current.txt'], '/home/me/docs': [], '/home': ['me/'] },
  };
  /// What sftp_local_list answers for a path that is no folder, the target of a
  /// link included; the renderer tells a linked file by it.
  const NOT_A_FOLDER = 'Not a directory: ';
  yes('the backend still says so', require('fs').readFileSync(require('path').join(__dirname, '..', 'src-tauri', 'src', 'commands', 'sftp.rs'), 'utf8')
    .includes(`format!("${NOT_A_FOLDER}{}", dir.display())`));
  const setUp = (page) => page.evaluate((no) => {
    window.__fs.errors['/home/me/conf'] = no + '/home/me/conf';
    window.__fs.errors['/home/me/locked'] = 'read_dir failed: Permission denied (os error 13)';
  }, NOT_A_FOLDER);

  const noFolder = Object.assign({}, spec, { remote: { '/home/u': ['a.txt'] } });
  await withFiles(browser, server, noFolder, 'links in the local list', async (app) => {
    const { page } = app;
    await openList(page, LOCAL);
    await setUp(page);
    yes('its tooltip is true of a linked folder and of a linked file', /open its folder or upload its file/.test(await page.getAttribute(localRow('conf'), 'title')), await page.getAttribute(localRow('conf'), 'title'));
    check('a link is marked as one, and nothing else is', await page.evaluate(() => [...document.querySelectorAll('#sftpLocalTbody-t1 tr.sftp-entry')]
      .filter((r) => r.querySelector('.sftp-eicon.is-link')).map((r) => [r.dataset.name, /^Link/.test(r.title)])), [['conf', true], ['current', true], ['locked', true]]);
    await page.dblclick(localRow('current'));
    await settle(page);
    check('a double-click enters a linked folder', [await tabField(page, 'localPath'), await listRows(page, LOCAL)], ['/home/me/current', ['..', 'in-current.txt']]);
    await press(page, 'Backspace');
    await settle(page);
    check('Backspace comes back to the link, not to where it leads', [await tabField(page, 'localPath'), (await listNow(page, LOCAL))[0]], ['/home/me', 'current']);
    await press(page, 'Enter');
    await settle(page);
    check('Enter enters it', await tabField(page, 'localPath'), '/home/me/current');
    await page.click(localRow('in-current.txt'));
    await press(page, 'Enter');
    await settle(page, 250);
    check('a file in it goes to the server by the path shown', (await queueAdds(app)).pop().items, [{ local: '/home/me/current/in-current.txt', remote: '/home/u/in-current.txt', onExists: 'ask' }]);
    await press(page, 'Backspace');
    await settle(page);

    const sent = (await queueAdds(app)).length;
    await page.click(localRow('conf'));
    await press(page, 'Enter');
    await settle(page, 250);
    check('a link to a file is uploaded', [(await queueAdds(app)).slice(sent).map((a) => a.items.map((i) => i.local)), await tabField(page, 'localPath')], [[['/home/me/conf']], '/home/me']);
    check('without a word about folders', (await toasts(page)).filter((t) => /Could not open/.test(t)), []);
    await press(page, 'Control+Space', 'Enter');
    await settle(page, 250);
    check('but not when it is not selected', [(await listNow(page, LOCAL)), (await queueAdds(app)).length], [['conf', []], sent + 1]);
    yes('which is said', (await toasts(page)).some((t) => /Could not open .*conf.*Not a directory/.test(t)), JSON.stringify(await toasts(page)));
    await page.click(localRow('locked'));
    await press(page, 'Enter');
    await settle(page, 250);
    yes('a linked folder that may not be read is refused by name', (await toasts(page)).some((t) => /Could not open .*locked.*Permission denied/.test(t)), JSON.stringify(await toasts(page)));
    check('and is not sent instead', (await queueAdds(app)).length, sent + 1);
    await page.click(localRow('conf'), { button: 'right' });
    await clickMenuItem(page, 'Open');
    await settle(page, 250);
    check('Open in the menu sends nothing, though the link is selected', [await listNow(page, LOCAL), (await queueAdds(app)).length], [['conf', ['conf']], sent + 1]);
    yes('and says that it is no folder', /Could not open .*conf.*Not a directory/.test((await toasts(page)).pop()), JSON.stringify(await toasts(page)));

    // The backend follows no link to a folder when it uploads: it gets the link
    // as it is, never a path it leads to.
    await page.evaluate(() => { window.__replies.sftp_queue_add = { $reject: '/home/me/current: it is a link to a folder' }; });
    await page.click(localRow('current'), { button: 'right' });
    check('the menu of a link', (await menuItems(page) || []).slice(0, 2), ['Open', 'Upload']);
    await clickMenuItem(page, 'Upload');
    await settle(page, 250);
    check('Upload sends the link itself', (await queueAdds(app)).pop().items.map((i) => i.local), ['/home/me/current']);
    yes('and shows the refusal', (await toasts(page)).some((t) => /is a link to a folder/.test(t)), JSON.stringify(await toasts(page)));
    await page.click(localRow('docs'));
    await page.click(localRow('current'), { modifiers: ['Control'] });
    await press(page, 'Enter');
    await settle(page, 250);
    check('so does Enter on a selection that holds one', (await queueAdds(app)).pop().items.map((i) => i.local).sort(), ['/home/me/current', '/home/me/docs']);
    await page.click(localRow('z.txt'));
    await page.click(localRow('current'), { button: 'right' });
    await clickMenuItem(page, 'Open');
    await settle(page);
    check('Open in the menu enters it', await tabField(page, 'localPath'), '/home/me/current');
    await press(page, 'Backspace');
    await settle(page);
    await page.click(localRow('current'));
    await press(page, 'Delete');
    await waitVisible(page, '#deleteModal');
    await page.click('#deleteYesBtn');
    await settle(page, 250);
    check('Delete removes the link, not as a folder', (await app.calls('sftp_local_remove')).map((c) => c.args), [{ path: '/home/me/current', isDir: false }]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'links and synchronized browsing', async (app) => {
    const { page } = app;
    await openList(page, LOCAL);
    await setUp(page);
    const paths = async () => [await tabField(page, 'localPath'), await tabField(page, 'sftpPath')];
    await page.evaluate(() => sftpSyncToggle('t1'));
    await page.click(localRow('current'));
    await press(page, 'Enter');
    await settle(page, 250);
    check('both sides enter it', await paths(), ['/home/me/current', '/home/u/current']);
    await press(page, 'Backspace');
    await settle(page, 250);
    check('and come back', await paths(), ['/home/me', '/home/u']);
    await page.click(localRow('conf'));
    await press(page, 'Enter');
    await settle(page, 250);
    check('a linked file is still uploaded', [await paths(), (await queueAdds(app)).map((a) => a.items.map((i) => i.local))], [['/home/me', '/home/u'], [['/home/me/conf']]]);
    await page.evaluate(() => { window.__fs.remote['/home/u'] = window.__fs.remote['/home/u'].filter((e) => !e.isDir); return refreshSftpPanel('t1', { forceFresh: true }); });
    await settle(page);
    await page.click(localRow('current'));
    await press(page, 'Enter');
    await settle(page, 250);
    check('with no such folder on the server only this side goes', await paths(), ['/home/me/current', '/home/u']);
    yes('and the pause is said', (await toasts(page)).some((t) => /sync paused/.test(t)), JSON.stringify(await toasts(page)));
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'a slow link the user did not wait for', async (app) => {
    const { page } = app;
    await openList(page, LOCAL);
    await setUp(page);
    await holdPath(page, '/home/me/conf');
    await page.click(localRow('conf'));
    await press(page, 'Enter');
    await page.click(localRow('docs'));
    await press(page, 'Enter');
    await settle(page);
    await letPath(page, '/home/me/conf');
    await settle(page, 250);
    check('the later choice counts, and nothing is sent', [await tabField(page, 'localPath'), await queueAdds(app)], ['/home/me/docs', []]);
    // The same with synchronized browsing, which asks what the link is first.
    await page.evaluate(async () => { await sftpLocalNavigate('t1', '/home/me'); sftpSyncToggle('t1'); });
    await holdPath(page, '/home/me/conf');
    await page.click(localRow('conf'));
    await press(page, 'Enter');
    await page.evaluate(() => sftpLocalNavigate('t1', '/home/me/docs'));
    await letPath(page, '/home/me/conf');
    await settle(page, 250);
    check('and with synchronized browsing on', [await tabField(page, 'localPath'), await queueAdds(app)], ['/home/me/docs', []]);
    check('no page errors', app.errors, []);
  });

  // What a link leads to is known only once it was looked up. Until then the
  // files, or the session, may have gone.
  for (const [title, sync, leave] of [
    ['the terminal in front', false, () => { state.sessions.get('t1').mode = 'ssh'; activateSessionSurface('t1'); }],
    ['the session closed', true, () => window.onSessionClosed('t1')],
  ]) {
    await withFiles(browser, server, spec, `a slow link and ${title}`, async (app) => {
      const { page } = app;
      await openList(page, LOCAL);
      await setUp(page);
      if (sync) await page.evaluate(() => sftpSyncToggle('t1'));
      await holdPath(page, '/home/me/conf');
      await page.click(localRow('conf'));
      await press(page, 'Enter');
      await page.evaluate(leave);
      await letPath(page, '/home/me/conf');
      await settle(page, 250);
      check('its file is not sent, as no other upload is then', await queueAdds(app), []);
      check('which is said', (await toasts(page)).filter((t) => /Not connected/.test(t)).length, 1);
      check('no page errors', app.errors, []);
    });
  }
  await withFiles(browser, server, spec, 'a slow link and another folder on the server', async (app) => {
    const { page } = app;
    await openList(page, LOCAL);
    await setUp(page);
    await holdPath(page, '/home/me/conf');
    await page.click(localRow('conf'));
    await press(page, 'Enter');
    await page.evaluate(() => refreshSftpPanel('t1', { path: '/home/u/current', remoteOnly: true }));
    await letPath(page, '/home/me/conf');
    await settle(page, 250);
    check('its file goes to the folder shown when it was sent', [await tabField(page, 'sftpPath'), (await queueAdds(app)).map((a) => a.items.map((i) => i.remote))],
      ['/home/u/current', [['/home/u/conf']]]);
    check('no page errors', app.errors, []);
  });

  // The same while the later folder is itself still on its way.
  const both = {
    remote: { '/home/u': ['lnk/', 'lnk2/', 'beta/'], '/home/u/lnk': [], '/home/u/lnk2': [], '/home/u/beta': [], '/home': ['u/'] },
    local: { '/home/me': ['beta/', L('lnk'), L('lnk2')], '/home/me/beta': [], '/home/me/lnk': [], '/home/me/lnk2': [], '/home': ['me/'] },
  };
  await withFiles(browser, server, both, 'a slow link and what is asked for after it', async (app) => {
    const { page } = app;
    await openList(page, LOCAL);
    const paths = async () => [await tabField(page, 'localPath'), await tabField(page, 'sftpPath')];
    const start = () => page.evaluate(() => refreshSftpPanel('t1', { path: '/home/u', localPath: '/home/me' }));
    const enter = async (name) => { await page.click(localRow(name)); await press(page, 'Enter'); };
    await page.evaluate(() => sftpSyncToggle('t1'));
    for (const [what, go, slow, end] of [
      ['a folder', () => enter('beta'), '/home/u/beta', ['/home/me/beta', '/home/u/beta']],
      ['the way up', () => press(page, 'Backspace'), '/home', ['/home', '/home']],
      ['another link', () => enter('lnk2'), '/home/me/lnk2', ['/home/me/lnk2', '/home/u/lnk2']],
      ['a folder of the server', () => page.dblclick(remoteRow('beta')), '/home/me/beta', ['/home/me/beta', '/home/u/beta']],
    ]) {
      await start();
      await settle(page);
      await holdPath(page, '/home/me/lnk', slow);
      await enter('lnk');
      await go();
      await letPath(page, '/home/me/lnk');
      await settle(page);
      await letPath(page, slow);
      await settle(page, 250);
      check(`${what} is where both sides go`, await paths(), end);
    }
    await start();
    await settle(page);
    await holdPath(page, '/home/me/lnk');
    await enter('lnk');
    await press(page, 'F5');
    await settle(page, 200);
    await letPath(page, '/home/me/lnk');
    await settle(page, 250);
    check('a refresh meanwhile does not call it off', await paths(), ['/home/me/lnk', '/home/u/lnk']);
    check('no page errors', app.errors, []);
  });
}

/// 20,000 entries: a window of rows is drawn, the whole list works.
async function scenarioListLongFolder(browser, server, P) {
  const N = 20000;
  const name = (i) => `f-${String(i).padStart(5, '0')}.txt`;
  await withFiles(browser, server, specFor(P, { '/home/me': ['big/'], '/home/me/big': Array.from({ length: N }, (_, i) => name(i)) }), 'a folder of 20,000 files', async (app) => {
    const { page } = app;
    page.setDefaultTimeout(15000);
    await openList(page, P);
    const drawn = () => page.evaluate((t) => document.querySelectorAll(t + ' tr').length, P.tbody);
    await press(page, 'ArrowDown', 'Enter');
    await page.waitForFunction((f) => state.sessions.get('t1')[f] === '/home/me/big', P === LOCAL ? 'localPath' : 'sftpPath');
    yes('only a window of rows is drawn', (await drawn()) < 100, String(await drawn()));
    check('the status line counts them all', await statusOf(page, P), '20000 files. Total size: 195.3 KB');
    check('the current row is told as one of all of them', await page.evaluate((s) => {
      const wrap = document.querySelector(s);
      return [wrap.getAttribute('aria-rowcount'), document.getElementById(wrap.getAttribute('aria-activedescendant')).getAttribute('aria-rowindex')];
    }, P.list), [String(N + 2), '2']);
    const quick = async (keys) => { await press(page, ...keys); const at = await listAt(page, P); return [at.seen ? at.on : 'out of view: ' + at.on, at.selected.length, (await drawn()) < 100]; };
    check('End', await quick(['End']), [name(N - 1), 1, true]);
    check('the last row is the last one drawn, at the end of the scroll range', await page.evaluate((s) => {
      const wrap = document.querySelector(s);
      return [wrap.querySelector('tbody tr:last-child').dataset.name, Math.abs(wrap.scrollHeight - wrap.clientHeight - wrap.scrollTop) <= 1];
    }, P.list), [name(N - 1), true]);
    await press(page, 'End');
    await page.keyboard.type('f-15');
    check('typing finds a row that is not drawn', await quick([]), [name(15000), 1, true]);
    await press(page, 'End');
    check('PageUp, three times', (await quick(['PageUp', 'PageUp', 'PageUp']))[2], true);
    yes('each in view', (await listAt(page, P)).seen);
    check('Shift+End over rows that are not drawn', await quick(['Home', 'ArrowDown', 'Shift+End']), [name(N - 1), N, true]);
    check('Shift+Home back', await quick(['Shift+Home']), [name(0), 1, true]);
    check('Ctrl+A', await quick(['Control+A']), [name(0), N, true]);

    // The middle, by the wheel.
    await page.hover(P.list);
    await page.evaluate((s) => { document.querySelector(s).scrollTop = 300000; }, P.list);
    await page.mouse.wheel(0, 400);
    await settle(page, 200);
    const { mid, there } = await page.evaluate((s) => {
      const wrap = document.querySelector(s);
      const top = wrap.getBoundingClientRect().top;
      const rows = [...wrap.querySelectorAll('tr.sftp-entry')].filter((r) => r.getBoundingClientRect().top > top + 60).slice(0, 2);
      return { mid: rows.map((r) => r.dataset.name), there: wrap.scrollTop / rows[0].getBoundingClientRect().height };
    }, P.list);
    const at = Number(mid[0].slice(2, 7));
    yes('the wheel reaches the middle, and the files of that place', at > 5000 && at < N - 5000 && Math.abs(at - there) < 5, `${mid[0]}, ${there} rows down`);
    check('where rows are drawn as selected', await page.evaluate((t) => [...document.querySelectorAll(t + ' tr.sftp-entry')].every((r) => r.classList.contains('selected')), P.tbody), true);
    const row = await page.evaluate((s) => document.querySelector(s).getAttribute('aria-activedescendant'), P.list);
    check('a current row that is not drawn is not named', row, null);
    await page.click(P.row(mid[0]));
    check('a click there selects one row', await listNow(page, P), [mid[0], [mid[0]]]);
    await press(page, 'ArrowDown');
    check('and Down the next', await listNow(page, P), [mid[1], [mid[1]]]);
    await page.evaluate((s) => { document.querySelector(s).scrollTop = 0; }, P.list);
    await settle(page, 200);
    await page.click(P.row(name(3)), { modifiers: ['Shift'] });
    check('a Shift+click far away selects all between', (await listAt(page, P)).selected.length, at + 1 - 3 + 1);
    await page.click(P.row(name(3)));
    await press(page, 'Control+End', 'Control+Space', 'Enter');
    await settle(page, 400);
    check('Enter sends the two selected at both ends', await P.sent(app), [['/home/me/big/' + name(3), '/home/me/big/' + name(N - 1)]]);
    await page.click(P.head('name'));
    check('sorted the other way the current row is in view again', (await listNow(page, P))[0], name(N - 1));
    yes('near the top now', (await scrollOf(page, P.side)) < 40, String(await scrollOf(page, P.side)));
    await page.setViewportSize({ width: 1400, height: 600 });
    await settle(page, 200);
    yes('a lower window still draws what it shows', (await listAt(page, P)).seen && (await drawn()) < 100);
    check('no page errors', app.errors, []);
  });
}

/// What WebKitGTK does when the rows of a scrolled list are replaced: it puts the
/// box back to its top left. Chromium keeps the place, so a check without this
/// passes for a list that cannot be scrolled on Linux.
const emulateScrollReset = (page) => page.evaluate(() => {
  const inner = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
  Object.defineProperty(HTMLTableSectionElement.prototype, 'innerHTML', {
    get: inner.get,
    set(v) {
      inner.set.call(this, v);
      const wrap = this.closest('.sftp-tablewrap');
      if (wrap) wrap.scrollTo(0, 0);
    },
  });
});

/// A list keeps its place while its rows are drawn again, both sides.
async function scenarioKeepsPlace(browser, server) {
  const many = Array.from({ length: 900 }, (_, i) => `f-${1000 + i}.txt`);
  const spec = { remote: { '/home/u': many, '/home/u/more': many, '/home/u/few': MANY(60) }, local: { '/home/me': ['few/', ...many], '/home/me/few': MANY(60) } };
  await withFiles(browser, server, spec, 'a webview that scrolls back when rows are replaced', async (app) => {
    const { page } = app;
    await page.setViewportSize({ width: 1100, height: 720 });
    await openList(page, LOCAL);
    await emulateScrollReset(page);
    for (const P of PANES) {
      await page.focus(P.list);
      await press(page, 'End');
      check(`End reaches the last of 900 ${P.side} files`, (await listNow(page, P))[0], 'f-1899.txt');
    }
    const place = (side) => page.evaluate((s) => {
      const wrap = document.querySelector(s + ' .sftp-tablewrap');
      return [Math.round(wrap.scrollTop), Math.round(wrap.scrollLeft)];
    }, paneSel(side));
    const scrolled = async (P) => {
      await narrowPane(page, P);
      await page.evaluate((s) => { document.querySelector(s).scrollTo(20, 9000); }, P.list);
      await settle(page);
      return place(P.side);
    };
    check('a long local list stays where it is scrolled to, sideways too', await scrolled(LOCAL), [9000, 20]);
    check('so does a long remote one', await scrolled(REMOTE), [9000, 20]);
    const there = await page.evaluate((s) => `f-${1000 + Math.round(9000 / document.querySelector(s + ' .sftp-entry').getBoundingClientRect().height)}.txt`, REMOTE.list);
    yes('with the files of that place', (await rowNames(page)).includes(there), `${there} in ${(await rowNames(page)).slice(0, 2).join()}...`);
    await press(page, 'F5');
    await settle(page, 250);
    check('a refresh keeps it there', await place('remote'), [9000, 20]);
    await page.evaluate(() => refreshSftpPanel('t1', { path: '/home/u/more' }));
    await settle(page);
    check('another remote folder opens at its top', [await scrollOf(page, 'remote'), (await rowNames(page))[0]], [0, 'f-1000.txt']);
    await page.evaluate(async () => { await refreshSftpPanel('t1', { path: '/home/u/few' }); await sftpLocalNavigate('t1', '/home/me/few'); });
    await page.evaluate(() => { for (const w of document.querySelectorAll('#sftpPanel-t1 .sftp-tablewrap')) w.scrollTo(0, 400); });
    await press(page, 'F5');
    await settle(page, 250);
    check('a refresh keeps the place in a short folder, both sides', [await place('local'), await place('remote')], [[400, 0], [400, 0]]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'a remote folder that arrives while another tab is in front', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    // A tab of its own each time: the app gives a tab its record once.
    for (const [title, to, first, other] of [['a long folder', '/home/u/more', 'f-1000.txt', 't2'], ['a short folder', '/home/u/few', 'file-00.txt', 't3']]) {
      await page.evaluate(() => refreshSftpPanel('t1', { path: '/home/u' }));
      await scrollList(page, 'remote', 6000);
      await settle(page);
      await holdPath(page, to);
      await page.evaluate((p) => { refreshSftpPanel('t1', { path: p }); }, to);
      await openFilesTab(page, { tabId: other });
      await letPath(page, to);
      await settle(page);
      await page.evaluate(() => activateSessionSurface('t1'));
      await settle(page, 200);
      check(`${title} is shown from its top`, [await tabField(page, 'sftpPath'), await scrollOf(page, 'remote'), (await rowNames(page))[0]], [to, 0, first]);
    }
    await scrollList(page, 'remote', 400);
    await settle(page);
    await page.evaluate(() => activateSessionSurface('t2'));
    await page.evaluate(() => activateSessionSurface('t1'));
    await settle(page, 200);
    check('once shown, a change of tab keeps the place', await scrollOf(page, 'remote'), 400);
    check('no page errors', app.errors, []);
  });
}

/// The focus stays where the user has it.
async function scenarioListFocus(browser, server, P) {
  await withFiles(browser, server, specFor(P, KEYS_TREE), 'the focus in the list', async (app) => {
    const { page } = app;
    await openList(page, P);
    await page.click(P.row('file-08.txt'));
    await press(page, 'Shift+ArrowDown');
    const was = await listAt(page, P);
    await relist(page, P, '/home/me', { add: ['file-08-b.txt'] });
    await press(page, 'F5');
    await settle(page, 250);
    check('F5 keeps the focus, the current row and the selection', await listAt(page, P), was);
    yes('and shows the new file', (await P.names(page)).includes('file-08-b.txt'));
    await press(page, 'Shift+ArrowUp', 'Shift+ArrowUp');
    check('the start of the range outlasts it too', (await listNow(page, P)), ['file-08-b.txt', ['file-08-b.txt', 'file-08.txt']]);
    await relist(page, P, '/home/me', { without: ['file-08.txt', 'file-08-b.txt', 'file-09.txt'] });
    await page.evaluate(() => refreshSftpPanel('t1', { forceFresh: true }));
    await settle(page, 250);
    check('when the current file is gone, the row after it takes over', await listAt(page, P), { on: 'file-10.txt', seen: true, selected: [], focus: true });
    await page.click(P.head('size'));
    check('a click on a header leaves the focus in the list', (await listAt(page, P)).focus, true);
    await press(page, 'End');
    await scrollList(page, P.side, 300);
    await press(page, 'F5');
    await settle(page, 250);
    check('a refresh does not scroll back to a row the user scrolled away from', [await scrollOf(page, P.side), (await listAt(page, P)).on === 'file-59.txt'], [300, true]);

    // Elsewhere: nothing the list does takes the focus.
    await page.focus('#sftpPath-t1');
    for (const [title, sel] of [['the remote path box', '#sftpPath-t1'], ['the local path box', '#sftpLocalPath-t1'],
      ['the other list', PANES.find((o) => o !== P).list], ['the drop-down button of a path box', REMOTE.before]]) {
      const kept = () => page.evaluate((s) => document.activeElement === document.querySelector(s), sel);
      await page.focus(sel);
      await P.refresh(page);
      const seen = [await kept()];
      await page.evaluate((s) => document.querySelector(s).click(), P.head('size'));
      seen.push(await kept());
      await P.go(page, '/home/me/docs');
      await P.go(page, '/home/me');
      seen.push(await kept());
      check(`a refresh, a sort and another folder leave the focus in ${title}`, seen, [true, true, true]);
    }

    // A transfer that ends lists the remote folder again, and the local one with it.
    await page.click(P.row('file-20.txt'));
    const at = await listAt(page, P);
    const lists = await P.lists(app);
    await emitJobs(page, [JOB(77, 'x.bin', 'done', { kind: 'upload', remotePath: '/home/me/x.bin', bytesDone: 1000 })]);
    await page.waitForTimeout(1900); // longer than the transfer-done ticker
    yes('(set-up) a finished transfer lists the folder again', (await P.lists(app)) > lists);
    check('which leaves the focus, the current row and the selection', await listAt(page, P), at);
    check('no page errors', app.errors, []);
  });

  const long = specFor(P, { '/home/me': [...MANY(400), 'sub/'], '/home/me/sub': MANY(400), '/home': ['me/'] });
  await withFiles(browser, server, long, 'a folder that arrives while another tab is in front', async (app) => {
    const { page } = app;
    await openList(page, P);
    // A tab of its own each time: the app gives a tab its record once.
    for (const [title, from, to, on, other] of [['a subfolder', '/home/me', '/home/me/sub', '..', 't2'], ['the folder above', '/home/me/sub', '/home/me', 'sub', 't3']]) {
      await P.go(page, from);
      await scrollList(page, P.side, 6000);
      await settle(page);
      await holdPath(page, to);
      await page.evaluate(() => { const t = state.sessions.get('t1'); if (t._dirCache) t._dirCache.clear(); });
      const arrives = P.go(page, to);
      await openFilesTab(page, { tabId: other });
      await letPath(page, to);
      await arrives;
      await settle(page);
      await page.evaluate(() => activateSessionSurface('t1'));
      await settle(page, 200);
      check(`${title} is shown from its current row`, [await P.folder(page), await listNow(page, P)], [to, [on, []]]);
    }
    await scrollList(page, P.side, 6000);
    await settle(page);
    await page.evaluate(() => activateSessionSurface('t2'));
    await page.evaluate(() => activateSessionSurface('t1'));
    await settle(page, 200);
    check('once shown, a change of tab keeps the place', await scrollOf(page, P.side), 6000);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, specFor(P, KEYS_TREE), 'what assistive tools are told', async (app) => {
    const { page } = app;
    await openList(page, P);
    await page.click(P.row('file-01.txt'));
    const told = await page.evaluate((s) => {
      const grid = document.querySelector(s);
      const row = document.getElementById(grid.getAttribute('aria-activedescendant'));
      const role = (n) => n.getAttribute('role');
      return {
        grid: [role(grid), grid.getAttribute('aria-label'), grid.getAttribute('aria-multiselectable'), grid.tabIndex],
        between: [...new Set([...grid.querySelectorAll('table, thead, tbody')].map((n) => n.localName + ':' + role(n)))],
        heads: [...grid.querySelectorAll('th')].map(role),
        row: [role(row), row.getAttribute('aria-selected'), row.getAttribute('aria-rowindex'), [...row.children].map(role)],
        up: ((u) => [role(u), u.getAttribute('aria-label'), u.getAttribute('aria-selected')])(grid.querySelector('.sftp-up')),
        ids: new Set([...grid.querySelectorAll('tbody tr')].map((r) => r.id)).size === grid.querySelectorAll('tbody tr').length,
        stops: grid.querySelectorAll('[tabindex], a, button, input').length,
      };
    }, P.list);
    check('a grid of rows with one current row, and no other Tab stop in it', told, {
      grid: ['grid', P.label, 'true', 0], between: ['table:rowgroup', 'thead:none', 'tbody:none'], heads: Array(P.columns).fill('columnheader'),
      row: ['row', 'true', '5', Array(P.columns).fill('gridcell')], up: ['row', 'Parent folder', null], ids: true, stops: 0,
    });
    const frame = () => page.evaluate((s) => {
      const c = getComputedStyle(document.querySelector(s + ' .sftp-cur'));
      return [c.outlineStyle, parseFloat(c.outlineWidth)];
    }, P.list);
    check('the current row has a frame while the list has the focus', await frame(), ['solid', 1]);
    check('no page errors', app.errors, []);
  });
}

/// A local folder that changes while its pane is closed.
async function scenarioLocalWhileClosed(browser, server) {
  const shared = { remote: { '/home/u': ['x.txt'] }, local: { '/home/me': ['docs/', 'same.txt'], '/home/me/docs': ['a.txt', 'same.txt'] } };
  await withFiles(browser, server, shared, 'another local folder while the pane is closed', async (app) => {
    const { page } = app;
    await openList(page, LOCAL);
    await page.click(localRow('same.txt'));
    await page.evaluate(() => toggleDualPane('t1', { persist: false }));
    // What a bookmark with a local folder does.
    await page.evaluate(() => refreshSftpPanel('t1', { path: '/home/u', localPath: '/home/me/docs' }));
    await page.evaluate(() => toggleDualPane('t1', { persist: false }));
    check('nothing is selected in it, not even a file of the same name', [await LOCAL.folder(page), await listNow(page, LOCAL)], ['/home/me/docs', ['..', []]]);

    // Slow, or not there at all: the rows shown before are not this folder's.
    const reopen = async (path) => {
      await page.click(localRow('same.txt'));
      await page.evaluate(async (p) => {
        toggleDualPane('t1', { persist: false });
        await refreshSftpPanel('t1', { path: '/home/u', localPath: p });
        toggleDualPane('t1', { persist: false });
      }, path);
      await settle(page);
    };
    await holdPath(page, '/home/me');
    await reopen('/home/me');
    check('until it is listed, no file is shown or selected', [await LOCAL.folder(page), await LOCAL.names(page), await LOCAL.selected(page)], ['/home/me', [], []]);
    check('and it is not called empty', /empty/.test(await page.textContent('#sftpLocalTbody-t1')), false);
    check('the path box names it already', await page.inputValue('#sftpLocalPath-t1'), '/home/me');
    await letPath(page, '/home/me');
    await settle(page);
    check('then its files are', await LOCAL.names(page), ['docs', 'same.txt']);
    await page.evaluate(() => { for (const p of ['/gone', '/home/me']) window.__fs.errors[p] = 'read_dir failed: No such file or directory (os error 2)'; });
    await reopen('/gone');
    check('nor when neither it nor the home folder can be listed', [await LOCAL.folder(page), await LOCAL.names(page)], ['/gone', []]);
    check('no page errors', app.errors, []);
  });
}

/// A download that opens the local pane waits for its listing, no longer.
async function scenarioDownloadWaits(browser, server) {
  const spec = { remote: { '/home/u': ['a.txt'] }, local: { '/home/me': ['l1.txt'] } };
  /// Double-click the file; how long until it was queued, and where to.
  const download = (page) => page.evaluate(async () => {
    const start = performance.now();
    const row = document.querySelector('#sftpTbody-t1 tr.sftp-entry[data-name="a.txt"]');
    row.dispatchEvent(new MouseEvent('dblclick', { bubbles: true, cancelable: true }));
    while (performance.now() - start < 2500) {
      const add = window.__calls.find((c) => c.cmd === 'sftp_queue_add');
      if (add) return { ms: Math.round(performance.now() - start), dir: add.args.destDir };
      await new Promise((r) => setTimeout(r, 5));
    }
    return { ms: -1, dir: null };
  });
  await withFiles(browser, server, spec, 'a quick local folder', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const got = await download(page);
    yes('a download with the local pane closed does not wait 600 ms', got.ms >= 0 && got.ms < 400, JSON.stringify(got));
    check('it goes to the folder the pane opens in', got.dir, '/home/me');
    check('which was listed once for the pane and once for the names in it', await app.count('sftp_local_list'), 2);
    check('no page errors', app.errors, []);
  });
  await withFiles(browser, server, spec, 'a slow local folder', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.evaluate(() => { window.__fs.delays['/home/me'] = 900; });
    const got = await download(page);
    yes('it waits for a listing that takes longer', got.ms >= 900, JSON.stringify(got));
    check('and does not give up', [got.dir, (await toasts(page)).filter((t) => /try again/i.test(t))], ['/home/me', []]);
    check('no page errors', app.errors, []);
  });
  await withFiles(browser, server, Object.assign({ app: { settings: { 'sftpLocalDir:srv-t1': '/data/gone' } } }, spec), 'a remembered folder that is gone', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    check('it goes to the folder the pane shows instead', (await download(page)).dir, '/home/me');
    check('no page errors', app.errors, []);
  });
  const busy = { remote: { '/home/u': ['a.txt', 'b.txt', 'docs/'], '/home/u/docs': [] }, local: { '/home/me': ['l1.txt'], '/home/me/other': [] } };
  const second = (page) => rowEvent(page, 'dblclick', 'b.txt');
  const twice = [['/home/u/a.txt', '/home/me'], ['/home/u/b.txt', '/home/me']];
  for (const [title, meanwhile, want, remembered] of [
    ['a second download', second, twice],
    ['a second download, for a remembered folder that is gone,', second, twice, '/data/gone'],
    ['a remote folder', (page) => page.evaluate(() => { refreshSftpPanel('t1', { path: '/home/u/docs' }); }), [['/home/u/a.txt', '/home/me']]],
    ['another local folder', (page) => page.evaluate(() => { sftpLocalNavigate('t1', '/home/me/other'); }), [['/home/u/a.txt', '/home/me/other']]],
  ]) {
    await withFiles(browser, server, busy, title + ' while the pane is first listed', async (app) => {
      const { page } = app;
      await openFilesTab(page, { tab: { localPath: remembered } });
      await page.evaluate(() => { for (const p of ['/home/me', '/home/me/other', '/data/gone']) window.__fs.delays[p] = 300; });
      await rowEvent(page, 'dblclick', 'a.txt');
      await settle(page, 100);
      await meanwhile(page);
      await settle(page, 1500);
      check('nothing asked for is lost', (await queueAdds(app)).map((a) => [a.items[0].remote, a.destDir]), want);
      check('and nothing complains', (await toasts(page)).filter((t) => /nothing was downloaded/i.test(t)), []);
      check('no page errors', app.errors, []);
    });
  }
  await withFiles(browser, server, spec, 'no local folder at all', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.evaluate(() => { window.__fs.errors['/home/me'] = 'read_dir failed: Permission denied (os error 13)'; });
    await rowEvent(page, 'dblclick', 'a.txt');
    await settle(page, 900);
    check('nothing is queued', await queueAdds(app), []);
    yes('and the message says so', (await toasts(page)).some((t) => /nothing was downloaded/i.test(t)), JSON.stringify(await toasts(page)));
    check('no page errors', app.errors, []);
  });
}

/// The file of the list itself.
async function scenarioListFile() {
  yes('sftp-list.js calls no backend and knows no tab', (() => {
    const file = require('path').join(rendererDir(), 'sftp-list.js');
    if (!require('fs').existsSync(file)) return false;
    const src = require('fs').readFileSync(file, 'utf8');
    return !/__TAURI__|\binvoke\b|sftpCall|\bcall\(|tabId|state\./.test(src);
  })());
}

// ─── the screen of Files and Split ──────────────────────────────────────────

const WINDOWS = [[880, 560], [1100, 720], [1600, 1000]];
const SCREEN_SPEC = {
  remote: { '/home/u': ['docs/', 'src/', LONG_NAME, ...MANY(45)], '/home/u/docs': ['in-docs.txt'], '/home': ['u/'], '/': ['home/'] },
  local: { '/home/me': ['Documents/', ...MANY(45)], '/home/me/Documents': ['in-documents.txt'], '/home': ['me/'], '/': ['home/'] },
};
const WEB = Object.assign(SERVER('s1', 'web-1'), { categoryId: 'h1' });
const DB = SERVER('s2', 'db-1');
const PRODUCTION = { id: 'h1', name: 'Production', parent_id: null, scope: 'host', sort_index: 0, color: null };

/// An app for real sessions (connect), with no setting that says which sides are
/// open, as after an installation. `o`: settings, servers, and a spec instead of
/// SCREEN_SPEC.
const withSessions = (browser, server, title, fn, o = {}) => withFiles(browser, server, Object.assign({}, o.spec || SCREEN_SPEC, {
  app: { servers: o.servers || [WEB, DB], categories: [PRODUCTION], settings: Object.assign({ sftpDualPane: undefined }, o.settings) },
}), title, async (app) => {
  await app.page.evaluate(() => {
    let n = 0;
    window.__replies.sftp_open = { ok: true, cwd: '/home/u' };
    window.__replies.terminal_connect = () => { // each session has an id of its own, one after another too
      window.__backend.sessions.push('conn-' + ++n);
      return { ok: true, sessionId: 'conn-' + n };
    };
  });
  await fn(app);
  check('no page errors', app.errors, []);
});
/// Open a session of `srv` and show it in Shell ('ssh'), Files ('sftp') or Split,
/// as its buttons do; the id of its tab.
const connect = (page, srv = WEB, mode = 'sftp') => page.evaluate(async ([s, m]) => {
  await openSessionTab(s);
  if (m !== 'ssh') await setSessionMode(m);
  const tab = state.sessions.get(state.activeTabId);
  if (!window.tabSessionLive(tab.tabId) || tab.mode !== m) throw new Error(`the session is not shown as ${m}`);
  return tab.tabId;
}, [srv, mode]);
const modeBtn = (mode) => `#termModeSeg [data-mode="${mode}"]`;
const navBtn = (view) => `.nav-item[data-view="${view}"]`;
const chip = (tabId) => `.term-tab[data-tab-id="${tabId}"]`;
/// Wait until `read()` gives `want`, and check it: with what it gave last when it
/// never does.
async function soon(name, read, want, ms = 2500) {
  let got = await read();
  for (const end = Date.now() + ms; JSON.stringify(got) !== JSON.stringify(want) && Date.now() < end;) {
    await delay(25);
    got = await read();
  }
  check(name, got, want);
}
/// The page as it is drawn after what was asked of it before.
const drawn = (page) => page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
const resize = async (page, width, height) => { await page.setViewportSize({ width, height }); await drawn(page); };
/// Run a scenario in a browser that draws its scroll bars, which take room of a
/// list, as the app's webviews do.
const withScrollBars = (fn) => async (_browser, server) => {
  const browser = await chromium.launch({ ignoreDefaultArgs: ['--hide-scrollbars'] });
  try { await fn(browser, server); } finally { await browser.close(); }
};
/// What has the focus: 'local list', 'remote list', or an id or class.
const focusOf = (page) => page.evaluate(() => {
  const a = document.activeElement;
  if (a.matches('.sftp-tablewrap')) return a.closest('.sftp-local') ? 'local list' : 'remote list';
  return a.id || a.dataset.view || a.className || a.tagName;
});
/// The text of the question on screen, or null.
const question = (page) => page.evaluate(() => (document.getElementById('confirmModal').hidden ? null : document.getElementById('confirmMessage').textContent));

/// The frame of the window: 'files' (no top bar, a narrow rail), 'app' (both as
/// ever) or what does not agree; and whether anything of Split is left.
const frameOf = (page) => page.evaluate(() => {
  const at = (s) => document.querySelector(s).getBoundingClientRect();
  const files = [document.getElementById('app').classList.contains('files-mode'), at('.topbar').height === 0, at('.sidebar').width === 48];
  return [files.every(Boolean) ? 'files' : files.some(Boolean) ? 'mixed: ' + files : 'app',
    document.getElementById('sessionSurface').classList.contains('split') || !document.getElementById('surfaceSplitter').hidden];
});
const IN_FILES = ['files', false];
const IN_SPLIT = ['files', true];
const IN_APP = ['app', false];

/// Files and Split have a frame of their own, which goes with them.
async function scenarioFrame(browser, server) {
  await withSessions(browser, server, 'the frame of Files and Split', async (app) => {
    const { page } = app;
    const is = (name, want, ms) => soon(name, () => frameOf(page), want, ms);
    const web = await connect(page, WEB, 'ssh');
    await is('a session in Shell has the top bar and the sidebar', IN_APP);
    await page.click(modeBtn('sftp'));
    await is('Files has neither, but a rail', IN_FILES);
    await page.click(modeBtn('split'));
    await is('Split too', IN_SPLIT);
    await page.click(modeBtn('ssh'));
    await is('Shell brings them back', IN_APP);
    await page.click(modeBtn('split'));
    for (const view of ['keys', 'settings']) {
      await page.click(navBtn(view));
      await soon(`${view} has them`, async () => (await frameOf(page))[0], 'app');
      await page.click(navBtn('connect'));
      await is(`and Split is as it was after ${view}`, IN_SPLIT);
    }
    await connect(page, DB, 'ssh');
    await is('another tab, in Shell, has them', IN_APP);
    await page.click(chip(web) + ' .term-tab-name');
    await is('and the tab in Split has its frame again', IN_SPLIT);

    await page.evaluate(() => { window.__backend.sessions = []; });
    await soon('(set-up) both have ended', () => page.evaluate(() => [...state.sessions.values()].map((t) => t.ended)), [true, true], 6000);
    await is('a session that ends leaves the tab in Split, with its frame', IN_SPLIT);
    for (const left of [1, 0]) {
      await page.click('.term-tab-close');
      await soon(`(set-up) ${left} tabs left`, () => page.evaluate(() => state.sessions.size), left);
    }
    const last = await connect(page, WEB, 'split');
    await is('(set-up) one session, in Split', IN_SPLIT);
    await page.click(chip(last) + ' .term-tab-close');
    yes('(set-up) closing it asks', await answerConfirm(page, 'ok'));
    await is('the last tab closed leaves nothing of the frame, nor of Split', IN_APP);
    check('(set-up) no tab is left', await page.evaluate(() => state.sessions.size), 0);

    for (const [how, lock] of LOCK_PATHS) {
      await connect(page, WEB, 'split');
      await is(`(set-up) in Split before ${how}`, IN_SPLIT);
      await page.focus('.sftp-remote .sftp-tablewrap:visible'); // in the terminal Ctrl+L is the shell's
      await lock(page);
      if (how === 'Ctrl+L') yes('(set-up) Ctrl+L asks', await answerConfirm(page, 'ok'));
      await soon(`${how} leaves nothing of the frame, nor of Split`, async () => [await page.evaluate(() => state.unlocked), await frameOf(page)], [false, IN_APP]);
      await unlockVault(page);
      await is('nor does unlocking', IN_APP);
    }
  });
}

/// In Files and Split the list of servers is a drawer over the files.
async function scenarioDrawer(browser, server) {
  /// Whether the drawer is on screen, over the files; what its button says; what
  /// has the focus.
  const drawerOf = async (page) => [...await page.evaluate(() => {
    const r = document.getElementById('serverCol').getBoundingClientRect();
    const at = r.width ? document.elementFromPoint(r.left + r.width / 2, r.bottom - 20) : null;
    return [!!at && !!at.closest('#serverCol'), document.querySelector('.nav-item[data-view="connect"]').getAttribute('aria-expanded')];
  }), await focusOf(page)];
  const OPEN = [true, 'true', 'serverSearch'];
  const shut = (focus) => [false, 'false', focus];
  const rows = (page) => page.evaluate(() => [...document.querySelectorAll('#serverList .server-row')].map((r) => r.dataset.id));
  const RAIL = navBtn('connect');
  const localFile = '.sftp-local tr[data-name="file-03.txt"]:visible';
  const remoteFile = '.sftp-remote tr[data-name="file-03.txt"]:visible';

  await withSessions(browser, server, 'the server list as a drawer', async (app) => {
    const { page } = app;
    const is = (name, want) => soon(name, () => drawerOf(page), want);
    const web = await connect(page);
    await page.click(localFile);
    await is('(set-up) it is closed at first', shut('local list'));
    const ways = [
      ['the Servers button', () => page.click(RAIL), 'connect'],
      ['Ctrl+2', () => press(page, 'Control+2'), 'local list'],
      ['+', () => page.click('#termTabAdd'), 'termTabAdd'],
      ['a category in the command palette', async () => {
        await press(page, 'Control+k');
        await waitVisible(page, '#paletteModal');
        await page.keyboard.type('production');
        await press(page, 'Enter');
      }, 'local list'],
    ];
    for (const [how, open, back] of ways) {
      await page.focus('.sftp-local .sftp-tablewrap');
      await open();
      await is(`${how} opens it, with the focus in its search`, OPEN);
      if (how.startsWith('a category')) {
        check('the servers are filtered by it, and the drawer says so', [await rows(page), await page.evaluate(() => {
          const line = document.querySelector('#serverCol .server-list-head #breadcrumb');
          return !!line && line.getClientRects().length > 0 && /Production/.test(line.textContent);
        })], [['s1'], true]);
        await page.click('#serverCol .crumb-clear');
        await soon('Clear filter in the drawer shows them all', () => rows(page), ['s1', 's2']);
      }
      await press(page, 'Escape');
      await is('Escape closes it, and what had the focus has it again', shut(back));
    }
    await page.focus('.sftp-local .sftp-tablewrap');
    await press(page, 'Control+2', 'Control+2');
    await is('Ctrl+2 again closes it too', shut('local list'));

    await press(page, 'Control+2');
    await page.keyboard.type('db');
    await soon('its search finds a server', () => rows(page), ['s2']);
    await press(page, 'Escape');
    check('the first Escape empties the search', [await page.inputValue('#serverSearch'), await rows(page), ...await drawerOf(page)], ['', ['s1', 's2'], ...OPEN]);
    for (const [how, open, text, want] of [['the Servers button', RAIL, 'web', 's1'], ['"+"', '#termTabAdd', 'db', 's2']]) {
      await page.keyboard.type('zz');
      await press(page, 'Control+2');
      await page.click(open);
      await is(`(set-up) open again by ${how}`, OPEN);
      await page.keyboard.type(text);
      await soon('what is typed replaces the search of the time before', async () => [await page.inputValue('#serverSearch'), await rows(page)], [text, [want]]);
      await press(page, 'Escape');
    }
    await press(page, 'Control+2');
    await page.focus('.sftp-local .sftp-tablewrap');
    await press(page, 'Control+2');
    await is('(set-up) open again', OPEN);

    // What is behind it does nothing. The Servers button is not outside it.
    const listed = await listCounts(app);
    const picked = () => page.evaluate(() => [...state.sessions.get(state.activeTabId).localSelected]);
    await page.focus(RAIL);
    await press(page, 'F5', 'Delete', 'f', 'Control+a', 'Control+f', 'Control+o', 'F2');
    await page.evaluate(() => window.__dragDrop({ payload: { type: 'drop', paths: ['/home/me/x.txt'], position: { x: 900, y: 400 } } }));
    await afterScheduledTimers(page, 200);
    check('F5, Delete, a letter, Ctrl+A, Ctrl+F, Ctrl+O, F2 and a file dropped there do nothing to the files behind it',
      [await listCounts(app, listed), await picked(), await app.openIds(), await queueAdds(app), await page.evaluate(() => document.querySelectorAll('.sftp-filterbar:not([hidden])').length), await drawerOf(page)],
      [{ remote: 0, local: 0 }, ['file-03.txt'], [], [], 0, [true, 'true', 'connect']]);
    await page.click(RAIL);
    await is('the Servers button closes it, and what had the focus before has it again', shut('local list'));
    await page.focus(RAIL);
    await press(page, 'F5');
    await soon('(set-up) and then F5 lists both sides from there', () => listCounts(app, listed), { remote: 1, local: 1 });

    await page.click(RAIL);
    await is('(set-up) open again', OPEN);
    await page.click(remoteFile);
    await is('a click outside closes it, and the focus stays where it went', shut('remote list'));
    check('the click does what it hits', await page.evaluate(() => [...state.sessions.get(state.activeTabId).sftpSelected]), ['file-03.txt']);
    for (const [how, from, key] of [['Shift+Tab out of its search', '#serverSearch', 'Shift+Tab'], ['Tab out of its last row', '#serverList .server-row:last-child .server-row-more', 'Tab']]) {
      await page.click(RAIL);
      await is('(set-up) open again', OPEN);
      await page.focus(from);
      await press(page, key);
      await soon(`${how} closes it, and the focus is outside`, async () => [(await drawerOf(page))[0], await page.evaluate(() => !document.activeElement.closest('#serverCol') && document.activeElement !== document.body)], [false, true]);
    }

    await page.click(RAIL);
    await page.click('.server-row[data-id="s1"] .server-row-more');
    check('the menu of a row leaves it open', [(await menuItems(page)).includes('Test connection'), (await drawerOf(page))[0]], [true, true]);
    await press(page, 'Escape');
    check('Escape closes the menu alone', [await menuItems(page), (await drawerOf(page))[0]], [null, true]);

    // The categories, beside it.
    const tree = () => page.evaluate(() => {
      const r = document.getElementById('catPanel').getBoundingClientRect();
      const at = r.width ? document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2) : null;
      return [!!at && !!at.closest('#catPanel'), Math.round(r.left), Math.round(document.getElementById('serverCol').getBoundingClientRect().right)];
    });
    await page.click('#serverCatDrawerBtn');
    check('its folder button opens the categories beside it', [await tree(), (await drawerOf(page))[0]], [[true, 328, 328], true]);
    await press(page, 'Escape');
    check('Escape closes them first', [(await tree())[0], await drawerOf(page)], [false, [true, 'true', 'serverCatDrawerBtn']]);
    await page.click('#serverCatDrawerBtn');
    await page.click('#catTree .cat-node[data-id="h1"]');
    await soon('a category chosen there filters the servers', () => rows(page), ['s1']);
    await page.click('#serverCol .crumb-clear');
    await soon('(set-up) all of them again', () => rows(page), ['s1', 's2']);
    await press(page, 'Escape', 'Escape');
    await soon('(set-up) both are closed', async () => [(await tree())[0], (await drawerOf(page))[0]], [false, false]);

    // A choice closes it.
    await page.click(localFile);
    for (const [how, choose] of [['Open on the row of a server with a session', () => page.click('.server-row[data-id="s1"] .server-go')],
      ['Enter on it', async () => { await page.focus('.server-row[data-id="s1"]'); await press(page, 'Enter'); }]]) {
      await page.click(RAIL);
      await is('(set-up) open again', OPEN);
      await choose();
      await is(`${how} closes it, with the focus in the list used last`, shut('local list'));
      check('and shows that session', await page.evaluate(() => state.activeTabId), web);
    }
    for (const [how, close, frame] of [['Ctrl+1, to Keys,', () => press(page, 'Control+1'), 'app'], ['Shell', () => press(page, 'Control+Shift+Digit1'), 'app'],
      ['Maximize', () => press(page, 'Control+Shift+M'), 'max']]) {
      await page.evaluate(async () => { await switchView('connect'); await setSessionMode('sftp'); });
      await page.click(RAIL);
      await is(`(set-up) open before ${how}`, OPEN);
      await close();
      await soon(`${how} closes it`, () => page.evaluate(() => {
        const app = document.getElementById('app').classList;
        return [app.contains('servers-open'), app.contains('term-max') ? 'max' : app.contains('files-mode') ? 'files' : 'app'];
      }), [false, frame]);
    }
    await press(page, 'Control+2');
    const inMax = async () => [await page.evaluate(() => document.getElementById('app').classList.contains('term-max')), (await drawerOf(page))[0]];
    await soon('Ctrl+2 leaves Maximize for it', inMax, [false, true]);
    await press(page, 'Control+Shift+M');
    await soon('(set-up) maximized again', inMax, [true, false]);
    await ways[3][1]();
    await soon('so does a category in the command palette', inMax, [false, true]);
    await page.click('#serverCol .crumb-clear');
    await page.dblclick('.server-row[data-id="s2"] .server-name');
    await soon('a double-click on a server closes it and opens a session, in Shell', async () => [await page.evaluate(() => [state.sessions.size, state.sessions.get(state.activeTabId).serverId]), await frameOf(page), await focusOf(page)],
      [[2, 's2'], IN_APP, 'xterm-helper-textarea']);

    await page.evaluate(() => setSessionMode('split'));
    await page.click(RAIL);
    await is('(set-up) open in Split', OPEN);
    await press(page, 'Control+Shift+Digit2');
    await soon('Files, by its key, closes it, with the focus in a list', async () => [await frameOf(page), await drawerOf(page)], [IN_FILES, shut('remote list')]);
    await page.click(RAIL);
    await is('(set-up) open before a lock', OPEN);
    await LOCK_PATHS[1][1](page);
    await soon('a lock closes it', () => page.evaluate(() => [state.unlocked, document.getElementById('app').classList.contains('servers-open'), serverDrawerOpen()]), [false, false, false]);
    await unlockVault(page);
    await connect(page);
    check('and it is closed in the next session', (await drawerOf(page))[0], false);
  });

  await withSessions(browser, server, 'the categories opened in Shell', async (app) => {
    const { page } = app;
    await resize(page, 880, 560);
    await connect(page, WEB, 'ssh');
    const open = () => page.evaluate(() => [catDrawerOpen(), document.getElementById('catPanel').getClientRects().length > 0]);
    await page.click('#serverCatDrawerBtn');
    check('(set-up) they are open there', await open(), [true, true]);
    await press(page, 'Control+Shift+Digit2');
    await soon('they are closed with Ctrl+Shift+2', async () => [await frameOf(page), await open()], [IN_FILES, [false, false]]);
  });
}

/// What is left of the sidebar in Files and Split.
async function scenarioRail(browser, server) {
  await withSessions(browser, server, 'the rail', async (app) => {
    const { page } = app;
    /// The time to the lock, as it is read, and whether all of it is on the rail,
    /// on one line and on top.
    const clock = () => page.evaluate(() => {
      const sub = document.getElementById('vaultSub');
      const text = document.createRange();
      text.selectNodeContents(sub);
      const parts = [...text.getClientRects()].filter((r) => r.width > 0);
      const inside = parts.length > 0 && parts.every((r) => r.left >= 0 && r.right <= 48 && document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2) === sub);
      return [sub.innerText.trim().replace(/\d\d$/, 'ss'), new Set(parts.map((r) => Math.round(r.top))).size, inside];
    });
    await connect(page);
    for (const [w, h] of WINDOWS) {
      await resize(page, w, h);
      for (const [minutes, want] of [['15', '14:ss'], ['240', '239:ss'], ['1440', '1439:ss'], ['0', 'off']]) {
        await page.evaluate((m) => { state.settings.autoLockMinutes = m; noteUserActivity(); armAutoLockTimer(); }, minutes);
        await soon(`${w}x${h}: ${want} is on the rail, whole and on one line`, clock, [want, 1, true]);
      }
      await page.click('#vaultStatus');
      check(`${w}x${h}: a click opens the vault menu, in the window`, [(await menuItems(page)).slice(0, 2), await menuInWindow(page)], [['Lock now  (Ctrl+L)', 'Change master password...'], true]);
      await press(page, 'Escape');
    }
    /// The dot of live sessions on the Servers button: its colour and size.
    const dot = () => page.evaluate(() => {
      const s = getComputedStyle(document.querySelector('.nav-item[data-view="connect"]'), '::after');
      return s.content === 'none' ? null : [s.backgroundColor, s.width, s.height, s.display];
    });
    check('a live session has a green dot on the Servers button', await dot(), ['rgb(52, 211, 153)', '7px', '7px', 'block']);
  });
  await withFiles(browser, server, SCREEN_SPEC, 'no live session', async (app) => {
    const { page } = app;
    await openFilesTab(page); // a tab without a session
    check('no dot without one', await page.evaluate(() => [document.getElementById('navSessionCount').hidden, getComputedStyle(document.querySelector('.nav-item[data-view="connect"]'), '::after').content]), [true, 'none']);
    check('no page errors', app.errors, []);
  });
}
/// Whether the open menu is whole in the window. No menu is an error.
const menuInWindow = (page) => page.evaluate(() => {
  const r = document.getElementById('keyConnectMenu').getBoundingClientRect();
  return r.width > 0 && r.left >= 0 && r.top >= 0 && r.right <= innerWidth && r.bottom <= innerHeight;
});

const TOOLS = ['Log', 'Local', 'Queue', 'Refresh', 'Pause', 'Disconnect', 'Filter', 'Hidden', 'Compare', 'Sync', 'Search', 'Bookmarks', 'More'];
const tool = (name) => `.sftp-tb-${name}:visible`;
/// Whether a button of the toolbar on screen is pressed (pressed, of its tab).
const isOn = async (page, name) => pressed(page, name, await page.evaluate(() => state.activeTabId));

/// The controls on screen, outside the rows of the transfers: the names of all,
/// and what is wrong with one that is not whole in the window, on top at its
/// middle, 24 x 24 px or more, or has no name. The splitters may be smaller.
const controlsOf = (page) => page.evaluate(() => {
  const seen = [];
  const bad = [];
  for (const n of document.querySelectorAll('#app :is(button, input, select, textarea, [tabindex="0"])')) {
    if (!n.getClientRects().length || n.closest('#sftpQueueList, .xterm')) continue;
    const r = n.getBoundingClientRect();
    const name = (n.getAttribute('aria-label') || n.innerText || n.title).trim();
    const at = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
    const why = [
      (r.left < -0.5 || r.top < -0.5 || r.right > innerWidth + 0.5 || r.bottom > innerHeight + 0.5) && 'out of the window',
      !n.contains(at) && 'under ' + (at ? at.id || at.className || at.tagName : 'nothing'),
      (r.width < 24 || r.height < 24) && !n.matches('[role="separator"]') && `${r.width} x ${r.height} px`,
      !name && 'no name',
    ].filter(Boolean);
    seen.push(name);
    if (why.length) bad.push([name || n.id || n.className, ...why]);
  }
  return { seen, bad };
});

/// Every control can be reached, down to the smallest window at an interface
/// scale of 200%.
async function scenarioInReach(browser, server) {
  const always = [...TOOLS, 'Keys', 'Servers', 'Settings', 'Shell', 'Files', 'Split', 'Assistant', 'New session - pick a server from the list',
    'Local site path', 'Local folders', 'Local files', 'Remote site path', 'Remote folders', 'Remote files', 'Resize the local and the remote pane'];
  await withSessions(browser, server, 'every control is in reach', async (app) => {
    const { page } = app;
    await connect(page);
    const fine = async (what, also) => {
      await soon(`${what}: every control is in the window, on top, large enough and named`, async () => {
        const { seen, bad } = await controlsOf(page);
        return { missing: [...always, ...also].filter((name) => !seen.includes(name)), bad };
      }, { missing: [], bad: [] });
    };
    for (const [w, h] of [[440, 280], [704, 448], ...WINDOWS]) {
      await resize(page, w, h);
      await fine(`Files at ${w}x${h}`, ['Activity log', 'Resize the activity log']);
    }
    for (const [w, h] of [[440, 280], [560, 360], [704, 448], ...WINDOWS]) {
      await resize(page, w, h);
      await page.click(navBtn('connect'));
      await page.click('#serverCatDrawerBtn');
      const tree = await page.evaluate(() => [...document.querySelectorAll('#catPanel button, #catPanel .cat-node')].filter((n) => n.getClientRects().length).map((n) => {
        const r = n.getBoundingClientRect();
        return r.left >= 0 && r.right <= innerWidth && r.bottom <= innerHeight && n.contains(document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2));
      }));
      yes(`the servers' categories at ${w}x${h}: every control and row is in the window, on top`, tree.length >= 4 && tree.every(Boolean), JSON.stringify(tree));
      await press(page, 'Escape', 'Escape');
    }
    await emitJobs(page, LAYOUT_JOBS);
    for (const mode of ['sftp', 'split']) {
      await page.evaluate((m) => setSessionMode(m), mode);
      for (const [w, h] of WINDOWS) {
        await resize(page, w, h);
        const tabs = w < 1000 ? ['Queued (3)', 'Failed', 'Successful'] : ['Queued files (3)', 'Failed transfers', 'Successful transfers'];
        for (const [tab, buttons] of [['failed', ['Clear failed']], ['done', ['Clear finished']], ['queued', ['Pause all', 'Resume all']]]) {
          await page.click(`.sftp-queuetab[data-tab="${tab}"]`);
          await fine(`${mode === 'sftp' ? 'Files' : 'Split'} at ${w}x${h}, the ${tab} transfers`,
            [...tabs, ...buttons, 'Resize the transfer panel', ...(mode === 'sftp' ? ['Activity log', 'Resize the activity log'] : ['Resize the terminal and the file browser'])]);
        }
      }
    }
  });

  const host = `node-01.${'x'.repeat(40)}.example.com`; // 60 characters
  const servers = [1, 2, 3, 4, 5, 6].map((n) => Object.assign(SERVER('s' + n, `customer-${n}-staging`), { host }));
  await withSessions(browser, server, 'six tabs and a long host name', async (app) => {
    const { page } = app;
    for (const s of servers) await connect(page, s, 'ssh');
    await page.evaluate(() => setSessionMode('sftp'));
    for (const [w, h] of [[440, 280], ...WINDOWS]) {
      await resize(page, w, h);
      for (const n of [5, 0, 3]) {
        await page.evaluate((i) => activateSessionTab([...state.sessions.keys()][i]), n);
        await page.evaluate(() => setSessionMode('sftp'));
        const id = await page.evaluate(() => state.activeTabId);
        await soon(`${w}x${h}: tab ${n + 1} of six is whole, and "+" and the three modes are on top`, async () => [await tabWhole(page), ...await Promise.all(
          [chip(id), '#termTabAdd', modeBtn('ssh'), modeBtn('sftp'), modeBtn('split')].map(async (sel) => (await hitAt(page, sel, await centreOf(page, sel))).ok))], [true, true, true, true, true, true]);
      }
    }
  }, { servers });
}
/// Whether the tab in front is whole in the strip of tabs, and not under its "+".
const tabWhole = (page) => page.evaluate(() => {
  const at = (s) => document.querySelector(s).getBoundingClientRect();
  const [strip, tab, add] = ['#termTabs', '.term-tab.active', '#termTabAdd'].map(at);
  return tab.left >= strip.left - 1 && tab.right <= Math.min(strip.right, add.left) + 1;
});

/// Both sides are open unless the user closed the local one.
async function scenarioBothSides(browser, server) {
  const sides = (page) => page.evaluate(() => ['local', 'remote'].filter((s) => document.querySelector(`#sftpPanel-${state.activeTabId} .sftp-${s}`).getClientRects().length > 0));
  const saved = async (app) => (await app.calls('settings_set')).map((c) => [c.args.key, c.args.value]);
  for (const [stored, title, want] of [[undefined, 'no setting', ['local', 'remote']], ['1', 'the setting 1', ['local', 'remote']], ['0', 'the setting 0', ['remote']]]) {
    await withSessions(browser, server, `the sides with ${title}`, async (app) => {
      const { page } = app;
      await connect(page);
      await afterScheduledTimers(page, 200);
      check(`${title}: ${want.join(' and ')}, the local folder is listed ${want.length - 1 ? 'once' : 'not at all'}, and nothing is saved`,
        [await sides(page), await isOn(page, 'local'), await app.count('sftp_local_list'), await saved(app)], [want, want.length === 2, want.length - 1, []]);
      if (stored !== undefined) return;
      await page.click(tool('local'));
      await soon('Local closes the local side, and that is saved', async () => [await sides(page), await isOn(page, 'local'), await saved(app)], [['remote'], false, [['sftpDualPane', '0']]]);
      await connect(page, DB);
      check('the next session opens so', [await sides(page), await isOn(page, 'local')], [['remote'], false]);
      await page.click(tool('local'));
      await soon('Local opens it again, and that is saved', async () => [await sides(page), await isOn(page, 'local'), (await saved(app)).slice(1)], [['local', 'remote'], true, [['sftpDualPane', '1']]]);
      await page.evaluate(() => { window.__replies.settings_set = { $reject: 'the disk is full' }; });
      await hold(page, 'settings_set');
      await page.click(tool('local'));
      check('(set-up) it closes at once', await sides(page), ['remote']);
      await letGo(page, 'settings_set');
      await soon('a choice that cannot be saved is taken back, with the reason', async () => [await sides(page), await isOn(page, 'local'), await toasts(page)], [['local', 'remote'], true, ['the disk is full']]);
    }, { settings: { sftpDualPane: stored } });
  }
}

/// The toolbar as it is drawn: the names of its buttons, how many lines they take,
/// those that are cut or not whole in it, and whether their labels show.
const toolbarOf = (page) => page.evaluate(() => {
  const bar = document.querySelector(`#sftpPanel-${state.activeTabId} .sftp-toolbar`);
  const box = bar.getBoundingClientRect();
  const buttons = [...bar.querySelectorAll('button')].filter((b) => b.getClientRects().length);
  const rects = buttons.map((b) => b.getBoundingClientRect());
  return {
    names: buttons.map((b) => b.textContent.trim()),
    lines: new Set(rects.map((r) => Math.round(r.top))).size,
    cut: buttons.filter((b, i) => b.scrollWidth > b.clientWidth + 1 || rects[i].left < box.left || rects[i].right > box.right || rects[i].bottom > box.bottom).map((b) => b.textContent),
    labels: [...new Set(buttons.map((b) => b.querySelector('.btn-label').getBoundingClientRect().width > 1))],
  };
});

/// The toolbar: one line, and what it says is so.
async function scenarioToolbar(browser, server) {
  await withSessions(browser, server, 'one line of buttons', async (app) => {
    const { page } = app;
    await connect(page);
    const line = (what, labels) => soon(`${what}: one line, nothing cut, ${labels ? 'with' : 'without'} labels`, () => toolbarOf(page), { names: TOOLS, lines: 1, cut: [], labels: [labels] });
    for (const [w, labels] of [[440, false], [880, false], [1100, false], [1247, false], [1248, true], [1600, true]]) {
      await resize(page, w, 720);
      await line(`${w} px`, labels);
    }
    await page.click('#assistantToggleBtn');
    yes('(set-up) the assistant is open', await waitVisible(page, '#assistantPanel'));
    await line('1600 px with the assistant beside the files', false);
    await page.click('#assistantCloseBtn');
    await page.addStyleTag({ content: '.sftp-toolbar * { letter-spacing: 1px !important; line-height: calc(1em + 8px) !important; }' });
    for (const [w, labels] of [[880, false], [1248, true]]) {
      await resize(page, w, 720);
      await line(`${w} px with larger text`, labels);
    }
  });

  await withSessions(browser, server, 'what the buttons say', async (app) => {
    const { page } = app;
    const web = await connect(page);
    const db = await connect(page, DB);
    const front = async (id) => { await page.click(chip(id) + ' .term-tab-name'); await page.focus('.sftp-remote .sftp-tablewrap:visible'); };
    await front(web);
    const all = async () => Object.fromEntries(await Promise.all(['log', 'local', 'queue', 'filter', 'hidden', 'compare', 'sync', 'search'].map(async (n) => [n, await isOn(page, n)])));
    const start = { log: true, local: true, queue: false, filter: false, hidden: true, compare: false, sync: false, search: false };
    check('what is on at first is pressed', await all(), start);
    // Each by its button and, where it has one, its key: on, then off.
    const box = '.sftp-remote .sftp-tablewrap:visible';
    for (const [name, key, off] of [['log'], ['filter', 'Control+f'], ['hidden'], ['sync', 'Control+y'], ['search', 'F3', () => press(page, 'Escape')]]) {
      await page.click(tool(name));
      await soon(`${name} changes with its button, and nothing else does`, all, { ...start, [name]: !start[name] });
      await page.click(tool(name));
      await soon(`and back`, all, start);
      if (!key) continue;
      await page.focus(box);
      await press(page, key);
      await soon(`${name} changes with ${key}`, all, { ...start, [name]: true });
      if (off) await off();
      else await page.click(tool(name));
      await soon(`(set-up) and back`, all, start);
    }
    const title = () => page.evaluate(() => document.querySelector(`#sftpPanel-${state.activeTabId} .sftp-tb-compare`).title);
    for (const [how, on, says] of [['click', true, 'Comparing by size - click to compare by time (Ctrl+O)'], ['Control+o', true, 'Comparing by time - click to stop (Ctrl+O)'],
      ['click', false, 'Compare the two lists by size, then by time (Ctrl+O)']]) {
      await page.focus(box);
      if (how === 'click') await page.click(tool('compare'));
      else await press(page, how);
      await soon(`compare, ${how}: ${says}`, async () => [await all(), await title()], [{ ...start, compare: on }, says]);
    }

    await page.evaluate(() => { window.__replies.settings_set = { $reject: 'the disk is full' }; });
    for (const name of ['hidden', 'compare']) {
      await clearToasts(page);
      await page.click(tool(name));
      await soon(`${name}: a choice that cannot be saved is not pressed`, async () => [await toasts(page), await all()], [['the disk is full'], start]);
    }
    await page.evaluate(() => { delete window.__replies.settings_set; });

    // What is common to the tabs is right in the other one when it comes to the
    // front; the comparison and the search bar are of one tab.
    for (const name of ['compare', 'search', 'hidden', 'log']) await page.click(tool(name));
    await soon('(set-up) four changes', all, { ...start, compare: true, search: true, log: false, hidden: false });
    await front(db);
    await soon('another tab shows its own state, and that of all', all, { ...start, log: false, hidden: false });
    for (const name of ['hidden', 'log']) await page.click(tool(name));
    await soon('(set-up) two of them back', all, start);
    await front(web);
    await soon('and so does the first one again', all, { ...start, compare: true, search: true });
  });

  await withSessions(browser, server, 'Queue and Pause', async (app) => {
    const { page } = app;
    await connect(page);
    const now = async () => [await page.evaluate(() => {
      const [q, p] = ['queue', 'pause'].map((n) => document.querySelector(`#sftpPanel-${state.activeTabId} .sftp-tb-${n}`));
      return [q.disabled, p.disabled, p.textContent, p.title];
    }), await isOn(page, 'queue')];
    const PAUSE = ['Pause', 'Pause all transfers (Ctrl+P)'];
    const RESUME = ['Resume', 'Resume the paused transfers (Ctrl+P)'];
    await soon('without a transfer neither can be used', now, [[true, true, ...PAUSE], false]);
    for (const [what, states, want] of [['one that runs', ['active', 'paused'], [false, false, ...PAUSE]], ['one that waits', ['queued', 'done'], [false, false, ...PAUSE]],
      ['one that is paused', ['paused', 'done'], [false, false, ...RESUME]], ['one that is done', ['done', 'done'], [false, true, ...PAUSE]], ['one that failed', ['failed', 'done'], [false, true, ...PAUSE]]]) {
      await emitJobs(page, states.map((s, i) => JOB(i + 1, `x${i}.bin`, s)));
      await soon(`with ${what}`, now, [want, true]);
      if (want[1]) continue;
      const cmd = want[2] === 'Pause' ? 'sftp_queue_pause_all' : 'sftp_queue_resume_all';
      const was = await app.count(cmd);
      await page.click(tool('pause'));
      await soon(`a click on ${want[2]} does so`, () => app.count(cmd), was + 1);
    }
  });
}

/// Disconnect asks before it ends what the screen does not show.
async function scenarioDisconnect(browser, server) {
  await withSessions(browser, server, 'Disconnect', async (app) => {
    const { page } = app;
    const cut = async () => (await app.calls('terminal_disconnect')).map((c) => c.args.sessionId);
    const FROM = `Disconnect from ${inText('web-1')}?`;
    for (const [mode, where, button] of [['sftp', 'Files', tool('disconnect')], ['split', 'Split', tool('disconnect')], ['ssh', 'Shell', '#termDisconnectBtn']]) {
      for (const [busy, moving] of [['', ''], [' with 2 transfers', ' 2 transfers of this connection will stop.']]) {
        const id = await connect(page, WEB, mode);
        const session = await page.evaluate((t) => state.sessions.get(t).sessionId, id);
        await emitJobs(page, moving ? [JOB(1, 'a.bin', 'active', { sessionId: session }), JOB(2, 'b.bin', 'queued', { sessionId: session }), JOB(3, 'c.bin', 'active', { sessionId: 'another' }), JOB(4, 'd.bin', 'done', { sessionId: session })] : []);
        const before = await cut();
        const text = mode === 'ssh' ? moving && FROM + moving : `${FROM} The shell of this tab ends too.${moving}`;
        if (text) {
          await page.click(button);
          await soon(`${where}${busy}: it asks`, () => question(page), text);
          await page.click('#confirmCancelBtn');
          await afterScheduledTimers(page, 100);
          check('Cancel leaves the session', [await question(page), await cut(), await page.evaluate((t) => window.tabSessionLive(t), id)], [null, before, true]);
        }
        await page.click(button);
        if (text) await page.click('#confirmOkBtn');
        await soon(text ? 'Disconnect ends it' : `${where}${busy}: it ends the session without a question`, async () => [await question(page), await cut()], [null, [...before, session]]);
        await soon(`and the tab stays in ${where}`, async () => [await page.evaluate((t) => state.sessions.get(t).ended, id), await frameOf(page)], [true, { sftp: IN_FILES, split: IN_SPLIT, ssh: IN_APP }[mode]], 6000);
      }
    }
    // Files open for editing.
    await page.evaluate(() => { window.__replies.sftp_open_for_edit = { ok: true, localPath: '/tmp/edit/a.txt' }; });
    const id = await connect(page, WEB, 'split');
    await page.evaluate(async (t) => { await sftpOpenForEdit(t, '/home/u/file-01.txt', 'file-01.txt'); }, id);
    const session = await page.evaluate((t) => state.sessions.get(t).sessionId, id);
    await emitJobs(page, [JOB(1, 'a.bin', 'active', { sessionId: session })]);
    for (const [mode, button, text] of [['split', tool('disconnect'), `${FROM} The shell of this tab ends too. 1 transfer of this connection will stop, and 1 file open for editing will no longer be saved to the server.`],
      ['ssh', '#termDisconnectBtn', `${FROM} 1 transfer of this connection will stop, and 1 file open for editing will no longer be saved to the server.`]]) {
      await page.evaluate((m) => setSessionMode(m), mode);
      await page.click(button);
      await soon(`${mode === 'ssh' ? 'Shell' : 'Split'}: it names a file open for editing`, () => question(page), text);
      await page.click('#confirmCancelBtn');
    }
    // Two more ways to end the connection of a tab. They ask always.
    const CLOSE = `Close the session to ${inText('web-1')}?`;
    const RESTART = `Restart the session to ${inText('web-1')}? Its shell ends - anything running in it stops - and a new one starts in this tab.`;
    for (const [what, act, text] of [['the X of the tab', () => page.click(chip(id) + ' .term-tab-close'), CLOSE], ['Restart session', () => page.evaluate(() => { reconnectActiveTab(); }), RESTART]]) {
      const before = await cut();
      await act();
      await soon(`${what} says it too`, () => question(page), `${text} 1 transfer of this connection will stop, and 1 file open for editing will no longer be saved to the server.`);
      await page.click('#confirmCancelBtn');
      await afterScheduledTimers(page, 100);
      check('Cancel leaves the session', [await cut(), await page.evaluate((t) => window.tabSessionLive(t), id)], [before, true]);
    }
  });
}

/// Both lists as they are drawn. Rows count when they are whole between the
/// column titles and the end of the list, on screen.
const listsOf = (page) => page.evaluate(() => {
  const panel = document.getElementById('sftpPanel-' + state.activeTabId);
  const end = panel.getBoundingClientRect().top + panel.clientHeight;
  return ['local', 'remote'].map((side) => {
    const wrap = panel.querySelector(`.sftp-${side} .sftp-tablewrap`);
    const rows = [...wrap.querySelectorAll('tr.sftp-up, tr.sftp-entry')].map((r) => r.getBoundingClientRect());
    const top = wrap.querySelector('th').getBoundingClientRect().bottom;
    const bottom = Math.min(wrap.getBoundingClientRect().top + wrap.clientHeight, end, innerHeight);
    return {
      whole: rows.filter((r) => r.height > 0 && r.top >= top - 0.5 && r.bottom <= bottom + 0.5).length,
      heights: [...new Set(rows.map((r) => Math.round(r.height * 100) / 100))],
      first: rows[0].top,
      name: Math.round(wrap.querySelector('th[data-sort="name"]').getBoundingClientRect().width),
      sideways: wrap.scrollWidth - wrap.clientWidth,
      bar: wrap.offsetWidth - wrap.clientWidth,
    };
  });
});

/// How much of the folders is on screen.
async function scenarioWholeRows(browser, server) {
  await withSessions(browser, server, 'whole rows', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    // In the lowest window here the scroll bar that Name needs takes a row of Split.
    const single = {};
    for (const jobs of [false, true]) {
      if (jobs) await emitJobs(page, LAYOUT_JOBS);
      for (const [w, h, files, split, name] of [[704, 448, [10, 4], [4, 1], 130], [880, 560, [14, 8], [6, 2], 175], [1100, 720, [20, 14], [10, 4], 185], [1600, 1000, [32, 26], [16, 9], 400]]) {
        await resize(page, w, h);
        for (const [mode, least] of [['sftp', files[+jobs]], ['split', split[+jobs]]]) {
          await page.evaluate((m) => setSessionMode(m), mode);
          await drawn(page);
          const [l, r] = await listsOf(page);
          const at = `${mode === 'sftp' ? 'Files' : 'Split'} at ${w}x${h}${jobs ? ' with transfers' : ''}`;
          yes(`${at}: ${least} whole rows or more, as many on both sides`, l.whole >= least && r.whole === l.whole, JSON.stringify([l.whole, r.whole]));
          check('each 23 px high', [l.heights, r.heights], [[23], [23]]);
          yes(`Name is ${name} px wide or more, beside a scroll bar, and nothing scrolls sideways${w < 880 ? ', but in this window for Name' : ''}`,
            [l, r].every((side) => side.bar > 5 && side.name >= name && (side.sideways === 0 || (w < 880 && side.name === 130))), JSON.stringify([l, r]));
          single[w + mode + jobs] = l.first;
        }
      }
    }
    const first = await page.evaluate(() => [...document.querySelectorAll(`#sftpPanel-${state.activeTabId} .sftp-tablewrap tbody tr:first-child`)].map((r) => r.matches('.sftp-up')));
    check('the first row is the one that leads up, on both sides', first, [true, true]);

    await connect(page, DB);
    await soon('in a second tab the lists start as high as in the first, below its toolbar', async () => {
      const [l, r] = await listsOf(page);
      return [l.first, r.first, await page.evaluate(() => [...document.getElementById('sftpBody').children].filter((n) => n.getClientRects().length).map((n) => n.className.split(' ')[0]))];
    }, [single['1600sftptrue'], single['1600sftptrue'], ['sftp-panel', 'sftp-queuepanel']]);
  }, { settings: { sftpShowOwnerCols: '0' } }); // what is hidden takes no room
}

/// The two lists start at one height, whatever is in the heads of the panes.
async function scenarioSameHeight(browser, server) {
  const long = '/home/u/' + 'a-long-name-'.repeat(25).slice(0, 292); // 300 characters
  const spec = { remote: { ...SCREEN_SPEC.remote, [long]: MANY(45) }, local: SCREEN_SPEC.local };
  await withSessions(browser, server, 'the lists start at one height', async (app) => {
    const { page } = app;
    const id = await connect(page);
    const starts = async (what) => {
      const [l, r] = await listsOf(page);
      yes(`${what}: the first rows are at one height`, l.whole > 0 && r.whole > 0 && Math.abs(l.first - r.first) <= 0.5, JSON.stringify([l.first, r.first, l.whole, r.whole]));
      return l.first;
    };
    const plain = {};
    for (const [w, h] of WINDOWS) {
      await resize(page, w, h);
      plain[w] = await starts(`${w}x${h}`);
    }
    await page.evaluate(([t, p]) => refreshSftpPanel(t, { path: p }), [id, long]);
    check('(set-up) a path of 300 characters', [await page.evaluate((t) => state.sessions.get(t).sftpPath, id), long.length], [long, 300]);
    for (const [w, h] of WINDOWS) {
      await resize(page, w, h);
      check(`${w}x${h}: a path of 300 characters moves nothing`, await starts(`${w}x${h} with it`), plain[w]);
    }
    const all = async (what) => {
      for (const mode of ['split', 'sftp']) {
        await page.evaluate((m) => setSessionMode(m), mode);
        for (const [w, h] of WINDOWS) { await resize(page, w, h); await starts(`${mode === 'sftp' ? 'Files' : 'Split'} at ${w}x${h}${what}`); }
      }
    };
    await all(', a long path');
    await page.focus('.sftp-local .sftp-tablewrap');
    await press(page, 'Control+f');
    await soon('(set-up) the filter bar of one side is open', () => page.evaluate(() => [...document.querySelectorAll('.sftp-filterbar')].map((b) => b.getClientRects().length > 0)), [true, false]);
    await all(' and a filter bar on one side');
    await page.addStyleTag({ content: '.sftp-panel * { letter-spacing: 1px !important; line-height: calc(1em + 8px) !important; }' });
    await all(' and larger text');
  }, { spec });
}

/// The folders that were asked for on a side, in order.
const askedFor = async (app, P) => (await app.calls(P === LOCAL ? 'sftp_local_list' : 'sftp_list_dir')).map((c) => c.args.path);
const boxOf = (P) => (P === LOCAL ? '#sftpLocalPath-t1' : '#sftpPath-t1');
/// Names a server or a disk may have, and a text field does not show as they are.
const ODD_NAMES = ['a\u202Eb', 'line\nbreak', 'end ', '\uA4F8\uA4F8', '<img src=x onerror="window.__drew=1">'];

/// The path box of a side, key by key.
async function scenarioPathBox(browser, server, P) {
  const box = boxOf(P);
  const HOME = '/home/me';
  const tree = {
    [HOME]: ['docs/', ...MANY(5)], '/home': ['me/'], '/': ['home/', 'srv/'], '/srv': ['api/'], '/srv/api': ['in-api.txt'], '/srv/web': [],
    ...Object.fromEntries(ODD_NAMES.flatMap((n) => [[`/odd/${n}`, ['sub/']], [`/odd/${n}/sub`, ['in-sub.txt']]])),
  };
  await withFiles(browser, server, specFor(P, tree), 'the path box', async (app) => {
    const { page } = app;
    await openList(page, P);
    const toBox = async () => { await page.focus(P.list); await press(page, ...(P === LOCAL ? ['F6', 'F6'] : ['F6'])); };
    /// What the box shows, what has the focus, and the listings since `from`.
    let from = await askedFor(app, P);
    const now = async () => [await page.inputValue(box), await page.evaluate(([b, l, m]) => {
      const a = document.activeElement;
      return a.matches(b) ? 'box' : a.matches(l) ? 'list' : a.matches(m) ? 'button' : a.matches('#keyConnectMenu .ctx-item') ? 'menu' : a.id || a.className;
    }, [box, P.list, P.before]), (await askedFor(app, P)).slice(from.length)];

    await toBox();
    check('F6 goes to it and selects all of it', [await now(), await allSelected(page, box.slice(1))], [[HOME, 'box', []], true]);
    await press(page, 'Enter');
    check('Enter on the path as it is lists nothing and goes to the list', await now(), [HOME, 'list', []]);
    await toBox();
    await press(page, 'Delete', 'Enter');
    check('so does Enter in the empty box', await now(), [HOME, 'list', []]);

    await holdPath(page, '/srv/api');
    await toBox();
    await page.keyboard.type('/srv/../srv/./api/');
    await press(page, 'Enter');
    await soon('Enter on another path asks for it, resolved, and goes to the list at once', now, [HOME, 'list', ['/srv/api']]);
    await letPath(page, '/srv/api');
    await soon('the box has it once it is there', async () => [...await now(), await P.names(page)], ['/srv/api', 'list', ['/srv/api'], ['in-api.txt']]);

    // Escape is the box's alone: it leaves Maximize only from elsewhere.
    from = await askedFor(app, P);
    const max = () => page.evaluate(() => document.getElementById('app').classList.contains('term-max'));
    await page.evaluate(() => toggleTermMax());
    await toBox();
    await page.keyboard.type('/etc');
    await press(page, 'Escape');
    check('Escape puts the path back and goes to the list, and does nothing else', [await now(), await max()], [['/srv/api', 'list', []], true]);
    await press(page, 'Escape');
    check('(set-up) a second one leaves Maximize', await max(), false);

    for (const [key, start] of [['ArrowDown', box], ['Alt+ArrowDown', box], ['ArrowDown', P.before], ['Alt+ArrowDown', P.before]]) {
      await toBox();
      if (start === box) await page.keyboard.type('/etc');
      else await page.focus(start);
      await press(page, key);
      check(`${key} ${start === box ? 'in it' : 'on its button'} opens the folders${start === box ? ', and what was typed goes' : ''}`, [await now(), await page.getAttribute(P.before, 'aria-expanded')], [['/srv/api', 'menu', []], 'true']);
      await press(page, 'Escape');
      check('Escape there goes to the button', [await now(), await menuItems(page), await page.getAttribute(P.before, 'aria-expanded')], [['/srv/api', 'button', []], null, 'false']);
    }

    await toBox();
    await page.keyboard.type('/etc');
    await page.evaluate((b) => document.querySelector(b).dispatchEvent(new FocusEvent('blur')), box);
    check('a window that loses the focus keeps what was typed', await now(), ['/etc', 'box', []]);
    await press(page, 'F5');
    await soon('so does F5, which lists the folder again', now, ['/etc', 'box', ['/srv/api']]);
    await afterScheduledTimers(page, 100);
    check('also when the listing has come', await now(), ['/etc', 'box', ['/srv/api']]);
    await press(page, 'Tab');
    check('leaving the box puts the path back', await now(), ['/srv/api', 'button', ['/srv/api']]);

    from = await askedFor(app, P);
    await page.click(P.row('in-api.txt'));
    await toBox();
    await page.keyboard.type('/no/such');
    await press(page, 'Enter');
    const failed = /^Could not open \u2068\/no\/such\u2069: /;
    await soon('a folder that is not there changes nothing: the path, the rows, the selection', async () => [(await toasts(page)).filter((t) => failed.test(t)).length, (await logOf(page)).filter((l) => failed.test(l)).length, await now(), await P.folder(page), await P.names(page), await P.selected(page)],
      [1, 1, ['/srv/api', 'list', ['/no/such']], '/srv/api', ['in-api.txt'], ['in-api.txt']]);

    from = await askedFor(app, P);
    await clearToasts(page);
    await toBox();
    await page.keyboard.type('docs');
    await press(page, 'Enter');
    check('a path that is not a full one is not asked for: the box has the old one again, selected, with a message', [await now(), await allSelected(page, box.slice(1)), await toasts(page)],
      [['/srv/api', 'box', []], true, [P === LOCAL ? 'Type the full path of a folder on this computer, such as /home/you or C:\\Users\\you.' : 'Remote paths must start with /']]);

    // The text of the box is not the path: names are spelled out in it.
    for (const name of ODD_NAMES) {
      const path = `/odd/${name}`;
      const what = JSON.stringify(name).replace(/[^\x20-\x7e]/g, (c) => '\\u' + c.charCodeAt(0).toString(16));
      await P.go(page, path);
      const shown = await page.inputValue(box);
      yes(`${what} is shown in the box, one that cannot be typed spelled out`, name.startsWith('<') ? shown === path : shown !== path && shown.startsWith('/odd/'), JSON.stringify(shown));
      from = await askedFor(app, P);
      await toBox();
      await press(page, 'Enter');
      check('Enter on it opens no other folder', [await now(), await P.folder(page)], [[shown, 'list', []], path]);
      await toBox();
      await press(page, 'End');
      await page.keyboard.type('/sub');
      await press(page, 'Enter');
      await soon('and /sub added to it goes below that folder', async () => [(await now())[2], await P.folder(page), await P.names(page)], [[path + '/sub'], path + '/sub', ['in-sub.txt']]);
    }
    check('a name of HTML draws nothing', await page.evaluate(() => window.__drew), undefined);
    check('no page errors', app.errors, []);
  });
}

/// The first folder of a session, when it cannot be listed at once: the box names
/// the folder that an upload goes to, and the local side does not wait for it.
async function scenarioFirstFolder(browser, server) {
  /// Of each side: what its path box shows, the folder of the tab, and how many
  /// rows there are.
  const sides = (page) => page.evaluate(() => {
    const tab = state.sessions.get(state.activeTabId);
    return ['local', 'remote'].map((side) => {
      const pane = document.querySelector(`#sftpPanel-${tab.tabId} .sftp-${side}`);
      return [pane.querySelector('.sftp-path').value, side === 'local' ? tab.localPath : tab.sftpPath, pane.querySelectorAll('tr.sftp-entry').length];
    });
  });
  const LOCAL_SIDE = ['/home/me', '/home/me', 46];
  const refuse = (page, path) => page.evaluate((p) => { window.__fs.errors[p] = 'List failed: Permission denied'; }, path);
  const refusals = async (page) => (await toasts(page)).filter((t) => /^Could not open .*Permission denied/.test(t)).length;

  await withSessions(browser, server, 'the first folder is refused', async (app) => {
    const { page } = app;
    await refuse(page, '/home/u');
    await holdPath(page, '/home/u');
    await connect(page, WEB, 'ssh');
    await page.click(modeBtn('sftp'));
    await soon('the path box has it while it is listed', async () => (await sides(page))[1], ['/home/u', '/home/u', 0]);
    await letPath(page, '/home/u');
    await soon('and when that failed; the local side is listed all the same', async () => [await sides(page), await refusals(page), await app.count('sftp_local_list')], [[LOCAL_SIDE, ['/home/u', '/home/u', 0]], 1, 1]);
    await press(page, 'F5');
    await soon('F5 asks for both again', async () => [await app.count('sftp_list_dir'), await app.count('sftp_local_list')], [2, 2]);
  });

  await withSessions(browser, server, 'the first folder of the next session in a tab', async (app) => {
    const { page } = app;
    const id = await connect(page);
    await page.evaluate((t) => refreshSftpPanel(t, { path: '/home/u/docs' }), id);
    check('(set-up) in a folder below that of the login', (await sides(page))[1], ['/home/u/docs', '/home/u/docs', 1]);
    await page.evaluate(() => { window.__backend.sessions = []; window.__replies.sftp_open = { ok: true, cwd: '/home' }; });
    await soon('(set-up) the session ended', () => page.evaluate((t) => state.sessions.get(t).ended, id), true, 6000);
    for (const path of ['/home/u/docs', '/home']) await refuse(page, path);
    await holdPath(page, '/home/u/docs', '/home');
    await page.click('.sftp-offline button:visible');
    await soon('(set-up) and there is another one', () => page.evaluate((t) => window.tabSessionLive(t), id), true);
    await soon('the path box has the folder of the session before, while it is listed', () => sides(page), [LOCAL_SIDE, ['/home/u/docs', '/home/u/docs', 0]]);
    await letPath(page, '/home/u/docs');
    await soon('when it is refused, the box has the one in which this session starts, while that is listed', async () => [await refusals(page), await sides(page)], [0, [LOCAL_SIDE, ['/home', '/home', 0]]]);
    await letPath(page, '/home');
    await soon('and when that failed too', async () => [await refusals(page), await sides(page)], [1, [LOCAL_SIDE, ['/home', '/home', 0]]]);
    await page.evaluate(() => window.__dragDrop({ payload: { type: 'drop', paths: ['/tmp/x.txt'], position: { x: 900 * devicePixelRatio, y: 400 * devicePixelRatio } } }));
    await soon('a file dropped there goes to the folder in the box', async () => (await queueAdds(app)).map((a) => a.items.map((i) => i.remote)), [['/home/x.txt']]);
  });

  for (const mode of ['sftp', 'split']) {
    await withSessions(browser, server, `${mode} that opened behind another tab`, async (app) => {
      const { page } = app;
      const web = await connect(page, WEB, 'ssh');
      const db = await connect(page, DB, 'ssh');
      await hold(page, 'sftp_open');
      await page.click(modeBtn(mode));
      await page.click(chip(web) + ' .term-tab-name');
      await letGo(page, 'sftp_open');
      await soon('(set-up) it is open, and the other tab is still in front', () => page.evaluate((t) => [state.sessions.get(t).mode, state.activeTabId], db), [mode, web]);
      await page.click(chip(db) + ' .term-tab-name');
      await soon('shown, it has both folders', () => sides(page), [LOCAL_SIDE, ['/home/u', '/home/u', 48]]);
      await afterScheduledTimers(page, 200);
      check('each asked for once', [await app.count('sftp_list_dir'), await app.count('sftp_local_list')], [1, 1]);
    });
  }
}

/// Synchronized browsing, when one side goes elsewhere by its path box.
async function scenarioSyncByPath(browser, server, P) {
  const O = PANES.find((o) => o !== P);
  const tree = (root) => ({ [`${root}/a/b/c`]: ['x.txt'], [`${root}/a/b`]: ['c/'], [`${root}/a`]: ['b/'], [root]: ['a/'], '/': ['x/'] });
  await withFiles(browser, server, specFor(P, { ...tree('/one'), '/home/me': [], '/else': [] }, { ...tree('/two'), [P.otherHome]: [] }), 'synchronized browsing by the path box', async (app) => {
    const { page } = app;
    await openList(page, P);
    const now = async () => [await P.folder(page), await O.folder(page), await pressed(page, 'sync')];
    const start = async () => {
      await P.go(page, '/one/a/b/c');
      await O.go(page, '/two/a/b/c');
      if (!await pressed(page, 'sync')) await page.click(tool('sync'));
      check('(set-up) both sides in step', await now(), ['/one/a/b/c', '/two/a/b/c', true]);
      await clearToasts(page);
    };
    const choose = (label) => async () => { await page.click(P.before); await clickMenuItem(page, label); };
    for (const [how, go, want] of [
      ['the folder above, from the drop-down,', choose('/one/a/b'), ['/one/a/b', '/two/a/b', true]],
      ['the third folder above', choose('/one'), ['/one', '/two', true]],
      ['the folder above, typed,', () => P.typePath(page, '/one/a/b'), ['/one/a/b', '/two/a/b', true]],
    ]) {
      await start();
      await go();
      await soon(`${how} moves both sides`, now, want);
      check('without a message', await toasts(page), []);
    }
    await start();
    await P.typePath(page, '/no/such');
    await soon('(set-up) a folder that is not there', async () => (await toasts(page)).some((t) => /^Could not open/.test(t)), true);
    check('leaves both where they are, in step', await now(), ['/one/a/b/c', '/two/a/b/c', true]);
    await start();
    await P.typePath(page, '/else');
    await soon('any other folder opens on this side alone, and synchronized browsing ends, with a message', async () => [await now(), await toasts(page)],
      [['/else', '/two/a/b/c', false], [`Synchronized browsing is off: only the ${P.side} side went to another folder.`]]);
    if (P === REMOTE) {
      await page.evaluate(() => { window.__replies.sftp_bookmarks_list = { ok: true, bookmarks: [{ name: 'else', remotePath: '/else', localPath: null }, { name: 'two', remotePath: '/one', localPath: '/two' }] }; });
      const mark = (name) => async () => { await page.click(tool('bookmarks')); await waitVisible(page, '#keyConnectMenu'); await clickMenuItem(page, name); };
      const found = async () => {
        await page.evaluate(async (p) => {
          await runSearch('t1', 'x');
          window.__emit('sftp-search', { sessionId: 'sess-t1', searchId: window.__calls.filter((c) => c.cmd === 'sftp_search').pop().args.searchId, path: p, isDir: false });
        }, '/else/x.txt');
        await page.evaluate(() => document.querySelector('#sftpSearchResults-t1 .sftp-searchitem').click());
      };
      for (const [how, go, want] of [['a bookmark of a remote folder alone', mark('else'), ['/else', '/two/a/b/c', false]], ['a bookmark of both sides', mark('two'), ['/one', '/two', true]],
        ['a search result', found, ['/else', '/two/a/b/c', false]]]) {
        await start();
        await go();
        await soon(`${how}: ${want[2] ? 'it stays on' : 'it ends too'}`, async () => [await now(), (await toasts(page)).length], [want, want[2] ? 0 : 1]);
      }
    }
    check('no page errors', app.errors, []);
  });
}

/// The drop-down of a path box: the folders above and the recent ones.
async function scenarioPathFolders(browser, server, P) {
  const HTML = ODD_NAMES[4];
  const LONG = '/deep/' + Array.from({ length: 9 }, (_, i) => `a-folder-${i}`).join('/'); // 104 characters
  const folders = ['/srv/api/releases', '/srv/api', '/srv', '/', '/etc/nginx', '/var/www', '/home/me', LONG, '/x/' + HTML, ...Array.from({ length: 25 }, (_, i) => '/many/d' + String(i).padStart(2, '0'))];
  const tree = Object.fromEntries(folders.map((p) => [p, ['a.txt']]));
  const tail = P === LOCAL ? ['Home folder', 'Copy path'] : ['Copy path'];
  /// The items of the menu that is open, '-' between its groups.
  const groups = (page) => page.evaluate(() => [...document.getElementById('keyConnectMenu').children].map((n) => (n.matches('.ctx-sep') ? '-' : n.textContent)));
  const menuOf = async (page, Q = P, tabId = 't1') => {
    await page.click(Q.before.replace('t1', tabId));
    const items = await groups(page);
    await press(page, 'Escape');
    return items;
  };
  await withFiles(browser, server, specFor(P, tree, { [P.otherHome]: ['x.txt'], '/other': ['y.txt'] }), 'the folders of a path box', async (app) => {
    const { page } = app;
    await resize(page, 880, 560);
    await openList(page, P);
    const go = async (path) => { await P.typePath(page, path); await soon(`(set-up) at ${path.slice(0, 20)}`, () => P.folder(page), path); };
    check('at first: the folders above, and what there is to do', await menuOf(page), ['/home', '/', '-', ...tail]);
    for (const path of ['/etc/nginx', '/srv/api/releases', '/var/www', '/etc/nginx', '/srv/api']) await go(path);
    await P.typePath(page, '/no/such');
    await soon('(set-up) a folder that cannot be listed', async () => (await toasts(page)).some((t) => /^Could not open/.test(t)), true);
    await go('/srv/api/releases');
    check('then the folders above, nearest first, and the recent ones, newest first, each once, without the present one and the one that failed',
      await menuOf(page), ['/srv/api', '/srv', '/', '-', '/etc/nginx', '/var/www', '/home/me', '-', ...tail]);
    const Q = P === LOCAL ? REMOTE : LOCAL;
    const others = await menuOf(page, Q);
    check('the other side has its own', others.slice(0, others.indexOf('-')).concat(others.filter((x) => ['/etc/nginx', '/var/www', '/srv'].includes(x))), ['/home', '/']);

    await page.click(P.before);
    await page.click('#keyConnectMenu .ctx-item:has-text("/var/www")');
    await soon('a click on one opens it, with the focus in the list', async () => [await P.folder(page), (await listAt(page, P)).focus, await menuItems(page)], ['/var/www', true, null]);

    await go(LONG);
    await go('/x/' + HTML);
    const [html, long] = await page.evaluate(async ([sel, name]) => {
      document.querySelector(sel).click();
      const at = (t) => [...document.querySelectorAll('#keyConnectMenu .ctx-item')].find((b) => b.textContent.includes(t));
      return [[at('/x').textContent, at('/x').querySelectorAll('img').length], [at('a-folder-8').textContent, at('a-folder-8').title]];
    }, [P.before, HTML]);
    check('a long path is cut at its start, and whole in its tooltip', long, ['...' + LONG.slice(-77), LONG]);
    await press(page, 'Escape');
    await go('/srv/api');
    await page.click(P.before);
    check('a name of HTML is text', [html, await page.evaluate(() => [[...document.querySelectorAll('#keyConnectMenu .ctx-item')].filter((b) => b.textContent.startsWith('/x/<img')).length, document.querySelectorAll('#keyConnectMenu img').length, window.__drew])], [['/x', 0], [1, 0, undefined]]);
    await press(page, 'Escape');

    for (let i = 0; i < 25; i++) await P.go(page, '/many/d' + String(i).padStart(2, '0'));
    const many = await menuOf(page);
    check('the last twenty, no more', many, ['/many', '/', '-', ...Array.from({ length: 20 }, (_, i) => '/many/d' + String(23 - i).padStart(2, '0')), '-', ...tail]);
    await page.click(P.before);
    check('the menu is whole in the window at 880x560', await menuInWindow(page), true);
    await press(page, 'End');
    check('and its last item can be reached', await page.evaluate(() => {
      const a = document.activeElement;
      const r = a.getBoundingClientRect();
      return [a.textContent, a.contains(document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2))];
    }), [tail[tail.length - 1], true]);
    await press(page, 'Escape');
    check('Escape gives the focus back to the button', [await menuItems(page), await page.evaluate((s) => document.activeElement.matches(s), P.before)], [null, true]);
    check('none of it is saved: only that both sides are open', (await app.calls('settings_set')).map((c) => c.args.key), ['sftpDualPane']);

    await openFilesTab(page, { tabId: 't2', tab: { sftpPath: P.otherHome === '/home/u' ? '/home/u' : '/home/me' } });
    const second = await menuOf(page, P, 't2');
    check('another tab has its own', second.filter((x) => x.startsWith('/many') || x.startsWith('/srv')), []);
    yes('(set-up) and one that opened', second.includes('/home'), JSON.stringify(second));
    await LOCK_PATHS[1][1](page);
    await unlockVault(page);
    await openFilesTab(page, { tab: { sftpPath: P === REMOTE ? '/home/me' : '/home/u' } });
    await soon('and nothing is left of them after a lock', () => menuOf(page), ['/home', '/', '-', ...tail]);
    check('no page errors', app.errors, []);
  });
}

/// The status line under a list says what is in the folder, or selected.
async function scenarioStatusLines(browser, server, P) {
  const F = (name, size, more) => Object.assign({ name, isDir: false, isLink: false, size, modifiedMs: 1700000000000, permissions: 0o100644, uid: 0, gid: 0 }, more);
  const folder = (name) => F(name, 4096, { isDir: true });
  const link = (name) => F(name, 24, { isLink: true });
  const hidden = (n) => Array.from({ length: n }, (_, i) => F(`.h${i}`, 100));
  const tree = {
    '/home/me': ['a.txt'], '/empty': [], '/one': [F('a', 811)], '/folders': [folder('a'), folder('b')], '/link': [link('a')],
    '/mixed': [...MANY(38).map((n) => F(n, 3206346)), ...MANY(10).map((n) => folder('d-' + n)), link('zz')],
    '/some': [F('a', 6.5 * 2 ** 20 - 200), F('b', 100), F('c', 100), ...hidden(46)], '/hidden': hidden(49),
    '/pick': [folder('d'), F('f', 4.5 * 2 ** 20), link('l')], '/big': MANY(20000).map((n) => F(n, 1024)),
  };
  const spec = specFor(P, tree, null, { app: { settings: { sftpDualPane: '1' } } });
  await withFiles(browser, server, spec, 'the status line', async (app) => {
    const { page } = app;
    const says = () => statusOf(page, P);
    // Before the first listing, and when it fails: nothing, for nothing is known.
    await holdPath(page, '/home/me');
    const opening = openFilesTab(page, { tab: { sftpPath: P === REMOTE ? '/home/me' : '/home/u' } });
    opening.catch(() => {}); // awaited below: until then a failure must not end the run
    await soon('(set-up) the folder is asked for', async () => (await askedFor(app, P)).length, 1);
    check('it says nothing before the folder was listed', [await says(), await P.names(page)], ['', []]);
    await filterBy(page, P, 'a');
    check('nor with a filter', [await says(), (await filterOf(page, P))[0]], ['', 'a']);
    await press(page, 'Escape');
    await page.evaluate(() => { window.__fs.errors['/home/me'] = 'Permission denied'; });
    await letPath(page, '/home/me');
    await opening;
    await soon('nor when that failed', async () => [(await toasts(page)).some((t) => /Permission denied/.test(t)), await says()], [true, '']);

    for (const [path, text] of [['/empty', 'Empty folder'], ['/one', '1 file. Total size: 811 B'], ['/folders', '2 folders'], ['/link', '1 link'], ['/mixed', '38 files, 10 folders and 1 link. Total size: 116.2 MB'],
      ['/some', '49 files. Total size: 6.5 MB'], ['/big', '20000 files. Total size: 19.5 MB']]) {
      await P.go(page, path);
      check(`${path}: ${text}`, [await P.folder(page), await says()], [path, text]);
    }
    // The count of a whole folder is made once, not for every key.
    await page.focus(P.list);
    const counts = await page.evaluate(() => {
      const count = sftpCountText;
      window.__counted = [];
      window.sftpCountText = (entries, what) => { window.__counted.push(entries.length); return count(entries, what); };
      return typeof count;
    });
    await press(page, 'ArrowDown', 'ArrowDown');
    check('in a folder of 20,000 files an arrow key says what is selected', await says(), '1 file selected. Total size: 1.0 KB');
    await press(page, 'Control+Space');
    check('and the folder is not counted again when nothing is', [counts, await says(), await page.evaluate(() => window.__counted.filter((n) => n > 1))], ['function', '20000 files. Total size: 19.5 MB', []]);

    await page.click(tool('hidden'));
    await soon('(set-up) hidden files are not shown', () => isOn(page, 'hidden'), false);
    for (const [path, text] of [['/some', '3 files. Total size: 6.5 MB. Not shown: 46'], ['/hidden', 'Not shown: 49'], ['/empty', 'Empty folder']]) {
      await P.go(page, path);
      check(`without hidden files ${path}: ${text}`, [await P.folder(page), await says()], [path, text]);
    }
    await P.go(page, '/mixed');
    await page.focus(P.list);
    await press(page, 'Control+a');
    check('all selected: ".." is not counted', await says(), '38 files, 10 folders and 1 link selected. Total size: 116.2 MB');
    await filterBy(page, P, 'file-0');
    check('the filter bar leaves some selected', await says(), '10 files and 10 folders selected. Total size: 30.6 MB');
    await P.go(page, '/one');
    await P.go(page, '/mixed');
    check('and says how many it does not show', [await filterOf(page, P).then((f) => f[0]), await says()], ['file-0', '10 files and 10 folders. Total size: 30.6 MB. Not shown: 29']);
    await page.focus(P.box);
    await press(page, 'Escape');
    await P.go(page, '/pick');
    for (const [name, text] of [['f', '1 file selected. Total size: 4.5 MB'], ['d', '1 folder selected'], ['l', '1 link selected']]) {
      await page.click(P.row(name));
      check(`one selected: ${text}`, await says(), text);
    }
    check('no page errors', app.errors, []);
  });
}

/// The free space on the server, at the end of the remote status line.
async function scenarioFreeSpace(browser, server) {
  await withFiles(browser, server, SCREEN_SPEC, 'free space', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const free = () => page.evaluate(() => { const n = document.getElementById('sftpFsInfo-t1'); return [n.textContent, n.title]; });
    /// Answer for a folder with the free space `gb`, or as `o` says.
    const answer = (path, gb, o) => page.evaluate(([p, avail, more]) => {
      const was = window.__replies.sftp_fs_info;
      window.__replies.sftp_fs_info = (a) => (a.path === p ? Object.assign({ ok: true, supported: true, freeBytes: 45e9, availBytes: avail * 2 ** 30, totalBytes: 100e9, readOnly: false }, more)
        : typeof was === 'function' ? was(a) : was);
    }, [path, gb, o]);
    const go = (path) => page.evaluate((p) => refreshSftpPanel('t1', { path: p }), path);
    check('a server that does not tell it: nothing', await free(), ['', '']);
    await answer('/home/u/docs', 38.4);
    await answer('/home', 38.4, { readOnly: true });
    await answer('/', 12);
    await go('/home/u/docs');
    await soon('what the account can use, of all there is', free, ['38.40 GB free', 'On the server, of 93.13 GB']);
    check('it is at the right end of the line', await page.evaluate(() => {
      const [n, line] = ['.sftp-fsinfo', '.sftp-status'].map((s) => document.querySelector('#sftpPanel-t1 .sftp-remote ' + s).getBoundingClientRect());
      return n.width > 0 && line.right - n.right <= 10;
    }), true);
    await go('/home');
    await soon('a read-only one says so', free, ['38.40 GB free (read-only)', 'On the server, of 93.13 GB']);
    // An answer that comes when another folder is shown.
    await page.evaluate(() => {
      const was = window.__replies.sftp_fs_info;
      window.__replies.sftp_fs_info = (a) => (a.path === '/home/u/docs' ? new Promise((r) => { window.__lateSpace = () => r(was(a)); }) : was(a));
    });
    await go('/home/u/docs');
    await page.waitForFunction(() => window.__lateSpace);
    await go('/');
    await soon('(set-up) another folder, another disk', free, ['12.00 GB free', 'On the server, of 93.13 GB']);
    await page.evaluate(() => window.__lateSpace());
    await afterScheduledTimers(page, 50);
    check('an answer for the folder before is dropped', await free(), ['12.00 GB free', 'On the server, of 93.13 GB']);
    check('no page errors', app.errors, []);
  });
}

/// Split: the files above, the terminal below.
async function scenarioSplit(browser, server) {
  await withSessions(browser, server, 'Split', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page, WEB, 'ssh');
    /// The terminal's size, and whether the session was told the same last.
    const size = async () => {
      const { cols, rows } = await page.evaluate(() => { const { term } = window.tabRecord(state.activeTabId); return { cols: term.cols, rows: term.rows }; });
      const told = (await app.calls('terminal_resize')).pop().args;
      return { cols, rows, told: told.cols === cols && told.rows === rows };
    };
    const shell = await size();
    await page.click(modeBtn('split'));
    await soon('the files are above the terminal, both as wide as the window beside the rail', () => page.evaluate(() => {
      const [files, splitter, term] = ['sftpBody', 'surfaceSplitter', 'terminalBody'].map((id) => document.getElementById(id).getBoundingClientRect());
      return [files.height > 200 && files.bottom === splitter.top, splitter.bottom === term.top && term.height > 90, [files, term].map((r) => [r.left, r.right])];
    }), [true, true, [[48, 1100], [48, 1100]]]);
    const wider = async (was) => { const is = await size(); return [is.told, is.cols > was.cols, is.rows < was.rows]; };
    await soon('the terminal has more columns and fewer rows than in Shell, and the session knows', () => wider(shell), [true, true, true]);
    const split = await size();
    const at = await centreOf(page, '#surfaceSplitter');
    await mouseDrag(page, '#surfaceSplitter', { x: at.x, y: at.y - 100 });
    await soon('and after a drag of the splitter', async () => { const is = await size(); return [is.told, is.rows > split.rows]; }, [true, true]);

    const line = () => page.evaluate(() => {
      const q = document.getElementById('sftpQueuePanel');
      return [q.getClientRects().length > 0, document.getElementById('sftpQueueList').getClientRects().length > 0];
    });
    check('without a transfer Split has no line for them', await line(), [false, false]);
    await page.click(modeBtn('sftp'));
    await soon('Files has', line, [true, false]);
    await page.click(modeBtn('split'));
    await soon('(set-up) back in Split', line, [false, false]);
    await emitJobs(page, [LAYOUT_JOBS[0]]);
    await soon('the first transfer shows them there', line, [true, true]);

    // Maximize, with the files.
    const room = () => page.evaluate(() => {
      const r = document.getElementById('sftpBody').getBoundingClientRect();
      const b = document.getElementById('termMaxBtn');
      return [document.querySelector('.sidebar').getClientRects().length > 0, r.left, r.right, b.getClientRects().length > 0];
    });
    const NORMAL = [true, 48, 1100, false];
    for (const mode of ['sftp', 'split']) {
      await page.evaluate((m) => setSessionMode(m), mode);
      await afterScheduledTimers(page, 300); // Split gives the keyboard to the terminal first
      for (const [how, back] of [['its button', () => page.click('#termMaxBtn')], ['the key', () => press(page, 'Control+Shift+M')], ['Escape', () => press(page, 'Escape')]]) {
        await soon(`(set-up) ${mode}, not maximized`, room, NORMAL);
        await page.focus('.sftp-remote .sftp-tablewrap:visible');
        await press(page, 'Control+Shift+M');
        await soon(`${mode}: Maximize gives the files the rail's room too, and shows the way back`, room, [false, 0, 1100, true]);
        yes('on top', (await hitAt(page, '#termMaxBtn', await centreOf(page, '#termMaxBtn'))).ok);
        await afterScheduledTimers(page, 300);
        check('the keyboard stays in the list', await focusOf(page), 'remote list');
        await back();
        await soon(`${how} is one`, room, NORMAL);
      }
      await page.click('#assistantToggleBtn');
      await soon('(set-up) the keyboard is in the assistant', () => page.evaluate(() => !!document.activeElement.closest('#assistantPanel')), true);
      await press(page, 'Control+Shift+M');
      const files = mode === 'sftp' ? 'remote list' : 'xterm-helper-textarea';
      await soon(`${mode}: Maximize, which hides the assistant, gives the keyboard to ${mode === 'sftp' ? 'the list used last' : 'the terminal'}`, () => focusOf(page), files);
      await press(page, 'Control+Shift+M');
      await afterScheduledTimers(page, 300);
      check('where it stays', await focusOf(page), files);
      await page.click('#assistantCloseBtn');
    }
  });

  await withSessions(browser, server, 'Split in a low window', async (app) => {
    const { page } = app;
    const share = () => page.evaluate(() => {
      const [term, all] = ['terminalBody', 'sessionSurface'].map((id) => document.getElementById(id).getBoundingClientRect().height);
      return [Math.round((term / all) * 100), document.getElementById('surfaceSplitter').getAttribute('aria-valuenow')];
    });
    await resize(page, 704, 448);
    await connect(page, WEB, 'split');
    const [low] = await share();
    yes('(set-up) there the files need more than half of it', low < 45, String(low));
    await resize(page, 1100, 720);
    await soon('in a larger window the terminal has its share again', share, [46, '46']);
    await resize(page, 704, 448);
    await soon('and in the low one less', async () => (await share())[0], low);
    await page.focus('#surfaceSplitter');
    await press(page, 'ArrowDown');
    await soon('there a key moves the splitter from where it is', async () => (await share())[0], low - 2);
    await resize(page, 1100, 720);
    await soon('and what was chosen with it is kept', async () => (await share())[0], low - 2);
  });
}

/// The activity log and the transfers: what is open, and what stays so.
async function scenarioLogAndTransfers(browser, server) {
  await withSessions(browser, server, 'the activity log', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    /// The log on screen: its height, or null; its first line, without the time;
    /// and whether its last line is in view.
    const log = () => page.evaluate(() => {
      const n = document.getElementById('sftpLog-' + state.activeTabId);
      if (!n.getClientRects().length) return null;
      return [n.getBoundingClientRect().height, n.firstChild.textContent.replace(/^\S+ /, ''), Math.abs(n.scrollTop + n.clientHeight - n.scrollHeight) <= 1];
    });
    const FIRST = `Connecting to ${inText('10.0.0.1')}:22...`;
    const say = async (n) => {
      await page.evaluate((k) => { for (let i = 1; i <= k; i++) sftpLog(state.activeTabId, 'example ' + i); }, n);
      await drawn(page);
    };
    await soon('in Files it is open, three lines high, with what was written before the panel was there', log, [58, FIRST, true]);
    await say(9);
    check('its newest line is in view', [await log(), await page.evaluate(() => { const n = document.getElementById('sftpLog-' + state.activeTabId); return n.scrollHeight > n.clientHeight + 50; })], [[58, FIRST, true], true]);
    await page.click(modeBtn('split'));
    await soon('in Split it is closed', async () => [await log(), await isOn(page, 'log')], [null, false]);
    await say(3);
    await page.click(tool('log'));
    await soon('the button opens it there, at the newest line', async () => [await log(), await isOn(page, 'log')], [[24, FIRST, true], true]);
    await page.click(modeBtn('sftp'));
    await soon('(set-up) open in Files', log, [58, FIRST, true]);
    await page.click(tool('log'));
    await soon('closed in Files...', async () => [await log(), await isOn(page, 'log')], [null, false]);
    await page.click(modeBtn('split'));
    await soon('...it stays open in Split', async () => [await log(), await isOn(page, 'log')], [[24, FIRST, true], true]);
    await connect(page, DB);
    check('another tab has it as this one has', [await log(), await isOn(page, 'log')], [null, false]);
    await resize(page, 880, 560);
    await page.click(tool('log'));
    await soon('one line where there is little room', async () => (await log())[0], 24);
  });

  await withSessions(browser, server, 'the transfers', async (app) => {
    const { page } = app;
    const web = await connect(page);
    const now = async () => [await page.evaluate(() => [
      document.getElementById('sftpQueueList').getClientRects().length > 0,
      document.querySelector('.sftp-queuefoot').getClientRects().length > 0,
      document.getElementById('sftpQueueSummary').textContent.split(' · ')[0],
      document.querySelector('.sftp-queuetab.active').dataset.tab,
    ]), await isOn(page, 'queue')];
    await emitJobs(page, [JOB(1, 'a.bin', 'active')]);
    await soon('the first transfer opens the list', now, [[true, true, '1 active', 'queued'], true]);
    await page.click(tool('queue'));
    await soon('Queue closes it, and its head stays', now, [[false, true, '1 active', 'queued'], false]);
    await emitJobs(page, [JOB(2, 'b.bin', 'active')]);
    await soon('a new transfer leaves it closed', now, [[false, true, '2 active', 'queued'], false]);
    const db = await connect(page, DB);
    check('also in another tab', await now(), [[false, true, '2 active', 'queued'], false]);
    for (const mode of ['split', 'ssh', 'sftp']) await page.evaluate((m) => setSessionMode(m), mode);
    check('and after Split and Shell', await now(), [[false, true, '2 active', 'queued'], false]);
    for (const [name, title] of [['failed', 'Failed'], ['done', 'Done'], ['queued', 'Queued']]) {
      await page.click(`.sftp-queuetab[data-tab="${name}"]`);
      await soon(`a click on ${title} opens it`, now, [[true, true, '2 active', name], true]);
      await page.click(tool('queue'));
      await soon('(set-up) closed again', now, [[false, true, '2 active', name], false]);
    }
    await page.click(tool('queue'));
    await soon('so does Queue', now, [[true, true, '2 active', 'queued'], true]);
    await page.click(chip(web) + ' .term-tab-name');
    await soon('and it is open in the other tab', async () => [await page.evaluate(() => state.activeTabId), await now()], [web, [[true, true, '2 active', 'queued'], true]]);
    yes('(set-up) which is another one', web !== db);
  });
}

/// The cells of a row.
async function scenarioCells(browser, server) {
  const F = (name, size, more) => Object.assign({ name, isDir: false, isLink: false, size, modifiedMs: Date.parse('2026-02-03T04:05:06Z') + size, permissions: 0o100644, uid: 100000, gid: 100000 }, more);
  const sizes = { 'a.txt': 1000.5 * 2 ** 10, 'b.zst': 1023.9 * 2 ** 20, 'c.raw': 511.99 * 2 ** 30, 'd.raw': 1238.4 * 2 ** 30, 'e.txt': 811 };
  const entries = [F('docs', 4096, { isDir: true, permissions: 0o40755 }), F('current', 24, { isLink: true, permissions: 0o120777 }), F('unknown', 5, { modifiedMs: 0 }), ...Object.entries(sizes).map(([n, s]) => F(n, Math.round(s))), ...MANY(40).map((n) => F(n, 10))];
  const spec = { remote: { ...SCREEN_SPEC.remote, '/home/u': entries }, local: { ...SCREEN_SPEC.local, '/home/me': entries } };
  await withSessions(browser, server, 'the cells of a row', async (app) => {
    const { page } = app;
    const id = await connect(page);
    /// The cells drawn of a side, its titles first: the text of each, and whether
    /// it is cut.
    const cells = (side) => page.evaluate((s) => {
      const wrap = document.querySelector(`#sftpPanel-${state.activeTabId} .sftp-${s} .sftp-tablewrap`);
      return [...wrap.querySelectorAll('tr')].map((tr) => [...tr.cells].filter((c) => c.getClientRects().length).map((c) => [c.textContent, c.scrollWidth > c.clientWidth]));
    }, side);
    for (const [w, h, columns] of [[1100, 720, ['Name', 'Size', 'Modified', 'Permissions']], [1600, 1000, ['Name', 'Size', 'Type', 'Modified', 'Permissions', 'Owner']]]) {
      await resize(page, w, h);
      const [local, remote] = [await cells('local'), await cells('remote')];
      check(`${w}x${h}: the columns there is room for`, [local[0].map((c) => c[0]), remote[0].map((c) => c[0])], [['Name', 'Size', 'Type', 'Modified'], columns]);
      for (const [side, all] of [['local', local], ['remote', remote]]) {
        const row = (name) => all.find((r) => r[0][0] === name);
        check(`the ${side} sizes are whole; a folder has none before it is counted, a link has none`, [...Object.keys(sizes), 'docs', 'current'].map((n) => row(n)[1]),
          [...['1000.5 KB', '1023.9 MB', '511.99 GB', '1238.40 GB', '811 B', '', ''].map((t) => [t, false])]);
        check('so is every other cell but Name and Owner', all.flatMap((r) => r.slice(1, 5)).filter((c) => c[1]), []);
      }
    }
    // The date is that of this computer, in the order that sorts.
    const date = await page.evaluate((ms) => {
      const d = new Date(ms);
      return [d.getFullYear(), d.getMonth() + 1, d.getDate(), d.getHours(), d.getMinutes()].map((n) => String(n).padStart(2, '0'));
    }, entries.find((e) => e.name === 'e.txt').modifiedMs);
    for (const side of ['local', 'remote']) {
      const all = await cells(side);
      check(`the ${side} date is short, and - when it is not known`, ['e.txt', 'unknown'].map((n) => all.find((r) => r[0][0] === n)[3][0]), [`${date[0]}-${date[1]}-${date[2]} ${date[3]}:${date[4]}`, '-']);
    }
    check('its tooltip has the seconds', await page.evaluate((s) => /:06\b/.test(document.querySelector(`#sftpPanel-${s} .sftp-remote tr[data-name="e.txt"]`).cells[3].title), id), true);
    const drawnAt = await page.evaluate((t) => ['local', 'remote'].map((side) => {
      const wrap = document.querySelector(`#sftpPanel-${t} .sftp-${side} .sftp-tablewrap`);
      const r1 = (x) => Math.round(x * 10) / 10;
      const rows = [...wrap.querySelectorAll('tr.sftp-up, tr.sftp-entry')].slice(0, 9);
      // The base line of each text of a row, by a probe of no height before it.
      const bases = rows.map((row) => new Set([...row.cells].filter((c) => c.getClientRects().length).map((c) => {
        const at = c.querySelector('.sftp-name') || c;
        const probe = document.createElement('span');
        probe.style.cssText = 'display:inline-block;width:0;height:0';
        at.insertBefore(probe, at.firstChild);
        const y = r1(probe.getBoundingClientRect().bottom - row.getBoundingClientRect().top);
        probe.remove();
        return y;
      })));
      const ends = rows.filter((r) => r.matches('.sftp-file') && r.cells[1].textContent).map((r) => {
        const text = document.createRange();
        text.selectNodeContents(r.cells[1]);
        return r1(text.getBoundingClientRect().right);
      });
      return { rows: rows.length, bases: [...new Set(bases.flatMap((s) => [...s]))].length, icons: new Set(rows.map((r) => r1(r.querySelector('.sftp-eicon').getBoundingClientRect().top - r.getBoundingClientRect().top))).size, sizes: ends.length, ends: new Set(ends).size };
    }), id);
    const one = { rows: 9, bases: 1, icons: 1, sizes: 6, ends: 1 };
    check('the texts of a row stand on one line, in every row the same, so do the icons, and the sizes end at one place', drawnAt, [one, one]);
    check('the owner has a tooltip, for it can be cut', await page.evaluate((t) => { const c = document.querySelector(`#sftpPanel-${t} .sftp-remote tr[data-name="e.txt"] .sftp-ownercell`); return [c.getClientRects().length > 0, c.textContent, c.title]; }, id), [true, '100000:100000', '100000:100000']);
    for (const side of ['local', 'remote']) {
      for (const key of side === 'local' ? LOCAL_FIT : REMOTE_ALL) {
        const title = `#sftpPanel-${id} .sftp-${side} th[data-sort="${key}"]`;
        const arrows = [];
        for (let i = 0; i < 2; i++) {
          await page.click(title);
          arrows.push(await page.evaluate((s) => { const n = document.querySelector(s); return getComputedStyle(n, '::after').content.replace(/[" ]/g, '') + (n.scrollWidth <= n.clientWidth ? '' : ' cut'); }, title));
        }
        check(`the ${side} title ${key} is whole with either arrow`, arrows.sort(), ['\u2191', '\u2193']);
      }
    }
  }, { spec });
  await withSessions(browser, server, 'Permissions and Owner turned off', async (app) => {
    const { page } = app;
    await resize(page, 1600, 1000);
    await connect(page);
    const titles = () => page.evaluate(() => [...document.querySelectorAll(`#sftpPanel-${state.activeTabId} .sftp-remote th`)].filter((t) => t.getClientRects().length).map((t) => t.textContent));
    check('they stay off in the widest window', await titles(), ['Name', 'Size', 'Modified']);
    for (const name of ['Permissions', 'Owner']) {
      yes('(set-up) More has the columns', await (async () => { await page.click(tool('more')); return clickMenuItem(page, 'Columns... of the remote list'); })());
      await clickMenuItem(page, name);
    }
    await soon('a tick shows each of them', titles, ['Name', 'Size', 'Modified', 'Permissions', 'Owner']);
  }, { settings: { sftpShowOwnerCols: '0' } });
}

/// The second click of a double-click lands on what the first one brought under
/// the mouse: it does nothing there.
async function scenarioDoubleClick(browser, server) {
  await withSessions(browser, server, 'a double-click on a mode or a tab', async (app) => {
    const { page } = app;
    const web = await connect(page, WEB, 'ssh');
    const db = await connect(page, DB, 'ssh');
    /// What a stray click could have changed: a dialog, the assistant, a menu, the
    /// order of a list, what is selected, what is on (the log is, or not, with the
    /// mode).
    const rest = () => page.evaluate(() => [
      [...document.querySelectorAll('.modal-backdrop')].filter((n) => !n.hidden).map((n) => n.id), document.getElementById('assistantPanel').getClientRects().length, !!document.getElementById('keyConnectMenu'),
      [...document.querySelectorAll('.sftp-panel th.sorted')].map((t) => t.textContent + ' ' + t.className), document.querySelectorAll('.sftp-entry.selected').length, state.sessions.size,
      [...document.querySelectorAll('.sftp-tb[aria-pressed="true"]:not(.sftp-tb-log)')].map((b) => b.textContent),
    ]);
    const mode = () => page.evaluate(() => state.sessions.get(state.activeTabId).mode);
    const isMax = () => page.evaluate(() => document.getElementById('app').classList.contains('term-max'));
    for (const id of [web, db]) {
      await page.evaluate(async (t) => { activateSessionTab(t); await setSessionMode('sftp'); }, id);
      await page.waitForFunction((t) => document.querySelectorAll(`#sftpLocalTbody-${t} tr.sftp-entry`).length > 0, id);
    }
    const SORTED = Array(4).fill('Name sorted');
    for (const [w, h] of WINDOWS) {
      await resize(page, w, h);
      for (const max of [false, true]) {
        if (max !== await isMax()) await page.evaluate(() => toggleTermMax());
        for (const [from, to] of [['sftp', 'ssh'], ['ssh', 'sftp'], ['sftp', 'split'], ['split', 'ssh'], ['ssh', 'split'], ['split', 'sftp']]) {
          await page.evaluate((m) => setSessionMode(m), from);
          await drawn(page);
          const was = await rest();
          const at = await centreOf(page, modeBtn(to));
          await page.mouse.dblclick(at.x, at.y);
          await afterScheduledTimers(page, 50);
          check(`${w}x${h}${max ? ' maximized' : ''}, ${from} to ${to}: the mode changes and nothing else`, [await mode(), await rest(), was[3]], [to, was, SORTED]);
        }
      }
      await page.evaluate(() => toggleTermMax());
      // The tab of a session in Files, from one in Shell.
      await page.evaluate(async ([a, b]) => { activateSessionTab(a); await setSessionMode('sftp'); activateSessionTab(b); await setSessionMode('ssh'); }, [web, db]);
      await drawn(page);
      const was = await rest();
      const at = await centreOf(page, chip(web) + ' .term-tab-name');
      await page.mouse.dblclick(at.x, at.y);
      await afterScheduledTimers(page, 50);
      check(`${w}x${h}: so does one on the tab of a session in Files`, [await page.evaluate(() => state.activeTabId), await mode(), await rest()], [web, 'sftp', was]);
      const folder = `#sftpLocalTbody-${web} tr[data-name="Documents"]`;
      await page.click(folder);
      check('after it a click selects a row', await page.evaluate((t) => [...state.sessions.get(t).localSelected], web), ['Documents']);
      await page.dblclick(folder);
      await soon('and a double-click opens a folder', () => page.evaluate((t) => state.sessions.get(t).localPath, web), '/home/me/Documents');
      await page.evaluate((t) => sftpLocalNavigate(t, '/home/me'), web);
    }
  });
}

/// A long path shows its end: there two folders of one kind differ.
async function scenarioPathEnd(browser, server) {
  const DEEP = '/var/www/clients/client12/shop.example.com/releases/2026-12-24-1130/public_html';
  const TWIN = DEEP.replace('24-1130', '17-0915');
  const more = { [DEEP]: ['index.html'], [TWIN]: ['index.html'] };
  await withSessions(browser, server, 'the end of a long path', async (app) => {
    const { page } = app;
    await resize(page, 880, 560);
    const other = await connect(page, DB);
    const id = await connect(page);
    /// Of the box of each side: how far its text is from its end, whether there is
    /// something to scroll, and the path in it.
    const ends = () => page.evaluate(() => ['local', 'remote'].map((side) => {
      const i = document.querySelector(`#sftpPanel-${state.activeTabId} .sftp-${side} .sftp-path`);
      return [Math.abs(i.scrollWidth - i.clientWidth - i.scrollLeft) <= 1, i.scrollWidth > i.clientWidth + 20, i.value];
    }));
    const at = (l, r = l) => [[true, true, l], [true, true, r]];
    for (const [w, h] of [[1100, 720], [880, 560]]) {
      await resize(page, w, h);
      for (const path of [DEEP, TWIN]) {
        for (const side of ['local', 'remote']) {
          const box = `#sftpPanel-${id} .sftp-${side} .sftp-path`;
          await page.click(box);
          check(`${w}x${h}: a click in the ${side} box selects all of it`, await page.evaluate((s) => { const i = document.querySelector(s); return [document.activeElement === i, i.selectionStart, i.selectionEnd === i.value.length && i.value.length > 0]; }, box), [true, 0, true]);
          await page.keyboard.type(path);
          await press(page, 'Enter');
        }
        await soon(`${w}x${h}: after Enter the end is in view on both sides`, ends, at(path));
      }
      for (const side of ['local', 'remote']) {
        const box = `#sftpPanel-${id} .sftp-${side} .sftp-path`;
        await page.click(box);
        await press(page, 'Home');
        await page.keyboard.type('x');
        yes('(set-up) at the start of the text', await page.evaluate((s) => { const i = document.querySelector(s); return i.scrollLeft < 5 && i.scrollWidth > i.clientWidth + 20; }, box));
        await press(page, 'Escape');
        await soon(`${w}x${h}: and after Escape, ${side}`, ends, at(TWIN));
      }
      await resize(page, w - 60, h);
      await soon(`${w - 60}x${h}: and in a smaller window`, ends, at(TWIN));
      await resize(page, w, h);
    }
    await page.click(chip(other) + ' .term-tab-name');
    await page.evaluate(async ([t, p]) => { await refreshSftpPanel(t, { path: p }); await sftpLocalNavigate(t, p); }, [id, DEEP]);
    await page.click(chip(id) + ' .term-tab-name');
    await soon('and when the folder changed while another tab was in front', ends, at(DEEP));
    await page.evaluate(() => setSessionMode('split'));
    await soon('and in Split', async () => [await frameOf(page), await ends()], [IN_SPLIT, at(DEEP)]);
  }, { spec: { remote: { ...SCREEN_SPEC.remote, ...more }, local: { ...SCREEN_SPEC.local, ...more } } });
}

/// More tabs than there is room for.
async function scenarioManyTabs(browser, server) {
  const servers = Array.from({ length: 8 }, (_, i) => SERVER('s' + (i + 1), `customer-${i + 1}`));
  await withSessions(browser, server, 'eight tabs', async (app) => {
    const { page } = app;
    await resize(page, 880, 560);
    const ids = [];
    for (const s of servers) ids.push(await connect(page, s, 'ssh'));
    const strip = () => page.evaluate(() => { const n = document.getElementById('termTabs'); return [n.scrollLeft, n.scrollWidth - n.clientWidth]; });
    await page.evaluate(async (t) => { activateSessionTab(t); await setSessionMode('sftp'); }, ids[0]);
    await soon('(set-up) the first is in front', () => tabWhole(page), true);
    const [from, end] = await strip();
    yes('(set-up) there is more than fits', from < 20 && end > 100, JSON.stringify([from, end]));
    const at = await centreOf(page, '#termTabs');
    await page.mouse.move(at.x, at.y);
    await page.mouse.wheel(0, 2000);
    await soon('the wheel goes to the end of the strip, where the last tab is whole', async () => {
      const [left, max] = await strip();
      return [Math.abs(left - max) <= 1, await page.evaluate((s) => {
        const [tab, add] = [s, '#termTabAdd'].map((x) => document.querySelector(x).getBoundingClientRect());
        return tab.right <= add.left + 1 && add.right <= document.getElementById('termTabs').getBoundingClientRect().right + 1;
      }, chip(ids[7]))];
    }, [true, true]);
    const [left] = await strip();
    await page.evaluate(() => renderTermTabs());
    check('drawn again, it stays there', (await strip())[0], left);
    for (const n of [4, 7, 0, 5]) {
      await page.evaluate((t) => activateSessionTab(t), ids[n]);
      await soon(`tab ${n + 1} in front, in Shell, is whole`, async () => [await page.evaluate(() => state.activeTabId), await tabWhole(page)], [ids[n], true]);
      await page.evaluate(() => setSessionMode('sftp'));
      await soon('and in Files, and not under "+"', async () => [await frameOf(page), await tabWhole(page)], [IN_FILES, true]);
    }
    await resize(page, 1100, 720);
    await page.evaluate((t) => activateSessionTab(t), ids[7]);
    await soon('(set-up) the last in front', () => tabWhole(page), true);
    await resize(page, 880, 560);
    await soon('it stays whole when the window gets smaller', () => tabWhole(page), true);
  }, { servers });

  const long = ['customer-shop-example-production', 'customer-shop-example-staging-01'].map((name, i) => Object.assign(SERVER('s' + (i + 1), name), { host: `web-0${i + 1}.customer-shop.example.com` }));
  await withSessions(browser, server, 'two long names', async (app) => {
    const { page } = app;
    await resize(page, 1600, 1000);
    for (const s of long) await connect(page, s);
    await soon('names of 32 characters are whole in their tabs at 1600 px, and the host has a tooltip', () => page.evaluate(() => {
      const badge = document.getElementById('termBadge');
      return [[...document.querySelectorAll('.term-tab-name')].map((n) => [n.textContent.length, n.scrollWidth <= n.clientWidth]), badge.getClientRects().length > 0 && badge.scrollWidth <= badge.clientWidth, badge.title];
    }), [[[32, true], [32, true]], true, `${inText(long[1].host)}:22`]);
  }, { servers: long });
}

/// A question that comes up while the servers are read keeps the keyboard.
async function scenarioLateQuestion(browser, server) {
  await withSessions(browser, server, 'a question while the servers are read', async (app) => {
    const { page } = app;
    for (const mode of ['sftp', 'ssh']) {
      const where = mode === 'ssh' ? 'Shell' : 'Files';
      await connect(page, WEB, mode);
      await hold(page, 'server_list');
      const read = await app.count('server_list');
      await page.click('#termTabAdd');
      await soon(`(set-up) in ${where} "+" reads them`, () => app.count('server_list'), read + 1);
      await page.evaluate(() => { window.__took = []; confirmModal('File exists', 'Overwrite it?', 'Overwrite'); });
      yes('(set-up) a question has the focus', await focusIs(page, 'confirmCancelBtn'));
      await page.evaluate(() => document.getElementById('serverSearch').addEventListener('focus', () => window.__took.push('serverSearch')));
      await letGo(page, 'server_list');
      await afterScheduledTimers(page, 200);
      check('the focus stays on its Cancel, and no drawer opens behind it', [await question(page), await focusOf(page), await page.evaluate(() => [window.__took, serverDrawerOpen()])], ['Overwrite it?', 'confirmCancelBtn', [[], false]]);
      await press(page, 'Escape');
      await page.click('#termTabAdd');
      await soon('(set-up) without a question the search gets it', async () => [await page.evaluate(() => serverDrawerOpen()), await focusOf(page)], [mode === 'sftp', 'serverSearch']);
    }
  });
}

/// A file dragged in from the desktop while the servers are over the files.
async function scenarioDropWithDrawer(browser, server) {
  await withSessions(browser, server, 'a file dragged in over the servers', async (app) => {
    const { page } = app;
    await connect(page);
    const send = (type) => page.evaluate((t) => window.__dragDrop({ payload: { type: t, paths: ['/tmp/x.txt'], position: { x: 1000 * devicePixelRatio, y: 400 * devicePixelRatio } } }), type);
    const now = async () => [await page.evaluate(() => [serverDrawerOpen(), document.querySelectorAll('.sftp-drop-hint.dragover').length]), (await queueAdds(app)).map((a) => a.items.map((i) => [i.local, i.remote]))];
    await page.click(navBtn('connect'));
    await page.evaluate(() => { window.__answer = confirmModal('T', 'x', 'Yes'); });
    yes('(set-up) a question over them', await focusIs(page, 'confirmCancelBtn'));
    for (const type of ['enter', 'over', 'drop']) await send(type);
    await afterScheduledTimers(page, 200);
    check('under a question nothing happens', await now(), [[true, 0], []]);
    await press(page, 'Escape');
    await soon('(set-up) the servers are still there', async () => [await question(page), await now()], [null, [[true, 0], []]]);
    await page.click('.server-row[data-id="s1"] .server-row-more');
    yes('(set-up) with the menu of a row', (await menuItems(page)).includes('Test connection'));
    await send('enter');
    check('they close as the file comes, the menu too, and the files say that it can be dropped', [await now(), await menuItems(page), await page.isVisible('.sftp-drop-hint')], [[[false, 1], []], null, true]);
    await send('drop');
    await soon('dropped, it is uploaded', now, [[false, 0], [[['/tmp/x.txt', '/home/u/x.txt']]]]);
  });
}

/// The side used last is lit, and it is the one that Filter acts on.
async function scenarioLitSide(browser, server) {
  await withSessions(browser, server, 'the side used last', async (app) => {
    const { page } = app;
    await connect(page);
    /// The titles in the accent colour, and the open filter bars.
    const lit = () => page.evaluate(() => {
      const panel = document.getElementById('sftpPanel-' + state.activeTabId);
      const accent = document.createElement('span');
      accent.style.color = 'var(--accent)';
      panel.append(accent);
      const blue = getComputedStyle(accent).color;
      accent.remove();
      const on = (s) => [...panel.querySelectorAll(s)].filter((n) => n.getClientRects().length);
      return [on('.sftp-panetitle').filter((n) => getComputedStyle(n).color === blue).map((n) => n.textContent), on('.sftp-filterbar').map((n) => n.closest('.sftp-pane').querySelector('.sftp-panetitle').textContent)];
    });
    const [L, R] = ['Local site', 'Remote site'];
    check('at first it is the remote one', await lit(), [[R], []]);
    for (const [how, use, side] of [['a file on the local side', () => page.click('.sftp-local tr[data-name="file-01.txt"]:visible'), L], ['the remote path box', () => page.focus('.sftp-remote .sftp-path:visible'), R],
      ['the local path box', () => page.focus('.sftp-local .sftp-path:visible'), L], ['a file on the remote side', () => page.click('.sftp-remote tr[data-name="file-01.txt"]:visible'), R]]) {
      await use();
      await page.click(tool('refresh'));
      check(`${how}, then Refresh: ${side} is lit`, await lit(), [[side], []]);
      await page.click(tool('filter'));
      check('and Filter opens there', await lit(), [[side], [side]]);
      await page.click(tool('filter'));
      check('and closes there', [await lit(), await focusOf(page)], [[[side], []], side === L ? 'local list' : 'remote list']);
    }
    for (const [sides, side] of [[['local', 'remote'], R], [['remote', 'local'], L]]) {
      for (const s of sides) { await page.focus(`.sftp-${s} .sftp-tablewrap:visible`); await press(page, 'Control+f'); }
      check(`(set-up) both bars are open, ${side} used last`, await lit(), [[side], [L, R]]);
      await page.click(tool('filter'));
      check('Filter closes both, and the side stays', [await lit(), await focusOf(page)], [[[side], []], `${sides[1]} list`]);
    }
    await page.click(tool('local'));
    check('without the local side, used last, the remote one is lit', await lit(), [[R], []]);
    await page.click(tool('filter'));
    check('and Filter opens there', await lit(), [[R], [R]]);
    await page.click(tool('filter'));
    await page.click(tool('local'));
    await page.click('.sftp-local tr[data-name="file-01.txt"]:visible');
    await page.evaluate(() => setSessionMode('split'));
    await soon('in Split, where the terminal has the keyboard, one side is lit too', async () => [await lit(), await focusOf(page)], [[[L], []], 'xterm-helper-textarea']);
  });
}

/// A transfer that fails is said although the list is closed and others run.
async function scenarioFailureShown(browser, server) {
  await withSessions(browser, server, 'a failure with the list of transfers closed', async (app) => {
    const { page } = app;
    await connect(page);
    await emitJobs(page, [1, 2, 3, 4].map((n) => JOB(n, `run-${n}.bin`, 'active', { speed: 7 * 2 ** 20, size: 2 ** 30 })));
    await page.click(tool('queue'));
    const head = () => page.evaluate(() => {
      const n = document.getElementById('sftpQueueSummary');
      const start = document.createRange();
      start.setStart(n.firstChild, 0);
      start.setEnd(n.firstChild, 8); // "1 failed"
      const r = start.getBoundingClientRect();
      return [n.textContent, n.title, r.right <= n.getBoundingClientRect().right && n.contains(document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)), document.getElementById('sftpQueueList').getClientRects().length > 0];
    });
    const RUN = '4 active \u00B7 28.0 MB/s \u00B7 4.00 GB left \u00B7 about 2 min';
    await soon('(set-up) four run, and the list is closed', head, [RUN, RUN, true, false]);
    await emitJobs(page, [JOB(5, 'refused.conf', 'failed', { error: 'Permission denied' })]);
    const text = '1 failed \u00B7 ' + RUN;
    for (const mode of ['sftp', 'split']) {
      await page.evaluate((m) => setSessionMode(m), mode);
      for (const w of [880, 1100]) {
        await resize(page, w, w === 880 ? 560 : 720);
        check(`${mode === 'sftp' ? 'Files' : 'Split'} at ${w} px: the line begins with the failure, in view`, await head(), [text, text, true, false]);
      }
    }
  });
}

// ─── the message log ────────────────────────────────────────────────────────

/// The lines in the log of a tab, the active one unless named: each text, without its
/// time and the marks that keep a name to itself, and its kind: '', 'ok' or 'error'.
const logLines = (page, tabId) => page.evaluate((t) => (state.sessions.get(t || state.activeTabId).log || [])
  .map((l) => [l.textContent.replace(/^\d\d:\d\d:\d\d /, '').replace(/[\u2068\u2069]/g, ''), l.className.replace('log-', '')]), tabId);
/// `act` adds the lines `want` to the log, and no other one.
async function logs(page, name, act, want) {
  const n = (await logLines(page)).length;
  await act();
  const since = async () => (await logLines(page)).slice(n);
  for (const end = Date.now() + 5000; (await since()).length < want.length && Date.now() < end;) await delay(25);
  await settle(page, want.length ? 60 : 250);
  check(name, await since(), want);
}
/// The log on screen has the lines of its tab, one element with nothing in it for each.
const logOnScreen = (page) => page.evaluate(() => {
  const view = document.getElementById('sftpLog-' + state.activeTabId);
  const { log } = state.sessions.get(state.activeTabId);
  return view.childElementCount === log.length && log.every((l, i) => view.children[i] === l && !l.childElementCount);
});
/// Write `n` lines: "<text>0", "<text>1" and so on.
const logSay = async (page, n, text, kind) => {
  await page.evaluate(([k, t, how]) => { for (let i = 0; i < k; i++) sftpLog(state.activeTabId, t + i, how); }, [n, text, kind]);
  await drawn(page);
};
/// Whether the log is at its end, and the lines that are whole in view, without their times.
const logView = (page) => page.evaluate(() => {
  const view = document.getElementById('sftpLog-' + state.activeTabId);
  const box = view.getBoundingClientRect();
  return [view.scrollTop + view.clientHeight >= view.scrollHeight - 1, [...view.children].filter((l) => {
    const r = l.getBoundingClientRect();
    return r.top >= box.top && r.bottom <= box.bottom;
  }).map((l) => l.textContent.slice(9))];
});
const LOG_HOST = '10.0.0.1:22';
const LOG_LOST = 'the session ended, or the connection was lost';
const LOG_CONNECT = [[`Connecting to ${LOG_HOST}...`, ''], [`Connected to ${LOG_HOST}`, 'ok']];
/// SCREEN_SPEC: what the first folder has.
const LOG_FIRST = ['Opened /home/u: 46 files and 2 folders. Total size: 460 B', ''];
/// A transfer of the first session of withSessions.
const LOGGED = (id, name, state, extra) => JOB(id, name, state, Object.assign({ kind: 'upload', sessionId: 'conn-1', serverId: 's1', serverName: 'web-1', size: 42189 }, extra));

/// A connection from its start to its end: each step is said once, with the reason.
async function scenarioLogConnection(browser, server) {
  /// Sessions with a shell. __end(...said) ends the one on screen, after the last words
  /// that the backend writes to its terminal.
  const withShells = (title, fn, o) => withSessions(browser, server, title, async (app) => {
    await app.page.evaluate(() => {
      const shells = {};
      let n = 0;
      window.__connects = (a) => {
        const sessionId = 'shell-' + ++n;
        window.__backend.sessions.push(sessionId);
        shells[sessionId] = a.onData;
        return { ok: true, sessionId };
      };
      window.__replies.terminal_connect = window.__connects;
      window.__end = (...said) => {
        const id = state.sessions.get(state.activeTabId).sessionId;
        for (const text of said) shells[id].onmessage(text);
        window.__backend.sessions = window.__backend.sessions.filter((s) => s !== id);
      };
    });
    await fn(app);
  }, o);
  /// The last words of the backend to a terminal, as its source has them.
  const RUST = require('fs').readFileSync(require('path').join(__dirname, '..', 'src-tauri', 'src', 'ssh_client', 'mod.rs'), 'utf8');
  const words = (part) => JSON.parse(`"${RUST.match(new RegExp(`"([^"\\n]*\\[${part}[^"\\n]*)"`))[1].replace(/\\x1b/g, '\\u001b')}"`);
  const STATUS = (n) => words('process exited').replace('{exit_status}', n);
  const CLOSED = words('connection closed');
  const end = (page, ...said) => page.evaluate((s) => window.__end(...s), said);
  const LOST = [`Disconnected from ${LOG_HOST}: ${LOG_LOST}`, 'error'];

  await withShells('the log of a connection, in Files', async (app) => {
    const { page } = app;
    const again = async (name = '(set-up) connected again') => logs(page, name, () => page.click('.sftp-offline:visible button'), [...LOG_CONNECT, LOG_FIRST]);
    await page.evaluate((s) => openServerFiles(s), WEB);
    await soon('Open files: three lines tell all of it', () => logLines(page), [...LOG_CONNECT, LOG_FIRST]);
    yes('and they are on screen, one element for each', await logOnScreen(page));
    const disconnect = async () => { await page.click(tool('disconnect')); await answerConfirm(page, 'ok'); };
    const line = () => page.textContent('.sftp-offline-text:visible');
    await logs(page, 'the user ends it: no reason is needed', disconnect, [[`Disconnected from ${LOG_HOST}`, '']]);
    check('nor in the line in place of the server', await line(), 'Disconnected');
    await again('Reconnect goes on in the same log');
    await logs(page, 'the shell ends', () => end(page, STATUS(0), CLOSED), [[`Disconnected from ${LOG_HOST}: the shell ended with status 0`, '']]);
    check('the line says it too: the log can be closed', await line(), 'Disconnected: the shell ended with status 0');
    await again();
    await logs(page, 'a program printed the same words, and ran on', () => end(page, STATUS(0), '$ ls\r\n', CLOSED), [LOST]);
    await again();
    await logs(page, 'so too with another status', () => end(page, STATUS(130), CLOSED), [[`Disconnected from ${LOG_HOST}: the shell ended with status 130`, '']]);
    await again();
    await logs(page, 'the server closes it and gives no status: that can be a lost connection', () => end(page, CLOSED), [LOST]);
    await again();
    await logs(page, 'the session is gone', () => end(page), [LOST]);
    await again();
    await page.evaluate(() => { window.__replies.terminal_disconnect = { $reject: 'The vault is locked.' }; });
    await logs(page, 'a Disconnect that is refused...', disconnect, []);
    await logs(page, '...is not the reason of a later end', () => end(page), [LOST]);
    await page.evaluate(() => { delete window.__replies.terminal_disconnect; });
    await again();
    await logs(page, 'a restart ends one session and begins another', async () => {
      await page.evaluate(() => { reconnectActiveTab(); });
      await answerConfirm(page, 'ok');
    }, [[`Disconnected from ${LOG_HOST}`, ''], ...LOG_CONNECT, LOG_FIRST]);
    await logs(page, 'which can be lost like any other', () => end(page), [LOST]);

    await page.evaluate(() => { window.__replies.terminal_connect = { $reject: 'connect to we\u202Eb timed out' }; });
    await logs(page, 'a connection that fails: the reason, spelled out', () => page.click('.sftp-offline:visible button'),
      [LOG_CONNECT[0], [`Could not connect to ${LOG_HOST}: connect to we<U+202E>b timed out`, 'error']]);
    await page.evaluate(() => { window.__replies.terminal_connect = () => new Promise(() => {}); });
    await logs(page, 'one that the user cancels', async () => {
      await page.click('.sftp-offline:visible button');
      await page.click('#termCancelBtn');
    }, [LOG_CONNECT[0], ['Connecting was cancelled', '']]);
    await page.evaluate(() => { window.__replies.terminal_connect = window.__connects; window.__replies.sftp_open = { $reject: 'sftp subsystem failed: no such subsystem' }; });
    await logs(page, 'a server without a file browser', () => page.click('.sftp-offline:visible button'),
      [...LOG_CONNECT, ['Could not open the file browser: sftp subsystem failed: no such subsystem', 'error']]);
  });

  await withShells('the log of a connection, in Shell', async (app) => {
    const { page } = app;
    const strip = async () => page.evaluate(() => { const n = document.getElementById('termStrip'); return [n.textContent, n.scrollWidth <= n.clientWidth]; });
    await connect(page, WEB, 'ssh');
    check('the log begins with the connection, before Files was open', await logLines(page), LOG_CONNECT);
    await end(page, STATUS(0), CLOSED);
    await soon('the status line has the reason too', strip, ['Disconnected: the shell ended with status 0', true]);
    await page.evaluate(() => reconnectActiveTab());
    await soon('(set-up) connected again', async () => (await logLines(page)).slice(3), LOG_CONNECT);
    await end(page);
    for (const [w, h] of [[1100, 720], [880, 560]]) {
      await resize(page, w, h);
      await soon(`and a lost connection, whole in a window of ${w} px`, strip, [`Disconnected: ${LOG_LOST}`, true]);
    }
    check('each end is in the log once', (await logLines(page)).slice(2), [[`Disconnected from ${LOG_HOST}: the shell ended with status 0`, ''], ...LOG_CONNECT, LOST]);
  });

  const SECRET = Object.assign({}, WEB, { authMethod: 'password', hasSavedPassword: false });
  await withShells('nothing secret is in the log', async (app) => {
    const { page } = app;
    await page.evaluate((s) => { openServerFiles(s); }, SECRET);
    await waitVisible(page, '#connectPwModal');
    await page.fill('#connectPwInput', 'hunter2-secret');
    await page.press('#connectPwInput', 'Enter');
    await soon('a connection with a typed password has the usual lines', () => logLines(page), [...LOG_CONNECT, LOG_FIRST]);
    await logs(page, 'a restart that is given up at the password says nothing: the session goes on', async () => {
      await page.evaluate(() => { reconnectActiveTab(); });
      await answerConfirm(page, 'ok');
      await waitVisible(page, '#connectPwModal');
      await page.keyboard.press('Escape');
    }, []);
    check('the password is nowhere on the page', await page.evaluate(() => [document.documentElement.outerHTML, ...[...state.sessions.values()].flatMap((t) => t.log.map((l) => l.textContent))].some((t) => t.includes('hunter2'))), false);
    await page.evaluate(() => { window.__backend.unlocked = false; window.__emit('vault-locked-by-watchdog', {}); });
    await soon('a lock takes the log with the tab', () => page.evaluate(() => [document.querySelectorAll('.sftp-log').length, state.sessions.size, document.documentElement.outerHTML.includes('Connected to')]), [0, 0, false]);
  }, { servers: [SECRET, DB] });
}

/// One line for each folder of the server that the user opens, and none for a refresh.
async function scenarioLogFolders(browser, server) {
  const LINKED = (name) => ({ name, isDir: false, isLink: true, size: 0, modifiedMs: 1700000000000, permissions: 0o120777, uid: 1000, gid: 1000 });
  const spec = { remote: { ...SCREEN_SPEC.remote, '/home/u': [...SCREEN_SPEC.remote['/home/u'], 'empty/', LINKED('gone')], '/home/u/empty': [] }, local: SCREEN_SPEC.local };
  const HOME = ['Opened /home/u: 46 files, 3 folders and 1 link. Total size: 460 B', ''];
  const DOCS = ['Opened /home/u/docs: 1 file. Total size: 10 B', ''];
  const UP = ['Opened /home: 1 folder', ''];
  await withSessions(browser, server, 'the log of the folders', async (app) => {
    const { page } = app;
    const tabId = await connect(page);
    const box = '#sftpPath-' + tabId;
    const row = (name) => page.dblclick(`.sftp-remote tr[data-name="${name}"]`);
    await soon('(set-up) the first folder', async () => (await logLines(page)).slice(2), [HOME]);
    await logs(page, 'a double-click', () => row('docs'), [DOCS]);
    await logs(page, 'and back, from the cache', () => page.keyboard.press('Backspace'), [HOME]);
    await logs(page, 'an empty folder', () => row('empty'), [['Opened /home/u/empty: empty folder', '']]);
    await logs(page, 'a path that is typed', async () => { await page.fill(box, '/home/u/docs'); await page.press(box, 'Enter'); }, [DOCS]);
    await logs(page, 'the drop-down of the path box', async () => { await page.click(REMOTE.before.replace('t1', tabId)); await clickMenuItem(page, '/home'); }, [UP]);
    await page.evaluate(() => { window.__replies.sftp_bookmarks_list = { ok: true, bookmarks: [{ name: 'work', remotePath: '/home/u', localPath: '/home/me/Documents' }] }; });
    await logs(page, 'a bookmark', async () => {
      await page.click('.sftp-tb:visible[title="Bookmarks"]');
      await page.click('#keyConnectMenu .ctx-item:has-text("work")');
    }, [HOME]);

    await logs(page, 'F5 writes nothing', () => page.keyboard.press('F5'), []);
    await logs(page, 'a change of the mode neither', async () => { for (const m of ['split', 'ssh', 'sftp']) await page.evaluate((x) => setSessionMode(x), m); }, []);
    await logs(page, 'nor another tab and back', async () => {
      await page.evaluate(async ([s, t]) => { await openSessionTab(s); await setSessionMode('sftp'); activateSessionTab(t); }, [DB, tabId]);
    }, []);
    await logs(page, 'nor a folder of this computer', () => page.evaluate((t) => sftpLocalNavigate(t, '/home/me'), tabId), []);
    const lists = await app.count('sftp_list_dir');
    await logs(page, 'nor the refresh after a transfer', async () => {
      for (const how of ['active', 'done']) await emitJobs(page, [LOGGED(1, 'x.txt', how)]); // without its times it has no lines
      await soon('(set-up) the folder was listed again', async () => (await app.count('sftp_list_dir')) > lists, true, 4000);
    }, []);
    await logs(page, 'a change of our own has its line, and its refresh none', async () => {
      await page.evaluate((t) => { sftpRenamePrompt(t, state.sessions.get(t)._entryMap.get('docs')); }, tabId);
      await waitVisible(page, '#promptModal');
      await page.fill('#promptInput', 'papers');
      await page.click('#promptOkBtn');
    }, [['Renamed /home/u/docs to papers', 'ok']]);

    await holdPath(page, '/home');
    await logs(page, 'a folder that another one overtook', async () => {
      await page.evaluate((t) => { refreshSftpPanel(t, { path: '/home' }); refreshSftpPanel(t, { path: '/home/u/docs' }); }, tabId);
      await letPath(page, '/home');
    }, [DOCS]);
    await logs(page, 'one that cannot be opened', async () => { await page.fill(box, '/root'); await page.press(box, 'Enter'); }, [['Could not open /root: List failed: No such file (/root)', 'error']]);
    await logs(page, '(set-up) back', () => page.evaluate((t) => { refreshSftpPanel(t, { path: '/home/u' }); }, tabId), [HOME]);
    const link = (reply) => async () => {
      await page.evaluate(([t, r]) => { window.__replies.sftp_resolve_link = r; state.sessions.get(t)._linkCache?.clear(); }, [tabId, reply]);
      await row('gone');
    };
    await logs(page, 'a link to nothing', link({ ok: true, broken: true }), [['Could not open /home/u/gone: its target does not exist', 'error']]);
    await logs(page, 'and one that cannot be read', link({ $reject: 'Permission denied' }), [['Could not open /home/u/gone: Permission denied', 'error']]);
    yes('all of them are on screen, one element for each', await logOnScreen(page));
  }, { spec });

  await withSessions(browser, server, 'the folder last used is gone', async (app) => {
    const { page } = app;
    await connect(page);
    await soon('the log says where it began instead', () => logLines(page), [...LOG_CONNECT, ['/srv/gone is not available, showing /home/u instead - List failed: No such file (/srv/gone)', ''], LOG_FIRST]);
  }, { settings: { 'sftpRemoteDir:s1': '/srv/gone' } });
}

/// Two lines for each transfer, and one for what comes between them.
async function scenarioLogTransfers(browser, server) {
  await withSessions(browser, server, 'the log of the transfers', async (app) => {
    const { page } = app;
    await connect(page);
    await soon('(set-up) the first folder', async () => (await logLines(page)).length, 3);
    const T = 1766650000000;
    const tell = (...jobs) => async () => { for (const j of jobs) await emitJobs(page, [j]); };
    // The first job of a new installation has the number 0.
    const a = (state, extra) => LOGGED(0, 'a.txt', state, extra);
    const ran = { startedAt: T, endedAt: T + 2400, bytesDone: 42189 };
    await logs(page, 'one upload: its start, and its end with size and time, however often they are told',
      tell(a('queued'), a('active', { startedAt: T }), ...[1, 2, 3].map((n) => a('active', { startedAt: T, bytesDone: n * 1000, speed: 5000 })), a('done', ran), a('done', ran)),
      [['Upload started: /home/me/a.txt', ''], ['Upload finished: /home/me/a.txt, 41.2 KB in 0:03', 'ok']]);
    const failed = (at) => LOGGED(1, 'b.txt', 'failed', { startedAt: at, endedAt: at + 9, error: 'Permission denied' });
    const B = [['Upload started: /home/me/b.txt', ''], ['Upload failed: /home/u/b.txt - Permission denied', 'error']];
    await logs(page, 'a failure: the file on the server, and why', tell(LOGGED(1, 'b.txt', 'active', { startedAt: T }), failed(T), failed(T), failed(T)), B);
    await logs(page, 'and again when a Retry fails', tell(LOGGED(1, 'b.txt', 'queued'), LOGGED(1, 'b.txt', 'active', { startedAt: T + 20 }), failed(T + 20)), B);
    const c = (state, extra) => LOGGED(2, 'c.iso', state, Object.assign({ kind: 'download', startedAt: T }, extra));
    await logs(page, 'an automatic retry is no failure; after a pause it goes on; the time is that of the last run', tell(
      c('active'), c('queued', { attempts: 1, retryAt: T + 5000, error: 'connection reset - retrying (1/3)' }), c('active', { startedAt: T + 5000, retryAt: T + 5000, attempts: 1 }),
      c('paused', { startedAt: T + 5000, retryAt: T + 5000 }), c('active', { startedAt: T + 9000, resume: 'resume' }), c('done', { startedAt: T + 9000, endedAt: T + 48000, resume: 'resume' })), [
      ['Download started: /home/u/c.iso', ''], ['Download interrupted: /home/u/c.iso - connection reset - retrying (1/3)', ''], ['Download started again: /home/u/c.iso', ''],
      ['Download resumed: /home/u/c.iso', ''], ['Download finished: /home/u/c.iso, 41.2 KB in 0:39 after a pause', 'ok']]);
    const end = { startedAt: T, endedAt: T + 1000 };
    const copy = { kind: 'serverCopy', targetServerName: 'n\u202Eas', targetServerId: 's4', targetRemotePath: '/srv/d.bin' };
    await logs(page, '"Send to", a cancel, and a file that is there already', tell(
      LOGGED(3, 'd.bin', 'active', { ...copy, startedAt: T }), LOGGED(3, 'd.bin', 'done', { ...copy, ...end }),
      LOGGED(4, 'e.bin', 'cancelled', end), LOGGED(5, 'f.bin', 'done', { ...end, error: 'Skipped - it already exists.' })), [
      ['Send to n<U+202E>as started: /home/u/d.bin', ''], ['Send to n<U+202E>as finished: /home/u/d.bin, 41.2 KB in 0:01', 'ok'],
      ['Upload cancelled: /home/me/e.bin', ''], ['Upload skipped: /home/me/f.bin - it already exists.', '']]);
    const note = "Replaced, but the server did not keep the old file's owner (33:33).";
    await logs(page, 'a file that was replaced but lost its owner was sent, not skipped', tell(LOGGED(6, 'g.php', 'done', { ...end, error: note })), [[`Upload finished: /home/me/g.php, 41.2 KB in 0:01 - ${note}`, 'ok']]);
    await logs(page, 'files of an earlier run are not news', () => page.evaluate((jobs) => window.__emit('sftp-queue', { all: true, jobs }),
      ['paused', 'failed'].map((state, i) => LOGGED(20 + i, 'old', state, { sessionId: 'old', error: 'Not replaced: /home/u/old already exists.' }))), []);
    await logs(page, 'a name is text: markup, a direction override, look-alike dots, a line break', tell(LOGGED(30, '\uA4F8\uA4F8/<img src=x>\u202E\n.txt', 'active', { startedAt: T })), [['Upload started: /home/me/<U+A4F8><U+A4F8>/<img src=x><U+202E>\\n.txt', '']]);

    const saveAs = (reply) => () => page.evaluate((r) => {
      window.__replies.system_pick_save_path = { canceled: false, path: '/data/x.bin' };
      window.__replies.sftp_download = r;
      return sftpDownloadTo(state.activeTabId, '/home/u/x.bin', { name: 'x.bin', size: 2048 });
    }, reply);
    const X = ['Download started: /home/u/x.bin', ''];
    await logs(page, 'Download as... has the same lines, and says where the file went', saveAs({ ok: true }), [X, ['Download finished: /home/u/x.bin, 2.0 KB in 0:01, saved as /data/x.bin', 'ok']]);
    await logs(page, 'and a red one when it fails', saveAs({ $reject: 'open failed: No such file' }), [X, ['Download failed: /home/u/x.bin - open failed: No such file', 'error']]);
    yes('all of them are on screen, one element for each', await logOnScreen(page));

    await page.click(modeBtn('split'));
    await tell(LOGGED(40, 'last.txt', 'failed', { ...end, error: 'disk full' }))();
    check('with the log closed in Split a failure is in the line of the transfers', [await isOn(page, 'log'), /^\d failed/.test(await page.textContent('#sftpQueueSummary'))], [false, true]);
    await page.click(tool('log'));
    await soon('opened, the log has it in view', () => logView(page), [true, ['Upload failed: \u2068/home/u/last.txt\u2069 - disk full']]);
  });
}

/// Files that the user takes off the queue have one line for all of them.
async function scenarioLogRemove(browser, server) {
  await withSessions(browser, server, 'the log of what the user removes', async (app) => {
    const { page } = app;
    const other = await connect(page);
    await connect(page);
    await manyRowsInView(page);
    await soon('(set-up) the first folder', async () => (await logLines(page)).length, 3);
    // The files are those of the first tab; the user is in the second one.
    const files = (from, to, state) => FILES(from, to, state, { sessionId: 'conn-1', kind: 'upload', startedAt: state === 'active' ? 5 : null });
    await serveTransfers(page, ...files(1, 4, 'active'), ...files(5, 12, 'queued'));
    const REMOVED = (n) => [`Removed ${n} transfer${n === 1 ? '' : 's'} from the queue`, ''];
    const inOther = async () => (await logLines(page, other)).slice(7).map((l) => l[0]);
    const STOPPED = { state: 'cancelled', endedAt: 9 };
    /// The X of a row, once rows that moved take a click again.
    const cross = async (name) => {
      await page.waitForFunction(() => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem')].every((row) => row._q.free < performance.now()));
      await transferButton(page, name, 'Cancel').click();
    };
    const remove = async (...names) => {
      for (const name of names) await transferClick(page, name, { modifiers: name === names[0] ? [] : ['Control'] });
      await keys(page, 'Delete');
      if (await asks(page)) await answer(page);
    };
    await logs(page, 'one that waits', () => remove('f12'), [REMOVED(1)]);
    await logs(page, 'three, and one of them runs', () => remove('f1', 'f10', 'f11'), [REMOVED(3)]);
    await transferIs(page, 1, STOPPED);
    check('that one has no line of its own when it has stopped', [await queueRowNames(page).then((all) => all.includes('f1')), await inOther()], [false, []]);
    await logs(page, 'the X of a row: nothing here', () => cross('f9'), []);
    check('but the line that it had before, in the log of its own tab', await inOther(), ['Upload cancelled: /home/me/f9']);

    await cross('f2');
    await remove('f3');
    await transferClick(page, 'f4', { button: 'right' });
    await clickMenuItem(page, 'Remove');
    await drawn(page);
    check('(set-up) the question for f4', (await asks(page))[1].startsWith('Remove the transfer to /home/u/f4'), true);
    await transferIs(page, 4, { state: 'done', bytesDone: 1e6, endedAt: 65 });
    await logs(page, 'it ends while the question stands: nothing was removed', () => answer(page), []);
    check('and it has its own line', (await inOther()).slice(1), ['Upload finished: /home/me/f4, 976.6 KB in 0:01']);
    await logs(page, 'Cancel all: f3, which is still stopping, counts once', async () => { await transferButtonAll(page, 'Cancel all'); await answer(page); }, [REMOVED(5)]);
    for (const id of [2, 3]) await transferIs(page, id, STOPPED);
    check('two that ran have stopped: no line, also for the one with the X before', [await queueRowNames(page), (await inOther()).slice(2)], [[], []]);

    await page.evaluate((all) => window.__transfers.add(all), [...files(21, 22, 'active'), ...files(23, 24, 'queued')]);
    await drawn(page);
    await replies(page, 'sftp_queue_cancel_all', { $reject: 'the queue is locked' });
    await logs(page, 'Cancel all that fails: nothing was removed', async () => { await transferButtonAll(page, 'Cancel all'); await answer(page); }, []);
    await remove('f21');
    await transferIs(page, 21, { state: 'done', bytesDone: 1e6, endedAt: 65 });
    check('one that was finished before it could stop says so', (await inOther()).slice(-1), ['Upload finished: /home/me/f21, 976.6 KB in 0:01']);
    await showQueueTab(page, 'done');
    await logs(page, 'what is over has had its line', async () => { await transferClick(page, 'f21'); await keys(page, 'Delete'); await transferButtonAll(page, 'Clear finished'); }, []);
  });
}

/// The lines of a transfer are in the log of its tab, also when the connection ended first.
async function scenarioLogWhose(browser, server) {
  await withSessions(browser, server, 'two tabs on one server', async (app) => {
    const { page } = app;
    const [one, two] = [await connect(page), await connect(page)];
    await soon('(set-up) both have their folder', async () => [(await logLines(page, one)).length, (await logLines(page, two)).length], [3, 3]);
    await page.evaluate(() => { window.__backend.sessions = ['conn-1']; });
    await soon('(set-up) the second one is lost', async () => (await logLines(page, two)).length, 4, 5000);
    const fail = (from, to) => page.evaluate(([j, a, b]) => {
      for (let i = a; i <= b; i++) for (const x of [{ state: 'active' }, { state: 'failed', endedAt: 9000, error: 'Session closed.' }]) window.__emit('sftp-queue', { jobs: [Object.assign({}, j, { id: i, remotePath: '/home/u/f' + i }, x)] });
    }, [LOGGED(0, 'f', 'active', { sessionId: 'conn-2', startedAt: 8000 }), from, to]);
    const failures = async (tabId) => (await logLines(page, tabId)).filter((l) => l[0].startsWith('Upload failed') && l[1] === 'error').length;
    await fail(1, 90);
    check('90 files that fail after it are in its log, and none in the other one', [await failures(two), (await logLines(page, one)).length], [90, 3]);
    await page.evaluate((t) => closeSessionTab(t, { skipConfirm: true }), two);
    await fail(91, 91);
    check('with that tab closed they are in the log of the other one: no failure is lost', (await logLines(page, one)).slice(3), [['Upload started: /home/me/f', ''], ['Upload failed: /home/u/f91 - Session closed.', 'error']]);
    await page.evaluate((t) => closeSessionTab(t, { skipConfirm: true }), one);
    await fail(92, 92);
    check('with no tab at all nothing breaks', await page.evaluate(() => state.sessions.size), 0);
  });
}

/// A batch of many files: one drawing for all, and the failures stay. Counted, not timed.
async function scenarioLogMany(browser, server) {
  await withSessions(browser, server, 'many lines at once', async (app) => {
    const { page } = app;
    await connect(page);
    await soon('(set-up) the first folder', async () => (await logLines(page)).length, 3);
    const seen = await page.evaluate(async (j) => {
      const view = document.getElementById('sftpLog-' + state.activeTabId);
      let changes = 0;
      new MutationObserver((all) => { changes += all.filter((m) => m.addedNodes.length).length; }).observe(view, { childList: true });
      for (let i = 1; i <= 500; i++) {
        const says = (x) => window.__emit('sftp-queue', { jobs: [Object.assign({}, j, { id: i, localPath: '/l/f' + i, remotePath: '/r/f' + i, startedAt: 1 }, x)] });
        says({ state: 'active' });
        says(i === 7 ? { state: 'failed', endedAt: 2, error: 'disk full' } : { state: 'done', endedAt: 2 });
      }
      await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
      return [changes, view.childElementCount, view.scrollTop + view.clientHeight >= view.scrollHeight - 1];
    }, LOGGED(0, 'x', 'active'));
    check('500 files in one go: the log is drawn once, keeps 200 lines and is at its end', seen, [1, 200, true]);
    const all = await logLines(page);
    check('the failure of file 7 is still there, and the last line is that of the last file', [all[0], all[199]], [['Upload failed: /r/f7 - disk full', 'error'], ['Upload finished: /l/f500, 41.2 KB in 0:01', 'ok']]);
    await logSay(page, 300, 'Upload failed: g', 'error');
    await logSay(page, 5, 'ordinary ');
    const mix = await logLines(page);
    check('of 300 failures 100 stay, the newest, and there is room for what comes next',
      [mix.length, mix.filter((l) => l[1] === 'error').length, mix.some((l) => l[0] === 'Upload failed: g299'), mix[199][0]], [200, 100, true, 'ordinary 4']);
    yes('and they are on screen', await logOnScreen(page));
  });
}

/// How much room the log takes, and what it does with a long line.
async function scenarioLogRoom(browser, server) {
  await withSessions(browser, server, 'the height of the log', async (app) => {
    const { page } = app;
    await connect(page);
    const LONG = 'Upload failed: /home/u/' + 'folder/'.repeat(40) + 'x - disk full';
    await page.evaluate((t) => { sftpLog(state.activeTabId, t); sftpLog(state.activeTabId, t, 'error'); }, LONG);
    await drawn(page);
    /// The height of the log, and of its last two lines: a long ordinary one and a long failure.
    const heights = () => page.evaluate(() => {
      const view = document.getElementById('sftpLog-' + state.activeTabId);
      return [view, ...[...view.children].slice(-2)].map((n) => n.getBoundingClientRect().height);
    });
    for (const [w, h] of [[1100, 720], [1600, 1000], [1100, 641]]) {
      await resize(page, w, h);
      const [log, plain, failure] = await heights();
      check(`Files at ${w}x${h}: three lines; a long line is cut, and a failure is whole, for its reason is at the end`, [log, plain, failure >= 34], [58, 17, true]);
    }
    for (const [w, h] of [[1100, 640], [880, 560]]) {
      await resize(page, w, h);
      check(`Files at ${w}x${h}: one line, and each long one is cut`, await heights(), [24, 17, 17]);
    }
    check('what is cut is in the tooltip', await page.evaluate(() => [...document.getElementById('sftpLog-' + state.activeTabId).children].slice(-2).map((l) => l.title.slice(9))), [LONG, LONG]);
    await page.click(modeBtn('split'));
    await page.click(tool('log'));
    for (const [w, h] of WINDOWS) {
      await resize(page, w, h);
      await soon(`Split at ${w}x${h}: one line`, heights, [24, 17, 17]);
    }

    await page.click(tool('search'));
    /// The results of a search, when there are many, and the part of the files that they take.
    const found = () => page.evaluate(() => {
      const list = [...document.querySelectorAll('.sftp-searchresults')].find((n) => n.getClientRects().length);
      list.replaceChildren(...Array.from({ length: 40 }, (_, i) => Object.assign(document.createElement('div'), { className: 'sftp-searchitem', textContent: 'x' + i })));
      const px = list.getBoundingClientRect().height;
      return [px >= 60 && px <= 160, px <= document.getElementById('sftpBody').getBoundingClientRect().height * 0.31];
    });
    for (const mode of ['split', 'sftp']) {
      await page.click(modeBtn(mode));
      for (const [w, h] of WINDOWS) { await resize(page, w, h); check(`${mode === 'sftp' ? 'Files' : 'Split'} at ${w}x${h}: the results of a search leave the lists their room`, await found(), [true, true]); }
    }
    check('the file surface is no size container: each text that changes in it would lay out all of it', await page.evaluate(() => getComputedStyle(document.getElementById('sftpBody')).containerType), 'normal');
  });
}

/// The newest line is in view, unless the user reads older ones.
async function scenarioLogScroll(browser, server) {
  await withSessions(browser, server, 'the log while the user reads it', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    const tabId = await connect(page);
    const middle = await centreOf(page, '#sftpLog-' + tabId);
    const wheel = async (dy) => { await page.mouse.move(middle.x, middle.y); await page.mouse.wheel(0, dy); await settle(page, 200); };
    await logSay(page, 250, 'line ');
    check('the newest lines are in view', await logView(page), [true, ['line 247', 'line 248', 'line 249']]);
    await wheel(-510);
    const [end, lines] = await logView(page);
    check('(set-up) scrolled up', [end, lines.length], [false, 3]);
    for (const n of [1, 60]) {
      await logSay(page, n, 'more ');
      check(`${n} new, the oldest gone: the same lines are in view`, await logView(page), [false, lines]);
    }
    await logSay(page, 400, 'flood ');
    check('when those lines are gone too, it does not jump to the end', (await logView(page))[0], false);
    await wheel(9000);
    await logSay(page, 1, 'next ');
    check('back at the end it follows again', await logView(page), [true, ['flood 398', 'flood 399', 'next 0']]);
    await wheel(-300);
    await page.evaluate(async ([s, t]) => { await openSessionTab(s); await setSessionMode('sftp'); for (let i = 0; i < 3; i++) sftpLog(t, 'elsewhere ' + i); activateSessionTab(t); }, [DB, tabId]);
    await drawn(page);
    check('after another tab it is still where the user left it', (await logView(page))[0], false);
    const there = await logView(page);
    for (const [where, go, back] of [['Shell', modeBtn('ssh'), modeBtn('sftp')], ['Split, where the log is closed', modeBtn('split'), modeBtn('sftp')], ['another view', navBtn('keys'), navBtn('connect')]]) {
      await page.click(go);
      await logSay(page, 5, 'meanwhile ');
      await page.click(back);
      await drawn(page);
      check(`five lines come while the user is in ${where}: after it the same lines are in view`, await logView(page), there);
    }
    await page.click(tool('log'));
    await page.click(tool('log'));
    await drawn(page);
    check('closed and opened again it is at the newest line', await logView(page), [true, ['meanwhile 2', 'meanwhile 3', 'meanwhile 4']]);
    await logSay(page, 30, 'read ');
    await wheel(-100);
    check('a step of the wheel shows the three lines before', await logView(page), [false, ['read 24', 'read 25', 'read 26']]);
    await wheel(100);
    await resize(page, 880, 560);
    check('and still when a low window leaves it one line', await logView(page), [true, ['read 29']]);
    const seen = async (act) => { const all = []; for (let i = 0; i < 3; i++) { await act(); all.push(...(await logView(page))[1]); } return all; };
    const low = await centreOf(page, '#sftpLog-' + tabId);
    const step = (dy) => async () => { await page.mouse.move(low.x, low.y); await page.mouse.wheel(0, dy); await settle(page, 100); };
    check('there each step of the wheel shows the line before', await seen(step(-100)), ['read 28', 'read 27', 'read 26']);
    await page.focus('#sftpLog-' + tabId);
    check('and so does the arrow key', await seen(() => press(page, 'ArrowUp')), ['read 25', 'read 24', 'read 23']);
    check('down too', await seen(() => press(page, 'ArrowDown')), ['read 24', 'read 25', 'read 26']);
    const place = () => page.evaluate((t) => document.getElementById('sftpLog-' + t).scrollTop, tabId);
    const was = await place();
    await step(-10)();
    check('a touchpad moves it by what it says', (await place()) - was, -10);

    await resize(page, 1100, 720);
    await page.click(modeBtn('split'));
    await page.click(tool('log'));
    await press(page, 'End');
    for (let i = 0; i < 3; i++) {
      await page.click(navBtn('keys'));
      await logSay(page, 3, 'away ');
      await page.click(navBtn('connect'));
      await drawn(page);
      await logSay(page, 1, 'back ');
    }
    check('in Split, after another view and back, it still follows', await logView(page), [true, ['back 0']]);
    // The tab in front can be shown once more. Split may not be laid out as Files meanwhile.
    const again = [['its own tab', () => page.click(chip(tabId))], ['Split', () => page.click(modeBtn('split'))], ['"Open files" of its server', () => openFiles(page)]];
    for (const [what, act] of again) {
      await act();
      await drawn(page);
      check(`after a click on ${what} the newest line is in view`, await logView(page), [true, ['back 0']]);
    }
    await page.focus('#sftpLog-' + tabId);
    await press(page, 'ArrowUp');
    await press(page, 'ArrowUp');
    const older = await logView(page);
    check('(set-up) scrolled up in Split', older[0], false);
    for (const [what, act] of again) {
      await act();
      await drawn(page);
      check(`after a click on ${what} the line that the user reads is`, await logView(page), older);
    }
  });
}

/// Text in the log can be selected with the mouse while lines come.
async function scenarioLogSelect(browser, server) {
  await withSessions(browser, server, 'selecting in the log', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    const tabId = await connect(page);
    const log = '#sftpLog-' + tabId;
    const selected = () => page.evaluate(() => String(getSelection()));
    const atEnd = async () => (await logView(page))[0];
    /// The selection is whole in the part of the log that is in view.
    const inView = () => page.evaluate((s) => {
      const [r, v] = [getSelection().getRangeAt(0), document.querySelector(s)].map((n) => n.getBoundingClientRect());
      return r.top >= v.top && r.bottom <= v.bottom;
    }, log);
    for (const [full, n] of [['', 3], [', with the log full', 250]]) {
      await logSay(page, n, 'line number ');
      const last = await page.locator(log + ' > div').last().boundingBox();
      const y = last.y + 8;
      await page.mouse.move(last.x + 60, y);
      await page.mouse.down();
      await logSay(page, 3, 'before ');
      await page.mouse.move(last.x + 100, y, { steps: 3 });
      const text = await selected();
      await logSay(page, 20, 'while ');
      await page.mouse.up();
      check('lines that come while the button is down leave the selection' + full, [text.length > 2 && !text.includes('\n'), await selected() === text, await inView()], [true, true, true]);
      await logSay(page, 20, 'after ');
      check('and so do those that come after it' + full, [await selected() === text, await inView(), await atEnd()], [true, true, false]);
      if (full) await page.click('.sftp-remote:visible tr.sftp-file'); else await page.mouse.click(last.x + 60, y);
      await logSay(page, 1, 'next ');
      check(full ? 'the user goes on in a list: the next line is in view' : 'the selection is gone: the next line is in view', await atEnd(), true);
    }

    await page.click(log + ' > div >> nth=-1', { clickCount: 3 });
    for (let i = 0; i < 3; i++) await logSay(page, 90, 'flood ');
    await page.click('.sftp-remote:visible tr.sftp-file');
    await logSay(page, 1, 'next ');
    check('nor does it stop for good when the selected line is one of those that went', await atEnd(), true);

    const middle = await centreOf(page, log);
    await page.mouse.move(middle.x, middle.y);
    await page.mouse.wheel(0, -510);
    await settle(page, 200);
    await mouseDrag(page, middle, { x: middle.x + 40, y: middle.y });
    await logSay(page, 5, 'new ');
    await page.mouse.click(middle.x, middle.y);
    await logSay(page, 1, 'new ');
    check('scrolled up before the selection, it stays there', await atEnd(), false);

    const top = () => page.evaluate((s) => document.querySelector(s).scrollTop, log);
    /// Drag a little to the right at `y` in the log: does it stay, and is something selected in one line?
    const drag = async (y) => {
      await page.evaluate((s) => { getSelection().removeAllRanges(); document.querySelector(s).scrollTop = 170; }, log);
      await drawn(page);
      const box = await page.locator(log).boundingBox();
      await page.mouse.move(box.x + 60, box.y + y);
      await page.mouse.down();
      await page.mouse.move(box.x + 75, box.y + y);
      await settle(page, 200);
      const got = [await top(), /^[^\n]{1,5}$/.test(await selected())];
      await page.mouse.up();
      return got;
    };
    check('a drag in any of three lines selects there, and nothing scrolls', [await drag(12), await drag(30), await drag(48)], [[170, true], [170, true], [170, true]]);
    await resize(page, 880, 560);
    check('nor in a log of one line', await drag(12), [170, true]);
    const box = await page.locator(log).boundingBox();
    await page.evaluate(() => getSelection().removeAllRanges());
    await page.mouse.move(box.x + 60, box.y + 12);
    await page.mouse.down();
    await page.mouse.move(box.x + 70, box.y - 4, { steps: 3 });
    await settle(page, 400);
    yes('pulled out of the log it scrolls', (await top()) < 170, await top());
    await page.mouse.up();
    for (const [where, dy] of [['over', -14], ['under', box.height + 14]]) {
      await page.focus(log);
      await press(page, 'End');
      await soon('(set-up) the log is at its end', atEnd, true);
      await page.mouse.move(box.x + 60, box.y + 12);
      await page.mouse.down();
      await page.mouse.move(box.x + 120, box.y + dy, { steps: 5 });
      await settle(page, 300);
      await page.mouse.up();
      await press(page, 'Control+c');
      const copied = (await page.evaluate(() => navigator.clipboard.readText())).trim().split('\n');
      check(`a selection that ends ${where} the log has no other part of the page`, [copied.length > (dy < 0 ? 1 : 0), copied.slice(1).filter((l) => !/^\d\d:\d\d:\d\d/.test(l))], [true, []]);
      await page.click('.sftp-remote:visible tr.sftp-file');
      await logSay(page, 1, 'next ');
      check('and when it is gone, the next line is in view', await atEnd(), true);
    }
    await page.mouse.click(box.x + 60, box.y + 12);
    await press(page, 'ArrowUp');
    await logSay(page, 1, 'next ');
    check('who clicks in it and then scrolls up with a key reads on there', await atEnd(), false);

    await page.evaluate((s) => { const l = state.sessions.get(state.activeTabId).log; l.splice(0, l.length - 40); sftpPaintLog(state.activeTabId); document.querySelector(s).scrollTop = 170; }, log);
    await drawn(page);
    const bar = await page.evaluate((s) => { const v = document.querySelector(s); const r = v.getBoundingClientRect(); return { x: r.right - (v.offsetWidth - v.clientWidth) / 2, y: r.top + 182 * v.clientHeight / v.scrollHeight, wide: v.offsetWidth - v.clientWidth }; }, log);
    yes('(set-up) the log has a scroll bar', bar.wide > 5, bar.wide);
    await page.mouse.move(bar.x, bar.y);
    await page.mouse.down();
    await page.mouse.move(bar.x, bar.y + 5, { steps: 3 });
    await settle(page, 100);
    yes('the scroll bar scrolls it', (await top()) > 170, await top());
    await page.mouse.up();
  });
}

/// Copy, Copy all and Clear, with the mouse and with keys.
async function scenarioLogCopy(browser, server) {
  await withSessions(browser, server, 'copying from the log', async (app) => {
    const { page } = app;
    const tabId = await connect(page);
    const log = '#sftpLog-' + tabId;
    await soon('(set-up) three lines', () => logLines(page), [...LOG_CONNECT, LOG_FIRST]);
    // The time is not the same twice.
    const clip = async () => (await page.evaluate(() => navigator.clipboard.readText())).replace(/\d\d:\d\d:\d\d/g, 'T').trim();
    const menu = async (line = 1) => { await page.click(`${log} > div >> nth=${line}`, { button: 'right' }); await settle(page, 60); return menuItems(page); };
    const all = [...LOG_CONNECT, LOG_FIRST].map((l) => 'T ' + l[0]);
    check('the menu of the log', await menu(), ['Copy line', 'Copy all', 'Clear log']);
    await clickMenuItem(page, 'Copy line');
    await soon('Copy line: the one under the pointer, without the marks that keep a name to itself', clip, all[1]);
    check('it is said', (await toasts(page)).pop(), 'Copied.');
    await page.focus(log);
    await page.keyboard.press('Control+c');
    await settle(page);
    check('Ctrl+C with nothing selected leaves the clipboard as it was', await clip(), all[1]);
    await menu();
    await clickMenuItem(page, 'Copy all');
    await soon('Copy all', clip, all.join('\n'));
    await page.click(log + ' > div >> nth=0', { clickCount: 3 });
    await page.keyboard.press('Control+c');
    await soon('a selected line and Ctrl+C', clip, all[0]);
    await logSay(page, 1, 'new ');
    await page.evaluate(() => navigator.clipboard.writeText(''));
    check('the selection stays when another line comes, and the menu copies it', await menu(0), ['Copy', 'Copy all', 'Clear log']);
    await clickMenuItem(page, 'Copy');
    await soon('it has only that', clip, all[0]);
    await page.focus(log);
    await page.keyboard.press('Control+a');
    check('Ctrl+A selects the log alone', await page.evaluate(() => String(getSelection()).trim().split('\n').filter(Boolean).length), 4);
    await menu();
    await clickMenuItem(page, 'Clear log');
    await soon('Clear log empties it, and the focus stays on it', async () => [await logLines(page), await page.evaluate((s) => [document.querySelector(s).childElementCount, document.activeElement.matches(s)], log)], [[], [0, true]]);
    await page.click(log, { button: 'right' });
    await settle(page, 60);
    check('with nothing in it the menu does nothing', await page.evaluate(() => [...document.querySelectorAll('#keyConnectMenu .ctx-item')].map((n) => n.disabled)), [true, true, true]);
    await page.keyboard.press('Escape');
    await logSay(page, 1, 'after ');
    check('and it goes on', [await logLines(page), await logOnScreen(page)], [[['after 0', '']], true]);
  });
}

/// An action that fails is in the log, with its path and the reason, beside its message.
async function scenarioLogActions(browser, server) {
  await withSessions(browser, server, 'actions in the log', async (app) => {
    const { page } = app;
    const tabId = await connect(page);
    await soon('(set-up) the first folder', async () => (await logLines(page)).length, 3);
    const reply = (cmd, r) => page.evaluate(([c, x]) => { window.__replies[c] = x; }, [cmd, r]);
    const NO = 'Permission denied';
    const refuse = (cmd) => reply(cmd, { $reject: NO });
    const run = (fn) => () => page.evaluate(`(${fn})('${tabId}')`);
    const answered = (fn, value) => async () => {
      await run(fn)();
      await waitVisible(page, '#promptModal');
      await page.fill('#promptInput', value);
      await page.click('#promptOkBtn');
    };
    const LOCAL_FILE = '/home/me/file-01.txt';
    /// Each failure: what is done, its line without "Could not ", and its message.
    const failing = [
      ['sftp_mkdir', answered((t) => { sftpMkdirPrompt(t); }, 'new'), 'create folder /home/u/new', NO],
      ['sftp_touch', answered((t) => { sftpTouchPrompt(t); }, 'new.txt'), 'create file /home/u/new.txt', NO],
      ['sftp_rename', answered((t) => { sftpRenamePrompt(t, state.sessions.get(t)._entryMap.get('src')); }, 'lib'), 'rename /home/u/src', NO],
      ['sftp_rename', run((t) => sftpMoveRemote(t, [{ name: 'src', path: '/home/u/src', isDir: true }], '/home/u/docs')), 'move /home/u/src', `0 moved, 1 failed: ${NO}`],
      ['sftp_dir_size', run((t) => { sftpCalcDirSize(t, 'docs'); }), 'get the size of /home/u/docs', `Size failed for "${inText('docs')}": ${NO}`],
      ['sftp_open_for_edit', run((t) => { sftpOpenForEdit(t, '/home/u/file-01.txt', 'file-01.txt'); }), 'open /home/u/file-01.txt for editing', NO],
      ['sftp_close_edit', run((t) => { sftpStopEdit(t, '/home/u/file-01.txt'); }), 'stop editing /home/u/file-01.txt', NO],
    ];
    for (const [cmd, act, line, message] of failing) {
      await refuse(cmd);
      await clearToasts(page);
      await logs(page, `${cmd} fails: ${line}`, act, [[`Could not ${line}: ${NO}`, 'error']]);
      check('and its message is as before', await toasts(page), [message]);
      await reply(cmd, { ok: true });
    }
    await reply('sftp_queue_add', { $reject: `${LOCAL_FILE}: could not be read (gone).` });
    await logs(page, 'an upload that is refused', run((t) => { queueUploads(t, [{ local: '/home/me/file-01.txt', remote: '/home/u/docs/file-01.txt' }]); }), [[`Not queued: ${LOCAL_FILE}: could not be read (gone).`, 'error']]);
    await reply('sftp_queue_add', { ok: true, added: 1, warnings: [`${LOCAL_FILE}: could not be read (gone).`, 'Skipped symbolic link /home/me/l'], items: [{ path: LOCAL_FILE, status: 'error', error: `${LOCAL_FILE}: could not be read (gone).` }] });
    await logs(page, 'one of which a part is: what failed in red, and the note', run((t) => { queueUploads(t, [{ local: '/home/me/file-01.txt', remote: '/home/u/docs/file-01.txt' }]); }),
      [[`Not queued: ${LOCAL_FILE}: could not be read (gone).`, 'error'], ['Note: Skipped symbolic link /home/me/l', '']]);
    await page.evaluate(() => {
      let n = 0;
      window.__replies.sftp_remove = () => { if (++n === 2) throw 'Permission denied'; return { ok: true }; };
    });
    await logs(page, 'of three files one cannot be deleted', async () => {
      await page.evaluate((t) => { const tab = state.sessions.get(t); sftpRemoteDelete(sftpPick(t, 'remote', ['file-01.txt', 'file-02.txt', 'file-03.txt'].map((n) => tab._entryMap.get(n)))); }, tabId);
      await waitVisible(page, '#deleteModal');
      await page.click('#deleteYesBtn');
    }, [[`Could not delete /home/u/file-02.txt: ${NO}`, 'error'], ['Deleted 2 items in /home/u', 'ok']]);
    await logs(page, 'permissions that cannot be read', run((t) => { openChmodDialog(t, ['/home/u/file-01.txt']); }), [['Could not read the current permissions of /home/u/file-01.txt: stat failed: Permission denied (/home/u/file-01.txt)', 'error']]);
    await page.keyboard.press('Escape');
    await reply('sftp_get_permissions', { ok: true, mode: 0o100644 });
    await refuse('sftp_chmod');
    await logs(page, 'permissions that cannot be set', async () => {
      await run((t) => { openChmodDialog(t, ['/home/u/file-01.txt']); })();
      await soon('(set-up) they are read', () => page.inputValue('#chmodOctal'), '644');
      await page.fill('#chmodOctal', '755');
      await page.click('#chmodApplyBtn');
    }, [[`Could not set permissions: /home/u/file-01.txt: ${NO}`, 'error'], ['Permissions 755 on /home/u/file-01.txt: 0 changed, 1 failed', 'error']]);
    await refuse('sftp_search');
    await logs(page, 'a search', run((t) => { runSearch(t, 'x'); }), [['Searching for "x" in /home/u', ''], [`Search failed: ${NO}`, 'error']]);
    await refuse('settings_set');
    await logs(page, 'a folder that cannot be remembered', () => page.dblclick('.sftp-remote tr[data-name="docs"]'), [['Opened /home/u/docs: 1 file. Total size: 10 B', ''], [`Could not remember the folder: ${NO}`, 'error']]);
    await logs(page, 'a comparison that cannot be saved goes off again', () => page.click(tool('compare')),
      [['Comparing the two lists by size: 45 only local, 1 only remote, 0 different, 0 the same', ''], ['Could not save the comparison setting. Comparison off again', 'error']]);
    await refuse('sftp_server_copy');
    await connect(page, DB);
    await page.evaluate((t) => activateSessionTab(t), tabId);
    await logs(page, '"Send to" another server', run((t) => { sftpSendTo(t, '/home/u/docs/in-docs.txt', [...state.sessions.values()].find((x) => x.tabId !== t)); }), [[`Could not send /home/u/docs/in-docs.txt to db-1: ${NO}`, 'error']]);
    const red = (await logLines(page)).filter((l) => l[1] === 'error').map((l) => l[0]);
    check('every red line says in words that something failed', [red.length, red.filter((l) => !/failed|^Could not|^Not queued|was lost/.test(l))], [17, []]);
  });
}

/// Messages do not cover the lines at the bottom, whose buttons are needed.
async function scenarioMessages(browser, server) {
  await withSessions(browser, server, 'messages in Files', async (app) => {
    const { page } = app;
    await connect(page);
    for (const side of ['remote', 'local']) { await page.focus(`.sftp-${side} .sftp-tablewrap:visible`); await press(page, 'Control+f'); }
    /// How far the messages are from the bottom of the window, and what they lie on.
    const over = () => page.evaluate(() => {
      const items = [...document.querySelectorAll('.toast-item')].map((n) => n.getBoundingClientRect());
      const lines = [...document.querySelectorAll('.sftp-queuefoot, .sftp-status, .sftp-filterbar')].filter((n) => n.getClientRects().length);
      return {
        items: items.length, bottom: Math.round(innerHeight - Math.max(...items.map((r) => r.bottom))), lines: lines.length,
        covered: lines.filter((n) => { const q = n.getBoundingClientRect(); return items.some((r) => r.bottom > q.top && r.top < q.bottom && r.right > q.left && r.left < q.right); }).map((n) => n.className),
      };
    });
    const say = () => page.evaluate(() => { for (const n of document.querySelectorAll('.toast-item')) n.remove(); toast('Path copied.', 'ok'); toast('Remote paths must start with /, and this is a message of the usual length.', 'err'); });
    for (const [w, h] of WINDOWS) {
      await resize(page, w, h);
      await say();
      await soon(`${w}x${h}: two messages lie on none of the lines at the bottom, both filter bars open`, over, { items: 2, bottom: 88, lines: 5, covered: [] });
    }
    await page.evaluate(() => setSessionMode('ssh'));
    await say();
    await soon('in Shell they are where they were', async () => (({ items, bottom }) => [items, bottom])(await over()), [2, 22]);
  });
}

/// The tooltip of a status line has all of it: a narrow pane cuts off its end.
async function scenarioStatusTooltip(browser, server) {
  const names = [...Array.from({ length: 118 }, (_, i) => `dir${i}/`), ...Array.from({ length: 1244 }, (_, i) => `file${i}`), ...Array.from({ length: 46 }, (_, i) => `.h${i}`),
    ...Array.from({ length: 12 }, (_, i) => ({ name: 'ln' + i, isDir: false, isLink: true, size: 9, modifiedMs: 1, permissions: 0o120777, uid: 0, gid: 0 }))];
  await withSessions(browser, server, 'the tooltip of a status line', async (app) => {
    const { page } = app;
    await resize(page, 880, 560);
    await connect(page);
    const text = '1244 files, 118 folders and 12 links. Total size: 12.1 KB. Not shown: 46';
    const line = (side) => page.evaluate((s) => {
      const n = document.querySelector(`#sftpPanel-${state.activeTabId} .sftp-${s} .sftp-status-text`);
      return [n.textContent, n.scrollWidth > n.clientWidth, n.title.split('\n')[0], n.title.split('\n').length];
    }, side);
    for (const [side, key] of [['local', 'Home'], ['remote', 'End']]) {
      const [says, , title, lines] = await line(side);
      check(`${side}: the tooltip begins with the whole line`, [says, title, lines], [text, text, 2]);
      await page.focus('.sftp-splitter:visible');
      await press(page, key);
      await soon('also in a narrow pane, which cuts off its end', () => line(side), [text, true, text, 2]);
    }
  }, { settings: { sftpShowHidden: '0' }, spec: { remote: { ...SCREEN_SPEC.remote, '/home/u': names }, local: { ...SCREEN_SPEC.local, '/home/me': names } } });
}

/// What is on, or selected, looks so whatever the mouse is on.
async function scenarioStateLooks(browser, server) {
  await withSessions(browser, server, 'looks that follow a state', async (app) => {
    const { page } = app;
    await connect(page);
    const ground = (sel) => page.evaluate((s) => getComputedStyle([...document.querySelectorAll(s)].find((n) => n.getClientRects().length)).backgroundColor, sel);
    await page.click('.sftp-local tr[data-name="file-05.txt"]:visible');
    const [on, off] = [await ground('.sftp-tb-hidden'), await ground('.sftp-tb-refresh')];
    check('(set-up) Hidden is on', await isOn(page, 'hidden'), true);
    yes('a button that is on does not look like one that is not', on !== off, JSON.stringify([on, off]));
    await page.hover(tool('hidden'));
    check('it looks on under the mouse too', await ground('.sftp-tb-hidden'), on);
    await page.click(tool('hidden'));
    await soon('and switched off it does not, with the mouse still on it', async () => [await isOn(page, 'hidden'), (await ground('.sftp-tb-hidden')) === on], [false, false]);
    await page.click(tool('hidden'));

    const row = '.sftp-remote tr[data-name="file-05.txt"]';
    await page.click(row + ':visible');
    await page.mouse.move(700, 5);
    const plain = await ground(row);
    check('(set-up) a selected row', [await page.evaluate((s) => document.querySelector(s).className.includes('selected'), row), plain], [true, 'rgba(110, 168, 255, 0.24)']);
    await page.click(tool('compare'));
    await soon('compared, it still has the colour of the selection, and the others that of the comparison', () => page.evaluate((s) => {
      const [is, other] = [s, s.replace('05', '06')].map((x) => document.querySelector(x));
      return [/sftp-cmp-/.test(is.className), getComputedStyle(is).backgroundColor, /sftp-cmp-/.test(other.className), getComputedStyle(other).backgroundColor === getComputedStyle(is).backgroundColor];
    }, row), [true, plain, true, false]);
  });
}

// ─── the table of transfers ─────────────────────────────────────────────────

/// Servers of a transfer: WEB, DB, and one that is not connected.
const [ON_WEB, ON_DB, ON_OLD] = [['s1', 'web-1'], ['s2', 'db-1'], ['s9', 'old-1']].map(([serverId, serverName]) => ({ serverId, serverName }));
/// The transfer of file "f<n>", of 1,000,000 bytes on WEB; and those of f<from> to f<to>.
const FILE = (n, state, extra) => JOB(n, 'f' + n, state, Object.assign({ size: 1e6 }, ON_WEB, extra));
const FILES = (from, to, state, extra) => Array.from({ length: to - from + 1 }, (_, i) => FILE(from + i, state, typeof extra === 'function' ? extra(from + i) : extra));
/// A "Send to" from one server to another.
const COPY = (n, name, from, to, extra) => JOB(n, name, 'active', Object.assign({
  kind: 'serverCopy', localPath: '', serverId: from, serverName: from, remotePath: '/var/www/shop/' + name,
  targetServerId: to, targetServerName: to, targetRemotePath: '/srv/backup/shop/' + name,
}, extra));

/// What the backend sends, numbered: the transfers that changed, or the list of all.
/// The page draws it before its next picture.
const tellJobs = async (page, all, jobs) => {
  await page.evaluate((e) => {
    window.__queueSeq = (window.__queueSeq || 0) + 1;
    window.__emit('sftp-queue', { seq: window.__queueSeq, ...e });
  }, { all, jobs });
  await nextPicture(page);
};
const tell = (page, ...jobs) => tellJobs(page, false, jobs);
const tellAll = (page, ...jobs) => tellJobs(page, true, jobs);
/// The list of all, with other files under numbers that were used before.
const tellAnew = async (page, ...jobs) => { await tellAll(page); await tellAll(page, ...jobs); };
const jobsOf = async (app, cmd) => (await app.calls(cmd)).flatMap((c) => c.args.jobIds);

const transferButton = (page, name, title) => page.locator('#sftpQueueList .sftp-queueitem')
  .filter({ has: page.locator(`.q-to .q-file bdi:text-is("${name}")`) }).locator(`button[title="${title}"]`);
/// Put the pointer on a button of a file's row. The function that it returns names the
/// file that is there later.
const aimAt = async (page, name, title) => {
  const r = await transferButton(page, name, title).boundingBox();
  const at = [r.x + r.width / 2, r.y + r.height / 2];
  await page.mouse.move(...at);
  return () => page.evaluate(([x, y]) => document.elementFromPoint(x, y).closest('.sftp-queueitem').querySelector('.q-to .q-file').textContent, at);
};
const pressMouse = async (page) => { await page.mouse.down(); await page.mouse.up(); };
/// The files whose rows are whole in the list of transfers, below its titles.
const transfersInView = (page) => page.evaluate(() => {
  const list = document.getElementById('sftpQueueList');
  const top = list.querySelector('th').getBoundingClientRect().bottom;
  const bottom = Math.min(list.getBoundingClientRect().bottom, innerHeight);
  return [...list.querySelectorAll('.sftp-queueitem')].filter((row) => {
    const r = row.getBoundingClientRect();
    return r.height > 0 && r.top >= top - 0.5 && r.bottom <= bottom + 0.5;
  }).map((row) => row.querySelector('.q-to .q-file').textContent);
});
/// Scroll the list of transfers; where it is then.
const scrollTransfers = (page, to) => page.evaluate((y) => new Promise((done) => {
  const list = document.getElementById('sftpQueueList');
  const was = list.scrollTop;
  list.scrollTop = y;
  if (list.scrollTop === was) done(was);
  else list.addEventListener('scroll', () => done(list.scrollTop), { once: true });
}), to);
/// The three tabs as they read; "!" is a red one.
const transferTabs = (page) => page.evaluate(() => {
  const probe = document.body.appendChild(document.createElement('i'));
  probe.style.color = 'var(--danger)';
  const red = getComputedStyle(probe).color;
  probe.remove();
  return [...document.querySelectorAll('.sftp-queuetab')].map((b) => b.innerText.trim() + (getComputedStyle(b).color === red ? '!' : ''));
});
/// "Clear failed" and "Clear finished" as the backend does them: `jobs` without those
/// of one list.
const clearReplies = (page, jobs) => page.evaluate((all) => {
  let left = all;
  window.__replies.sftp_queue_clear_finished = ({ list }) => {
    const states = { done: ['done'], failed: ['failed', 'cancelled'] }[list];
    left = left.filter((j) => !states.includes(j.state));
    window.__emit('sftp-queue', { seq: ++window.__queueSeq, all: true, jobs: left });
    return { ok: true };
  };
}, jobs);

/// Which transfer stands where, and how many of them can be seen.
async function scenarioTransferOrder(browser, server) {
  await withSessions(browser, server, 'the order of the transfers', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    const running = [61, 121, 151, 204];
    await tellAll(page, FILE(1, 'paused', ON_OLD), FILE(2, 'paused'), ...FILES(3, 204, 'queued').map((j) => (running.includes(j.id) ? FILE(j.id, 'active') : j)));
    const top = ['f61', 'f121', 'f151', 'f204', 'f3', 'f4'];
    const names = await queueRowNames(page);
    check('the four that run are on top of 200 others, then those that wait, in the order of the queue', [names.length, names.slice(0, 6)], [100, top]);
    for (const [w, h, files, split] of [[704, 448, 4, 1], [880, 560, 5, 2], [1100, 720, 5, 3], [1600, 1000, 5, 5]]) {
      await resize(page, w, h);
      for (const [mode, least] of [['sftp', files], ['split', split]]) {
        await page.evaluate((m) => setSessionMode(m), mode);
        await drawn(page);
        check(`${mode === 'sftp' ? 'Files' : 'Split'} at ${w}x${h}: ${least} whole transfer${least > 1 ? 's' : ''} or more, from the top`, (await transfersInView(page)).slice(0, least), top.slice(0, least));
      }
    }
    await tellAll(page, FILE(1, 'paused', ON_OLD), FILE(2, 'paused'), FILE(3, 'queued'), FILE(4, 'active'), FILE(5, 'a-new-state'), FILE(6, 'queued'));
    check('running, waiting, paused, not connected; a state that the page does not know waits', await queueRowNames(page), ['f4', 'f3', 'f5', 'f6', 'f2', 'f1']);
    const HALF = { bytesDone: 5e5 };
    await tellAll(page, FILE(1, 'paused', { ...ON_OLD, ...HALF }), FILE(2, 'paused', ON_OLD), FILE(3, 'paused'), FILE(4, 'queued'), FILE(5, 'queued', HALF), FILE(6, 'paused', HALF), FILE(7, 'active', HALF), FILE(8, 'paused', HALF));
    check('a file that was paused after it had begun is before those that wait, unless its server is not connected', await queueRowNames(page), ['f7', 'f6', 'f8', 'f4', 'f5', 'f3', 'f1', 'f2']);
    await tellAll(page, ...FILES(1, 4, 'active', HALF), ...FILES(5, 200, 'queued'));
    await tell(page, FILE(2, 'paused', HALF));
    await tell(page, FILE(5, 'active'));
    check('so with 195 that wait it is still in view, with its Resume button', [(await transfersInView(page)).slice(0, 5), await transferButton(page, 'f2', 'Resume').count()], [['f1', 'f3', 'f4', 'f5', 'f2'], 1]);

    const rows = async () => { const list = await queueRowNames(page); return [list.length, list[0], list.slice(-3), await page.textContent('#sftpQueueList .sftp-queuenote')]; };
    await tellAll(page, FILE(1, 'active'), FILE(2, 'paused'), FILE(3, 'paused'), ...FILES(4, 200, 'queued'));
    check('in a queue with more files than rows, a paused file has one: it can go on by itself', await rows(), [100, 'f1', ['f100', 'f2', 'f3'], '+ 100 more paused or queued transfers not shown.']);
    await tellAll(page, FILE(1, 'active'), ...FILES(2, 90, 'paused'), ...FILES(91, 200, 'queued'));
    check('with many of them half of the rows are for the others', await rows(), [100, 'f1', ['f49', 'f50', 'f51'], '+ 100 more paused or queued transfers not shown.']);
    await tellAll(page, FILE(1, 'active'), ...FILES(2, 90, 'paused', HALF), ...FILES(91, 200, 'queued'));
    check('also when they have all begun', await rows(), [100, 'f1', ['f137', 'f138', 'f139'], '+ 100 more paused or queued transfers not shown.']);

    const ended = (n) => ({ startedAt: 1, endedAt: 1000 + n });
    await tellAll(page, ...FILES(1, 3, 'done', ended), ...FILES(4, 5, 'failed', ended), ...FILES(6, 135, 'cancelled', ended));
    await showQueueTab(page, 'done');
    check('Successful: the last one first', await queueRowNames(page), ['f3', 'f2', 'f1']);
    await showQueueTab(page, 'failed');
    const failed = await queueRowNames(page);
    check('Failed: so too, and what the user cancelled is after what failed', failed.slice(0, 4), ['f5', 'f4', 'f135', 'f134']);
    check('the rows left out are the oldest', [failed.length, failed[99], await page.textContent('#sftpQueueList .sftp-queuenote')], [100, 'f38', '+ 32 earlier transfers not shown.']);
  });
}

/// Watch the panel of the transfers. took() gives what has changed since the last time:
/// the rows that were put in or taken out ("+f1", "-f1"), the files whose rows are not
/// the same as before, and the other parts; and the number of all writes, those of a
/// value that was there already too.
async function watchTransfers(page) {
  await page.evaluate(() => {
    const seen = [];
    const watch = new MutationObserver((list) => seen.push(...list));
    watch.observe(document.getElementById('sftpQueuePanel'), { subtree: true, childList: true, characterData: true, attributes: true, attributeOldValue: true });
    const fileOf = (row) => row.querySelector('.q-to .q-file').textContent;
    window.__took = () => {
      const list = [...seen.splice(0), ...watch.takeRecords()];
      const [moved, rows, rest] = [[], new Set(), new Set()];
      for (const m of list) {
        if (m.type === 'attributes' && m.oldValue === m.target.getAttribute(m.attributeName)) continue;
        const at = m.target.nodeType === 1 ? m.target : m.target.parentElement;
        const row = at.closest('.sftp-queueitem');
        const button = at.closest('button');
        if (at.tagName === 'TBODY') moved.push(...[...m.removedNodes].map((n) => '-' + fileOf(n)), ...[...m.addedNodes].map((n) => '+' + fileOf(n)));
        else if (row) rows.add(fileOf(row));
        else rest.add(button ? button.dataset.tab || button.textContent : at.id || at.className || at.tagName);
      }
      return { moved, rows: [...rows].sort(), rest: [...rest].sort(), writes: list.length };
    };
  });
  return () => page.evaluate(() => window.__took());
}

/// An event changes what it is about, and nothing else.
async function scenarioTransferEvents(browser, server) {
  await withSessions(browser, server, 'what an event changes', async (app) => {
    const { page } = app;
    await connect(page);
    await tellAll(page, ...FILES(1, 3, 'active', { speed: 1000 }), ...FILES(4, 8, 'queued'));
    const took = await watchTransfers(page);
    /// What changed after `jobs` were sent.
    const changed = async (...jobs) => { await tell(page, ...jobs); const { moved, rows, rest } = await took(); return { moved, rows, rest }; };
    const statusOfFile = (name) => page.evaluate((n) => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem')]
      .find((r) => r.querySelector('.q-to .q-file').textContent === n).querySelector('.q-status').innerText.trim(), name);

    check('progress: the row of that file and the summary', await changed(FILE(2, 'active', { bytesDone: 500000, speed: 2000 })), { moved: [], rows: ['f2'], rest: ['sftpQueueSummary'] });
    check('the same once more: nothing', await changed(FILE(2, 'active', { bytesDone: 500000, speed: 2000 })), { moved: [], rows: [], rest: [] });
    check('a file ends: its row goes, no other is touched', await changed(FILE(1, 'done', { startedAt: 1, endedAt: 2 })), { moved: ['-f1'], rows: [], rest: ['done', 'queued', 'sftpQueueSummary'] });
    check('(set-up) the next one waits', await statusOfFile('f4'), 'Queued');
    check('it starts: its row stays where it is', await changed(FILE(4, 'active')), { moved: [], rows: ['f4'], rest: ['sftpQueueSummary'] });
    check('and says so before there is any progress', await statusOfFile('f4'), 'Starting');
    check('a file is paused: only its own row is moved', await changed(FILE(5, 'paused')), { moved: ['-f5', '+f5'], rows: ['f5'], rest: ['Resume all', 'sftpQueueSummary'] });
    check('to its new place', await queueRowNames(page), ['f2', 'f3', 'f4', 'f6', 'f7', 'f8', 'f5']);
    check('one that overtakes goes up behind those that run', [(await changed(FILE(8, 'active'))).moved, await queueRowNames(page)], [['-f8', '+f8'], ['f2', 'f3', 'f4', 'f8', 'f6', 'f7', 'f5']]);

    // Only an event of its own progress has the speed of a file.
    const all = (f2) => [f2, FILE(3, 'active'), FILE(4, 'active'), FILE(6, 'queued')];
    const before = await statusOfFile('f2');
    await tellAll(page, ...all(FILE(2, 'active', { bytesDone: 500000 })));
    check('a list of all, which has no speeds, leaves them as they are', [before, await statusOfFile('f2'), (await page.textContent('#sftpQueueSummary')).includes(' 2.9 KB/s ')], ['2.0 KB/s, 4:10 left', '2.0 KB/s, 4:10 left', true]);
    await tellAll(page, ...all(FILE(2, 'paused', { bytesDone: 500000 })));
    await tell(page, FILE(2, 'active', { bytesDone: 500000 }));
    check('but after a pause a file has none until it goes on', await statusOfFile('f2'), 'Starting');
  });

  // Not timed: the writes are counted, so it is the same on any machine.
  await withSessions(browser, server, 'an event with 5,000 transfers', async (app) => {
    const { page } = app;
    await connect(page);
    const cost = async (jobs) => {
      await tellAll(page, FILE(1, 'active', { speed: 1000 }), ...jobs);
      const took = await watchTransfers(page);
      await tell(page, FILE(1, 'active', { bytesDone: 500000, speed: 2000 }));
      return took();
    };
    for (const [what, state, extra] of [['that wait', 'queued'], ['that are paused', 'paused'], ['of a server that is not connected', 'paused', ON_OLD]]) {
      const few = await cost(FILES(2, 8, state, extra));
      yes(`with 8 files ${what} progress takes a few writes`, few.writes > 3 && few.writes < 50, JSON.stringify(few));
      check('with 5,000 it takes no more', await cost(FILES(2, 5000, state, extra)), few);
    }
    check('of which 100 are drawn', (await queueRowNames(page)).length, 100);
  });
}

/// A click is for the file that the user aimed at. The clock stands still here, but for
/// app.tick.
async function scenarioTransferClicks(browser, server) {
  const spec = { remote: { '/home/u': ['a.txt'] }, local: HOME_ONLY, app: { clock: true } };
  await withFiles(browser, server, spec, 'a click held while other transfers change', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await app.tick(1000);
    await tellAll(page, ...FILES(1, 3, 'active'), ...FILES(4, 8, 'queued'));
    await aimAt(page, 'f3', 'Cancel');
    await page.mouse.down();
    await tell(page, FILE(5, 'done', { startedAt: 1, endedAt: 2 }));
    await tell(page, FILE(6, 'paused'));
    await tell(page, FILE(9, 'queued'));
    await tell(page, FILE(4, 'active'));
    await tell(page, FILE(4, 'active', { bytesDone: 300000, speed: 1000 }));
    await page.mouse.up();
    check('Cancel counts though others ended, were paused, came and went on', await jobsOf(app, 'sftp_queue_cancel'), [3]);
    await app.tick(1000);
    await aimAt(page, 'f7', 'Pause');
    await page.mouse.down();
    await tell(page, FILE(7, 'active'));
    await page.mouse.up();
    check('so does Pause of a file that starts just then', await jobsOf(app, 'sftp_queue_pause'), [7]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'a click on a transfer that has just come under the pointer', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const cancelled = () => jobsOf(app, 'sftp_queue_cancel');
    const paused = () => jobsOf(app, 'sftp_queue_pause');
    /// The files whose buttons look as if they take no click.
    const dim = () => page.evaluate(() => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem')]
      .filter((r) => [...r.querySelectorAll('button')].some((b) => Number(getComputedStyle(b).opacity) < 1)).map((r) => r.querySelector('.q-to .q-file').textContent));
    await app.tick(1000);
    await tellAll(page, ...FILES(1, 4, 'active'), ...FILES(5, 9, 'queued'));
    const there = await aimAt(page, 'f2', 'Cancel');
    await tell(page, FILE(1, 'done', { startedAt: 1, endedAt: 2 }));
    check('(set-up) the next file is where the pointer is', await there(), 'f3');
    await pressMouse(page);
    await app.tick(450);
    await pressMouse(page);
    check('a click on it does nothing', await cancelled(), []);
    await soon('and its buttons, and no others, look so', dim, ['f3']);
    await app.tick(100);
    check('half a second later they look as before', await dim(), []);
    await pressMouse(page);
    check('and the click counts', await cancelled(), [3]);
    await tell(page, FILE(3, 'cancelled', { endedAt: 3 }));
    check('(set-up) this click has brought the next file there', await there(), 'f4');
    await app.tick(150);
    await pressMouse(page);
    check('a double-click on Cancel does not cancel that one too', await cancelled(), [3]);
    await app.tick(100);
    await pressMouse(page);
    check('but the user, who sees it coming, need not wait for half a second', await cancelled(), [3, 4]);

    await aimAt(page, 'f2', 'Pause');
    await tell(page, FILE(4, 'cancelled', { endedAt: 4 }));
    await pressMouse(page);
    check('a row that did not move takes a click at once', await paused(), [2]);
    await transferButton(page, 'f5', 'Cancel').focus();
    await page.keyboard.press('Enter');
    check('so does one that did, from the keyboard', await cancelled(), [3, 4, 5]);

    // The backend answers a pause at once.
    const HERE = { serverId: null, sessionId: 'sess-t1' }; // its session is open
    await app.tick(1000);
    await page.evaluate((job) => {
      window.__replies.sftp_queue_pause = () => { window.__emit('sftp-queue', { seq: ++window.__queueSeq, all: false, jobs: [job] }); return { ok: true }; };
    }, FILE(5, 'paused', HERE));
    const twice = async (name, title) => {
      await aimAt(page, name, title);
      await pressMouse(page);
      await app.tick(150);
      await page.mouse.down({ clickCount: 2 });
      await page.mouse.up({ clickCount: 2 });
    };
    await twice('f5', 'Pause');
    check('(set-up) the paused file made room for the next one', await queueRowNames(page), ['f2', 'f6', 'f7', 'f8', 'f9', 'f5']);
    check('a double-click on Pause does not pause the next file too', await paused(), [2, 5]);

    await tellAll(page, FILE(5, 'active', HERE));
    await app.tick(1000);
    await twice('f5', 'Pause');
    check('(set-up) the only file is paused: Resume is where Pause was', await page.evaluate(() => document.querySelector('#sftpQueueList button').title), 'Resume');
    check('a double-click on Pause does not resume it', [await paused(), await jobsOf(app, 'sftp_queue_resume')], [[2, 5, 5], []]);
    await app.tick(150);
    await pressMouse(page);
    check('a click after that does', await jobsOf(app, 'sftp_queue_resume'), [5]);

    // The last one of those that run, when it is paused, keeps its row.
    const begun = { ...HERE, bytesDone: 5e5 };
    await page.evaluate((job) => {
      window.__replies.sftp_queue_pause = () => { window.__emit('sftp-queue', { seq: ++window.__queueSeq, all: false, jobs: [job] }); return { ok: true }; };
    }, FILE(5, 'paused', begun));
    await tellAll(page, FILE(4, 'active', HERE), FILE(5, 'active', begun), ...FILES(6, 9, 'queued'));
    await app.tick(1000);
    await twice('f5', 'Pause');
    check('(set-up) a file that has begun is paused in its place, with Resume where Pause was', [await queueRowNames(page), await transferButton(page, 'f5', 'Resume').count()], [['f4', 'f5', 'f6', 'f7', 'f8', 'f9'], 1]);
    check('a double-click on Pause does not resume that one either', [await paused(), await jobsOf(app, 'sftp_queue_resume')], [[2, 5, 5, 5], [5]]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'rows that a click can be meant for', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const cancelled = () => jobsOf(app, 'sftp_queue_cancel');
    await app.tick(1000);
    await tellAll(page, FILE(1, 'active'));
    await tell(page, FILE(2, 'queued'));
    await aimAt(page, 'f2', 'Cancel');
    await pressMouse(page);
    check('a new one below the others takes a click at once', await cancelled(), [2]);
    await tell(page, FILE(3, 'failed', { endedAt: 3 }));
    await showQueueTab(page, 'failed');
    await aimAt(page, 'f3', 'Retry');
    await pressMouse(page);
    check('so do the rows of another tab', await jobsOf(app, 'sftp_queue_retry'), [3]);

    await showQueueTab(page, 'queued');
    await tellAll(page, ...FILES(11, 70, 'queued'));
    await app.tick(1000);
    await scrollTransfers(page, 230);
    const [, , seen] = await transfersInView(page);
    await aimAt(page, seen, 'Cancel');
    await tell(page, FILE(11, 'done', { startedAt: 1, endedAt: 2 }));
    await pressMouse(page);
    check('so do the rows of a scrolled list, which stay in view while files end above', (await cancelled()).slice(1), [Number(seen.slice(1))]);

    await scrollTransfers(page, 1e6);
    const there = await aimAt(page, 'f70', 'Cancel');
    await pressMouse(page);
    await tell(page, FILE(70, 'cancelled', { endedAt: 4 }));
    check('(set-up) at the end of the list the row above the last one takes its place', await there(), 'f69');
    await pressMouse(page);
    check('there a second click does nothing', (await cancelled()).slice(2), [70]);
    check('no page errors', app.errors, []);
  });
}

/// The focus stays with its file or its button, and never goes to another file.
async function scenarioTransferFocus(browser, server) {
  await withSessions(browser, server, 'the focus among the transfers', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    /// Where the focus is: the file and the button of a row, or the text of another
    /// button, or what focusOf says.
    const focused = async () => await page.evaluate(() => {
      const a = document.activeElement;
      const row = a.closest('.sftp-queueitem');
      return row ? `${row.querySelector('.q-to .q-file').textContent} ${a.title}` : a.matches('button') ? a.textContent : null;
    }) || focusOf(page);
    /// The same, and whether it is in view, below the titles of the list.
    const focusedInView = async () => [await focused(), await page.evaluate(() => {
      const [a, list, titles] = [document.activeElement, ...['#sftpQueueList', '#sftpQueueList th'].map((s) => document.querySelector(s))].map((n) => n.getBoundingClientRect());
      return a.top >= titles.bottom - 0.5 && a.bottom <= list.bottom + 0.5;
    })];
    await tellAll(page, ...FILES(1, 4, 'active'), ...FILES(5, 14, 'queued'));
    await transferButton(page, 'f1', 'Pause').focus();
    await press(page, 'Enter');
    await tell(page, FILE(1, 'paused'));
    await tell(page, FILE(5, 'active'));
    check('Pause from the keyboard: the focus goes with the file to its new place, on Resume, in view', await focusedInView(), ['f1 Resume', true]);
    await press(page, 'Enter');
    await tell(page, FILE(1, 'queued'));
    check('Resume: the same, on Pause', await focusedInView(), ['f1 Pause', true]);
    await transferButton(page, 'f6', 'Cancel').focus();
    await tell(page, FILE(6, 'active'));
    check('a file that starts keeps the focus on its Cancel', await focused(), 'f6 Cancel');
    await tell(page, FILE(6, 'paused'));
    check('also when it is paused', await focused(), 'f6 Cancel');
    await transferButton(page, 'f3', 'Cancel').focus();
    await tell(page, FILE(2, 'done', { startedAt: 1, endedAt: 2 }));
    check('and while another file ends', await focused(), 'f3 Cancel');
    await tell(page, FILE(3, 'cancelled', { endedAt: 3 }));
    check('a file that leaves the list: the focus is on the list, not on the next file', await focused(), 'sftpQueueList');

    await scrollTransfers(page, 0);
    await settle(page, 600); // rows that have just moved take no click
    await aimAt(page, 'f4', 'Pause');
    await pressMouse(page);
    await tell(page, FILE(4, 'paused'));
    check('after a mouse click the focus goes along too, but the list does not scroll', [await focused(), await page.evaluate(() => document.getElementById('sftpQueueList').scrollTop)], ['f4 Resume', 0]);

    await tellAll(page, FILE(1, 'active'), FILE(2, 'paused'));
    await transferButton(page, 'f2', 'Resume').focus();
    await tell(page, FILE(2, 'paused', ON_OLD));
    check('Resume cannot be used any more: the focus is on the list, not on Cancel', [await focused(), await transferButton(page, 'f2', 'Cancel').isEnabled()], ['sftpQueueList', true]);

    await page.focus('#sftpQueuePanel .sftp-queueall button:has-text("Pause all")');
    await tellAll(page, FILE(1, 'active'), FILE(2, 'paused'));
    check('Pause all keeps the focus while a file still runs', await focused(), 'Pause all');
    await tell(page, FILE(1, 'paused'));
    check('when all are paused it is on Resume all', await focused(), 'Resume all');
    await tellAll(page, FILE(1, 'queued'), FILE(2, 'queued'));
    check('and back', await focused(), 'Pause all');

    const jobs = [FILE(1, 'queued'), FILE(2, 'done', { startedAt: 1, endedAt: 2 })];
    await tellAll(page, ...jobs);
    await showQueueTab(page, 'done');
    await clearReplies(page, jobs);
    await page.focus('#sftpQueuePanel .sftp-queueall button:has-text("Clear finished")');
    await press(page, 'Enter');
    await soon('Clear: the focus is on the list, which is empty', async () => [await focused(), await queueRowNames(page)], ['sftpQueueList', []]);

    const waits = FILE(1, 'queued');
    const mixed = [waits, FILE(2, 'failed', { error: 'x', endedAt: 2 }), FILE(3, 'done', { startedAt: 1, endedAt: 3 })];
    await clearReplies(page, mixed);
    await page.evaluate(() => { window.__replies.sftp_queue_retry = () => { window.__emit('sftp-queue', { seq: ++window.__queueSeq, all: false, jobs: [window.__again] }); return { ok: true }; }; });
    await page.evaluate((j) => { window.__again = j; }, FILE(2, 'queued'));
    for (const [text, tab, title] of [['Clear finished', 'done', 'Successful transfers'], ['Clear failed', 'failed', 'Failed transfers'], ['Retry all', 'failed', 'Failed transfers']]) {
      if (text === 'Retry all') await tellAll(page, waits, mixed[1]);
      else await tellAll(page, ...mixed);
      await showQueueTab(page, tab);
      await page.click(tool('queue'));
      await page.focus(`#sftpQueuePanel .sftp-queueall button:has-text("${text}")`);
      await press(page, 'Enter');
      await soon(`${text} while the list is closed: the focus is on its tab, which is in view`, async () => [await focused(), await page.isVisible('#sftpQueueList')], [title, false]);
      await page.click(tool('queue'));
    }

    // Pause in the toolbar is Pause all too.
    await showQueueTab(page, 'queued');
    const running = [FILE(1, 'active'), FILE(2, 'queued')];
    const over = [FILE(1, 'done', { startedAt: 1, endedAt: 2 }), FILE(2, 'failed', { startedAt: 1, endedAt: 2, error: 'Session closed.' })];
    await tellAll(page, ...running);
    await page.focus(tool('pause'));
    await tellAll(page, FILE(1, 'paused'), FILE(2, 'paused'));
    check('all are paused: the focus stays on Pause of the toolbar, which is Resume now', await focused(), 'Resume');
    await tellAll(page, ...over);
    check('the last one ends: it goes from there to the list of transfers', await focused(), 'sftpQueueList');
    await tellAll(page, ...running);
    await page.click(tool('queue'));
    await page.focus(tool('pause'));
    await tellAll(page, ...over);
    check('or to the open tab when the list is closed', await focused(), 'Queued files');
    await page.click(tool('queue'));
    await tellAll(page, ...running);
    await page.focus('.sftp-local .sftp-tablewrap');
    await page.focus(tool('pause'));
    await tellAll(page);
    check('and to the file list used last when none is left', await focused(), 'local list');
    await tellAll(page, ...jobs);

    await page.focus('.sftp-local .sftp-tablewrap');
    await showQueueTab(page, 'queued');
    await transferButton(page, 'f1', 'Cancel').focus();
    await tellAll(page);
    check('nothing is listed any more: the focus is in the file list used last', await focused(), 'local list');
    await page.focus('.sftp-remote .sftp-tablewrap');
    await tell(page, FILE(20, 'active'));
    await tell(page, FILE(20, 'done', { startedAt: 1, endedAt: 2 }));
    await tellAll(page);
    check('a focus that is not in the panel is left alone', await focused(), 'remote list');

    await tellAll(page, ...FILES(1, 5, 'queued'));
    await transferButton(page, 'f1', 'Pause').focus();
    await press(page, 'Tab');
    check('(set-up) the keyboard is on a button of a row', await focused(), 'f1 Cancel');
    check('the ring of the focus is not cut by its cell', await page.evaluate(() => {
      const [a, style] = [document.activeElement, getComputedStyle(document.activeElement)];
      const [ring, cell] = [a, a.closest('td')].map((n) => n.getBoundingClientRect());
      const out = parseFloat(style.outlineOffset) + parseFloat(style.outlineWidth);
      return [style.outlineStyle, ring.top - out >= cell.top, ring.bottom + out <= cell.bottom, ring.right + out <= cell.right];
    }), ['solid', true, true, true]);
    await aimAt(page, 'f2', 'Cancel');
    await pressMouse(page);
    await tell(page, FILE(2, 'cancelled', { endedAt: 2 }));
    check('(set-up) after a click on Cancel the focus is in the transfers', await focused(), 'sftpQueueList');
    const selected = () => page.evaluate(() => [document.querySelectorAll('#sftpQueueList tr.selected').length, document.querySelectorAll('.sftp-panel tr.selected').length, String(getSelection())]);
    await press(page, 'Control+a');
    check('Ctrl+A there selects the transfers, no file in the lists above, and not the text of the window', await selected(), [4, 0, '']);
    await showQueueTab(page, 'failed');
    await press(page, 'Control+a');
    check('so it does right after a click on a tab, and the focus is in the list then', [await selected(), await focused()], [[1, 0, ''], 'sftpQueueList']);
    await showQueueTab(page, 'queued');
    await page.click(tool('queue'));
    await page.focus('#sftpQueuePanel .sftp-queueall button:has-text("Pause all")');
    await press(page, 'Control+a');
    await page.click(tool('queue'));
    await drawn(page);
    const files = await page.evaluate(() => document.querySelectorAll('.sftp-remote tr.sftp-entry').length);
    check('beside a list that is closed it selects the files, and no transfer that nobody sees', await selected(), [0, files, '']);
  });
}

/// The counts in the tabs, and Clear, which empties one list.
async function scenarioTransferCounts(browser, server) {
  await withSessions(browser, server, 'the counts of the transfers', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    const summary = () => page.textContent('#sftpQueueSummary');
    const counts = async () => [...await transferTabs(page), await summary()];
    check('nothing yet', await counts(), ['Queued files', 'Failed transfers', 'Successful transfers', 'None yet - uploads and downloads show here']);
    await tellAll(page, ...FILES(1, 3, 'queued', { size: 1024 }));
    for (const [what, job, want] of [
      ['(set-up) three wait', FILE(3, 'queued', { size: 1024 }), ['Queued files (3)', 'Failed transfers', 'Successful transfers', '3 queued \u00B7 3.0 KB left']],
      ['one starts', FILE(1, 'active', { size: 1024 }), ['Queued files (3)', 'Failed transfers', 'Successful transfers', '1 active \u00B7 3.0 KB left']],
      ['it ends', FILE(1, 'done', { startedAt: 1, endedAt: 2 }), ['Queued files (2)', 'Failed transfers', 'Successful transfers (1)', '2 queued \u00B7 2.0 KB left']],
      ['one fails: Failed is red', FILE(2, 'failed', { endedAt: 3, error: 'Permission denied' }), ['Queued files (1)', 'Failed transfers (1)!', 'Successful transfers (1)', '1 failed \u00B7 1 queued \u00B7 1.0 KB left']],
      ['it is tried again', FILE(2, 'queued', { size: 1024 }), ['Queued files (2)', 'Failed transfers', 'Successful transfers (1)', '2 queued \u00B7 2.0 KB left']],
      ['it is cancelled: Failed counts it, and is not red', FILE(2, 'cancelled', { endedAt: 4 }), ['Queued files (1)', 'Failed transfers (1)', 'Successful transfers (1)', '1 queued \u00B7 1.0 KB left']],
      ['the last one is paused', FILE(3, 'paused', { size: 1024 }), ['Queued files (1)', 'Failed transfers (1)', 'Successful transfers (1)', '1 paused \u00B7 1 cancelled']],
      ['and fails', FILE(3, 'failed', { endedAt: 5, error: 'Permission denied' }), ['Queued files', 'Failed transfers (2)!', 'Successful transfers (1)', '1 failed \u00B7 1 cancelled']],
    ]) {
      await tell(page, job);
      check(what, await counts(), want);
    }
    for (const [w, h] of WINDOWS) {
      await resize(page, w, h);
      const at = [];
      for (const t of ['queued', 'failed', 'done']) {
        await showQueueTab(page, t);
        at.push(await page.evaluate(() => [...document.querySelectorAll('#sftpQueuePanel .sftp-queueall button')].filter((b) => b.getClientRects().length)
          .map((b) => [b.textContent, Math.round(b.getBoundingClientRect().left - document.querySelector('.sftp-queueall').getBoundingClientRect().left)])));
      }
      const [queued, failed, done] = at.map((list) => list.map(([name]) => name));
      check(`${w}x${h}: Pause all and Resume all are on every tab, and what is about the open one is after them`, [queued, failed, done],
        [['Pause all', 'Resume all', 'Cancel all'], ['Pause all', 'Resume all', 'Retry all', 'Clear failed'], ['Pause all', 'Resume all', 'Clear finished']]);
      check('each in one place', [at[1].slice(0, 2), at[2].slice(0, 2)], [at[0].slice(0, 2), at[0].slice(0, 2)]);
    }
    // The sign of "Retry all" is that of Refresh in the toolbar, so its word stays longest.
    const words = async () => {
      await showQueueTab(page, 'failed');
      return page.evaluate(() => [...document.querySelectorAll('#sftpQueuePanel .sftp-queueall .btn-label')].filter((n) => n.getBoundingClientRect().width > 1).map((n) => n.textContent));
    };
    for (const [w, h, want] of [[1600, 1000, ['Pause all', 'Resume all', 'Retry all', 'Clear failed']], [1100, 720, ['Retry all']], [880, 560, ['Retry all']], [704, 448, []]]) {
      await resize(page, w, h);
      check(`${w}x${h}: the words that can be read beside the signs`, await words(), want);
    }
    // What the summary has room for beside them.
    await tellAll(page, FILE(1, 'active', { size: 7e8, speed: 29255270 }), ...FILES(2, 4, 'active', { size: 17e6 }), ...FILES(5, 6, 'failed', { endedAt: 5 }), FILE(7, 'paused'), FILE(8, 'done', { startedAt: 1, endedAt: 6 }));
    /// The parts at its end that are cut off. A wider font counts as if it were the one that
    /// the panel was made for.
    const cut = () => page.evaluate(() => {
      const n = document.getElementById('sftpQueueSummary');
      const all = n.textContent.split(' \u00B7 ');
      const probe = n.parentElement.appendChild(document.createElement('span'));
      probe.style.cssText = 'position: absolute; font-size: 12px; white-space: nowrap; font-variant-numeric: tabular-nums';
      const width = (text) => { probe.textContent = text; return probe.getBoundingClientRect().width; };
      const wide = Math.max(1, width('988.8 KB/s, 1:02:58 left') / 137);
      const room = n.clientWidth - parseFloat(getComputedStyle(n).paddingLeft) + 0.5;
      let whole = all.length;
      while (whole && width(all.slice(0, whole).join(' \u00B7 ')) / wide > room) whole--;
      probe.remove();
      return all.slice(whole);
    });
    for (const [w, h, last] of [[1100, 720, []], [880, 560, ['1 paused']]]) {
      await resize(page, w, h);
      for (const t of ['queued', 'failed', 'done']) {
        await showQueueTab(page, t);
        check(`${w}x${h}, ${t}: what the summary has no room for`, await cut(), t === 'failed' ? last : []);
      }
    }
    await tellAll(page, FILE(1, 'done', { startedAt: 1, endedAt: 2 }), FILE(2, 'cancelled', { endedAt: 4 }), FILE(3, 'failed', { endedAt: 5, error: 'Permission denied' }));
    await resize(page, 880, 560);
    check('in a small window the tabs have one word each', await transferTabs(page), ['Queued', 'Failed (2)!', 'Successful (1)']);
  });

  for (const [first, word, kept] of [
    ['failed', 'Clear failed', { queued: ['f1', 'f2', 'f3'], failed: [], done: ['f7'] }],
    ['done', 'Clear finished', { queued: ['f1', 'f2', 'f3'], failed: ['f4', 'f6', 'f5'], done: [] }],
  ]) {
    await withSessions(browser, server, `${word} empties that list only`, async (app) => {
      const { page } = app;
      await connect(page);
      const jobs = [FILE(1, 'active'), FILE(2, 'queued'), FILE(3, 'paused'), FILE(4, 'failed', { endedAt: 9, error: 'Permission denied' }), FILE(5, 'cancelled', { endedAt: 8 }),
        FILE(6, 'failed', { endedAt: 7, exists: true, error: 'Not replaced: /home/me/f6 already exists.' }), FILE(7, 'done', { startedAt: 1, endedAt: 6 })];
      await tellAll(page, ...jobs);
      await clearReplies(page, jobs);
      const shown = async () => {
        const rows = {};
        for (const t of ['queued', 'failed', 'done']) { await showQueueTab(page, t); rows[t] = await queueRowNames(page); }
        return rows;
      };
      check('(set-up) three wait or run, one failed, one is held back, one was cancelled, one is done', await shown(), { queued: ['f1', 'f2', 'f3'], failed: ['f4', 'f6', 'f5'], done: ['f7'] });
      await showQueueTab(page, first);
      await page.click(`#sftpQueuePanel .sftp-queueall button:has-text("${word}")`);
      check('the backend is asked for that list', (await app.calls('sftp_queue_clear_finished')).map((c) => c.args), [{ list: first }]);
      check('every other transfer is still listed', await shown(), kept);
    });
  }
}

/// One message when no transfer runs or waits any more.
async function scenarioTransferRuns(browser, server) {
  const OVER = (text, kind = 'ok') => [[kind, `Transfers finished: ${text}.`]];
  await withSessions(browser, server, 'the message at the end of a run', async (app) => {
    const { page } = app;
    await connect(page);
    const said = async (what, want) => {
      check(what, await page.evaluate(() => [...document.querySelectorAll('#toast .toast-item')].map((n) => [n.classList.contains('err') ? 'err' : 'ok', n.querySelector('.toast-text').textContent])), want);
      await clearToasts(page);
    };
    await clearToasts(page);
    const old = [FILE(1, 'paused'), FILE(2, 'done'), FILE(3, 'failed')];
    await tellAll(page, ...old);
    await said('what was there before says nothing', []);
    await tellAll(page, ...old, ...FILES(4, 6, 'queued'));
    await tell(page, ...FILES(4, 5, 'active'));
    await tell(page, FILE(4, 'done'));
    await tell(page, FILE(5, 'failed', { error: 'Permission denied' }));
    await said('two of three have ended: nothing', []);
    await tell(page, FILE(6, 'active'));
    await tell(page, FILE(6, 'done'));
    await said('the last one ends: one message, though a file is still paused', OVER('3 files, 1 failed', 'err'));
    await tell(page, FILE(6, 'done'));
    await tellAll(page, FILE(1, 'paused'), FILE(4, 'done'), FILE(5, 'failed'), FILE(6, 'done'));
    await said('the same news again: nothing', []);
    await tell(page, FILE(5, 'queued'));
    await tell(page, FILE(5, 'active'));
    await tell(page, FILE(5, 'done'));
    await said('Retry is a run of its own', OVER('1 file'));

    await tell(page, FILE(11, 'active'), FILE(12, 'active'), FILE(13, 'queued'));
    await tell(page, FILE(12, 'paused'));
    await tell(page, FILE(11, 'done'));
    await tell(page, FILE(13, 'active'));
    await tell(page, FILE(13, 'done'));
    await said('one of three is paused: the message is for the other two', OVER('2 files'));
    await tell(page, FILE(14, 'active'));
    await tell(page, FILE(14, 'done'));
    await said('and the next run has its own', OVER('1 file'));
    await tell(page, FILE(12, 'cancelled'));
    await said('the paused file is cancelled: nothing', []);

    await tell(page, FILE(21, 'active'), FILE(22, 'active'), FILE(23, 'queued'));
    await tell(page, FILE(21, 'done'));
    await tellAll(page, FILE(21, 'done'), FILE(22, 'active'), FILE(23, 'paused'));
    await tell(page, FILE(22, 'paused'));
    await said('Pause all: nothing', []);
    await tellAll(page, FILE(21, 'done'), FILE(22, 'queued'), FILE(23, 'queued'));
    await tell(page, FILE(22, 'done'));
    await tell(page, FILE(23, 'done'));
    await said('Resume all: the end counts the file from before the pause too', OVER('3 files'));

    await tell(page, FILE(31, 'active'), FILE(32, 'queued'));
    await tell(page, FILE(31, 'failed', { error: 'connection reset' }));
    await tell(page, FILE(31, 'queued'));
    await tell(page, FILE(31, 'done'));
    await tell(page, FILE(32, 'done', { error: 'Skipped - it already exists.' }));
    await said('a failure that was tried again in time counts as sent', OVER('2 files, 1 skipped'));
    await tell(page, FILE(41, 'active'), FILE(42, 'queued'));
    await tell(page, FILE(41, 'cancelled'));
    await tell(page, FILE(42, 'cancelled'));
    await said('all were cancelled: nothing', []);
    await tell(page, FILE(51, 'active'), FILE(52, 'a-new-state'));
    await tell(page, FILE(51, 'done'));
    await said('a state that the page does not know waits', []);
    await tell(page, FILE(52, 'done'));
    await said('and ends like any other', OVER('2 files'));
    await tell(page, FILE(61, 'active'), FILE(62, 'queued'));
    await tellAll(page, FILE(61, 'active'));
    await tell(page, FILE(61, 'done'));
    await said('a file that was cleared before its end was heard of holds nothing back', OVER('1 file'));
  });

  await withFiles(browser, server, { remote: { '/home/u': ['a.txt'] }, local: HOME_ONLY, app: { clock: true } }, 'the message while the window is hidden', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const left = async (hidden) => {
      await page.evaluate((is) => Object.defineProperty(document, 'hidden', { configurable: true, get: () => is }), hidden);
      await tell(page, FILE(hidden ? 2 : 1, 'active'));
      await tell(page, FILE(hidden ? 2 : 1, 'done'));
      const now = await toasts(page);
      await app.tick(60000);
      return [now, await toasts(page)];
    };
    const [text] = OVER('1 file').map((t) => t[1]);
    check('it goes by itself', await left(false), [[text], []]);
    check('and stays when nobody can have seen it', await left(true), [[text], [text]]);
    check('no page errors', app.errors, []);
  });
}

/// A long path: its folders are cut, and the name of the file stays.
async function scenarioTransferPaths(browser, server) {
  const heights = (page) => page.evaluate(() => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem')].map((r) => r.getBoundingClientRect().height));
  await withSessions(browser, server, 'long paths of a transfer', async (app) => {
    const { page } = app;
    await connect(page);
    /// Of both paths of each row: what is seen of the folders and of the name.
    const seen = () => page.evaluate(() => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem')].map((row) => ['.q-from', '.q-to'].map((sel) => {
      const cell = row.querySelector(sel).getBoundingClientRect();
      const [folder, file] = [':is(.q-folder, .q-root)', '.q-file'].map((s) => row.querySelector(`${sel} ${s}`));
      const [a, b] = [folder, file].map((n) => n.getBoundingClientRect());
      const inCell = (r) => r.top >= cell.top - 1 && r.bottom <= cell.bottom + 1 && r.left >= cell.left && r.right <= cell.right;
      const letter = (node, i) => { const r = document.createRange(); r.setStart(node, i); r.setEnd(node, i + 1); return r.getBoundingClientRect(); };
      const path = folder.querySelector('bdi').firstChild;
      const [first, last] = [letter(path, 0), letter(path, path.length - 1)];
      return [
        !inCell(a) ? 'out of view' : first.left >= a.left - 1 && last.right <= a.right + 1 ? 'whole' : last.right <= a.right + 1 && Math.abs(last.right - b.left) < 2 ? 'cut at the start' : 'cut at the end',
        !inCell(b) ? 'out of view' : file.scrollWidth > file.clientWidth ? 'cut' : 'whole',
      ];
    })));
    const deep = '/srv/customers/example-shop/releases/2026-12-24/public/assets/images/products/large/';
    const windows = 'C:\\Users\\alex\\Documents\\customers\\example-shop\\releases\\2026-12-24\\public\\assets\\';
    for (const [w, h] of WINDOWS) {
      await resize(page, w, h);
      await tellAll(page, FILE(1, 'queued'));
      // The longest name that still has room in the column, without an ellipsis beside it.
      const widest = await page.evaluate(() => {
        const [file, text] = ['.q-file', '.q-file bdi'].map((s) => document.querySelector('#sftpQueueList .q-to ' + s));
        const room = file.parentElement.clientWidth;
        const was = text.textContent;
        let n = 1;
        for (; ; n++) { text.textContent = 'x'.repeat(n) + '.gz'; if (text.getBoundingClientRect().width > room - 1) break; }
        text.textContent = was;
        return 'x'.repeat(n - 1) + '.gz';
      });
      const long = 'x'.repeat(160) + '.gz';
      await tellAnew(page, ...[[deep, 'report.pdf', windows], [deep, widest, '/tmp/'], [deep, long, deep], ['/etc/', 'hosts', '/']].map(([folder, name, local], i) =>
        FILE(i + 1, 'queued', { remotePath: folder + name, localPath: local + (i === 1 ? 'a.gz' : name) })));
      check(`${w}x${h}: the folders are cut, and at their start; the name only when it is wider than the column`, await seen(), [
        [['cut at the start', 'whole'], ['cut at the start', 'whole']],
        [['whole', 'whole'], ['out of view', 'whole']],
        [['out of view', 'cut'], ['out of view', 'cut']],
        [['whole', 'whole'], ['whole', 'whole']],
      ]);
      check(`${w}x${h}: their rows are as high as the others`, await heights(page), [23, 23, 23, 23]);
      check(`${w}x${h}: the tooltip has the whole path`, await page.evaluate(() => [...document.querySelectorAll('#sftpQueueList .q-to[title]')].slice(0, 3).map((n) => n.title)), ['report.pdf', widest, long].map((name) => `${deep}${name} on ${inText('web-1')}`));
    }
  });

  await withSessions(browser, server, 'names that differ only at their end', async (app) => {
    const { page } = app;
    await connect(page);
    const names = ['db-backup-2026-12-01.sql.gz', 'db-backup-2026-12-08.sql.gz'];
    const of = (state, ...more) => names.map((name, i) => FILE(10 * more.length + i + 1, state, { remotePath: '/srv/backup/' + name, localPath: '/home/me/backup/' + name, endedAt: 9, error: state === 'failed' ? 'Permission denied' : null, ...more[0] }));
    // The usual window sizes at an interface scale of 125, 150, 175 and 200%.
    for (const [w, h] of [[704, 448], [733, 480], [628, 411], [550, 360], ...WINDOWS]) {
      await resize(page, w, h);
      for (const [servers, more] of [['one server', []], ['two servers', [ON_DB]]]) {
        await tellAnew(page, ...['active', 'failed', 'done'].flatMap((state, i) => [...of(state), ...(more.length ? of(state, ...more) : [])].map((j) => ({ ...j, id: j.id + 100 * i }))));
        const cut = [];
        for (const t of ['queued', 'failed', 'done']) {
          await showQueueTab(page, t);
          // Two paths side by side can be cut where it does not matter: one of them must be whole up to where the names differ.
          cut.push(...await page.evaluate((tab) => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem')].filter((row) => ![...row.querySelectorAll('.q-file bdi')].some((n) => {
            if (!n.getClientRects().length) return false;
            const box = n.parentElement;
            const r = document.createRange();
            r.setStart(n.firstChild, 0);
            r.setEnd(n.firstChild, 'db-backup-2026-12-01'.length);
            const dots = box.scrollWidth > box.clientWidth ? parseFloat(getComputedStyle(box).fontSize) : 0;
            return r.getBoundingClientRect().right <= box.getBoundingClientRect().right - dots + 0.5;
          })).map((row) => `${tab}: ${row.querySelector('.q-to .q-file').textContent}`), t));
        }
        check(`${w}x${h}, ${servers}: they can be told apart in every tab`, cut, []);
      }
    }
    await resize(page, 704, 448);
    const [name] = names;
    await tellAnew(page, ...of('active').slice(0, 1), FILE(2, 'active', { kind: 'upload', localPath: 'C:\\up\\a.txt' }), COPY(3, 'c.txt', 'web-1', 'nas'));
    check('where the local path has no room, the tooltip of the arrow has it, and the source of a "Send to"',
      await page.evaluate(() => [document.querySelector('#sftpQueueList .q-from').getClientRects().length, ...[...document.querySelectorAll('#sftpQueueList .q-arrow')].map((n) => n.title)]),
      [0, `Download to /home/me/backup/${name}`, 'Upload from C:\\up\\a.txt', `Server to server from /var/www/shop/c.txt on ${inText('web-1')}`]);
  });

  const longName = 'production-eu-central-1-web-frontend-loadbalancer-primary';
  await withSessions(browser, server, 'both servers of a "Send to"', async (app) => {
    const { page } = app;
    await connect(page);
    for (const [w, h] of WINDOWS) {
      await resize(page, w, h);
      await tellAnew(page, COPY(1, 'archive-2024.tar.xz', 'shop-prod', 'nas'), COPY(2, 'index.html', longName, longName + '-2'), COPY(3, 'x'.repeat(160), longName, 'nas'));
      const bad = await page.evaluate(() => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem')].flatMap((row, i) => ['.q-from', '.q-to'].flatMap((sel) => {
        const at = (s) => row.querySelector(s).getBoundingClientRect();
        const [cell, server, end, file] = [sel, sel + ' .q-on', sel + ' .q-on span:last-child', sel + ' .q-file'].map(at);
        return [
          !(server.width > 15 && server.left >= cell.left && server.top >= cell.top - 1 && server.bottom <= cell.bottom + 1) && 'the server is out of view',
          server.width > cell.width * 0.4 && 'the server takes too much',
          end.right > server.right + 0.5 && 'the end of the server\'s name is out of view',
          !(file.left >= server.right && file.width > 20 && file.right <= cell.right && Math.abs(file.top - server.top) < 4) && 'the file is not beside it',
        ].filter(Boolean).map((why) => `${i + 1} ${sel}: ${why}`);
      })));
      check(`${w}x${h}: both servers are in view, each beside its path`, bad, []);
      // What is left of a name that is cut in its middle.
      const names = ['web01.example.com', 'web02.example.com', 'shop-production-1', 'shop-production-2'];
      await tellAnew(page, ...names.map((name, i) => COPY(i + 1, 'a.txt', 'n', name)));
      const shown = await page.evaluate(() => ['.q-to .q-on bdi', '.q-server bdi'].map((sel) => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem')].map((row) => {
        const [start, end] = row.querySelector(sel).children;
        const text = start.firstChild;
        const room = start.getBoundingClientRect().right - (start.scrollWidth > start.clientWidth ? parseFloat(getComputedStyle(start).fontSize) : 0);
        let n = 0;
        for (const r = document.createRange(); n < text.length; n++) {
          r.setStart(text, n);
          r.setEnd(text, n + 1);
          if (r.getBoundingClientRect().right > room + 0.5) break;
        }
        return text.data.slice(0, n) + (n < text.length ? '...' : '') + end.textContent;
      })));
      yes(`${w}x${h}: servers whose names differ only at the start or at the end can be told apart`, shown.every((list) => new Set(list).size === 4), JSON.stringify(shown));
      await tellAnew(page, COPY(1, 'a.txt', 'n', ''), FILE(2, 'queued', { serverId: 'x', serverName: 'nas' }), FILE(3, 'queued', { serverId: 'y', serverName: '\u05E9\u05E8\u05EA-2' }));
      check(`${w}x${h}: a short, a missing and a Hebrew name leave the rows at one height`, await heights(page), [23, 23, 23]);
    }

    const row = () => page.evaluate(() => {
      const [arrow, size, percent] = ['.q-arrow', '.q-size', '.q-pct'].map((s) => document.querySelector('#sftpQueueList .sftp-queueitem ' + s));
      const probe = document.body.appendChild(document.createElement('i'));
      probe.style.color = 'var(--warn)';
      const amber = getComputedStyle(arrow).color === getComputedStyle(probe).color;
      probe.remove();
      return [arrow.getAttribute('aria-label'), amber, size.textContent, percent.getClientRects().length ? percent.textContent : null];
    });
    await tellAnew(page, COPY(1, 'big.iso', 'web-1', 'nas', { state: 'queued', size: 0 }));
    check('its size is not known before it starts', await row(), ['Server to server', true, '-', null]);
    await tell(page, COPY(1, 'big.iso', 'web-1', 'nas', { size: 1048576, bytesDone: 1048576, speed: 1024 }));
    check('and comes with the first progress; at 50% the file is on this computer', await row(), ['Server to server', true, '1.0 MB', '50%']);
  });
}

/// The column Server.
async function scenarioTransferServers(browser, server) {
  await withSessions(browser, server, 'the column Server', async (app) => {
    const { page } = app;
    await connect(page);
    /// The servers in the column, or null when there is none.
    const servers = () => page.evaluate(() => {
      const [title, ...cells] = [...document.querySelectorAll('#sftpQueueList .q-server')].map((n) => (n.getClientRects().length ? n.textContent : null));
      return title === null && cells.every((c) => c === null) ? null : [title, ...cells];
    });
    await tellAll(page, FILE(1, 'active'), FILE(2, 'queued', { kind: 'upload' }), FILE(3, 'done', { ...ON_DB, endedAt: 2 }));
    check('with one server in the tab there is none, whatever has finished', await servers(), null);
    await tell(page, FILE(4, 'queued', ON_DB));
    check('with two there is', await servers(), ['Server', 'web-1', 'web-1', 'db-1']);
    await showQueueTab(page, 'done');
    check('in another tab the files of that one count', await servers(), null);
    await tell(page, FILE(5, 'done', { endedAt: 3 }));
    check('there too it comes with the second one', await servers(), ['Server', 'web-1', 'db-1']);
    await showQueueTab(page, 'queued');
    const copy = (n, target) => COPY(n, 'f' + n, 's1', 's2', { serverName: 'web-1', targetServerId: target.serverId, targetServerName: target.serverName });
    await tellAnew(page, copy(1, ON_DB), FILE(2, 'queued'));
    check('of a "Send to" it has the server that gets the file', await servers(), ['Server', 'db-1', 'web-1']);
    await tellAnew(page, copy(1, ON_DB), FILE(2, 'queued', ON_DB));
    check('and that is the one that counts', await servers(), null);
  });
}

/// The table and the line below it have room in every window.
async function scenarioTransferFit(browser, server) {
  await withSessions(browser, server, 'the transfers fit', async (app) => {
    const { page } = app;
    await connect(page);
    const [MB, now] = [1048576, Date.parse('2026-12-24T18:30:00Z')];
    const run = { bytesDone: 5, startedAt: now - 9e6 };
    const one = [
      FILE(1, 'active', { ...run, size: 450 * MB, speed: 1023.9 * 1024 }), FILE(2, 'active', { ...run, size: 3.825e9, speed: 988.8 * 1024, kind: 'upload' }), FILE(3, 'active', { ...run, size: 1238.4 * 1024 * MB, speed: 900 * MB, verify: true }),
      FILE(4, 'queued', { retryAt: Date.now() + 99000, attempts: 1, error: 'connection reset - retrying (1/3)' }), FILE(5, 'paused', { size: 1023.9 * MB, bytesDone: MB }), FILE(6, 'paused', { serverId: null, sessionId: 'gone' }), FILE(15, 'active', { bytesDone: 1e6 }),
      FILE(7, 'failed', { endedAt: now, exists: true, error: 'Not replaced: /home/me/f7 already exists.' }), FILE(8, 'cancelled', { endedAt: now }), FILE(9, 'done', { endedAt: now, startedAt: now - 9e6 }), FILE(10, 'done', { endedAt: now, startedAt: now - 36e5, resume: 'resume' }),
    ];
    const two = [...one, FILE(11, 'queued', ON_DB), FILE(12, 'failed', { ...ON_DB, endedAt: now, error: 'Permission denied' }), FILE(13, 'done', { ...ON_DB, endedAt: now, startedAt: now - 1000 }),
      COPY(14, 'copy.iso', 'web-1', '', { size: 450 * MB })]; // its servers can be hidden or have no name
    /// What is wrong with the open tab.
    const wrong = (larger) => page.evaluate((big) => {
      const list = document.getElementById('sftpQueueList');
      const foot = document.querySelector('.sftp-queuefoot');
      const drawn = (n) => n.getClientRects().length > 0;
      const at = (n) => n.getBoundingClientRect();
      const titles = [...list.querySelectorAll('th')].filter(drawn);
      const rows = [...list.querySelectorAll('.sftp-queueitem')];
      const lines = rows.map((row) => [...row.children].filter(drawn));
      // A text is cut when it has no room in the fonts that the columns were made for. In
      // a wider font it counts as if it were in those. The reason of a failure can be cut.
      const probe = list.appendChild(document.createElement('span'));
      probe.style.cssText = 'font-size: 12px; white-space: nowrap; font-variant-numeric: tabular-nums';
      probe.textContent = '988.8 KB/s, 1:02:58 left';
      const wide = Math.max(1, at(probe).width / 137);
      probe.remove();
      const text = document.createRange();
      const cut = (cell) => {
        const style = getComputedStyle(cell);
        text.selectNodeContents(cell);
        return at(text).width / wide > cell.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight) + 0.5;
      };
      // The base line of each text of a row, by a mark of no height before it.
      const marks = big ? [] : lines.map((cells) => cells.filter((c) => c.innerText.trim() && !c.matches('.q-dir, .q-act')).map((cell) => {
        const mark = document.createElement('span');
        mark.style.cssText = 'display: inline-block; width: 0; height: 0';
        const to = cell.querySelector('.q-file, .q-pct') || cell;
        to.insertBefore(mark, to.firstChild);
        return mark;
      }));
      const bases = marks.map((row) => row.map((mark) => at(mark).bottom));
      for (const mark of marks.flat()) mark.remove();
      const off = (a, b) => Math.abs(a - b) > 0.5;
      const columns = lines.every((cells) => cells.length === titles.length && cells.every((c, i) => !off(at(c).left, at(titles[i]).left) && !off(at(c).right, at(titles[i]).right)));
      return [
        !rows.length && 'no rows',
        !columns && 'a cell is not under its title',
        !big && rows.some((r) => at(r).height !== 23) && 'a row is not 23 px high',
        bases.some((all) => Math.max(...all) - Math.min(...all) > 1) && 'the texts of a row are not on one line',
        list.scrollWidth > list.clientWidth && 'the table scrolls sideways',
        foot.scrollWidth > foot.clientWidth && 'the last line is too narrow',
        rows.some((r) => [...r.querySelectorAll('button')].some((b) => at(b).right > at(list).right)) && 'a button is out of the list',
        at(titles.find((t) => t.matches('.q-to'))).width < 90 && 'no room for a path',
        ...(big || innerWidth < 700 ? [] : [...list.querySelectorAll('td:is(.q-status:not(.bad), .q-time, .q-size), .q-pct')].filter((c) => drawn(c) && cut(c)).map((c) => `cut: ${c.innerText.trim()}`)),
      ].filter(Boolean);
    }, larger);
    for (const larger of [false, true]) {
      if (larger) await page.addStyleTag({ content: LARGER_TEXT });
      // Where the columns change: a panel of 640, 700, 1000 and 1199 px, beside a rail of 48.
      for (const [w, h] of [[440, 280], [688, 448], [689, 448], [704, 448], [748, 560], [749, 560], [880, 560], [1048, 700], [1049, 700], [1100, 720], [1247, 800], [1248, 800], [1600, 1000]]) {
        await resize(page, w, h);
        const bad = [];
        for (const [servers, jobs] of [['one server', one], ['two servers', two]]) {
          await tellAll(page, ...jobs);
          for (const mode of ['sftp', 'split']) {
            await page.evaluate((m) => setSessionMode(m), mode);
            for (const tab of ['queued', 'failed', 'done']) {
              await page.evaluate((t) => document.querySelector(`.sftp-queuetab[data-tab="${t}"]`).click(), tab);
              bad.push(...(await wrong(larger)).map((why) => `${mode}, ${tab}, ${servers}: ${why}`));
            }
          }
        }
        check(`${w}x${h}${larger ? ' with larger text' : ''}: every cell is under its title and has room, in Files and Split, all three tabs, one and two servers`, bad, []);
      }
    }
  });
}

/// What the rows and the summary say.
async function scenarioTransferTexts(browser, server) {
  await withFiles(browser, server, { remote: { '/home/u': ['a.txt'] }, local: HOME_ONLY, app: { clock: true } }, 'the texts of a transfer', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const now = await page.evaluate(() => Date.now());
    const row = () => page.evaluate(() => {
      const [status, size, percent] = ['.q-status', '.q-size', '.q-pct'].map((s) => document.querySelector('#sftpQueueList .sftp-queueitem ' + s));
      return [status.innerText.trim(), status.title, size.textContent, percent.getClientRects().length ? percent.textContent : null, ...['warn', 'bad'].filter((c) => status.classList.contains(c))];
    });
    const shown = async (state, extra) => {
      await tellAll(page, FILE(1, state, { size: 1000, ...extra }));
      const tab = state === 'done' ? 'done' : ['failed', 'cancelled'].includes(state) ? 'failed' : 'queued';
      await page.click(`.sftp-queuetab[data-tab="${tab}"]`);
      return row();
    };
    const note = 'connection reset - retrying (1/3)';
    const exists = 'Not replaced: /home/me/f1 already exists and is a link to /etc.';
    const skipped = 'Skipped - it already exists.';
    const lost = 'Replaced, but the server did not keep the old file\'s owner (0:0).';
    const [here, there] = [{ localPath: '/home/me/f1' }, { remotePath: '/srv/www/f1' }];
    for (const [what, state, extra, want] of [
      ['it has begun', 'active', {}, ['Starting', 'Starting', '1000 B', '0%']],
      ['it runs', 'active', { bytesDone: 299, speed: 100 }, ['100 B/s, 0:08 left', '100 B/s, 0:08 left', '1000 B', '29%']],
      ['for more than an hour', 'active', { size: 3725000, speed: 1000 }, ['1000 B/s, 1:02:05 left', '1000 B/s, 1:02:05 left', '3.6 MB', '0%']],
      ['the server did not tell its size', 'active', { size: 0, bytesDone: 5000, speed: 2048 }, ['2.0 KB/s', '2.0 KB/s', '-', null]],
      ['all its bytes are there', 'active', { bytesDone: 1000, speed: 100 }, ['Finishing', 'Finishing', '1000 B', '100%']],
      ['and are checked', 'active', { bytesDone: 1000, speed: 100, verify: true }, ['Checking the copy', 'Checking the copy', '1000 B', '100%']],
      ['it waits', 'queued', {}, ['Queued', 'Queued', '1000 B', null]],
      ['it was cancelled, and has yet to stop', 'active', { bytesDone: 299, speed: 100, stopping: true }, ['Stopping', 'Stopping', '1000 B', '29%']],
      ['also when all its bytes are there', 'active', { bytesDone: 1000, verify: true, stopping: true }, ['Stopping', 'Stopping', '1000 B', '100%']],
      ['it waits for its next try', 'queued', { attempts: 1, retryAt: now + 9000, error: note, bytesDone: 299 }, ['Retry in 9 s (1 of 3)', note, '1000 B', '29%', 'warn']],
      ['that time has come, and it waits for its turn', 'queued', { attempts: 1, retryAt: now - 9000, error: note }, ['Queued', note, '1000 B', null]],
      ['it is paused, and its server is not connected', 'paused', { bytesDone: 299, error: 'Session closed before restart' }, ['Paused, not connected', 'Session closed before restart', '1000 B', '29%']],
      ['it failed', 'failed', { endedAt: now, error: 'Permission denied' }, ['Permission denied', 'Permission denied', '1000 B', null, 'bad']],
      ['it is held back: the row has the path already', 'failed', { endedAt: now, exists: true, error: exists }, ['Not replaced: it already exists and is a link to /etc.', exists, '1000 B', null, 'bad']],
      ['a folder is in its place', 'failed', { kind: 'upload', ...there, error: '/srv/www/f1 is a folder on the server, so a file cannot replace it.' },
        ['It is a folder on the server, so a file cannot replace it.', '/srv/www/f1 is a folder on the server, so a file cannot replace it.', '1000 B', null, 'bad']],
      ['what is to be downloaded is no file', 'failed', { ...here, ...there, error: '/srv/www/f1 is not a regular file (a pipe, socket or device), so it cannot be downloaded.' },
        ['It is not a regular file (a pipe, socket or device), so it cannot be downloaded.', '/srv/www/f1 is not a regular file (a pipe, socket or device), so it cannot be downloaded.', '1000 B', null, 'bad']],
      ['the reason comes after the path', 'failed', { ...here, error: '/home/me/f1: the local path could not be checked (os error 5)' },
        ['the local path could not be checked (os error 5)', '/home/me/f1: the local path could not be checked (os error 5)', '1000 B', null, 'bad']],
      ['the reason names a path that only begins or ends like it', 'failed', { ...here, remotePath: '/f1', error: '/home/me/f1.sshspan-part and /data/f1 differ' },
        ['/home/me/f1.sshspan-part and /data/f1 differ', '/home/me/f1.sshspan-part and /data/f1 differ', '1000 B', null, 'bad']],
      ['it was cancelled', 'cancelled', { endedAt: now }, ['Cancelled', 'Cancelled', '1000 B', null]],
      ['it is done', 'done', { bytesDone: 1000, startedAt: now - 96000, endedAt: now }, ['Took 1:36', 'Took 1:36', '1000 B', null]],
      ['it is done after a pause, whose time is not known', 'done', { startedAt: now - 39000, endedAt: now, resume: 'resume' }, ['0:39 after a pause', '0:39 after a pause', '1000 B', null]],
      ['it was replaced, but not everything was kept', 'done', { startedAt: now - 9000, endedAt: now, error: lost }, [lost, lost, '1000 B', null, 'warn']],
      ['it was skipped', 'done', { startedAt: now, endedAt: now, error: skipped }, [skipped, skipped, '1000 B', null]],
      ['an empty file', 'done', { size: 0, startedAt: now - 200, endedAt: now }, ['Took 0:01', 'Took 0:01', '0 B', null]],
    ]) check(what, await shown(state, extra), want);

    await shown('queued', { attempts: 1, retryAt: now + 9000, error: note });
    await app.tick(3000);
    const [goesDown] = await row();
    yes('the time to the next try goes down without an event', /^Retry in [67] s \(1 of 3\)$/.test(goesDown), goesDown);
    await app.tick(8000);
    check('and at its end the file waits like the others', (await row())[0], 'Queued');

    const ended = () => page.evaluate(() => { const n = document.querySelector('#sftpQueueList .sftp-queueitem .q-time'); return [n.textContent, n.title]; });
    const [short, long] = await page.evaluate((t) => {
      const two = (n) => String(n).padStart(2, '0');
      const [a, b] = [t - 96000, t].map((ms) => new Date(ms));
      return [`${b.getFullYear()}-${two(b.getMonth() + 1)}-${two(b.getDate())} ${two(b.getHours())}:${two(b.getMinutes())}`, [a, b].map((d) => `${two(d.getMinutes())}:${two(d.getSeconds())}`)];
    }, now);
    await shown('failed', { startedAt: now - 96000, endedAt: now, error: 'Permission denied' });
    const [text, title] = await ended();
    check('Ended is short; its tooltip has the start and the end, with seconds', [text, title.split('\n').map((l, i) => [l.split(':')[0], l.includes(long[i])])], [short, [['Started', true], ['Ended', true]]]);
    await shown('failed', { exists: true, error: exists });
    check('one that was held back before the app started has no times', await ended(), ['-', 'Started: unknown\nEnded: unknown']);

    const summary = async (...jobs) => { await tellAll(page, ...jobs); return page.textContent('#sftpQueueSummary'); };
    const [KB, MB] = [1024, 1048576];
    check('the summary: a file that is checked has no speed any more', await summary(FILE(1, 'active', { bytesDone: 1e6, speed: 5e6, verify: true }), FILE(2, 'active', { size: 1000 * KB, bytesDone: 500 * KB, speed: KB })), '2 active \u00B7 1.0 KB/s \u00B7 500.0 KB left \u00B7 about 8 min');
    check('what waits counts, what is paused does not', await summary(FILE(1, 'active', { size: MB, speed: MB }), FILE(2, 'queued', { size: 2 * MB }), FILE(3, 'paused', { size: 700 * MB })), '1 not connected \u00B7 1 active \u00B7 1.0 MB/s \u00B7 3.0 MB left \u00B7 under 1 min');
    check('a "Send to" moves its bytes twice', await summary(COPY(9, 'a.iso', 'web-1', 'db-1', { size: 4 * MB, bytesDone: MB, speed: KB })), '1 active \u00B7 1.0 KB/s \u00B7 7.0 MB left \u00B7 about 1 h 59 min');
    check('a file that has yet to stop counts as one that runs, but its rest is not sent', await summary(FILE(1, 'active', { size: 9 * MB, speed: 5 * MB, stopping: true }), FILE(2, 'active', { size: MB, speed: MB })), '2 active \u00B7 1.0 MB/s \u00B7 1.0 MB left \u00B7 under 1 min');
    check('without a size there is no time left', await summary(FILE(1, 'active', { size: 0, bytesDone: 5000, speed: 2048 })), '1 active \u00B7 2.0 KB/s');
    check('no page errors', app.errors, []);
  });
}

/// A paused transfer can go on when its server is connected. No event says so.
async function scenarioTransferReconnect(browser, server) {
  await withSessions(browser, server, 'paused transfers and their servers', async (app) => {
    const { page } = app;
    const rows = () => page.evaluate(() => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem')].map((r) => [r.querySelector('.q-to .q-file').textContent, r.querySelector('.q-status').textContent, !r.querySelector('button').disabled]));
    const [off, on] = [(name) => [name, 'Paused, not connected', false], (name) => [name, 'Paused', true]];
    const web = await connect(page);
    await tellAll(page, FILE(1, 'paused', ON_DB), FILE(2, 'paused'));
    check('one server is connected', await rows(), [on('f2'), off('f1')]);
    const db = await connect(page, DB);
    check('the other one too, in a tab of its own', await rows(), [on('f1'), on('f2')]);
    await page.click(chip(web) + ' .term-tab-name');
    await page.evaluate((t) => window.onSessionClosed(t), db);
    check('that connection closes in the background', [await page.evaluate(() => state.activeTabId), await rows(), await page.textContent('#sftpQueueSummary')], [web, [on('f2'), off('f1')], '1 not connected \u00B7 1 paused']);
    await page.evaluate(([t, s]) => connectTab(state.sessions.get(t), s, {}), [db, DB]);
    await soon('and is made again there', rows, [on('f1'), on('f2')]);
    await page.evaluate((t) => window.onSessionClosed(t), web);
    check('the connection of the tab on screen closes', await rows(), [on('f1'), off('f2')]);
    await page.evaluate(([t, s]) => connectTab(state.sessions.get(t), s, {}), [web, WEB]);
    await soon('(set-up) both are connected', rows, [on('f1'), on('f2')]);
    await page.evaluate((t) => closeSessionTab(t, { skipConfirm: true }), db);
    check('the tab in the background is closed', [await rows(), await page.textContent('#sftpQueueSummary')], [[on('f2'), off('f1')], '1 not connected \u00B7 1 paused']);

    // A "Send to" needs both of its servers.
    const says = () => page.evaluate(() => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem button')].map((b) => b.title));
    const sendTo = (from, to) => COPY(3, 'f3', 'x', 'y', { state: 'paused', serverId: from.id, serverName: from.name, targetServerId: to.id, targetServerName: to.name });
    const needs = (missing) => [`Reconnect to "${inText(missing)}" to resume`, 'Cancel'];
    await tellAll(page, sendTo(WEB, DB));
    check('a "Send to" whose target is not connected names the target', await says(), needs('db-1'));
    await page.evaluate((t) => window.onSessionClosed(t), web);
    check('when both are not, it names the source first', await says(), needs('web-1'));
    await page.evaluate(([t, s]) => connectTab(state.sessions.get(t), s, {}), [web, WEB]);
    await soon('and when that is connected again, the target', says, needs('db-1'));
    await tellAll(page, sendTo(DB, WEB));
    check('one whose source is not connected names the source', await says(), needs('db-1'));
  });
}

/// A list keeps its place while transfers come and go, and another tab has its own.
async function scenarioTransferScroll(browser, server) {
  await withSessions(browser, server, 'a scrolled list of transfers', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    const done = (n) => ({ startedAt: 1, endedAt: 1000 + n });
    const position = () => page.evaluate(() => document.getElementById('sftpQueueList').scrollTop);
    const top = async () => [(await transfersInView(page))[0], await position()];
    await tellAll(page, ...FILES(1, 60, 'queued'), ...FILES(101, 160, 'done', done));
    await scrollTransfers(page, 500);
    const [first] = await top();
    for (let n = 1; n <= 5; n++) await tell(page, FILE(n, 'done', done(n + 100)));
    check('five files above the view end: the same row is at its top', await top(), [first, 500 - 5 * 23]);
    check('this is not left to the engine, for not every one does it', await page.evaluate(() => getComputedStyle(document.getElementById('sftpQueueList')).overflowAnchor), 'none');
    await showQueueTab(page, 'done');
    check('another tab begins at its top', await position(), 0);
    await scrollTransfers(page, 300);
    const [second] = await top();
    for (let n = 7; n <= 9; n++) await tell(page, FILE(n, 'done', done(n + 200)));
    check('three files end, and come above the view: the same row is at its top', await top(), [second, 300 + 3 * 23]);
    await scrollTransfers(page, 0);
    await tell(page, FILE(10, 'done', done(300)));
    check('at the top of the list the newest one is in view', await top(), ['f10', 0]);

    // Not on screen, the list cannot be scrolled.
    await showQueueTab(page, 'queued');
    let next = 11;
    for (const [what, hide, show] of [
      ['closed', () => page.click(tool('queue')), () => page.click(tool('queue'))],
      ['not on screen, for Shell is', () => page.evaluate(() => setSessionMode('ssh')), () => page.evaluate(() => setSessionMode('sftp'))],
    ]) {
      await scrollTransfers(page, 460);
      const [row] = await top();
      await hide();
      for (let n = 0; n < 5; n++) await tell(page, FILE(next++, 'done', done(400 + next)));
      check(`the list is ${what}: the tabs count the files that end`, (await transferTabs(page))[0], `Queued files (${62 - next})`);
      await show();
      await drawn(page);
      check('and when it is back the same row is at its top', await top(), [row, 460 - 5 * 23]);
    }
    await tellAnew(page, ...FILES(301, 360, 'queued'));
    await drawn(page);
    check('other files begin at the top', await top(), ['f301', 0]);

    // At an interface scale under 100% WebKit gives back 1 px less than was set.
    await scrollTransfers(page, 500);
    await page.evaluate(() => {
      const [list, own] = [document.getElementById('sftpQueueList'), Object.getOwnPropertyDescriptor(Element.prototype, 'scrollTop')];
      let less = 0;
      Object.defineProperty(list, 'scrollTop', { configurable: true, get() { return own.get.call(this) - less; }, set(y) { own.set.call(this, y); less = 1; } });
    });
    for (let n = 0; n < 10; n++) { await tell(page, FILE(301, 'paused')); await tell(page, FILE(301, 'queued')); }
    check('a list that reads its position too low does not creep', await page.evaluate(() => { const list = document.getElementById('sftpQueueList'); delete list.scrollTop; return list.scrollTop; }), 500);

    await showQueueTab(page, 'done');
    await tellAll(page);
    await tell(page, FILE(201, 'active'), FILE(202, 'queued'));
    check('after all were cleared on Successful the next files are in view', [await transfersInView(page), await page.evaluate(() => document.querySelector('.sftp-queuetab.active').dataset.tab)], [['f201', 'f202'], 'queued']);

    // Split shows less of a list than Files. When its tab is shown once more, it may not be
    // laid out as Files meanwhile.
    await tellAnew(page, ...FILES(401, 440, 'queued'));
    await page.click(modeBtn('split'));
    await scrollTransfers(page, 1e4);
    const [last, end] = await top();
    yes('(set-up) in Split, at the end of the list', end > 300, String(end));
    for (const [what, act] of [['its own tab', () => page.click('.term-tab.active .term-tab-name')], ['Split', () => page.click(modeBtn('split'))]]) {
      await act();
      await drawn(page);
      check(`after a click on ${what} it is still there`, await top(), [last, end]);
    }
  });
}

/// Small files end one after another. Not timed: how often the page is laid out is counted.
async function scenarioTransferBurst(browser, server) {
  await withSessions(browser, server, 'many files that end at once', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Performance.enable');
    const layouts = async () => (await cdp.send('Performance.getMetrics')).metrics.find((m) => m.name === 'LayoutCount').value;
    for (const [what, to] of [['at its top', 0], ['scrolled', 1000]]) {
      await tellAnew(page, ...FILES(1, 4, 'active'), ...FILES(5, 90, 'queued'));
      await scrollTransfers(page, to);
      await drawn(page);
      const ends = async (from, count) => {
        const before = await layouts();
        await page.evaluate((jobs) => { for (const j of jobs) window.__emit('sftp-queue', { seq: ++window.__queueSeq, all: false, jobs: [j] }); },
          FILES(from, from + count - 1, 'done', { startedAt: 1, endedAt: 2 }));
        await drawn(page);
        return (await layouts()) - before;
      };
      const one = await ends(1, 1);
      const eight = await ends(2, 8);
      yes(`the list is ${what}: eight files that end one after another are laid out once, as one is`, one > 0 && eight <= one + 2, JSON.stringify({ one, eight }));
      check('and all of them are gone from it', [(await queueRowNames(page)).length, (await queueRowNames(page))[0]], [81, 'f10']);
    }
  });
}

// ─── several transfers at once ──────────────────────────────────────────────

/// The queue behind the page, with these jobs and the rules of queue.rs: one event per
/// command. A running file that is paused or cancelled goes on until transferIs says
/// what became of it.
const serveTransfers = async (page, ...jobs) => {
  await page.evaluate((all) => {
    const queue = window.__transfers = { jobs: all };
    const tell = (whole, list) => {
      window.__queueSeq = (window.__queueSeq || 0) + 1;
      window.__emit('sftp-queue', { seq: window.__queueSeq, all: whole, jobs: JSON.parse(JSON.stringify(list)) });
    };
    const over = (j) => ['done', 'failed', 'cancelled'].includes(j.state);
    /// `f` changes a job. What it answers is true for a changed one, 'gone' for one that leaves.
    const change = (ids, f) => {
      let changed = false;
      queue.jobs = queue.jobs.filter((j) => {
        const answer = (!ids || ids.includes(j.id)) && f(j);
        changed = changed || !!answer;
        return answer !== 'gone';
      });
      if (changed) tell(true, queue.jobs);
      return { ok: true };
    };
    const to = (j, state) => { Object.assign(j, { state, error: null, endedAt: state === 'cancelled' ? 9 : null }); return true; };
    queue.add = (list) => { queue.jobs.push(...list); tell(true, queue.jobs); };
    queue.set = (id, now) => {
      const j = Object.assign(queue.jobs.find((x) => x.id === id), { stopping: false }, now);
      tell(false, [j]);
      if (j.state === 'cancelled' && j.removed) change([id], () => 'gone');
    };
    const R = window.__replies;
    R.sftp_queue_cancel = ({ jobIds, remove }) => change(jobIds, (j) => {
      if (over(j)) return false;
      if (j.state !== 'active') return remove ? 'gone' : to(j, 'cancelled');
      Object.assign(j, { stopping: true, removed: j.removed || remove });
      return true;
    });
    R.sftp_queue_cancel_all = () => R.sftp_queue_cancel({ jobIds: null, remove: true });
    R.sftp_queue_remove = ({ jobIds }) => change(jobIds, (j) => over(j) && 'gone');
    R.sftp_queue_clear_finished = ({ list }) => change(null, (j) => over(j) && (j.state === 'done') === (list === 'done') && 'gone');
    R.sftp_queue_pause = ({ jobIds }) => change(jobIds, (j) => j.state === 'queued' && to(j, 'paused'));
    R.sftp_queue_resume = ({ jobIds }) => change(jobIds, (j) => j.state === 'paused' && to(j, 'queued'));
    R.sftp_queue_pause_all = () => R.sftp_queue_pause({ jobIds: null });
    R.sftp_queue_resume_all = () => change(null, (j) => j.state === 'paused' && sftpQueueJobResumable(j) && to(j, 'queued'));
    R.sftp_queue_retry = ({ jobIds, onExists }) => change(jobIds, (j) => ['failed', 'cancelled'].includes(j.state) && (!onExists || j.exists) && to(Object.assign(j, { exists: false }), 'queued'));
    tell(true, all);
  }, jobs);
  await nextPicture(page);
};
/// The backend says that a transfer is something else now.
const transferIs = async (page, id, now) => {
  await page.evaluate(([i, n]) => window.__transfers.set(i, n), [id, now]);
  await nextPicture(page);
};
const DONE = { state: 'done', startedAt: 1, endedAt: 2 };
/// A big window, with the list of transfers so high that it shows more rows than there are.
const manyRowsInView = async (page) => {
  await resize(page, 1600, 1000);
  await page.focus('.sftp-queuehandle');
  await press(page, ...Array(8).fill('ArrowUp'));
};

const statusCell = (page, name) => page.locator('#sftpQueueList .sftp-queueitem')
  .filter({ has: page.locator(`.q-to .q-file bdi:text-is("${name}")`) }).locator('.q-status');
const transferClick = async (page, name, o) => { await statusCell(page, name).click(o); await drawn(page); };
/// Keys, and the page as it is after them.
const keys = async (page, ...list) => { await press(page, ...list); await drawn(page); };
/// The files that are selected, and the one with the frame.
const selectedTransfers = (page) => page.evaluate(() => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem.selected .q-to .q-file')].map((n) => n.textContent));
const framedTransfer = (page) => page.evaluate(() => {
  const list = document.querySelectorAll('#sftpQueueList .sftp-cur .q-to .q-file');
  return list.length > 1 ? 'more than one' : list.length ? list[0].textContent : null;
});
/// The file of the row that screen readers are told of.
const toldTransfer = (page) => page.evaluate(() => {
  const id = document.getElementById('sftpQueueList').getAttribute('aria-activedescendant');
  const row = id && document.getElementById(id);
  return id && (row ? row.querySelector('.q-to .q-file').textContent : 'a row that is gone');
});
/// Its menu, "(off)" for an item that cannot be used; null without one. Closes it.
const transferMenu = async (page) => {
  const items = await page.evaluate(() => {
    const menus = document.querySelectorAll('.ctx-menu');
    if (menus.length !== 1) return menus.length ? 'more than one' : null;
    return [...menus[0].children].map((n) => (n.matches('.ctx-sep') ? '-' : n.textContent.trim() + (n.disabled ? ' (off)' : '')));
  });
  if (items) await keys(page, 'Escape');
  return items;
};
const chooseTransferItem = async (page, name, item) => {
  if (name) await transferClick(page, name, { button: 'right' });
  if (!await clickMenuItem(page, item)) throw new Error(`the menu has no "${item}"`);
  await drawn(page);
};
/// The question on screen: its title, its text, its buttons with the one that has the
/// focus in brackets; null without one.
const asks = (page) => page.evaluate(() => {
  const modal = document.getElementById('confirmModal');
  if (modal.hidden) return null;
  const buttons = [...modal.querySelectorAll('button:not(.modal-close)')].filter((b) => b.getClientRects().length && b.textContent.trim());
  return [document.getElementById('confirmTitle').textContent, document.getElementById('confirmMessage').textContent.replace(/[\u2068\u2069]/g, ''),
    ...buttons.map((b) => (b === document.activeElement ? `[${b.textContent.trim()}]` : b.textContent.trim()))];
});
const answer = async (page) => { await page.click('#confirmOkBtn'); await drawn(page); };
const argsOf = async (app, cmd) => (await app.calls(cmd)).map((c) => c.args);
/// Press the button of the last line.
const transferButtonAll = async (page, text) => { await page.click(`#sftpQueuePanel .sftp-queueall button:has-text("${text}")`); await drawn(page); };

/// The buttons of the last line that can be used.
const transferButtonsOn = (page) => page.evaluate(() => [...document.querySelectorAll('#sftpQueuePanel .sftp-queueall button')].filter((b) => b.getClientRects().length && !b.disabled).map((b) => b.textContent));

/// f1 and f2 run, f3 to f5 wait, f6 is paused half way, f7 is on a server that is not
/// connected. f11 has failed, f12 and f13 are held back, f14 was cancelled, f15 has
/// failed on that other server. f21 to f23 are done. As listed: f1, f2, f6, f3, f4, f5, f7.
const SOME = () => [
  ...FILES(1, 2, 'active', { bytesDone: 4e5, speed: 1e5 }), ...FILES(3, 5, 'queued'), FILE(6, 'paused', { bytesDone: 5e5 }), FILE(7, 'paused', ON_OLD),
  FILE(11, 'failed', { error: 'Permission denied', endedAt: 5 }), ...FILES(12, 13, 'failed', (n) => ({ error: `Not replaced: /home/me/f${n} already exists.`, exists: true, endedAt: 16 - n })),
  FILE(14, 'cancelled', { endedAt: 9 }), FILE(15, 'failed', { error: 'quota exceeded', endedAt: 2, ...ON_OLD }), ...FILES(21, 23, 'done', (n) => ({ startedAt: 1, endedAt: 30 - n })),
];

/// Selecting: the mouse and the keys do in the transfers what they do in a file list.
async function scenarioTransferSelect(browser, server) {
  await withSessions(browser, server, 'selecting transfers', async (app) => {
    const { page } = app;
    await connect(page);
    await serveTransfers(page, ...SOME());
    await manyRowsInView(page);
    const now = async () => [await selectedTransfers(page), await framedTransfer(page)];
    check('(set-up) nothing is selected', [await queueRowNames(page), await now()], [['f1', 'f2', 'f6', 'f3', 'f4', 'f5', 'f7'], [[], null]]);
    await transferClick(page, 'f3');
    check('a click selects a file, and the list has the focus', [await now(), await focusOf(page)], [[['f3'], 'f3'], 'sftpQueueList']);
    await transferClick(page, 'f5', { modifiers: ['Control'] });
    check('Ctrl+click adds one', await now(), [['f3', 'f5'], 'f5']);
    await transferClick(page, 'f5', { modifiers: ['Control'] });
    check('and takes it away again', await now(), [['f3'], 'f5']);
    await transferClick(page, 'f2');
    await transferClick(page, 'f4', { modifiers: ['Shift'] });
    check('Shift+click selects the range', await now(), [['f2', 'f6', 'f3', 'f4'], 'f4']);
    await transferClick(page, 'f6', { modifiers: ['Shift'] });
    check('nearer to its start it selects fewer', await now(), [['f2', 'f6'], 'f6']);
    await transferClick(page, 'f4', { modifiers: ['Control'] });
    await transferClick(page, 'f7', { modifiers: ['Control', 'Shift'] });
    check('with Ctrl too it adds the range', await now(), [['f2', 'f6', 'f4', 'f5', 'f7'], 'f7']);
    await page.mouse.dblclick(...await statusCell(page, 'f3').boundingBox().then((b) => [b.x + 4, b.y + 4]));
    check('no text is marked by that', await page.evaluate(() => String(getSelection())), '');
    await transferButton(page, 'f1', 'Pause').click();
    check('a button of a row selects nothing', await now(), [['f3'], 'f3']);
    await transferClick(page, 'f4', { modifiers: ['Control'] });
    /// Press on `from`, release on the row of f2; the calls that this sent.
    const drag = async (from) => {
      await from.hover();
      await page.mouse.down();
      await statusCell(page, 'f2').hover();
      await page.mouse.up();
      await drawn(page);
      return (await jobsOf(app, 'sftp_queue_cancel')).length;
    };
    for (const [what, from] of [['a button of a row', transferButton(page, 'f2', 'Cancel')], ['a title', page.locator('#sftpQueueList th.q-to')]]) {
      check(`pressed on ${what} and released on a row: nothing is sent, and the selection stays`, [await drag(from), await selectedTransfers(page)], [0, ['f3', 'f4']]);
    }
    check('no engine begins to mark text on a row', await statusCell(page, 'f3').evaluate((n) => n.dispatchEvent(new Event('selectstart', { bubbles: true, cancelable: true }))), false);
    await transferClick(page, 'f3');
    await transferButton(page, 'f6', 'Cancel').focus();
    await keys(page, 'ArrowDown');
    check('a key on such a button goes on from its row, in the list', [await now(), await focusOf(page)], [[['f3'], 'f3'], 'sftpQueueList']);
    await keys(page, 'Control+a');
    check('the selection of the file lists is their own', [(await selectedTransfers(page)).length, await page.evaluate(() => document.querySelectorAll('.sftp-panel tr.selected').length)], [7, 0]);
    const list = await page.locator('#sftpQueueList').boundingBox();
    const beside = [list.x + 300, list.y + list.height - 8];
    await page.mouse.click(...beside);
    check('a click beside the rows clears it', await selectedTransfers(page), []);
    const both = async () => [await page.evaluate(() => [...document.querySelectorAll('.sftp-panel tr.selected')].map((r) => r.dataset.name)), await selectedTransfers(page)];
    await page.click('.sftp-local tr[data-name="file-03.txt"]');
    await transferClick(page, 'f4');
    check('a file and a transfer can be selected at the same time', await both(), [['file-03.txt'], ['f4']]);
    await page.click('.sftp-local tr[data-name="file-05.txt"]');
    check('and a click in one list changes nothing in the other', await both(), [['file-05.txt'], ['f4']]);

    const said = () => page.evaluate(() => {
      const grid = document.getElementById('sftpQueueList');
      const at = grid.getAttribute('aria-activedescendant');
      return [grid.getAttribute('role'), grid.getAttribute('aria-multiselectable'), at && document.getElementById(at).querySelector('.q-to .q-file').textContent,
        [...grid.querySelectorAll('[role="row"][aria-selected]')].map((row) => row.getAttribute('aria-selected')).join(' '),
        [...grid.querySelectorAll('tr')].every((row) => row.matches('[role="row"]') && [...row.children].every((c) => c.matches('[role="gridcell"], [role="columnheader"]')))];
    });
    await transferClick(page, 'f6');
    check('screen readers are told', await said(), ['grid', 'true', 'f6', 'false false true false false false false', true]);
    for (const [tab, one] of [['failed', 'f12'], ['done', 'f22']]) {
      await showQueueTab(page, tab);
      check(`${tab}: another tab starts without a selection`, [await now(), (await said())[2]], [[[], null], null]);
      await transferClick(page, one);
      check('and has one of its own', await now(), [[one], one]);
    }
    for (const tab of ['failed', 'done']) await showQueueTab(page, tab);
    check('which does not come back', await now(), [[], null]);

    // Dim and red text on the colour of the selection.
    const contrast = () => page.evaluate(() => {
      const row = document.querySelector('#sftpQueueList .sftp-queueitem.selected');
      const rgb = (c) => c.match(/[\d.]+/g).map(Number);
      const light = (c) => c.map((v) => v / 255).map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)).reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
      const under = rgb(getComputedStyle(document.getElementById('sftpQueueList')).backgroundColor);
      const [r, g, b, a] = rgb(getComputedStyle(row).backgroundColor);
      const ground = light([r, g, b].map((v, i) => v * a + under[i] * (1 - a)));
      const texts = [...row.querySelectorAll('*')].filter((n) => n.getClientRects().length && [...n.childNodes].some((c) => c.nodeType === 3 && c.textContent.trim()));
      return Math.min(...texts.map((n) => (light(rgb(getComputedStyle(n).color)) + 0.05) / (ground + 0.05)));
    });
    await showQueueTab(page, 'queued');
    await transferIs(page, 5, { attempts: 1, retryAt: Date.now() + 6e4, error: 'connection reset - retrying (1/3)' });
    check('(set-up) one waits for its next try, in amber', await statusCell(page, 'f5').evaluate((n) => [n.className.includes('warn'), n.textContent.startsWith('Retry in')]), [true, true]);
    for (const [tab, one] of [['queued', 'f1'], ['queued', 'f3'], ['queued', 'f5'], ['queued', 'f7'], ['failed', 'f11'], ['failed', 'f14'], ['done', 'f21']]) {
      await showQueueTab(page, tab);
      await transferClick(page, one);
      const ratio = await contrast();
      yes(`${tab}, ${one}: the text of a selected row is easy to read`, ratio >= 4.5, ratio.toFixed(2));
    }
    check('no page errors', app.errors, []);
  });

  await withSessions(browser, server, 'what a selected transfer looks like', async (app) => {
    const { page } = app;
    await connect(page);
    await serveTransfers(page, ...SOME());
    await manyRowsInView(page);
    /// The files with a frame that can be seen, and whether the list has one of its own.
    const frames = () => page.evaluate(() => {
      const framed = (n) => getComputedStyle(n).outlineStyle !== 'none' && parseFloat(getComputedStyle(n).outlineWidth) > 0;
      return [[...document.querySelectorAll('#sftpQueueList .sftp-queueitem')].filter(framed).map((r) => r.querySelector('.q-to .q-file').textContent), framed(document.getElementById('sftpQueueList'))];
    });
    const ground = (name) => statusCell(page, name).evaluate((n) => getComputedStyle(n.closest('tr')).backgroundColor);
    await page.focus('#sftpQueuePanel .sftp-queuetab.active');
    await press(page, ...Array(4).fill('Tab'));
    check('Tab goes to the list: no row has the frame yet, so the list has one', [await focusOf(page), await frames()], ['sftpQueueList', [[], true]]);
    await keys(page, 'ArrowDown', 'Control+ArrowDown');
    check('then the row that the keyboard is on has it, selected or not', [await selectedTransfers(page), await frames()], [['f1'], [['f2'], false]]);
    await page.focus('.sftp-local .sftp-tablewrap');
    check('without the focus none has', [await framedTransfer(page), await frames()], ['f2', [[], false]]);
    const [selected, plain] = [await ground('f1'), await ground('f3')];
    await statusCell(page, 'f1').hover();
    check('a selected row has a colour of its own, also with the mouse on it', [selected !== plain, await ground('f1')], [true, selected]);
  });

  // The two lists share this code. They must not drift apart.
  const seven = Array.from({ length: 7 }, (_, i) => 'f' + (i + 1));
  await withSessions(browser, server, 'the same keys and clicks in a file list and in the transfers', async (app) => {
    const { page } = app;
    await resize(page, 1600, 1000);
    await connect(page);
    await typePath(page, '/', await page.evaluate(() => state.activeTabId));
    await serveTransfers(page, ...FILES(1, 7, 'queued'));
    const at = (rows) => page.evaluate((sel) => {
      const all = [...document.querySelectorAll(sel)];
      return [all.length, all.findIndex((r) => r.matches('.sftp-cur')), all.map((r, i) => (r.matches('.selected') ? i : '')).join('')];
    }, rows);
    const script = ['Home', 'ArrowDown', 'Shift+ArrowDown', 'Shift+ArrowDown', 'Control+ArrowUp', 'Control+Space', 'Shift+Home', 'End', 'Control+Home', 'Control+Shift+ArrowDown',
      'ArrowUp', 'Control+a', 'ArrowDown', 'Control+Space', 'Control+Space', 'Shift+End', 'Control+Home', 'Control+ArrowDown', 'Control+Space', 'Control+Shift+End', 'Shift+ArrowUp', 'Home', 'ArrowUp',
      'click 3', 'Shift+click 5', 'Control+click 1', 'Shift+click 0', 'Shift+ArrowDown', 'Control+click 4', 'Control+click 2', 'ArrowDown', 'Shift+click 6', 'right click 5', 'right click 1', 'Shift+click 4', 'Control+a', 'Shift+click 2', 'Control+Shift+click 5', 'Shift+click 3'];
    /// A key, or a click on the row of that number.
    const act = async (step, rows) => {
      const [, how, , row] = /^(.*?)(\+| )?click (\d)$/.exec(step) || [];
      if (row === undefined) { await keys(page, step); return; }
      await page.locator(rows).nth(Number(row)).click(how === 'right' ? { button: 'right' } : { modifiers: how ? how.split('+') : [] });
      await drawn(page);
      if (how === 'right') await keys(page, 'Escape');
    };
    const saw = [];
    for (const [focus, rows] of [['.sftp-remote .sftp-tablewrap:visible', '.sftp-remote tr.sftp-entry'], ['#sftpQueueList', '#sftpQueueList .sftp-queueitem']]) {
      await page.locator(focus).focus();
      const steps = [];
      for (const step of script) { await act(step, rows); steps.push([step, ...await at(rows)]); }
      saw.push(steps);
    }
    check('(set-up) both have seven rows, and the keys do something', [saw.map((steps) => steps[0][1]), new Set(saw[0].map((step) => step.slice(2).join())).size > 8], [[7, 7], true]);
    check('each key and each click does the same in both', saw[1], saw[0]);
  }, { spec: { remote: { '/home/u': ['a.txt'], '/': seven }, local: HOME_ONLY } });

  await withSessions(browser, server, 'the keys in a long list of transfers', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await page.focus('#sftpQueueList').catch(() => {});
    await serveTransfers(page, FILE(1, 'failed', { endedAt: 1 }));
    await page.focus('#sftpQueueList');
    await keys(page, 'PageDown', 'End', 'ArrowUp', 'Shift+ArrowDown', 'Control+Space', 'Control+a', 'Delete', 'Shift+F10');
    check('in an empty tab the keys do nothing', [await framedTransfer(page), await transferMenu(page), await asks(page), app.errors], [null, null, null, []]);
    await serveTransfers(page, ...FILES(1, 250, 'queued'));
    await page.focus('#sftpQueueList');
    const view = async () => { const seen = await transfersInView(page); const at = await framedTransfer(page); return [at, seen.includes(at)]; };
    const whole = (await transfersInView(page)).length;
    await keys(page, 'Home', 'PageDown');
    check('Page Down goes on by the rows that are in view, less one', await view(), ['f' + whole, true]);
    await keys(page, 'PageDown', 'PageUp');
    check('and Page Up back', await view(), ['f' + whole, true]);
    await keys(page, 'End');
    check('End: the last row that is drawn, and how many have none', [await view(), await page.evaluate(() => {
      const [note, list] = ['.sftp-queuenote', '#sftpQueueList'].map((s) => document.querySelector(s).getBoundingClientRect());
      return note.height > 0 && note.bottom <= list.bottom + 0.5;
    })], [['f100', true], true]);
    const position = () => page.evaluate(() => document.getElementById('sftpQueueList').scrollTop);
    const end = await position();
    await scrollTransfers(page, end - 28);
    await transferClick(page, 'f100');
    check('a click on that row does not scroll it away from the pointer', [await view(), await position()], [['f100', true], end - 28]);
    await keys(page, 'PageUp', 'PageUp');
    check('up again: the row is not under the titles', await view(), ['f' + (100 - 2 * (whole - 1)), true]);
    await keys(page, 'Control+a');
    check('Ctrl+A selects all of them, also those without a row', await page.evaluate(() => sftpQueueSelected.size), 250);
  });
}

/// Delete takes files off the list, and asks when more than a little is lost.
async function scenarioTransferDelete(browser, server) {
  await withSessions(browser, server, 'Delete in the transfers', async (app) => {
    const { page } = app;
    await connect(page);
    await serveTransfers(page, ...SOME());
    await manyRowsInView(page);
    const cancels = () => argsOf(app, 'sftp_queue_cancel');
    const known = (id) => page.evaluate((i) => queueJobs.has(i), id);
    await transferClick(page, 'f3');
    await keys(page, 'Delete');
    check('one waiting file goes at once', [await asks(page), await queueRowNames(page), await cancels(), await known(3)], [null, ['f1', 'f2', 'f6', 'f4', 'f5', 'f7'], [{ jobIds: [3], remove: true }], false]);
    check('the frame is on the next one, which is not selected', [await selectedTransfers(page), await framedTransfer(page), await focusOf(page)], [[], 'f4', 'sftpQueueList']);
    await keys(page, 'Delete');
    check('so Delete once more does nothing to it', [await asks(page), (await cancels()).length], [null, 1]);

    for (const [names, title, text] of [
      [['f1'], 'Remove transfer', 'Remove the transfer to /home/me/f1 on this computer? It has begun, and its progress is lost.'],
      [['f6'], 'Remove transfer', 'Remove the transfer to /home/me/f6 on this computer? It has begun, and its progress is lost.'],
      [['f4', 'f5'], 'Remove transfers', 'Remove 2 transfers from the queue?'],
      [['f4', 'f1'], 'Remove transfers', 'Remove 2 transfers from the queue? 1 has begun, and its progress is lost.'],
      [['f1', 'f2', 'f6', 'f7'], 'Remove transfers', 'Remove 4 transfers from the queue? 3 have begun, and their progress is lost.'],
    ]) {
      await transferClick(page, names[0]);
      for (const name of names.slice(1)) await transferClick(page, name, { modifiers: ['Control'] });
      await keys(page, 'Delete');
      check(`${names.join(', ')}: a question, with the focus on Cancel`, await asks(page), [title, text, '[Cancel]', 'Remove']);
      await keys(page, 'Escape');
      check('Escape: nothing is sent, and they stay selected', [(await cancels()).length, (await selectedTransfers(page)).sort(), await focusOf(page)], [1, names.sort(), 'sftpQueueList']);
    }
    await keys(page, 'Delete');
    await transferIs(page, 2, DONE);
    await answer(page);
    check('one that ends while it asks is left alone', [await queueRowNames(page), (await cancels()).pop(), await known(2)], [['f1', 'f4', 'f5'], { jobIds: [1, 2, 6, 7], remove: true }, true]);
    check('one that runs has yet to stop, and says so', [await statusCell(page, 'f1').textContent(), await transferButton(page, 'f1', 'Pause').count(), await transferButton(page, 'f1', 'Cancel').count(), await selectedTransfers(page)], ['Stopping', 0, 0, []]);
    await transferIs(page, 1, { state: 'cancelled', endedAt: 5 });
    check('then it goes', [await queueRowNames(page), await known(1)], [['f4', 'f5'], false]);
    await keys(page, 'Control+a', 'Delete');
    await answer(page);
    check('all of them: the list is empty, and keeps the focus', [await queueRowNames(page), await focusOf(page), await page.textContent('.sftp-queuenote')], [[], 'sftpQueueList', 'Nothing runs or waits.']);
    check('the message at the end counts the one that was sent, not those that were removed', await toasts(page), ['Transfers finished: 1 file.']);

    await showQueueTab(page, 'failed');
    check('nothing of it is among the failed ones', await queueRowNames(page), ['f11', 'f12', 'f13', 'f15', 'f14']);
    await transferClick(page, 'f11');
    await transferClick(page, 'f12', { modifiers: ['Shift'] });
    await keys(page, 'Delete');
    check('Failed: they go without a question', [await asks(page), await queueRowNames(page), await argsOf(app, 'sftp_queue_remove')], [null, ['f13', 'f15', 'f14'], [{ jobIds: [11, 12] }]]);
    await showQueueTab(page, 'done');
    await page.focus('#sftpQueueList');
    await keys(page, 'Control+a', 'Delete');
    check('Successful: so do these', [await asks(page), await queueRowNames(page)], [null, []]);
    await page.focus('.sftp-local .sftp-tablewrap');
    await showQueueTab(page, 'failed');
    await page.focus('#sftpQueueList');
    await keys(page, 'Control+a', 'Delete');
    check('nothing is listed any more: the focus is in the file list used last', await focusOf(page), 'local list');
    check('no page errors', app.errors, []);
  });

  await withSessions(browser, server, 'Delete is for what the user selected', async (app) => {
    const { page } = app;
    await connect(page);
    await serveTransfers(page, ...SOME(), FILE(8, 'queued', { bytesDone: 3e5 }), COPY(9, 'invoice\u202Etxt.exe', 'web-1', 'db-1', { state: 'queued' }));
    await manyRowsInView(page);
    const cancels = () => argsOf(app, 'sftp_queue_cancel');
    await transferClick(page, 'f3');
    await keys(page, 'Control+Delete', 'Shift+Delete', 'Alt+Delete', 'Backspace');
    check('only the key alone removes', [await asks(page), await cancels()], [null, []]);
    await transferIs(page, 3, DONE);
    check('(set-up) the selected file ends, and the frame is on the next one', [await selectedTransfers(page), await framedTransfer(page)], [[], 'f4']);
    await keys(page, 'Delete');
    check('Delete does nothing to that one', [await asks(page), await cancels()], [null, []]);
    await transferClick(page, 'f8');
    await keys(page, 'Delete');
    check('a file that waits again after it had begun: a question', (await asks(page))?.[1], 'Remove the transfer to /home/me/f8 on this computer? It has begun, and its progress is lost.');
    await keys(page, 'Escape');
    const spelled = 'invoice<U+202E>txt.exe';
    await transferClick(page, spelled);
    await transferIs(page, 9, { state: 'active' });
    await keys(page, 'Delete');
    check('the question of a "Send to" names the file and the server that it goes to, spelled out', (await asks(page))?.[1], `Remove the transfer to /srv/backup/shop/${spelled} on db-1? It has begun, and its progress is lost.`);
    await keys(page, 'Escape');
    await page.evaluate(async () => {
      const list = document.getElementById('sftpQueueList');
      const press = (key, o) => list.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...o }));
      press('Delete');
      await null; // the dialog is known to be open, and the focus still to come
      press('a', { ctrlKey: true });
      press('F10', { shiftKey: true });
    });
    await drawn(page);
    check('keys that come before the question has the focus change nothing behind it', [(await asks(page))?.[2], await selectedTransfers(page), await page.evaluate(() => document.querySelectorAll('.ctx-menu').length)], ['[Cancel]', [spelled], 0]);
    await keys(page, 'Escape');

    await transferClick(page, 'f4');
    await transferButton(page, 'f1', 'Cancel').focus();
    await keys(page, 'Delete');
    check('on a button of a row it is for that row, as the menu key is', [(await asks(page))?.[1], await selectedTransfers(page)], ['Remove the transfer to /home/me/f1 on this computer? It has begun, and its progress is lost.', ['f1']]);
    await keys(page, 'Escape');
    await transferClick(page, 'f4');
    await transferClick(page, 'f6', { modifiers: ['Control'] });
    await transferButton(page, 'f6', 'Cancel').focus();
    await keys(page, 'Delete');
    check('and for all that are selected when that row is', (await asks(page))?.[1], 'Remove 2 transfers from the queue? 1 has begun, and its progress is lost.');
    await keys(page, 'Escape');
    await transferClick(page, 'f5', { modifiers: ['Control'] });
    await settle(page, 600); // rows that have just moved take no click
    await transferButton(page, 'f5', 'Cancel').click();
    await drawn(page);
    check('the X on one of three that are selected is for that one, and the others stay selected', [await asks(page), await cancels(), await selectedTransfers(page)], [null, [{ jobIds: [5], remove: false }], ['f6', 'f4']]);
    await page.evaluate(() => { window.__replies.sftp_queue_cancel = () => { throw 'The queue is closed.'; }; });
    await transferClick(page, 'f4');
    await keys(page, 'Delete');
    check('the backend refuses: a message says so, and the file is still listed', [await toasts(page), (await queueRowNames(page)).includes('f4')], [['The queue is closed.'], true]);

    await showQueueTab(page, 'failed');
    await transferClick(page, 'f11');
    await hold(page, 'sftp_queue_remove');
    for (let i = 0; i < 4; i++) await page.keyboard.down('Delete'); // the key repeats
    await page.keyboard.up('Delete');
    await letGo(page, 'sftp_queue_remove');
    check('a key that is held sends one call', await argsOf(app, 'sftp_queue_remove'), [{ jobIds: [11] }]);
  });

  await withSessions(browser, server, 'Delete with more transfers than rows', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await serveTransfers(page, ...FILES(1, 250, 'queued'));
    await page.focus('#sftpQueueList');
    await keys(page, 'End');
    await transferIs(page, 200, { state: 'active' });
    check('(set-up) the selected file has lost its row, and is still selected', [(await queueRowNames(page)).includes('f100'), await selectedTransfers(page), await page.evaluate(() => [...sftpQueueSelected])], [false, [], [100]]);
    await keys(page, 'Delete');
    check('Delete asks, for it cannot be seen', await asks(page), ['Remove transfer', 'Remove the transfer to /home/me/f100 on this computer?', '[Cancel]', 'Remove']);
    await keys(page, 'Escape', 'Control+a', 'Delete');
    check('Ctrl+A and Delete are about all', (await asks(page))[1], 'Remove 250 transfers from the queue? 1 has begun, and its progress is lost.');
    await answer(page);
    check('in one call', (await argsOf(app, 'sftp_queue_cancel')).map((a) => [a.jobIds.length, a.remove]), [[250, true]]);
  });
}

/// One file is removed without a question only if the user sees which one it is.
async function scenarioTransferUnseen(browser, server) {
  const remove = (name) => ['Remove transfer', `Remove the transfer to /home/me/${name} on this computer?`, '[Cancel]', 'Remove'];
  await withSessions(browser, server, 'Delete of a file that is out of view', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await serveTransfers(page, ...FILES(1, 4, 'active'), ...FILES(5, 60, 'queued'), ...FILES(101, 160, 'failed', (n) => ({ error: 'Permission denied', endedAt: n })));
    /// What Delete does to the selected file: the question, which is answered with no, and
    /// the files that were removed.
    const deleted = async () => {
      await keys(page, 'Delete');
      const question = await asks(page);
      if (question) await keys(page, 'Escape');
      return [question, await jobsOf(app, 'sftp_queue_cancel'), await jobsOf(app, 'sftp_queue_remove')];
    };
    await transferClick(page, 'f5');
    for (const [what, y] of [['out of view', 700], ['under the titles', 5 * 23]]) {
      await scrollTransfers(page, y);
      check(`the list is scrolled, and the file is ${what}: a question names it`, [(await transfersInView(page)).includes('f5'), await deleted()], [false, [remove('f5'), [], []]]);
    }
    await transferClick(page, 'f6');
    await keys(page, 'Control+End');
    check('so too with the frame on another row', [await framedTransfer(page), await deleted()], ['f60', [remove('f6'), [], []]]);
    await scrollTransfers(page, 0);
    await chooseTransferItem(page, 'f5', 'Pause');
    check('and when Pause has moved it behind all that wait', [(await queueRowNames(page)).pop(), await deleted()], ['f5', [remove('f5'), [], []]]);
    await settle(page, 600); // rows that have just moved take no click
    await transferButton(page, 'f6', 'Pause').click();
    await drawn(page);
    check('or with the focus on its button', [await focusOf(page) === 'sftpQueueList', await deleted()], [false, [remove('f6'), [], []]]);
    await settle(page, 600);
    await transferClick(page, 'f7');
    check('in view it goes at once', await deleted(), [null, [7], []]);
    await showQueueTab(page, 'failed');
    await transferClick(page, 'f159');
    await scrollTransfers(page, 700);
    check('Failed: out of view, a question', await deleted(), [remove('f159'), [7], []]);
    await scrollTransfers(page, 0);
    check('in view, none', await deleted(), [null, [7], [159]]);
    check('no page errors', app.errors, []);
  });

  await withSessions(browser, server, 'Delete of a file that has just come under the pointer', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    // The time that the page reads stands still, but for `later`.
    await page.evaluate(() => { let now = performance.now(); performance.now = () => now; window.__later = (ms) => { now += ms; }; });
    const later = (ms) => page.evaluate((n) => window.__later(n), ms);
    await later(1000);
    await serveTransfers(page, ...FILES(1, 4, 'active'), ...FILES(5, 14, 'queued'), ...FILES(21, 26, 'failed', (n) => ({ error: 'Permission denied', endedAt: 30 - n })));
    const place = async (name) => { const b = await statusCell(page, name).boundingBox(); return [b.x + 9, b.y + b.height / 2]; };
    const gone = async () => [...await jobsOf(app, 'sftp_queue_cancel'), ...await jobsOf(app, 'sftp_queue_remove')];
    let at = await place('f5');
    /// `change` moves the next file to that place. The user clicks there `ms` later, waits a
    /// little and removes what is selected.
    const click = async (change, ms, button = 'left') => {
      if (change) await transferIs(page, ...change);
      await later(ms);
      await page.mouse.click(...at, { button });
      await drawn(page);
      await later(1000);
      if (button === 'right') await chooseTransferItem(page, null, 'Remove'); else await keys(page, 'Delete');
      const question = await asks(page);
      if (question) await keys(page, 'Escape');
      return question;
    };
    check('a file ends, and a moment later the next one is clicked in its place: a question names it', [await click([5, DONE], 200), await gone()], [remove('f6'), []]);
    check('so too with a right click and Remove', [await click([6, DONE], 300, 'right'), await gone()], [remove('f7'), []]);
    check('clicked once more, at rest, it goes without', [await click(null, 1000), await gone()], [null, [7]]);
    check('a click half a second after the change is for the file that is there', [await click([8, DONE], 550), await gone()], [null, [7, 9]]);
    check('one after the other: the next file that comes by an own Delete can be clicked sooner', [await click(null, 300), await click(null, 300), await gone()], [null, null, [7, 9, 10, 11]]);
    await later(1000);
    await transferIs(page, 1, DONE);
    await later(200);
    await statusCell(page, 'f13').dispatchEvent('contextmenu', { button: 2 });
    await drawn(page);
    await chooseTransferItem(page, null, 'Remove');
    check('on Windows the menu opens when the button is released, and a file can end after the press: a question', [await asks(page), (await gone()).length], [remove('f13'), 4]);
    await keys(page, 'Escape');
    await showQueueTab(page, 'failed');
    await later(1000);
    at = await place('f22');
    await transferIs(page, 12, { state: 'failed', error: 'Permission denied', endedAt: 99 });
    check('Failed: one more file has failed, and the click is for the one above', [await click(null, 200), (await gone()).slice(4)], [remove('f21'), []]);
    check('at rest it goes without', [await click(null, 1000), (await gone()).slice(4)], [null, [21]]);
    check('no page errors', app.errors, []);
  });
}

/// The menu of the transfers has what fits the rows, and says how many it is for.
async function scenarioTransferMenu(browser, server) {
  await withSessions(browser, server, 'the menu of the transfers', async (app) => {
    const { page } = app;
    await connect(page);
    await serveTransfers(page, ...SOME());
    await manyRowsInView(page);
    const menuOf = async (name) => { await transferClick(page, name, { button: 'right' }); return transferMenu(page); };
    const QUEUED = ['-', 'Cancel all'];
    const FAILED = ['-', 'Retry all failed', 'Remove all'];
    for (const [tab, name, want] of [
      ['queued', 'f1', ['Pause', 'Remove', ...QUEUED]], ['queued', 'f3', ['Pause', 'Remove', ...QUEUED]], ['queued', 'f6', ['Resume', 'Remove', ...QUEUED]], ['queued', 'f7', ['Resume (off)', 'Remove', ...QUEUED]],
      ['failed', 'f11', ['Retry', 'Remove', ...FAILED]], ['failed', 'f12', ['Retry', 'Replace the existing file', 'Remove', ...FAILED]], ['failed', 'f14', ['Retry', 'Remove', ...FAILED]],
      ['done', 'f22', ['Remove', '-', 'Remove all']],
    ]) {
      await showQueueTab(page, tab);
      check(`${tab}, ${name}`, [await menuOf(name), await selectedTransfers(page), await focusOf(page)], [want, [name], 'sftpQueueList']);
    }
    await showQueueTab(page, 'queued');
    const ALL = ['Pause 5 transfers', 'Resume 1 transfer', 'Remove 7 transfers', ...QUEUED];
    await page.focus('#sftpQueueList');
    await keys(page, 'Control+a');
    for (const key of ['Shift+F10', 'ContextMenu']) {
      await keys(page, key);
      check(`${key} after Ctrl+A alone: the menu is for all of them`, [await transferMenu(page), (await selectedTransfers(page)).length], [ALL, 7]);
    }
    check('a right click on one of them: the same', [await menuOf('f4'), (await selectedTransfers(page)).length], [ALL, 7]);
    await transferButton(page, 'f5', 'Cancel').focus();
    await keys(page, 'Shift+F10');
    check('from a button of one of them too', [await transferMenu(page), await framedTransfer(page)], [ALL, 'f5']);
    await transferClick(page, 'f3');
    await transferButton(page, 'f5', 'Cancel').focus();
    await keys(page, 'Shift+F10');
    check('from a button of another one: the menu of that row', [await transferMenu(page), await selectedTransfers(page)], [['Pause', 'Remove', ...QUEUED], ['f5']]);
    await showQueueTab(page, 'failed');
    await page.focus('#sftpQueueList');
    await keys(page, 'Shift+F10');
    check('nothing is selected: what is for the whole list', await transferMenu(page), FAILED.slice(1));
    await keys(page, 'Control+a', 'Shift+F10');
    check('all of Failed: each item counts those that it fits', await transferMenu(page), ['Retry 5 transfers', 'Replace 2 existing files', 'Remove 5 transfers', ...FAILED]);
    await showQueueTab(page, 'done');
    await transferClick(page, 'f21');
    await keys(page, 'Shift+ArrowDown', 'Shift+F10');
    check('two of Successful', await transferMenu(page), ['Remove 2 transfers', '-', 'Remove all']);
    await showQueueTab(page, 'queued');
    await transferClick(page, 'f7', { button: 'right' });
    check('Resume that is off says why', await page.evaluate(() => [...document.querySelectorAll('.ctx-item:disabled')].map((b) => b.title)), ['Reconnect to the server first']);
    await keys(page, 'Escape');
    await showQueueTab(page, 'failed');
    await transferClick(page, 'f12', { button: 'right' });
    check('the key for Remove is beside it', await page.evaluate(() => [...document.querySelectorAll('.ctx-item[data-key]')].map((b) => [b.textContent.trim(), b.dataset.key])), [['Remove', 'Del']]);
    await keys(page, 'Escape');
    const list = await page.locator('#sftpQueueList').boundingBox();
    const beside = async () => { await page.mouse.click(list.x + 300, list.y + list.height - 8, { button: 'right' }); return transferMenu(page); };
    check('beside the rows: so too', await beside(), FAILED.slice(1));
    await chooseTransferItem(page, 'f14', 'Remove all');
    check('"Remove all" empties the tab', [await queueRowNames(page), await argsOf(app, 'sftp_queue_clear_finished')], [[], [{ list: 'failed' }]]);
    check('an empty tab has no menu', await beside(), null);
    await serveTransfers(page, FILE(14, 'cancelled', { endedAt: 9 }));
    check('only a cancelled one: there is nothing for "Retry all failed"', await beside(), ['Retry all failed (off)', 'Remove all']);
  });

  await withSessions(browser, server, 'the transfers with the keyboard alone', async (app) => {
    const { page } = app;
    await connect(page);
    await serveTransfers(page, ...SOME());
    await manyRowsInView(page);
    /// Press Tab until the list of transfers has the focus.
    const tabToList = async () => { for (let i = 0; i < 8 && await focusOf(page) !== 'sftpQueueList'; i++) await press(page, 'Tab'); };
    const item = () => page.evaluate(() => (document.activeElement.matches('.ctx-item') ? document.activeElement.textContent.trim() : null));
    await tabToList();
    await keys(page, 'ArrowDown', 'ArrowDown', 'ArrowDown', 'ArrowDown', 'Shift+ArrowDown', 'ContextMenu');
    check('Tab, the arrows and the Menu key: the menu of two files, on its first item', [await selectedTransfers(page), await item()], [['f3', 'f4'], 'Pause 2 transfers']);
    await keys(page, 'Enter');
    check('Enter does it, and the list has the focus again', [await argsOf(app, 'sftp_queue_pause'), await focusOf(page), await selectedTransfers(page)], [[{ jobIds: [3, 4] }], 'sftpQueueList', ['f3', 'f4']]);
    await keys(page, 'End', 'Shift+F10');
    check('(set-up) the last file: Resume is off, so the first item is Remove', [await selectedTransfers(page), await item()], [['f7'], 'Remove']);
    await keys(page, 'Enter', 'Control+a', 'Delete');
    await keys(page, 'Tab', 'Enter');
    check('Remove, then Ctrl+A, Delete, and Remove in the question', [await argsOf(app, 'sftp_queue_cancel'), await focusOf(page)], [[{ jobIds: [7], remove: true }, { jobIds: [1, 2, 3, 4, 5, 6], remove: true }], 'sftpQueueList']);
    await page.focus('#sftpQueuePanel .sftp-queuetab.active');
    await keys(page, 'ArrowRight');
    await tabToList();
    await keys(page, 'End', 'Shift+F10', 'Enter');
    check('Failed: the last one, which was cancelled, is tried again', await argsOf(app, 'sftp_queue_retry'), [{ jobIds: [14], onExists: null }]);
  });

  await withSessions(browser, server, 'files that begin and end while their menu is open', async (app) => {
    const { page } = app;
    await connect(page);
    await serveTransfers(page, ...SOME());
    await manyRowsInView(page);
    const sent = async () => [...await argsOf(app, 'sftp_queue_cancel'), ...await argsOf(app, 'sftp_queue_pause')];
    await transferClick(page, 'f3', { button: 'right' });
    await transferIs(page, 3, { state: 'active', bytesDone: 9e5 });
    await chooseTransferItem(page, null, 'Remove');
    check('one that has begun: Remove asks', [(await asks(page))[1], await sent()], ['Remove the transfer to /home/me/f3 on this computer? It has begun, and its progress is lost.', []]);
    await keys(page, 'Escape');
    await transferClick(page, 'f4', { button: 'right' });
    await transferIs(page, 4, DONE);
    await chooseTransferItem(page, null, 'Pause');
    check('one that has ended: Pause sends nothing', await sent(), []);
    await settle(page, 600); // f5 has come to its place just now
    await transferClick(page, 'f5');
    await transferClick(page, 'f1', { modifiers: ['Control'] });
    await transferClick(page, 'f5', { button: 'right' });
    await transferIs(page, 1, { state: 'failed', error: 'x', endedAt: 5 });
    await chooseTransferItem(page, null, 'Remove 2 transfers');
    check('one of two has failed: the other one goes', [await asks(page), await sent(), await page.evaluate(() => queueJobs.get(1).state)], [null, [{ jobIds: [5], remove: true }], 'failed']);

    await transferButton(page, 'f2', 'Cancel').focus();
    await keys(page, 'Enter');
    check('the X: the file has yet to stop, without buttons', [await statusCell(page, 'f2').textContent(), await transferButton(page, 'f2', 'Pause').count(), await transferButton(page, 'f2', 'Cancel').count(), await focusOf(page)], ['Stopping', 0, 0, 'sftpQueueList']);
    await transferClick(page, 'f2', { button: 'right' });
    check('its menu has no Pause', await transferMenu(page), ['Remove', '-', 'Cancel all']);
    await keys(page, 'Control+a', 'Shift+F10');
    check('and Pause does not count it', await transferMenu(page), ['Pause 1 transfer', 'Resume 1 transfer', 'Remove 4 transfers', '-', 'Cancel all']);
    await transferIs(page, 2, { state: 'cancelled', error: null, endedAt: 6 });
    await showQueueTab(page, 'failed');
    check('then it is under Failed, where it can be tried again', [await statusCell(page, 'f2').textContent(), await transferButton(page, 'f2', 'Retry').count()], ['Cancelled', 1]);
    check('no page errors', app.errors, []);
  });
}

/// One command for many files.
async function scenarioTransferSeveral(browser, server) {
  await withSessions(browser, server, 'several transfers at once', async (app) => {
    const { page } = app;
    await connect(page);
    await serveTransfers(page, ...SOME(), FILE(16, 'failed', { error: 'Not replaced: /home/me/f16 already exists.', exists: true, endedAt: 1, ...ON_OLD }));
    await manyRowsInView(page);
    const all = async () => { await page.focus('#sftpQueueList'); await keys(page, 'Control+a'); };
    const status = async (...names) => Promise.all(names.map((n) => statusCell(page, n).textContent()));
    await all();
    await chooseTransferItem(page, 'f4', 'Pause 5 transfers');
    check('Pause: one call, and they stay selected', [await argsOf(app, 'sftp_queue_pause'), (await selectedTransfers(page)).length], [[{ jobIds: [1, 2, 3, 4, 5] }], 7]);
    await transferIs(page, 1, { state: 'paused' });
    await transferIs(page, 2, { state: 'paused' });
    await chooseTransferItem(page, 'f4', 'Resume 6 transfers');
    check('Resume: so too, without the one that is not connected', [await argsOf(app, 'sftp_queue_resume'), await status('f1', 'f6', 'f7')], [[{ jobIds: [1, 2, 3, 4, 5, 6] }], ['Queued', 'Queued', 'Paused, not connected']]);

    await showQueueTab(page, 'failed');
    await all();
    await chooseTransferItem(page, 'f11', 'Replace 3 existing files');
    check('Replace asks once, about those that are connected', await asks(page), ['Replace files', 'Replace 2 files? Their present content is lost.', '[Cancel]', 'Replace']);
    await keys(page, 'Escape');
    check('Escape: nothing is sent', await argsOf(app, 'sftp_queue_retry'), []);
    await chooseTransferItem(page, 'f11', 'Replace 3 existing files');
    await answer(page);
    check('one call; the third one keeps its reason, and a message counts it', [await argsOf(app, 'sftp_queue_retry'), await status('f16'), await toasts(page)],
      [[{ jobIds: [12, 13], onExists: 'overwrite' }], ['Not replaced: it already exists.'], ['Retried 2 - 1 more need a reconnect first.']]);
    await clearToasts(page);
    await transferButton(page, 'f16', 'Replace the existing file').focus();
    await keys(page, 'Enter');
    check('its own button asks nothing and names the server', [await asks(page), await toasts(page), (await argsOf(app, 'sftp_queue_retry')).length], [null, [`Reconnect to "${inText('old-1')}" to retry.`], 1]);
    await clearToasts(page);

    await transferButtonAll(page, 'Retry all');
    check('Retry all: not the cancelled one, nor those that are not connected, which keep their reason', [(await argsOf(app, 'sftp_queue_retry')).pop(), await status('f16', 'f15', 'f14'), await toasts(page)],
      [{ jobIds: [11], onExists: null }, ['Not replaced: it already exists.', 'quota exceeded', 'Cancelled'], ['Retried 1 - 2 more need a reconnect first.']]);
    await transferClick(page, 'f14');
    await chooseTransferItem(page, 'f14', 'Retry');
    check('a cancelled one can be tried again on its own', (await argsOf(app, 'sftp_queue_retry')).pop(), { jobIds: [14], onExists: null });
    await clearToasts(page);
    await transferIs(page, 1, { state: 'failed', error: 'x', endedAt: 5 });
    await transferIs(page, 2, { state: 'cancelled', endedAt: 5 });
    await all();
    await chooseTransferItem(page, 'f1', 'Retry 4 transfers');
    check('Retry of several, for the cancelled one was selected too', [(await argsOf(app, 'sftp_queue_retry')).pop(), await queueRowNames(page), await toasts(page)],
      [{ jobIds: [1, 2], onExists: null }, ['f15', 'f16'], ['Retried 2 - 2 more need a reconnect first.']]);
    await clearToasts(page);
    await transferIs(page, 1, { state: 'failed', error: 'x', endedAt: 5 });
    await page.evaluate(() => { for (const c of ['sftp_queue_retry', 'sftp_queue_pause']) window.__replies[c] = () => { throw 'The queue is closed.'; }; });
    await transferButtonAll(page, 'Retry all');
    check('the backend refuses: only that is said', await toasts(page), ['The queue is closed.']);
    await clearToasts(page);
    await showQueueTab(page, 'queued');
    await chooseTransferItem(page, 'f3', 'Pause');
    check('so with an item of the menu', await toasts(page), ['The queue is closed.']);
    await showQueueTab(page, 'failed');
    await transferIs(page, 1, { state: 'cancelled' });
    await transferIs(page, 16, { state: 'cancelled' });
    await transferIs(page, 15, { state: 'cancelled' });
    check('without a failed one the button is off', await page.locator('#sftpQueuePanel .sftp-queueall button:has-text("Retry all")').isDisabled(), true);
    check('no page errors', app.errors, []);
  });

  await withSessions(browser, server, 'Retry of one file whose server is not connected', async (app) => {
    const { page } = app;
    await connect(page);
    const failed = (extra) => ({ state: 'failed', error: 'quota exceeded', endedAt: 5, ...extra });
    await serveTransfers(page, FILE(1, 'failed', failed(ON_OLD)), FILE(2, 'failed', failed({ ...ON_OLD, serverName: 'nas\u202Eovh' })), COPY(3, 'f3', 'x', 'y', failed({ ...ON_WEB, targetServerId: 's9', targetServerName: 'old-1' })));
    await showQueueTab(page, 'failed');
    for (const [name, missing] of [['f1', 'old-1'], ['f2', 'nas<U+202E>ovh'], ['f3', 'old-1']]) {
      await chooseTransferItem(page, name, 'Retry');
      check(`${name}: the message names the server, and the reason stays`, [await toasts(page), await statusCell(page, name).textContent(), await argsOf(app, 'sftp_queue_retry')], [[`Reconnect to "${inText(missing)}" to retry.`], 'quota exceeded', []]);
      await clearToasts(page);
    }
  });

  await withSessions(browser, server, 'Cancel all', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await serveTransfers(page, ...SOME());
    const cancelAll = () => page.locator('#sftpQueuePanel .sftp-queueall button:has-text("Cancel all")');
    await transferButtonAll(page, 'Cancel all');
    check('it always asks', await asks(page), ['Remove transfers', 'Remove all 7 transfers from the queue? 3 have begun, and their progress is lost.', '[Cancel]', 'Remove']);
    await keys(page, 'Escape');
    check('Escape: nothing', await app.count('sftp_queue_cancel_all'), 0);
    await cancelAll().dblclick({ delay: 60 });
    await drawn(page);
    check('a double-click on the button does not close the question, and Cancel has the focus', (await asks(page))?.slice(2), ['[Cancel]', 'Remove']);
    await page.mouse.click(20, 20);
    check('a click beside the question does, and nothing is sent', [await asks(page), await app.count('sftp_queue_cancel_all')], [null, 0]);
    await transferButtonAll(page, 'Cancel all');
    await page.evaluate((late) => window.__transfers.add(late), FILES(30, 31, 'queued'));
    await answer(page);
    check('one call without ids, so files that have come meanwhile go too', [await app.count('sftp_queue_cancel_all'), await app.count('sftp_queue_cancel'), await queueRowNames(page)], [1, 0, ['f1', 'f2']]);
    for (const id of [1, 2]) await transferIs(page, id, { state: 'cancelled', endedAt: 7 });
    check('when the last ones have stopped the list is empty, and the button off', [await queueRowNames(page), await cancelAll().isDisabled(), await toasts(page)], [[], true, []]);
    await showQueueTab(page, 'failed');
    check('Failed has what it had, and no more', await queueRowNames(page), ['f11', 'f12', 'f13', 'f15', 'f14']);
    await serveTransfers(page, FILE(40, 'queued'));
    await showQueueTab(page, 'queued');
    await transferButtonAll(page, 'Cancel all');
    check('it asks for a single file too', (await asks(page))[1], 'Remove the transfer to /home/me/f40 on this computer?');
    await answer(page);
    const byKeys = async () => { await cancelAll().focus(); await keys(page, 'Enter'); await keys(page, 'Tab', 'Enter'); };
    await serveTransfers(page, FILE(11, 'failed', { endedAt: 1 }), ...FILES(1, 250, 'queued').map((j) => ({ ...j, id: j.id + 100 })));
    await byKeys();
    check('from the keyboard, with more files than rows: the focus is in the list then', [await queueRowNames(page), await focusOf(page)], [[], 'sftpQueueList']);
    await page.focus('.sftp-local .sftp-tablewrap');
    await serveTransfers(page, ...FILES(1, 3, 'queued'));
    await byKeys();
    check('or, when nothing at all is listed any more, in the file list used last', [await page.evaluate(() => queueJobs.size), await focusOf(page)], [0, 'local list']);
    check('no page errors', app.errors, []);
  });
}

/// Rows move, begin and end by themselves. The selection is about the files.
async function scenarioTransferFollow(browser, server) {
  await withSessions(browser, server, 'the selection while transfers move', async (app) => {
    const { page } = app;
    await connect(page);
    await serveTransfers(page, ...SOME());
    await manyRowsInView(page);
    const now = async () => [await selectedTransfers(page), await framedTransfer(page)];
    await transferClick(page, 'f5');
    await transferClick(page, 'f3', { modifiers: ['Control'] });
    await transferClick(page, 'f1', { modifiers: ['Control'] });
    await transferIs(page, 5, { state: 'active' });
    check('one that begins takes it along', [await queueRowNames(page), await now()], [['f1', 'f2', 'f5', 'f6', 'f3', 'f4', 'f7'], [['f1', 'f5', 'f3'], 'f1']]);
    check('(set-up) screen readers are told of the row with the frame', await toldTransfer(page), 'f1');
    await transferIs(page, 3, { state: 'paused' });
    check('so does one that is paused', [await queueRowNames(page), await now()], [['f1', 'f2', 'f5', 'f6', 'f4', 'f3', 'f7'], [['f1', 'f5', 'f3'], 'f1']]);
    await transferIs(page, 1, DONE);
    check('one that ends is not selected any more; the frame goes on to the next row, which is not selected', await now(), [['f5', 'f3'], 'f2']);
    check('and screen readers are told', await toldTransfer(page), 'f2');
    await keys(page, 'End');
    await transferIs(page, 7, { state: 'failed', error: 'x', endedAt: 3 });
    check('at the end of the list the frame goes back', await now(), [[], 'f3']);
    await transferClick(page, 'f6');
    await transferIs(page, 2, DONE);
    await keys(page, 'Shift+ArrowDown');
    check('a range goes on from its file, after a row above has gone', await now(), [['f6', 'f4'], 'f4']);
    await page.focus('.sftp-local .sftp-tablewrap');
    await transferIs(page, 4, DONE);
    check('a focus elsewhere stays there', [await focusOf(page), await now()], ['local list', [['f6'], 'f3']]);
    for (const id of [3, 5, 6]) await transferIs(page, id, DONE);
    check('no row is left: none has the frame, and screen readers are told of none', [await now(), await toldTransfer(page)], [[[], null], null]);
    check('no page errors', app.errors, []);
  });

  await withSessions(browser, server, 'the start of a range ends', async (app) => {
    const { page } = app;
    await connect(page);
    await serveTransfers(page, ...FILES(1, 9, 'active'));
    await manyRowsInView(page);
    const now = async () => [await selectedTransfers(page), await framedTransfer(page)];
    await transferClick(page, 'f2');
    await transferClick(page, 'f4', { modifiers: ['Shift'] });
    await transferIs(page, 2, DONE);
    await transferClick(page, 'f6', { modifiers: ['Shift'] });
    check('Shift+click: the range begins at the next row then', await now(), [['f3', 'f4', 'f5', 'f6'], 'f6']);
    await transferIs(page, 3, DONE);
    await keys(page, 'Shift+ArrowDown');
    check('so with the keys', await now(), [['f4', 'f5', 'f6', 'f7'], 'f7']);
    await transferClick(page, 'f5');
    await transferIs(page, 5, DONE);
    await transferClick(page, 'f8', { modifiers: ['Shift'] });
    check('also when it was the only file selected', await now(), [['f6', 'f7', 'f8'], 'f8']);
  });

  await withSessions(browser, server, 'a click in a list in motion', async (app) => {
    const { page } = app;
    await connect(page);
    await serveTransfers(page, ...SOME());
    await manyRowsInView(page);
    /// Press on a file, let another one end, release.
    const pressOn = async (name, gone, key) => {
      const b = await statusCell(page, name).boundingBox();
      if (key) await page.keyboard.down(key);
      await page.mouse.move(b.x + 10, b.y + b.height / 2);
      await page.mouse.down();
      await transferIs(page, gone, DONE);
      await page.mouse.up();
      if (key) await page.keyboard.up(key);
      await drawn(page);
      return [await selectedTransfers(page), await framedTransfer(page)];
    };
    await transferClick(page, 'f6');
    check('Ctrl+click, while a file above ends: it is for the file that was pressed, and the others stay', await pressOn('f4', 1, 'Control'), [['f6', 'f4'], 'f4']);
    check('the pressed file itself ends: nothing is selected or cleared', (await pressOn('f4', 4))[0], ['f6']);
    await page.evaluate(() => document.querySelector('#sftpQueueList tbody').dispatchEvent(new MouseEvent('click', { bubbles: true, detail: 1 })));
    await drawn(page);
    check('also if the engine then sends a click to the table', await selectedTransfers(page), ['f6']);
    check('a click without Ctrl: it is for the pressed file too', await pressOn('f5', 2), [['f5'], 'f5']);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, { remote: { '/home/u': ['a.txt'] }, local: HOME_ONLY, app: { clock: true } }, 'a button of a row in the first moment of the page', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    // As if the page had just been opened.
    await page.evaluate(() => { const [now, opened] = [performance.now.bind(performance), performance.now()]; performance.now = () => now() - opened; });
    await tellAll(page, FILE(1, 'active'));
    await aimAt(page, 'f1', 'Pause');
    await pressMouse(page);
    check('it takes a click', [await page.evaluate(() => performance.now() < 400), await jobsOf(app, 'sftp_queue_pause')], [true, [1]]);
  });
}

/// A file that is paused after it had begun is right under those that run, so its
/// Resume button stays in view. Its worker ends a moment after the click (transferIs).
async function scenarioTransferBegun(browser, server) {
  const HALF = { bytesDone: 5e5 };
  const PAUSED = { state: 'paused' };
  /// The rows: how many, the first `n` and the last two; and the line under them.
  const rows = async (page, n) => { const list = await queueRowNames(page); return [list.length, list.slice(0, n), list.slice(-2), await page.textContent('#sftpQueueList .sftp-queuenote')]; };
  const MORE_LEFT = (n) => `+ ${n} more paused or queued transfers not shown.`;

  await withSessions(browser, server, 'a file that runs is paused, and goes on', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await serveTransfers(page, ...FILES(1, 4, 'active', HALF), ...FILES(5, 12, 'queued'));
    await transferButton(page, 'f2', 'Pause').click();
    await transferIs(page, 2, PAUSED);
    await transferIs(page, 5, { state: 'active' });
    check('it is right under those that run, and above those that wait', await queueRowNames(page), ['f1', 'f3', 'f4', 'f5', 'f2', 'f6', 'f7', 'f8', 'f9', 'f10', 'f11', 'f12']);
    check('it counts as paused', [(await page.textContent('#sftpQueueSummary')).split(' \u00B7 ').pop(), await transferButtonsOn(page)], ['1 paused', ['Pause all', 'Resume all', 'Cancel all']]);
    await transferIs(page, 9, PAUSED);
    check('one that had not begun is behind them', (await queueRowNames(page)).slice(4), ['f2', 'f6', 'f7', 'f8', 'f10', 'f11', 'f12', 'f9']);
    await transferIs(page, 11, { state: 'paused', ...HALF });
    check('two that had begun are in the order of the queue', (await queueRowNames(page)).slice(4), ['f2', 'f11', 'f6', 'f7', 'f8', 'f10', 'f12', 'f9']);
    await settle(page, 600); // rows that have just moved take no click
    await transferButton(page, 'f11', 'Resume').click();
    await drawn(page);
    check('Resume: it waits, and is where its turn is', [await argsOf(app, 'sftp_queue_resume'), (await queueRowNames(page)).slice(4)], [[{ jobIds: [11] }], ['f2', 'f6', 'f7', 'f8', 'f10', 'f11', 'f12', 'f9']]);
    await transferIs(page, 2, ON_OLD);
    check('without its server it cannot go on: it is behind all others', (await queueRowNames(page)).slice(-3), ['f12', 'f9', 'f2']);
    await transferIs(page, 2, ON_WEB);
    check('and is back when the server is connected again', (await queueRowNames(page))[4], 'f2');
  });

  await withSessions(browser, server, 'Pause all, and what had begun', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await serveTransfers(page, ...FILES(1, 4, 'active', HALF), ...FILES(5, 12, 'queued'), FILE(13, 'paused', HALF), FILE(14, 'queued', HALF));
    await transferButtonAll(page, 'Pause all');
    check('those that wait are paused at once, those that run have yet to stop', await queueRowNames(page), ['f1', 'f2', 'f3', 'f4', 'f13', 'f14', 'f5', 'f6', 'f7', 'f8', 'f9', 'f10', 'f11', 'f12']);
    for (const id of [3, 1, 4, 2]) await transferIs(page, id, PAUSED);
    check('then all that had begun is on top, in the order of the queue', await queueRowNames(page), ['f1', 'f2', 'f3', 'f4', 'f13', 'f14', 'f5', 'f6', 'f7', 'f8', 'f9', 'f10', 'f11', 'f12']);
    check('all are paused, and only Resume all is left', [await page.textContent('#sftpQueueSummary'), await transferButtonsOn(page)], ['14 paused', ['Resume all', 'Cancel all']]);
    await transferButtonAll(page, 'Resume all');
    check('Resume all: the order of the queue again', await queueRowNames(page), Array.from({ length: 14 }, (_, i) => 'f' + (i + 1)));
  });

  await withSessions(browser, server, 'the same with more transfers than rows', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await serveTransfers(page, ...FILES(1, 4, 'active', HALF), ...FILES(5, 200, 'queued'));
    await transferIs(page, 150, { state: 'paused', ...HALF });
    await transferIs(page, 190, PAUSED);
    check('one from far down that had begun is on top, one that had not has the last row', await rows(page, 6), [100, ['f1', 'f2', 'f3', 'f4', 'f150', 'f5'], ['f98', 'f190'], MORE_LEFT(100)]);
    await transferButtonAll(page, 'Pause all');
    for (const id of [2, 4, 1, 3]) await transferIs(page, id, PAUSED);
    check('Pause all: what had begun is still on top, though 195 others are paused', await rows(page, 6), [100, ['f1', 'f2', 'f3', 'f4', 'f150', 'f5'], ['f98', 'f99'], MORE_LEFT(100)]);
    check('the five are in view, each with its Resume button', [await transfersInView(page), await Promise.all(['f1', 'f2', 'f3', 'f4', 'f150'].map((n) => transferButton(page, n, 'Resume').count()))], [['f1', 'f2', 'f3', 'f4', 'f150'], [1, 1, 1, 1, 1]]);
    await transferButtonAll(page, 'Resume all');
    check('Resume all: the order of the queue again', await rows(page, 6), [100, ['f1', 'f2', 'f3', 'f4', 'f5', 'f6'], ['f99', 'f100'], MORE_LEFT(100)]);
    await serveTransfers(page, FILE(1, 'active'), ...FILES(2, 151, 'paused', HALF), ...FILES(152, 154, 'queued'));
    check('150 that had begun and three that wait: the three have a row, and no row is left empty', await rows(page, 2), [100, ['f1', 'f2'], ['f153', 'f154'], MORE_LEFT(54)]);
  });

  await withSessions(browser, server, 'the same for files that are selected', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await serveTransfers(page, ...FILES(1, 4, 'active', HALF), ...FILES(5, 250, 'queued'));
    const now = async () => [await selectedTransfers(page), await framedTransfer(page), await page.evaluate(() => document.getElementById('sftpQueueList').scrollTop)];
    await transferClick(page, 'f5');
    await transferClick(page, 'f2', { modifiers: ['Control'] });
    await chooseTransferItem(page, 'f2', 'Pause 2 transfers');
    await transferIs(page, 2, PAUSED);
    await transferIs(page, 6, { state: 'active' });
    check('one of two had begun: it is under those that run, the other one has the last row', await rows(page, 6), [100, ['f1', 'f3', 'f4', 'f6', 'f2', 'f7'], ['f100', 'f5'], MORE_LEFT(150)]);
    check('both are still selected, the frame is with its file, and the list has not scrolled', [await now(), (await transfersInView(page)).includes('f2')], [[['f2', 'f5'], 'f2', 0], true]);
    await keys(page, 'Shift+F10');
    check('the menu is for both', await transferMenu(page), ['Resume 2 transfers', 'Remove 2 transfers', '-', 'Cancel all']);
    await transferClick(page, 'f4');
    await transferClick(page, 'f7', { modifiers: ['Shift'] });
    check('a range takes it along, for it is in between', (await now())[0], ['f4', 'f6', 'f2', 'f7']);
    await transferButtonAll(page, 'Pause all');
    for (const id of [1, 3, 4, 6]) await transferIs(page, id, PAUSED);
    check('Pause all: they are other rows now, and the same files are selected', [(await rows(page, 7))[1], await now()], [['f1', 'f2', 'f3', 'f4', 'f5', 'f6', 'f7'], [['f2', 'f4', 'f6', 'f7'], 'f7', 0]]);
    await transferClick(page, 'f2');
    await keys(page, 'Delete');
    check('Delete says that it has begun', (await asks(page))?.[1], 'Remove the transfer to /home/me/f2 on this computer? It has begun, and its progress is lost.');
    await keys(page, 'Escape');
    await transferIs(page, 2, ON_OLD);
    check('its server is not connected any more: it has no row, but is still selected', [(await queueRowNames(page)).includes('f2'), await page.evaluate(() => [...sftpQueueSelected]), (await now())[1]], [false, [2], 'f3']);
    await transferIs(page, 2, ON_WEB);
    check('it is connected again: the row is back, and looks selected', [(await rows(page, 3))[1], (await now())[0]], [['f1', 'f2', 'f3'], ['f2']]);
  });
}

// ─── the files of a server: opened at once, without a connection, and back ──

const PLACES = {
  remote: { '/home/u': ['docs/', 'a.txt'], '/home/u/docs': ['sub/', 'in-docs.txt'], '/home/u/docs/sub': ['x.txt'], '/home': ['u/'], '/srv': ['nas/'], '/': ['home/', 'srv/'] },
  local: { '/home/me': ['Documents/', '.hidden', 'b.txt'], '/home/me/Documents': ['sub/', 'in-documents.txt'], '/home/me/Documents/sub': ['y.txt'], '/home': ['me/'], '/': ['home/'] },
};
/// Folders of PLACES as placeOf has them, and one of a server that is gone.
const [HOME_L, DOCS_L] = [['/home/me', 'Documents,.hidden,b.txt'], ['/home/me/Documents', 'sub,in-documents.txt']];
const [HOME_R, DOCS_R] = [['/home/u', 'docs,a.txt'], ['/home/u/docs', 'sub,in-docs.txt']];
const cutOff = ([path]) => [path, 'Not connected.'];
/// The two folders last used on WEB, as they are stored.
const KEPT = { 'sftpRemoteDir:s1': '/home/u/docs', 'sftpLocalDir:s1': '/home/me/Documents' };
const RECONNECT = '.sftp-offline button:visible';
const OFFLINE = `Disconnected: ${LOG_LOST} [Reconnect]`;
const GIVEN_UP = 'Disconnected [Reconnect]'; // after Cancel
const NOT_OPENED = 'This folder could not be opened. F5 tries again.';
const ON_THE_WAY = `Connecting to ${inText('10.0.0.1')}:22\u2026`;

/// withSessions with PLACES. The app asks every 1.2 s which sessions there are: here
/// more often, for cut().
const withCuts = (browser, server, title, fn, o) => withSessions(browser, server, title, async (app) => {
  await app.page.evaluate(() => {
    const every = window.setInterval;
    window.setInterval = (run, ms, ...rest) => every(run, ms === 1200 ? 40 : ms, ...rest);
  });
  await fn(app);
}, { spec: PLACES, ...o });
/// The connection of a tab ends, of the one in front if none is given.
const cut = async (page, tabId) => {
  const id = await page.evaluate((t) => {
    const of = t || state.activeTabId;
    const { sessionId } = window.tabRecord(of);
    window.__backend.sessions = window.__backend.sessions.filter((s) => s !== sessionId);
    return of;
  }, tabId);
  await page.waitForFunction((t) => !window.tabSessionLive(t), id, { polling: 20 });
};
/// What the tab in front shows: its mode, the line in place of the server (null when
/// it is not there), and of each side its path and its files, or what its list says.
const placeOf = (page) => page.evaluate(() => {
  const tab = state.sessions.get(state.activeTabId);
  const panel = tab && document.getElementById('sftpPanel-' + tab.tabId);
  if (!panel || !panel.getClientRects().length) return [tab && tab.mode];
  const line = panel.querySelector('.sftp-offline');
  return [tab.mode, line && !line.hidden ? line.firstChild.textContent + (line.lastChild.disabled ? '' : ' [Reconnect]') : null, ...['local', 'remote'].map((side) => {
    const pane = panel.querySelector('.sftp-' + side);
    const says = pane.querySelector('.sftp-emptyrow');
    return [pane.querySelector('.sftp-path').value, says ? says.textContent : [...pane.querySelectorAll('tr.sftp-entry')].map((r) => r.dataset.name).join()];
  })];
});
const showsPlace = (page, name, want) => soon(name, () => placeOf(page), want);
const inRow = (side, name) => `.sftp-${side} tr[data-name="${name}"]:visible`;
const listOf = (side) => `.sftp-${side} .sftp-tablewrap:visible`;
const intoDocs = async (page) => {
  await page.dblclick(inRow('remote', 'docs'));
  await page.dblclick(inRow('local', 'Documents'));
  await soon('(set-up) both sides in another folder', async () => (await placeOf(page)).slice(1), [null, DOCS_L, DOCS_R]);
};
/// The folders listed since `from`, a result of itself.
const listedIn = async (app, from = { remote: [], local: [] }) => ({
  remote: (await askedFor(app, REMOTE)).slice(from.remote.length), local: (await askedFor(app, LOCAL)).slice(from.local.length),
});
/// A file of the desktop is dragged over a point of the page ('enter') or dropped there.
const fromDesktop = (page, type, x, y) => page.evaluate((e) => window.__dragDrop({ payload: { type: e.type, paths: ['/tmp/x.txt'], position: { x: e.x * devicePixelRatio, y: e.y * devicePixelRatio } } }), { type, x, y });
const typeRemote = async (page, path) => { await page.fill('.sftp-remote .sftp-path:visible', path); await press(page, 'Enter'); };
/// "Open files" in the menu of a server.
const openFiles = async (page, id = 's1') => {
  const more = `.server-row[data-id="${id}"] .server-row-more`;
  if (!await page.isVisible(more)) await page.click(navBtn('connect'));
  await page.click(more);
  await page.click('#keyConnectMenu .ctx-item:has-text("Open files")');
};
/// How many tabs there are, and how often a session and SFTP were asked for.
const spent = async (app) => [await app.page.evaluate(() => state.sessions.size), await app.count('terminal_connect'), await app.count('sftp_open')];
/// The folders that were stored, as [key, folder], once a write would have come.
const FOLDER_WAIT_MS = 1300;
const stored = async (app) => {
  await afterScheduledTimers(app.page, FOLDER_WAIT_MS);
  return (await app.calls('settings_set')).filter((c) => /^sftp(Local|Remote)Dir:/.test(c.args.key)).map((c) => [c.args.key, c.args.value]);
};
/// What the log says about a folder in which a side should begin.
const goneLines = async (page) => (await logOf(page, await page.evaluate(() => state.activeTabId))).filter((l) => / is not available, showing /.test(l));
/// A reply of the backend from now on: a value, or the words of an error.
const replies = (page, cmd, value) => page.evaluate(([c, v]) => { window.__replies[c] = v; }, [cmd, value]);
const refuses = (page, cmd, words) => page.evaluate(([c, w]) => { window.__was = window.__was || {}; window.__was[c] = window.__replies[c]; window.__replies[c] = { $reject: w }; }, [cmd, words]);
const answers = (page, cmd) => page.evaluate((c) => { window.__replies[c] = window.__was[c]; }, cmd);

/// Reconnect and Restart: the mode and both folders are as they were.
async function scenarioReconnect(browser, server) {
  for (const mode of ['sftp', 'split', 'ssh']) {
    await withCuts(browser, server, `Reconnect in ${mode}`, async (app) => {
      const { page } = app;
      await connect(page);
      await intoDocs(page);
      await page.click(modeBtn(mode));
      const [there, gone] = mode === 'ssh' ? [['ssh'], ['ssh']] : [[mode, null, DOCS_L, DOCS_R], [mode, OFFLINE, DOCS_L, cutOff(DOCS_R)]];
      const back = mode === 'ssh' ? '#termReconnectBtn' : RECONNECT;
      await showsPlace(page, '(set-up) the tab', there);
      await replies(page, 'sftp_open', { ok: true, cwd: '/srv' });
      for (const how of ['Reconnect', 'Restart']) {
        const [listed, opened] = [await listedIn(app), await app.count('sftp_open')];
        if (how === 'Reconnect') {
          await cut(page);
          await showsPlace(page, 'without its session the tab stays where it is, and names the folder that Reconnect goes back to', gone);
          await page.click(back);
        } else {
          await page.evaluate(() => { reconnectActiveTab(); });
          yes('(set-up) a restart asks', await answerConfirm(page, 'ok'));
        }
        const session = how === 'Reconnect' ? 'conn-2' : 'conn-3';
        await soon(`(set-up) ${how} gives another session`, () => page.evaluate(() => window.tabRecord(state.activeTabId).sessionId), session);
        if (mode === 'ssh') {
          await afterScheduledTimers(page, 200);
          check('Shell stays Shell, and opens no files', [await placeOf(page), await app.count('sftp_open')], [there, opened]);
          await page.click(modeBtn('sftp'));
        }
        await showsPlace(page, `after ${how} the files are in both folders, though this session starts in another one`, mode === 'ssh' ? ['sftp', null, DOCS_L, DOCS_R] : there);
        await afterScheduledTimers(page, 200);
        check('each side was listed once, by the new session', [await listedIn(app, listed), (await app.calls('sftp_list_dir')).pop().args.sessionId, (await app.calls('sftp_open')).slice(opened).map((c) => c.args.sessionId)],
          [{ remote: ['/home/u/docs'], local: ['/home/me/Documents'] }, session, [session]]);
        if (mode === 'ssh') await page.click(modeBtn('ssh'));
      }
      check('without a message', await toasts(page), []);
    });
  }
}

/// Without a connection nothing goes to the server, whatever is tried.
async function scenarioOffline(browser, server) {
  /// The commands sent since call number `from`, each once, but for what the
  /// terminal and the list of transfers ask by themselves.
  const sentSince = async (app, from) => [...new Set((await app.calls()).slice(from).map((c) => c.cmd))].filter((c) => !/^terminal_|^sftp_queue_list$/.test(c));
  const offItems = (page) => page.evaluate(() => [...document.querySelectorAll('#keyConnectMenu .ctx-item:disabled')].map((n) => n.textContent.trim()));

  for (const mode of ['sftp', 'split']) {
    await withCuts(browser, server, `everything tried in ${mode} without a connection`, async (app) => {
      const { page } = app;
      await connect(page, WEB, mode);
      for (const name of ['compare', 'sync', 'search']) await page.click(tool(name));
      const tinted = () => page.evaluate(() => document.querySelectorAll('tr[class*="sftp-cmp-"]').length);
      yes('(set-up) the comparison shows', await tinted() > 0);
      await cut(page);
      await showsPlace(page, '(set-up) the connection has ended', [mode, OFFLINE, HOME_L, cutOff(HOME_R)]);
      check('no row is compared, both sides do not move together, and the search is closed', [await tinted(), await isOn(page, 'compare'), await isOn(page, 'sync'), await page.isVisible('.sftp-searchbar')], [0, true, false, false]);
      check('the buttons for the server are off', await page.evaluate(() => [...document.querySelectorAll('.sftp-toolbar .sftp-tb:disabled')].map((b) => b.textContent)), ['Queue', 'Pause', 'Disconnect', 'Compare', 'Sync', 'Search', 'Bookmarks']);

      const from = (await app.calls()).length;
      const pane = await page.locator('.sftp-remote:visible').boundingBox();
      const spot = (x, y) => [pane.x + pane.width * x, pane.y + pane.height * y];
      for (const at of [[0.5, 0.05], [0.95, 0.05], [0.3, 0.2], [0.5, 0.6]].map((p) => spot(...p))) {
        await page.mouse.dblclick(...at);
        await page.mouse.click(...at, { button: 'right' });
        check('a click on the remote side opens nothing, and gives it no focus', [await menuItems(page), await page.evaluate(() => !!document.activeElement.closest('.sftp-remote'))], [null, false]);
      }
      await page.click(inRow('local', 'b.txt'));
      await press(page, 'Enter', 'Alt+ArrowDown', 'Control+o', 'Control+y', 'F3', 'F5', 'F6', 'F7');
      const [x, y] = spot(0.5, 0.5);
      await mouseDrag(page, await centreOf(page, '.sftp-local tr[data-name="b.txt"]'), { x, y });
      await fromDesktop(page, 'enter', x, y);
      check('a file dragged in from the desktop is not invited', await page.isVisible('.sftp-drop-hint'), false);
      await fromDesktop(page, 'drop', x, y);
      await page.click(tool('more'));
      check('what More has for the server is off', await offItems(page), ['Upload files...', 'New folder on the server...', 'New file on the server...']);
      await press(page, 'Escape');
      await page.click(inRow('local', 'b.txt'), { button: 'right' });
      check('so is the Upload of a local file', await offItems(page), ['Upload']);
      await press(page, 'Escape');
      await afterScheduledTimers(page, 200);
      check('all of that asked only this computer for a folder', await sentSince(app, from), ['sftp_local_list']);
      check('and an upload says why it does nothing', [...new Set(await toasts(page))], ['Not connected.']);
      check('the comparison is as it was, and nothing else is on', [await isOn(page, 'compare'), await isOn(page, 'sync'), await page.isVisible('.sftp-searchbar')], [true, false, false]);
      await page.click(tool('local'));
      await press(page, 'Control+f');
      check('with the local side closed there is no list to filter', await page.evaluate(() => [...document.querySelectorAll('.sftp-filterbar')].filter((n) => !n.hidden).length), 0);
      await page.click(tool('local'));
      await clearToasts(page);
      await page.click(RECONNECT);
      await showsPlace(page, '(set-up) connected again', [mode, null, HOME_L, HOME_R]);
      check('a message says that both sides do not move together any more', await toasts(page), ['Synchronized browsing is off: it ended with the connection.']);
      yes('the rows are compared again', await tinted() > 0);
      await clearToasts(page);
      await cut(page);
      await page.click(RECONNECT);
      await showsPlace(page, '(set-up) and once more', [mode, null, HOME_L, HOME_R]);
      check('without that message, for they did not', await toasts(page), []);
    });
  }

  // What was open when the connection ended.
  await withCuts(browser, server, 'a menu or a question left open', async (app) => {
    const { page } = app;
    const db = await connect(page, DB);
    await page.evaluate((t) => refreshSftpPanel(t, { path: '/srv' }), db);
    await connect(page);
    await replies(page, 'system_pick_files', { canceled: false, paths: ['/tmp/x.txt'] });
    await replies(page, 'system_pick_save_path', { canceled: false, path: '/home/me/x.txt' });
    const file = () => page.click(inRow('remote', 'a.txt'), { button: 'right' });
    const folder = () => page.click(inRow('remote', 'docs'), { button: 'right' });
    const empty = async () => { const r = await page.locator(listOf('remote')).boundingBox(); await page.mouse.click(r.x + 100, r.y + r.height - 40, { button: 'right' }); };
    const more = () => page.click(tool('more'));
    const local = () => page.click(inRow('local', 'b.txt'), { button: 'right' });
    const said = async () => [...new Set([...await toasts(page), ...await page.evaluate(() => [...document.querySelectorAll('#chmodHint')].filter((n) => n.getClientRects().length).map((n) => n.textContent))])];
    const CHANGED = 'The connection changed while the dialog was open - nothing was done. Try again.';
    /// Answer what the item asks, if it does.
    const answer = async () => {
      if (await page.isVisible('#promptModal')) { await page.fill('#promptInput', '/srv'); await press(page, 'Enter'); }
      if (await page.isVisible('#deleteModal')) await page.click('#deleteYesBtn');
    };
    /// What was sent about a session since call number `from`, but for that of the other tab.
    const sentHere = async (from) => (await app.calls()).slice(from).filter((c) => ['sessionId', 'fromSessionId'].some((k) => c.args && k in c.args && c.args[k] !== 'conn-1')).map((c) => c.cmd);
    const again = async () => {
      await page.click(RECONNECT);
      await showsPlace(page, '(set-up) connected again', ['sftp', null, HOME_L, HOME_R]);
      await clearToasts(page);
    };
    for (const [where, open, labels, says = 'Not connected.'] of [
      ['a file', file, ['Download', 'Download as...', 'Open with system app', 'Rename...', 'Send to ' + inText('db-1')]],
      ['a file', file, ['File permissions...'], `Could not read the current permissions of ${inText('/home/u/a.txt')}: Not connected.`],
      ['a file', file, ['Move to...', 'Delete'], CHANGED],
      ['a folder', folder, ['Calculate size'], null],
      ['the empty space', empty, ['Upload...', 'New folder...', 'New file...']],
      ['More', more, ['Upload files...', 'New folder on the server...']],
      ['a local file', local, ['Upload']],
    ]) {
      for (const label of labels) {
        await open();
        await cut(page);
        const from = (await app.calls()).length;
        yes(`(set-up) the menu of ${where} is still there`, await clickMenuItem(page, label));
        await answer();
        if (says) await soon(`${label}: it says why it does nothing`, said, [says]);
        await afterScheduledTimers(page, 100);
        check(`${label}: nothing went to this server`, await sentHere(from), []);
        await press(page, 'Escape');
        await again();
      }
    }
    for (const [what, key] of [['a new name', 'F2'], ['a delete', 'Delete']]) {
      await page.click(inRow('remote', 'a.txt'));
      await press(page, key);
      yes(`(set-up) ${key} asks`, await page.isVisible('#promptModal') || await page.isVisible('#deleteModal'));
      await cut(page);
      const from = (await app.calls()).length;
      await answer();
      await soon(`${what}, answered when the connection has ended, is not carried out`, async () => [await said(), await sentHere(from)], [[CHANGED], []]);
      await again();
    }
    // "Send to", when it is the other server that is gone.
    await file();
    await cut(page, db);
    yes('(set-up) the menu of a file is still there', await clickMenuItem(page, 'Send to ' + inText('db-1')));
    await soon('a file for another server that is gone is not sent either', async () => [await said(), await app.count('sftp_server_copy')], [['Not connected.'], 0]);
  });
}

/// The local side goes on working without a connection.
async function scenarioLocalAlone(browser, server) {
  for (const mode of ['sftp', 'split']) {
    await withCuts(browser, server, `the local side alone in ${mode}`, async (app) => {
      const { page } = app;
      await liveDisk(page);
      await connect(page, WEB, mode);
      await page.focus(listOf('remote'));
      await cut(page);
      const inUse = () => page.evaluate(() => [document.querySelector('.sftp-panel').classList.contains('local-used'),
        [...document.querySelectorAll('.sftp-filterbar')].filter((n) => n.getClientRects().length).map((n) => !!n.closest('.sftp-local'))]);
      await soon('it is the side in use, though the remote one was used last', inUse, [true, []]);
      await page.click(tool('filter'));
      check('so Filter opens there', await inUse(), [true, [true]]);
      await page.click(tool('filter'));
      const local = async () => (await placeOf(page))[2];
      const from = (await app.calls()).length;
      await page.dblclick(inRow('local', 'Documents'));
      await soon('a folder opens', local, DOCS_L);
      await press(page, 'Backspace');
      await soon('and the one above', local, HOME_L);
      await page.click('.sftp-local th[data-sort="name"]:visible');
      await soon('it is sorted the other way round', local, ['/home/me', 'b.txt,.hidden,Documents']);
      await page.click('.sftp-local th[data-sort="name"]:visible');
      await page.focus(listOf('local'));
      await press(page, 'Control+f');
      await page.keyboard.type('b.');
      await soon('it is filtered', local, ['/home/me', 'b.txt']);
      await press(page, 'Escape');
      await soon('(set-up) and not any more', local, HOME_L);
      await page.click(tool('hidden'));
      await soon('hidden files go', local, ['/home/me', 'Documents,b.txt']);
      await page.click(tool('hidden'));
      await soon('and come back', local, HOME_L);
      await page.click(inRow('local', 'b.txt'));
      await press(page, 'F2');
      yes('(set-up) F2 asks for a name', await waitVisible(page, '#promptModal'));
      await page.fill('#promptInput', 'c.txt');
      await press(page, 'Enter');
      await soon('a file is renamed', local, ['/home/me', 'Documents,.hidden,c.txt']);
      await page.click(inRow('local', 'c.txt'));
      await press(page, 'Delete');
      yes('(set-up) Delete asks', await waitVisible(page, '#deleteModal'));
      await page.click('#deleteYesBtn');
      await soon('and deleted', local, ['/home/me', 'Documents,.hidden']);
      await page.evaluate(() => { window.__fs.local['/home/me'].push(window.__fs.entry('late.txt')); });
      await press(page, 'F5');
      await soon('F5 finds a new one', local, ['/home/me', 'Documents,.hidden,late.txt']);
      await page.evaluate(() => { window.__fs.local['/home/me'].push(window.__fs.entry('later.txt')); });
      await page.click(tool('refresh'));
      await soon('so does Refresh', local, ['/home/me', 'Documents,.hidden,late.txt,later.txt']);
      for (const at of ['.sftp-tb-hidden:visible', RECONNECT]) {
        await page.focus(at);
        await press(page, 'F6');
        check('F6 goes to its path box', await page.evaluate(() => document.activeElement.matches('.sftp-local .sftp-path')), true);
        await press(page, 'F7');
        check('F7 to its list', await focusOf(page), 'local list');
      }
      check('without a message but for these two', (await toasts(page)).filter((t) => !/^(Renamed|Delet)/.test(t)), []);
      check('nothing went to a server', (await app.calls()).slice(from).filter((c) => /^sftp_(?!local_|queue_list)/.test(c.cmd)).map((c) => c.cmd), []);
    });
  }
}

/// Without a connection a way out is on screen, whatever the size of the parts.
async function scenarioWayOut(browser, server) {
  /// Whether each of these is whole and can be clicked: the line, its button, and the
  /// switch to Shell.
  const inSight = (page) => page.evaluate(() => ['.sftp-offline', '.sftp-offline button', '#termModeSeg [data-mode="ssh"]'].map((sel) => {
    const n = [...document.querySelectorAll(sel)].find((x) => x.getClientRects().length);
    if (!n) return sel + ' is not there';
    const r = n.getBoundingClientRect();
    if (r.left < 0 || r.top < 0 || r.right > innerWidth || r.bottom > innerHeight) return sel + ' is out of the window';
    return [r.left + 3, r.right - 3].every((x) => [r.top + 3, r.bottom - 3].every((y) => n.contains(document.elementFromPoint(x, y)))) || sel + ' is covered';
  }));
  const inMenuOfTerminal = async (page) => {
    await page.click('#terminalBody', { button: 'right' });
    const can = await page.evaluate(() => ![...document.querySelectorAll('#keyConnectMenu .ctx-item')].find((n) => n.textContent.trim() === 'Open file browser').disabled);
    await press(page, 'Escape');
    return can;
  };
  for (const mode of ['sftp', 'split']) {
    await withCuts(browser, server, `the way out of ${mode}`, async (app) => {
      const { page } = app;
      await connect(page, WEB, mode);
      await refuses(page, 'terminal_connect', 'Authentication failed: the server did not accept the key, and there is no other way to log in for this server');
      await cut(page);
      await page.click(RECONNECT); // a line that is longer than most windows
      await soon('(set-up) an attempt failed', async () => /^Disconnected: Auth.*\[Reconnect\]$/.test((await placeOf(page))[1]), true);
      for (const [w, h] of [[1100, 720], [880, 560], [440, 280]]) {
        await resize(page, w, h);
        await clearToasts(page);
        for (const [sides, key] of [['both sides', null], ['a narrow local side', 'Home'], ['a wide local side', 'End']]) {
          if (key) { await page.focus('.sftp-splitter:visible'); await press(page, key); }
          await page.evaluate(() => { for (const p of document.querySelectorAll('.sftp-panel')) p.scrollTop = 0; }); // in the smallest window Split scrolls to the splitter
          check(`${w}x${h}, ${sides}: the line, Reconnect and Shell are whole`, await inSight(page), [true, true, true]);
        }
        await page.click(tool('local'));
        check(`${w}x${h}, the local side closed: they are too`, await inSight(page), [true, true, true]);
        await page.click(tool('local'));
      }
      await resize(page, 1100, 720);
      const term = () => page.evaluate(() => document.getElementById('terminalBody').getClientRects().length > 0);
      await page.click(modeBtn('ssh'));
      await soon('Shell shows the terminal, and Reconnect in the header', async () => [await placeOf(page), await frameOf(page), await term(), await page.isVisible('#termReconnectBtn')], [['ssh'], IN_APP, true, true]);
      check('the menu of the terminal has the way back too', await inMenuOfTerminal(page), true);
      await page.click(modeBtn(mode));
      await soon('and the files come back', async () => [(await placeOf(page))[0], (await placeOf(page))[2], await frameOf(page), await toasts(page)], [mode, HOME_L, mode === 'sftp' ? IN_FILES : IN_SPLIT, []]);
      await answers(page, 'terminal_connect');
      await page.click(RECONNECT);
      await showsPlace(page, 'from where Reconnect works', [mode, null, HOME_L, HOME_R]);
    });
  }
  await withCuts(browser, server, 'a tab that never had files', async (app) => {
    const { page } = app;
    await connect(page, WEB, 'ssh');
    check('(set-up) with a session it has the switch', await page.isVisible('#termModeSeg'), true);
    await cut(page);
    await soon('without one it has none: there are no files to show', () => page.isVisible('#termModeSeg'), false);
    check('nor does the menu of the terminal offer any', await inMenuOfTerminal(page), false);
  });
}

/// What the line says, and where the keyboard is when a connection ends and comes back.
async function scenarioLine(browser, server) {
  const [onLine, reconnect] = ['sftp-offline', 'primary-btn']; // focusOf: the line, and its button
  await withCuts(browser, server, 'what the line says', async (app) => {
    const { page } = app;
    const line = async () => [...(await placeOf(page)).slice(1, 2), await focusOf(page)];
    const connected = () => showsPlace(page, 'connected: no line', ['sftp', null, HOME_L, HOME_R]);
    const title = () => page.evaluate(() => document.querySelector('.sftp-offline-text').title);
    /// The colour of the address in the header.
    const address = () => page.evaluate(() => {
      const [r, g, b] = getComputedStyle(document.getElementById('termBadge')).color.match(/\d+/g).map(Number);
      return g - r > 60 && g - b > 40 ? 'green' : Math.max(r, g, b) - Math.min(r, g, b) < 40 ? 'grey' : [r, g, b];
    });
    await page.click(navBtn('connect'));
    await page.click('.server-row[data-id="s1"]');
    check('the address of a server in the header is grey without a tab', [await page.textContent('#termBadge'), await address()], ['10.0.0.1:22', 'grey']);
    await connect(page);
    await connected();
    check('and green with a connection', await address(), 'green');
    await page.focus(listOf('remote'));
    await cut(page);
    await soon('the connection ended: the line says why, and has the keyboard', line, [OFFLINE, onLine]);
    check('the address is grey', await address(), 'grey');
    await press(page, 'a', 'Space', 'Enter');
    await afterScheduledTimers(page, 100);
    check('what the user goes on typing does not press Reconnect', [await line(), await app.count('terminal_connect')], [[OFFLINE, onLine], 1]);
    await refuses(page, 'terminal_connect', 'Connection refused (os error 111)');
    await press(page, 'Tab');
    check('Tab goes to it', await focusOf(page), reconnect);
    await press(page, 'Enter');
    const REFUSED = 'Disconnected: Connection refused (os error 111)';
    await soon('it cannot be made again: the line says why, and the keyboard can try once more', line, [REFUSED + ' [Reconnect]', reconnect]);
    check('all of it is in the tooltip', await title(), REFUSED);
    await answers(page, 'terminal_connect');
    await hold(page, 'terminal_connect');
    await press(page, 'Enter');
    await soon('while it is made there is nothing to press', async () => (await line())[0], ON_THE_WAY);
    check('and the address is still grey', await address(), 'grey');
    await letGo(page, 'terminal_connect');
    await connected();
    check('then green again', await address(), 'green');
    await cut(page);
    await soon('it ended again: the old reason is not there', line, [OFFLINE, onLine]);

    await hold(page, 'terminal_connect');
    await press(page, 'Tab', 'Enter');
    await soon('(set-up) it connects', async () => (await line())[0], ON_THE_WAY);
    await page.click('#termCancelBtn');
    await soon('Cancel in the header', line, [GIVEN_UP, reconnect]);
    await letGo(page, 'terminal_connect');
    await afterScheduledTimers(page, 100);
    check('the session that was given up changes nothing when it comes', await line(), [GIVEN_UP, reconnect]);

    await page.evaluate(() => { Object.assign(state.servers.find((s) => s.id === 's1'), { authMethod: 'password', hasSavedPassword: false }); });
    await press(page, 'Enter');
    yes('(set-up) it asks for the password', await focusIs(page, 'connectPwInput'));
    await press(page, 'Escape');
    await soon('a password that is not given', line, [GIVEN_UP, reconnect]);
    await press(page, 'Enter');
    yes('(set-up) it asks again', await focusIs(page, 'connectPwInput'));
    await page.fill('#connectPwInput', 'x');
    await press(page, 'Enter');
    await connected();
  });

  // [where the focus is, where it is without a connection, where after Reconnect in Files]
  const PLACES_OF_FOCUS = [
    ['the local list', listOf('local'), 'local list', 'local list'],
    ['the local path box', '.sftp-local .sftp-path:visible', 'sftpLocalPath', 'local list'],
    ['the remote list', listOf('remote'), onLine, 'remote list'],
    ['the remote path box', '.sftp-remote .sftp-path:visible', onLine, 'remote list'],
    ['Disconnect', '.sftp-tb-disconnect:visible', onLine, 'remote list'],
  ];
  for (const mode of ['sftp', 'split']) {
    await withCuts(browser, server, `the focus in ${mode}`, async (app) => {
      const { page } = app;
      await connect(page, WEB, mode);
      const terminal = 'xterm-helper-textarea';
      const again = async (want) => {
        await page.focus(RECONNECT);
        await press(page, 'Enter');
        await showsPlace(page, '(set-up) connected again', [mode, null, HOME_L, HOME_R]);
        await soon('after Reconnect it is in ' + (want === terminal ? 'the terminal' : `the ${want}, used last`), () => focusOf(page), want);
      };
      await cut(page);
      await hold(page, 'terminal_connect');
      await page.click(RECONNECT);
      await afterScheduledTimers(page, 100); // the terminal has had its turn
      await page.click(inRow('local', 'b.txt'));
      await letGo(page, 'terminal_connect');
      await showsPlace(page, '(set-up) connected again', [mode, null, HOME_L, HOME_R]);
      await afterScheduledTimers(page, 200);
      check('who works on the local side while it connects keeps the keyboard there', await focusOf(page), 'local list');

      await page.focus(listOf('remote'));
      for (const [what, sel, off, on] of [...PLACES_OF_FOCUS, ...mode === 'split' ? [['the terminal', '.xterm-helper-textarea:visible', terminal]] : []]) {
        await page.focus(sel);
        await cut(page);
        await soon(`the connection ends with the focus in ${what}`, async () => (await focusOf(page)).replace(/-tab-.*/, ''), off);
        await again(mode === 'split' ? terminal : on);
        await page.focus(listOf('remote'));
      }
      for (const [what, open, there] of [
        ['a new name is asked for', async () => { await page.click(inRow('remote', 'a.txt')); await press(page, 'F2'); }, () => focusIs(page, 'promptInput')],
        ['a delete is asked about', async () => { await page.click(inRow('remote', 'a.txt')); await press(page, 'Delete'); }, () => focusIs(page, 'deleteCancelBtn')],
        ['the menu of a remote file is open', () => page.click(inRow('remote', 'a.txt'), { button: 'right' }), async () => (await menuItems(page)) !== null],
        // The click beside its controls takes the focus from its search.
        ['the drawer of the servers is open', async () => { await page.focus(listOf('remote')); await press(page, 'Control+2'); await page.click('#serverCol .server-list-head', { position: { x: 5, y: 5 } }); }, () => page.evaluate(() => serverDrawerOpen())],
      ]) {
        await open();
        yes(`(set-up) ${what}`, await there());
        await cut(page);
        await afterScheduledTimers(page, 100);
        yes(`${what}: that stays when the connection ends`, await there());
        await press(page, 'Escape');
        await soon('after Escape the focus is on the line', () => focusOf(page), onLine);
        await again(mode === 'split' ? terminal : 'remote list');
      }
    });
  }
}

/// The transfers without a connection: what is selected, the menu, the buttons, and where
/// the keyboard is when the last one is gone.
async function scenarioOfflineTransfers(browser, server) {
  for (const mode of ['sftp', 'split']) {
    await withCuts(browser, server, `transfers without a connection in ${mode}`, async (app) => {
      const { page } = app;
      await connect(page, WEB, mode);
      await serveTransfers(page, ...SOME());
      await manyRowsInView(page);
      await page.focus(listOf('remote'));
      await transferClick(page, 'f1');
      for (const name of ['f3', 'f6']) await transferClick(page, name, { modifiers: ['Control'] });
      const now = async () => [(await selectedTransfers(page)).sort(), await framedTransfer(page), await focusOf(page)];
      await cut(page);
      await drawn(page);
      check('the connection ends: the same files are selected, and the keyboard stays with them', await now(), [['f1', 'f3', 'f6'], 'f6', 'sftpQueueList']);
      for (const id of [1, 2]) await transferIs(page, id, { state: 'failed', endedAt: 20 + id, error: 'Session closed.' });
      check('those that ran fail, and leave the selection', [await now(), await queueRowNames(page)], [[['f3', 'f6'], 'f6', 'sftpQueueList'], ['f3', 'f4', 'f5', 'f6', 'f7']]);
      await transferClick(page, 'f6', { button: 'right' });
      check('the menu offers no Resume', await transferMenu(page), ['Pause 1 transfer', 'Resume 1 transfer (off)', 'Remove 2 transfers', '-', 'Cancel all']);

      await showQueueTab(page, 'failed');
      await transferButtonAll(page, 'Retry all');
      await chooseTransferItem(page, 'f1', 'Retry');
      check('Retry all, and Retry of one, say what they need and send nothing', [await toasts(page), await app.count('sftp_queue_retry')],
        [['Those failed transfers need a reconnect first.', `Reconnect to "${inText('web-1')}" to retry.`], 0]);
      await keys(page, 'Delete');
      check('Delete takes a failed one off the list', [await queueRowNames(page), (await now())[2]], [['f2', 'f11', 'f12', 'f13', 'f15', 'f14'], 'sftpQueueList']);
      await showQueueTab(page, 'queued');
      await transferClick(page, 'f3');
      await transferClick(page, 'f5', { modifiers: ['Shift'] });
      await keys(page, 'Delete');
      await answer(page);
      check('and three that wait, after its question', [await queueRowNames(page), await now()], [['f6', 'f7'], [[], 'f6', 'sftpQueueList']]);
      await transferButtonAll(page, 'Cancel all');
      await answer(page);
      check('Cancel all empties the queue, and the keyboard stays in the transfers', [await queueRowNames(page), await focusOf(page)], [[], 'sftpQueueList']);

      const removeAll = async () => { await page.focus('#sftpQueueList'); await keys(page, 'Control+a', 'Delete'); if (await asks(page)) await answer(page); };
      for (const tab of ['failed', 'done']) { await showQueueTab(page, tab); await removeAll(); }
      check('when the last one is gone it is on the line, for the remote side was used last', [await focusOf(page), await page.isVisible('#sftpQueueList')], ['sftp-offline', false]);
      const marked = () => page.evaluate(() => [String(getSelection()), [...document.querySelectorAll('.sftp-panel tr.selected')].map((r) => r.dataset.name)]);
      await keys(page, 'Control+a');
      check('there Ctrl+A selects the local files, not the text of the page', await marked(), ['', ['Documents', '.hidden', 'b.txt']]);

      await hold(page, 'terminal_connect');
      await page.click(RECONNECT);
      await soon('(set-up) it connects', async () => (await placeOf(page))[1], ON_THE_WAY);
      await page.evaluate((all) => window.__transfers.add(all), FILES(31, 32, 'queued'));
      await drawn(page);
      await removeAll();
      check('nor is it lost while the tab connects', [await queueRowNames(page), await focusOf(page)], [[], 'sftp-offline coming']);
      await letGo(page, 'terminal_connect');
      await showsPlace(page, '(set-up) connected again', [mode, null, HOME_L, HOME_R]);
      if (mode === 'sftp') await soon('then it is in the list used last', () => focusOf(page), 'remote list');
    });
  }
}

/// "Open files" of a server: the files at once, in the session that there is.
async function scenarioOpenFiles(browser, server) {
  await withCuts(browser, server, 'Open files', async (app) => {
    const { page } = app;
    await page.click(navBtn('connect'));
    await page.click('.server-row[data-id="s1"]', { button: 'right' });
    check('it is in the menu of a right click', (await menuItems(page)).slice(0, 2), ['Connect', 'Open files']);
    await press(page, 'Escape');
    await page.click('.server-row[data-id="s1"] .server-row-more');
    check('and in that of the button', (await menuItems(page)).slice(0, 2), ['Connect', 'Open files']);
    await press(page, 'Escape');

    await page.evaluate((j) => { window.__fs.queue = [j]; }, JOB(1, 'of-before.bin', 'paused', { sessionId: null, serverId: 's1', serverName: 'web-1' }));
    await hold(page, 'terminal_connect');
    await openFiles(page);
    await showsPlace(page, 'the files are there before the connection, and the local side can be used', ['sftp', ON_THE_WAY, HOME_L, ['', 'Not connected.']]);
    await soon('in their frame, with Cancel', async () => [await frameOf(page), await page.isVisible('#termCancelBtn')], [IN_FILES, true]);
    await soon('and with the transfers of before', () => queueRowNames(page), ['of-before.bin']);
    await page.dblclick(inRow('local', 'Documents'));
    await showsPlace(page, 'a local folder opens meanwhile', ['sftp', ON_THE_WAY, DOCS_L, ['', 'Not connected.']]);
    await openFiles(page);
    await letGo(page, 'terminal_connect');
    await showsPlace(page, 'connected, the remote side comes, and the local side stays where it is', ['sftp', null, DOCS_L, HOME_R]);
    check('asked for twice, it is one tab with one session', await spent(app), [1, 1, 1]);

    await page.click(modeBtn('ssh'));
    await openFiles(page);
    await showsPlace(page, 'from Shell it goes to the files of the open session', ['sftp', null, DOCS_L, HOME_R]);
    await page.click(modeBtn('split'));
    await openFiles(page);
    await soon('a tab in Split stays in Split', async () => [(await placeOf(page))[0], await page.evaluate(() => serverDrawerOpen())], ['split', false]);
    check('no tab and no session more', await spent(app), [1, 1, 1]);

    await page.click(modeBtn('ssh'));
    const files = await connect(page, WEB, 'sftp');
    const [shell] = [await connect(page, WEB, 'ssh'), await connect(page, DB, 'ssh')];
    await openFiles(page);
    await soon('of three sessions of the server it takes the one that shows its files', () => page.evaluate(() => state.activeTabId), files);
    check('(set-up) four tabs', await spent(app), [4, 4, 2]);
    await page.evaluate((t) => activateSessionTab(t), shell);
    await openFiles(page);
    await soon('but the one in front stays there', () => page.evaluate(() => [state.activeTabId, state.sessions.get(state.activeTabId).mode]), [shell, 'sftp']);
    check('without a message', await toasts(page), []);
  });

  await withCuts(browser, server, 'Open files, and Shell or the end meanwhile', async (app) => {
    const { page } = app;
    await page.click(navBtn('connect'));
    await hold(page, 'terminal_connect');
    await openFiles(page);
    await page.click(modeBtn('ssh'));
    await letGo(page, 'terminal_connect');
    await soon('(set-up) it is connected', () => page.evaluate(() => window.tabSessionLive(state.activeTabId)), true);
    await afterScheduledTimers(page, 100);
    check('Shell, pressed while it connects, stays', [await placeOf(page), await spent(app)], [['ssh'], [1, 1, 0]]);
    await page.evaluate((t) => closeSessionTab(t, { skipConfirm: true }), await page.evaluate(() => state.activeTabId));

    await hold(page, 'terminal_connect');
    await page.click('.server-row[data-id="s1"] .server-row-more');
    await clickMenuItem(page, 'Connect');
    await soon('(set-up) a tab that Connect began', () => spent(app), [1, 2, 0]);
    await openFiles(page);
    await soon('goes on to the files', () => placeOf(page), ['sftp', ON_THE_WAY, HOME_L, ['', 'Not connected.']]);
    await letGo(page, 'terminal_connect');
    await showsPlace(page, 'when it is connected', ['sftp', null, HOME_L, HOME_R]);
    check('in one tab', await spent(app), [1, 2, 1]);

    await cut(page);
    await openFiles(page);
    await showsPlace(page, 'beside a tab that lost its connection it opens a new one, as Connect does', ['sftp', null, HOME_L, HOME_R]);
    check('that one waits for Reconnect', await spent(app), [2, 3, 2]);
    check('and the list of servers says that a session is open', await page.evaluate(() => ['.server-dot', '.server-go'].map((s) => document.querySelector('.server-row[data-id="s1"] ' + s).title)), ['Session open', 'Switch to the open session']);

    await page.evaluate(() => { Object.assign(state.servers.find((s) => s.id === 's2'), { authMethod: 'password', hasSavedPassword: false }); });
    await openFiles(page, 's2');
    yes('(set-up) a server that asks for a password', await focusIs(page, 'connectPwInput'));
    check('(set-up) has a tab of its own', await page.evaluate(() => state.sessions.size), 3);
    await press(page, 'Escape');
    await soon('Escape there takes the tab away', () => spent(app), [2, 3, 2]);
  });

  // The server has no SFTP.
  const NO_SFTP = 'The server refused the sftp subsystem.';
  await withCuts(browser, server, 'Open files of a server without SFTP', async (app) => {
    const { page } = app;
    await page.click(navBtn('connect'));
    await refuses(page, 'sftp_open', NO_SFTP);
    await openFiles(page);
    await soon('it ends in the shell, with the reason', async () => [await placeOf(page), await frameOf(page), await toasts(page)], [['ssh'], IN_APP, [NO_SFTP]]);
    await clearToasts(page);
    await answers(page, 'sftp_open');
    await page.click(modeBtn('sftp'));
    await showsPlace(page, '(set-up) it has it now', ['sftp', null, HOME_L, HOME_R]);
    await cut(page);
    await refuses(page, 'sftp_open', NO_SFTP);
    await page.click(RECONNECT);
    await soon('Reconnect ends there too when it is gone again', async () => [await placeOf(page), await frameOf(page), await toasts(page)], [['ssh'], IN_APP, [NO_SFTP]]);
  });
}

/// The folders last used on a server are kept, and its next session begins there.
async function scenarioKeptFolders(browser, server) {
  const REMOTE_KEY = 'sftpRemoteDir:s1';
  const LOCAL_KEY = 'sftpLocalDir:s1';
  await withCuts(browser, server, 'the folders of a server', async (app) => {
    const { page } = app;
    const id = await connect(page);
    await press(page, 'F5');
    await page.click(tool('local'));
    await page.click(tool('local'));
    const listed = async () => (await listedIn(app)).remote.length;
    const before = await listed();
    await emitJobs(page, [JOB(1, 'a.txt', 'done', { kind: 'upload', sessionId: 'conn-1', remotePath: '/home/u/a.txt', bytesDone: 1000 })]);
    await soon('(set-up) a transfer that ended has the folder listed again', async () => await listed() > before, true, 4000);
    check('opening the files, F5 and a transfer store no folder', await stored(app), []);

    await page.evaluate(async (t) => {
      for (const p of ['/home', '/', '/srv', '/home/u', '/home/u/docs']) await refreshSftpPanel(t, { path: p });
      for (const p of ['/home', '/', '/home/me/Documents/sub', '/home/me/Documents']) await sftpLocalNavigate(t, p);
    }, id);
    await connect(page, WEB);
    await showsPlace(page, 'a second tab of the server begins in the last folders at once', ['sftp', null, DOCS_L, DOCS_R]);
    const last = Object.entries(KEPT);
    check('nine steps are one write for each side, of the last one', (await stored(app)).sort(), last.sort());

    await replies(page, 'sftp_bookmarks_list', { ok: true, bookmarks: [{ name: 'both', remotePath: '/home', localPath: '/home/me/Documents/sub' }] });
    const kept = () => page.evaluate((keys) => keys.map((k) => state.settings[k]), [REMOTE_KEY, LOCAL_KEY]);
    const [DEEP_R, DEEP_L] = ['/home/u/docs/sub', '/home/me/Documents/sub'];
    const found = () => page.evaluate(async (path) => {
      await runSearch(state.activeTabId, 'x');
      const { searchId } = window.__calls.filter((c) => c.cmd === 'sftp_search').pop().args;
      window.__emit('sftp-search', { sessionId: 'conn-2', searchId, path, isDir: false });
      document.querySelector(`#sftpSearchResults-${state.activeTabId} .sftp-searchitem`).click();
    }, DEEP_R + '/x.txt');
    for (const [how, go, want] of [
      ['a double-click', () => page.dblclick(inRow('remote', 'sub')), [DEEP_R, '/home/me/Documents']],
      ['the way up', async () => { await page.focus(listOf('remote')); await press(page, 'Backspace'); }, ['/home/u/docs', '/home/me/Documents']],
      ['a typed path', () => typeRemote(page, '/srv'), ['/srv', '/home/me/Documents']],
      ['the drop-down', async () => { await page.click('.sftp-remote .sftp-pathmenu:visible'); await clickMenuItem(page, '/home/u/docs'); }, ['/home/u/docs', '/home/me/Documents']],
      ['a bookmark', async () => { await page.click(tool('bookmarks')); await waitVisible(page, '#keyConnectMenu'); await clickMenuItem(page, 'both'); }, ['/home', DEEP_L]],
      ['a search result', found, [DEEP_R, DEEP_L]],
      ['the way up with both sides in step', async () => { await page.click(tool('sync')); await page.focus(listOf('local')); await press(page, 'Backspace'); }, ['/home/u/docs', '/home/me/Documents']],
      ['"Home folder"', async () => { await page.click(tool('sync')); await page.click('.sftp-local .sftp-pathmenu:visible'); await clickMenuItem(page, 'Home folder'); }, ['/home/u/docs', '/home/me']],
    ]) {
      await go();
      await soon(`${how} counts`, kept, want);
    }
    await afterScheduledTimers(page, FOLDER_WAIT_MS);

    await refuses(page, 'settings_set', 'disk full');
    await page.dblclick(inRow('remote', 'sub'));
    await afterScheduledTimers(page, FOLDER_WAIT_MS);
    check('a write that is refused is one line of the log, without a message', [(await logOf(page, await page.evaluate(() => state.activeTabId))).filter((l) => /disk full/.test(l)), await toasts(page)], [['Could not remember the folder: disk full'], []]);
  });

  await withCuts(browser, server, 'a folder that is typed early', async (app) => {
    const { page } = app;
    await holdPath(page, '/home/u/docs');
    await page.click(navBtn('connect'));
    await openFiles(page);
    await soon('(set-up) the first folder is asked for', async () => (await listedIn(app)).remote, ['/home/u/docs']);
    await typeRemote(page, '/srv');
    await showsPlace(page, 'typed while the first one still loads, it is shown', ['sftp', null, DOCS_L, ['/srv', 'nas']]);
    check('and stored', await stored(app), [[REMOTE_KEY, '/srv']]);
    await letPath(page, '/home/u/docs');

    await page.evaluate(() => { window.__fs.errors['/srv'] = 'List failed: Timeout'; });
    await connect(page, WEB);
    await soon('(set-up) the first folder fails', async () => (await toasts(page)).length, 1);
    await typeRemote(page, '/home');
    await showsPlace(page, 'typed after that', ['sftp', null, DOCS_L, ['/home', 'u']]);
    check('it is stored too', (await stored(app)).pop(), [REMOTE_KEY, '/home']);
  }, { settings: KEPT });
}

/// Folders are stored for saved servers only.
async function scenarioFoldersNotKept(browser, server) {
  const QUICK = Object.assign(SERVER('quick-1', '10.0.0.7'), { host: '10.0.0.7' });
  await withCuts(browser, server, 'Quick connect without saving', async (app) => {
    const { page } = app;
    await page.evaluate((q) => state.ephemeral.set(q.id, q), QUICK);
    await connect(page, QUICK);
    await intoDocs(page);
    check('no folder is stored', [await stored(app), await page.evaluate(() => Object.keys(state.settings).filter((k) => /^sftp(Local|Remote)Dir:/.test(k)))], [[], []]);
    await cut(page);
    await page.click(RECONNECT);
    await showsPlace(page, 'though Reconnect knows them', ['sftp', null, DOCS_L, DOCS_R]);
    await page.evaluate(() => {
      const saved = { ...state.ephemeral.get('quick-1'), id: 's9', name: 'saved' };
      state.servers.push(saved);
      rebindEphemeral('quick-1', saved);
    });
    await page.focus(listOf('remote'));
    await press(page, 'Backspace');
    check('once it is saved the next step is stored, by its new id', await stored(app), [['sftpRemoteDir:s9', '/home/u']]);
  });

  await withCuts(browser, server, 'a server that is deleted', async (app) => {
    const { page } = app;
    await connect(page);
    await page.dblclick(inRow('remote', 'docs'));
    await showsPlace(page, '(set-up) one step', ['sftp', null, HOME_L, DOCS_R]);
    await replies(page, 'server_list', { servers: [DB] });
    await page.evaluate(() => loadServers());
    check('within the second after a step: nothing is stored', await stored(app), []);
    await page.dblclick(inRow('local', 'Documents'));
    await showsPlace(page, '(set-up) one more step in its tab, which is still open', ['sftp', null, DOCS_L, DOCS_R]);
    check('nor later', await stored(app), []);
  });
}

/// The folder last used can be gone.
async function scenarioGoneFolder(browser, server) {
  const GONE = 'List failed: No such file';
  const DENIED = 'List failed: Permission denied';
  const now = async (page) => [await placeOf(page), await goneLines(page), await toasts(page)];
  const fails = (page, path, words) => page.evaluate(([p, w]) => { if (w) window.__fs.errors[p] = w; else delete window.__fs.errors[p]; }, [path, words]);
  const line = (folder, start, why) => `${folder} is not available, showing ${start} instead - ${why}`;

  for (const why of [GONE, DENIED]) {
    await withCuts(browser, server, `the folder on the server: ${why}`, async (app) => {
      const { page } = app;
      await fails(page, '/home/u/docs', why);
      await connect(page);
      const text = line(inText('/home/u/docs'), inText('/home/u'), why);
      await soon('it begins in the start folder, which the log and a message say', () => now(page), [['sftp', null, DOCS_L, HOME_R], [text], [text]]);
      check('the folder is still the one that is kept', [await stored(app), await page.evaluate(() => state.settings['sftpRemoteDir:s1'])], [[], '/home/u/docs']);
      await fails(page, '/home/u/docs', null);
      await page.dblclick(inRow('remote', 'docs'));
      await showsPlace(page, '(set-up) there again', ['sftp', null, DOCS_L, DOCS_R]);
      await cut(page);
      await clearToasts(page);
      await fails(page, '/home/u/docs', why);
      await page.click(RECONNECT);
      await soon('so does a session that Reconnect made', () => now(page), [['sftp', null, DOCS_L, HOME_R], [text, text], [text]]);
    }, { settings: KEPT });
  }

  const ODD = '/home/u/a\u202Eb';
  await withCuts(browser, server, 'the start folder cannot be listed either', async (app) => {
    const { page } = app;
    await fails(page, '/home/u', DENIED);
    await connect(page);
    const text = line(inText('/home/u/a<U+202E>b'), inText('/home/u'), `${GONE} (/home/u/a<U+202E>b)`);
    await soon('the path names it, with a message for each', () => now(page), [['sftp', null, DOCS_L, ['/home/u', NOT_OPENED]], [text], [text, `Could not open ${inText('/home/u')}: ${DENIED}`]]);
    await page.click(inRow('local', 'in-documents.txt'));
    await press(page, 'Alt+ArrowDown');
    await soon('an upload goes there', async () => (await queueAdds(app)).map((a) => a.items.map((i) => i.remote)), [['/home/u/in-documents.txt']]);
    await fails(page, '/home/u', null);
    await press(page, 'F5');
    await showsPlace(page, 'F5 tries it again', ['sftp', null, DOCS_L, HOME_R]);
  }, { settings: { ...KEPT, 'sftpRemoteDir:s1': ODD } });

  await withCuts(browser, server, 'another error', async (app) => {
    const { page } = app;
    await fails(page, '/home/u/docs', 'List failed: Timeout');
    await connect(page);
    await soon('the folder stays, with the usual message, and the list says why it is empty', () => now(page), [['sftp', null, DOCS_L, ['/home/u/docs', NOT_OPENED]], [], [`Could not open ${inText('/home/u/docs')}: List failed: Timeout`]]);
    await clearToasts(page);
    await page.focus(listOf('local'));
    await press(page, 'ArrowDown', 'Alt+ArrowDown', 'Control+y');
    await soon('nothing is uploaded there, nor kept in step with it', async () => [(await toasts(page)).sort(), await app.count('sftp_queue_add'), await isOn(page, 'sync')],
      [['Both panes must finish loading before enabling sync.', 'No folder of the server is open yet, so nothing was uploaded.'], 0, false]);
    await fails(page, '/home/u/docs', null);
    await press(page, 'F5');
    await showsPlace(page, 'F5 tries it again', ['sftp', null, DOCS_L, DOCS_R]);
  }, { settings: KEPT });

  const NOT_THERE = 'read_dir failed: The system cannot find the path specified. (os error 3)';
  await withCuts(browser, server, 'the folder on this computer', async (app) => {
    const { page } = app;
    await connect(page);
    const text = line(inText('/media/usb'), 'your home folder', NOT_THERE);
    await soon('it begins in the home folder, which the log and a message say', () => now(page), [['sftp', null, HOME_L, HOME_R], [text], [text]]);
    await clearToasts(page);
    check('the folder is still the one that is kept', [await stored(app), await page.evaluate(() => state.settings['sftpLocalDir:s1'])], [[], '/media/usb']);
    await page.dblclick(inRow('local', 'Documents'));
    await showsPlace(page, '(set-up) in another folder', ['sftp', null, DOCS_L, HOME_R]);
    await cut(page);
    await fails(page, '/home/me/Documents', NOT_THERE);
    await page.click(RECONNECT);
    await soon('one that went while there was no connection stays on screen, with the usual message', async () => [await placeOf(page), (await goneLines(page)).length, await toasts(page)],
      [['sftp', null, DOCS_L, HOME_R], 1, [`Could not open ${inText('/home/me/Documents')}: ${NOT_THERE}`]]);
  }, { settings: { 'sftpLocalDir:s1': '/media/usb' } });

  await withCuts(browser, server, 'the folder of a bookmark on this computer', async (app) => {
    const { page } = app;
    await replies(page, 'sftp_bookmarks_list', { ok: true, bookmarks: [{ name: 'both', remotePath: '/home/u/docs', localPath: '/media/usb' }] });
    await connect(page);
    await page.click(tool('local'));
    await page.click(tool('bookmarks'));
    await waitVisible(page, '#keyConnectMenu');
    await clickMenuItem(page, 'both');
    await soon('(set-up) the remote side is there', async () => (await placeOf(page))[3], DOCS_R);
    await page.click(tool('local'));
    const text = line(inText('/media/usb'), 'your home folder', NOT_THERE);
    await soon('the same when the local side is opened later', () => now(page), [['sftp', null, HOME_L, DOCS_R], [text], [text]]);
  });
}

/// A connection that ends while something is under way: a listing, a double-click,
/// SFTP that is being opened. What comes late is about nothing any more.
async function scenarioCutMeanwhile(browser, server) {
  for (const late of ['answer', 'error']) {
    await withCuts(browser, server, `a late ${late}`, async (app) => {
      const { page } = app;
      const lateNow = async (path) => {
        if (late === 'error') await page.evaluate((p) => { window.__fs.errors[p] = 'Session closed.'; }, path);
        await letPath(page, path);
        await afterScheduledTimers(page, 200);
      };
      const busy = () => page.isVisible('.sftp-remote .sftp-busy');
      await holdPath(page, '/home/u/docs');
      await page.click(navBtn('connect'));
      await openFiles(page);
      await soon('(set-up) the first remote folder is slow', async () => [(await listedIn(app)).remote, await busy()], [['/home/u/docs'], true]);
      await cut(page);
      const off = ['sftp', OFFLINE, DOCS_L, cutOff(DOCS_R)];
      await showsPlace(page, 'the connection ends before the first remote folder is there: the local side is listed all the same', off);
      await lateNow('/home/u/docs');
      check(`the ${late} of that folder changes nothing and says nothing`, [await placeOf(page), await busy(), await toasts(page)], [off, false, []]);
      await page.evaluate(() => { window.__fs.errors = {}; });
      await page.click(RECONNECT);
      await showsPlace(page, '(set-up) connected', ['sftp', null, DOCS_L, DOCS_R]);

      await holdPath(page, '/home/u/docs/sub');
      await page.dblclick(inRow('remote', 'sub'));
      await soon('(set-up) a folder that opens slowly', busy, true);
      await cut(page);
      await lateNow('/home/u/docs/sub');
      check(`so it is with the ${late} of a folder that was being opened`, [await placeOf(page), await busy(), await toasts(page)], [off, false, []]);
    }, { settings: KEPT });
  }

  for (const how of ['ends', 'is made again']) {
    await withCuts(browser, server, `a double-click while the connection ${how}`, async (app) => {
      const { page } = app;
      await connect(page);
      const click = async (n) => { await page.mouse.down({ clickCount: n }); await page.mouse.up({ clickCount: n }); };
      if (how !== 'ends') { await cut(page); await hold(page, 'terminal_connect'); await page.click(RECONNECT); }
      await drawn(page);
      // The list moves by the height of the line, and then a file is under the mouse.
      const row = `.sftp-local tr[data-name="${how === 'ends' ? 'b.txt' : 'Documents'}"]`;
      const at = await centreOf(page, row);
      await page.mouse.move(at.x, at.y);
      await click(1);
      if (how === 'ends') await cut(page);
      else { await letGo(page, 'terminal_connect'); await showsPlace(page, '(set-up) connected', ['sftp', null, HOME_L, HOME_R]); }
      check('(set-up) another row is under the mouse', await page.evaluate(({ x, y }) => document.elementFromPoint(x, y).closest('tr').dataset.name, at), '.hidden');
      await click(2);
      await afterScheduledTimers(page, 100);
      check('its second click does nothing', [await placeOf(page), await app.count('sftp_queue_add'), await toasts(page)],
        [['sftp', how === 'ends' ? OFFLINE : null, HOME_L, how === 'ends' ? cutOff(HOME_R) : HOME_R], 0, []]);
      await page.dblclick(inRow('local', 'Documents'));
      await soon('the next double-click opens a folder', async () => (await placeOf(page))[2], DOCS_L);
    });
  }

  for (const how of ['Reconnect', 'Restart']) {
    for (const old of ['answers', 'fails', 'never answers']) {
      await withCuts(browser, server, `${how} while SFTP opens, whose first opening ${old} late`, async (app) => {
        const { page } = app;
        await page.evaluate(() => {
          const now = window.__replies.sftp_open;
          window.__replies.sftp_open = (a) => (a.sessionId !== 'conn-1' ? now : new Promise((done, failed) => { window.__late = { answers: () => done(now), fails: () => failed('Session closed.') }; }));
        });
        const busy = () => page.evaluate(() => [document.getElementById('termModeSeg').getAttribute('aria-busy'), document.querySelectorAll('#termModeSeg .pending').length]);
        await page.click(navBtn('connect'));
        await openFiles(page);
        await soon('(set-up) SFTP is being opened', busy, ['true', 1]);
        if (how === 'Reconnect') {
          await cut(page);
          check('the switch of the header does not wait for it without a session', await busy(), [null, 0]);
          await page.click(RECONNECT);
        } else {
          await page.evaluate(() => { reconnectActiveTab(); });
          yes('(set-up) it asks', await answerConfirm(page, 'ok'));
        }
        const there = ['sftp', null, HOME_L, HOME_R];
        await showsPlace(page, 'the next session opens its own, and the tab stays in Files', there);
        await page.evaluate((o) => { if (window.__late[o]) window.__late[o](); }, old);
        await afterScheduledTimers(page, 200);
        check('what comes of the old one changes nothing', [await placeOf(page), await busy(), await toasts(page), (await app.calls('sftp_open')).map((c) => c.args.sessionId)], [there, [null, 0], [], ['conn-1', 'conn-2']]);
      });
    }
  }
}

/// A file that is open in an editor when the connection ends is not saved any more.
async function scenarioEditsEnd(browser, server) {
  await withCuts(browser, server, 'files open for editing', async (app) => {
    const { page } = app;
    const edit = (name) => page.evaluate((n) => sftpOpenForEdit(state.activeTabId, '/home/u/' + n, n), name);
    const again = async () => { await page.click(RECONNECT); await showsPlace(page, '(set-up) connected again', ['sftp', null, HOME_L, HOME_R]); };
    const STOPPED = (shown) => [`Stopped editing /home/u/${shown}: what you save now does not go to the server`, 'error'];
    const LOST = [`Disconnected from ${LOG_HOST}: ${LOG_LOST}`, 'error'];
    await replies(page, 'sftp_open_for_edit', { ok: true, editId: 'e1', localPath: '/tmp/x/a.txt' });
    await connect(page);
    await edit('a.txt');
    await clearToasts(page);
    await logs(page, 'the log names it, before the reason of the end', () => cut(page), [STOPPED('a.txt'), LOST]);
    check('and a message says it', await toasts(page), [`The connection ended, so ${inText('a.txt')} is no longer saved to the server. Open it for editing again after Reconnect.`]);
    await logs(page, 'a save that was under way fails after that: it is in the log of its tab', () => page.evaluate(() => window.__emit('sftp-edit-sync', { sessionId: 'conn-1', editId: 'e1', remote: '/home/u/a.txt', ok: false, error: 'Session closed.' })),
      [['Could not save /home/u/a.txt to the server: Session closed.', 'error']]);
    await again();
    for (const name of ['a.txt', 'b\u202Ec.txt']) await edit(name);
    await clearToasts(page);
    await logs(page, 'two files, one with an odd name', () => cut(page), [STOPPED('a.txt'), STOPPED('b<U+202E>c.txt'), LOST]);
    check('are one message', await toasts(page), ['The connection ended, so 2 files are no longer saved to the server. Open them for editing again after Reconnect.']);
    await again();
    await clearToasts(page);
    await logs(page, 'with none open the end says nothing of them', () => cut(page), [LOST]);
    check('and there is no message', await toasts(page), []);
  });
}

/// Until the last folder of a server is listed nothing is uploaded to it: it can be
/// gone, and an upload would make it again.
async function scenarioUploadWaits(browser, server) {
  const spec = { remote: PLACES.remote, local: { ...PLACES.local, '/home/me/Documents': [...PLACES.local['/home/me/Documents'], { name: 'link', isDir: false, isLink: true, size: 1, modifiedMs: 1 }] } };
  await withCuts(browser, server, 'uploads before the folder is there', async (app) => {
    const { page } = app;
    await page.evaluate(() => { window.__fs.errors['/home/me/Documents/link'] = 'Not a directory: /home/me/Documents/link'; });
    const FILE_IN = 'in-documents.txt';
    /// Every way to upload, one after another: [each that gave a transfer, and to
    /// where], and whether the items of the three menus can be chosen.
    const everyWay = async () => {
      const gave = [];
      const pane = await page.locator('.sftp-remote:visible').boundingBox();
      const over = { x: pane.x + pane.width / 2, y: pane.y + pane.height / 2 };
      for (const [how, act] of [
        ['Alt+Down', async () => { await page.click(inRow('local', FILE_IN)); await press(page, 'Alt+ArrowDown'); }],
        ['a double-click', () => page.dblclick(inRow('local', FILE_IN))],
        ['a link to a file', () => page.dblclick(inRow('local', 'link'))],
        ['a drag', async () => mouseDrag(page, await centreOf(page, `.sftp-local tr[data-name="${FILE_IN}"]`), over)],
        ['a file from the desktop', () => fromDesktop(page, 'drop', over.x, over.y)],
      ]) {
        const n = (await queueAdds(app)).length;
        await act();
        await afterScheduledTimers(page, 100);
        for (const a of (await queueAdds(app)).slice(n)) gave.push([how, ...a.items.map((i) => i.remote)]);
      }
      const items = [];
      for (const [open, label] of [[() => page.click(inRow('local', FILE_IN), { button: 'right' }), 'Upload'], [() => page.click(tool('more')), 'Upload files...'],
        [() => page.mouse.click(over.x, over.y, { button: 'right' }), 'Upload...']]) {
        await open();
        items.push(await page.evaluate((l) => ![...document.querySelectorAll('#keyConnectMenu .ctx-item')].find((n) => n.textContent.trim() === l).disabled, label));
        await press(page, 'Escape');
      }
      return [gave, items];
    };
    const db = await connect(page, DB);
    const sendTo = async () => {
      const web = await page.evaluate(() => state.activeTabId);
      await page.click(chip(db) + ' .term-tab-name');
      await page.click(inRow('remote', 'a.txt'), { button: 'right' });
      const is = (await menuItems(page)).filter((t) => t.startsWith('Send to '));
      await press(page, 'Escape');
      await page.click(chip(web) + ' .term-tab-name');
      return is;
    };
    await holdPath(page, '/home/u/docs');
    await openFiles(page);
    await soon('(set-up) the first remote folder is slow', () => listedIn(app), { remote: ['/home/u', '/home/u/docs'], local: ['', '/home/me/Documents'] });
    check('nothing goes up, and no menu offers it', await everyWay(), [[], [false, false, false]]);
    check('nor does another tab', await sendTo(), []);
    yes('a message says why', (await toasts(page)).every((t) => t === 'No folder of the server is open yet, so nothing was uploaded.') && (await toasts(page)).length > 0, JSON.stringify(await toasts(page)));
    await letPath(page, '/home/u/docs');
    await soon('(set-up) the folder is there', async () => (await placeOf(page))[3], DOCS_R);
    await afterScheduledTimers(page, 100);
    check('what was tried before does not go up now', await queueAdds(app), []);
    const to = (name) => '/home/u/docs/' + name;
    check('then all of it goes there', await everyWay(), [[['Alt+Down', to(FILE_IN)], ['a double-click', to(FILE_IN)], ['a link to a file', to('link')], ['a drag', to(FILE_IN)], ['a file from the desktop', to('x.txt')]], [true, true, true]]);
    check('from another tab too', await sendTo(), ['Send to ' + inText('web-1')]);
  }, { spec, settings: KEPT });

  await withCuts(browser, server, 'a link that is opened before the folder is there', async (app) => {
    const { page } = app;
    await page.evaluate(() => { window.__fs.errors['/home/me/Documents/link'] = 'Not a directory: /home/me/Documents/link'; window.__fs.errors['/home/u/docs'] = 'List failed: No such file'; });
    await holdPath(page, '/home/u/docs', '/home/me/Documents/link');
    await page.click(navBtn('connect'));
    await openFiles(page);
    await soon('(set-up) the first remote folder is slow', async () => (await listedIn(app)).remote, ['/home/u/docs']);
    await page.dblclick(inRow('local', 'link'));
    await letPath(page, '/home/u/docs');
    await soon('(set-up) that folder is gone', async () => (await placeOf(page))[3], HOME_R);
    await letPath(page, '/home/me/Documents/link');
    await soon('the file goes to the folder that is shown', async () => (await queueAdds(app)).map((a) => a.items.map((i) => i.remote)), [['/home/u/link']]);
  }, { spec, settings: KEPT });

  await withCuts(browser, server, 'synchronized browsing before the folder is there', async (app) => {
    const { page } = app;
    await page.evaluate(() => { window.__fs.errors['/home/u/docs'] = 'List failed: No such file'; });
    await holdPath(page, '/home/u/docs');
    await page.click(navBtn('connect'));
    await openFiles(page);
    await soon('(set-up) the first remote folder is slow', async () => (await listedIn(app)).remote, ['/home/u/docs']);
    await page.focus(listOf('local'));
    await press(page, 'Control+y');
    await soon('it does not begin', async () => [await isOn(page, 'sync'), await toasts(page)], [false, ['Both panes must finish loading before enabling sync.']]);
    await letPath(page, '/home/u/docs');
    await showsPlace(page, 'the folder was gone, and the sides are not in step', ['sftp', null, ['/home/me/Documents', 'sub,in-documents.txt,link'], HOME_R]);
    check('and it is still off', await isOn(page, 'sync'), false);
  }, { spec, settings: KEPT });
}

/// A tab in the background, and a vault that locks.
async function scenarioOutOfSight(browser, server) {
  await withCuts(browser, server, 'Reconnect of a tab that is left meanwhile', async (app) => {
    const { page } = app;
    const web = await connect(page);
    await intoDocs(page);
    const db = await connect(page, DB);
    await page.click(chip(web) + ' .term-tab-name');
    await cut(page);
    await hold(page, 'terminal_connect');
    await page.click(RECONNECT);
    await page.click(chip(db) + ' .term-tab-name');
    await page.focus('.sftp-local .sftp-path:visible');
    await page.evaluate(() => { window.__took = 0; document.addEventListener('focusin', () => { window.__took++; }); });
    await letGo(page, 'terminal_connect');
    await soon('(set-up) it is connected behind the other one', () => page.evaluate((t) => [!!state.sessions.get(t).sftpReady, state.activeTabId], web), [true, db]);
    await afterScheduledTimers(page, 200);
    check('the tab in front keeps the focus and its files', [await page.evaluate(() => window.__took), await placeOf(page)], [0, ['sftp', null, HOME_L, HOME_R]]);
    await page.click(chip(web) + ' .term-tab-name');
    await showsPlace(page, 'brought to the front, it has its files', ['sftp', null, DOCS_L, DOCS_R]);
    await soon('and its log has what happened behind the other tab, at the newest line', async () => [await logOnScreen(page), (await logView(page))[0], (await logLines(page)).slice(-3).map(([t]) => t)],
      [true, true, [...LOG_CONNECT.map(([t]) => t), 'Opened /home/u/docs: 1 file and 1 folder. Total size: 10 B']]);
    check('without a message', await toasts(page), []);
  });

  const left = (page) => page.evaluate(() => [state.sessions.size, document.querySelectorAll('.sftp-panel').length]);
  for (const [how, lock] of LOCK_PATHS.slice(1)) {
    await withCuts(browser, server, `${how} without a connection`, async (app) => {
      const { page } = app;
      const NOTHING = [[0, 0], IN_APP];
      await connect(page);
      await cut(page);
      await showsPlace(page, '(set-up) no connection', ['sftp', OFFLINE, HOME_L, cutOff(HOME_R)]);
      await lock(page);
      await soon(`${how} leaves no tab and no files`, async () => [await left(page), await frameOf(page)], NOTHING);
      await unlockVault(page);
      await page.click(navBtn('connect'));
      await hold(page, 'terminal_connect');
      await openFiles(page);
      await showsPlace(page, '(set-up) it connects', ['sftp', ON_THE_WAY, HOME_L, ['', 'Not connected.']]);
      await lock(page);
      await soon('nor while it connects', async () => [await left(page), await frameOf(page)], NOTHING);
      await letGo(page, 'terminal_connect');
      await soon('the session that comes after it is ended', async () => (await app.calls('terminal_disconnect')).some((c) => c.args.sessionId === 'conn-2'), true);
      check('and shows nothing', [await left(page), await frameOf(page), (await toasts(page)).filter((t) => !/^Vault /.test(t))], [...NOTHING, []]);
    });
  }
}

/// What the log says of a connection whose files are on screen: each text once, in the
/// order in which it happens, and the reason of an end last, for a low window shows
/// only the last line.
async function scenarioLineInLog(browser, server) {
  const OPENED = (path) => [`Opened ${path}: 1 file and 1 folder. Total size: 10 B`, ''];
  const GONE = (path, start, why) => [`${path} is not available, showing ${start} instead - ${why}`, ''];
  const LOST = [`Disconnected from ${LOG_HOST}: ${LOG_LOST}`, 'error'];
  const LEFT = [`Disconnected from ${LOG_HOST}`, ''];
  const IN_STEP = ['Synchronized browsing on: /home/me with /home/u', ''];
  const NOT_IN_STEP = ['Synchronized browsing off', ''];
  const NO_FOLDER = 'List failed: No such file';
  const failsFor = (page, path, words) => page.evaluate(([p, w]) => { if (w) window.__fs.errors[p] = w; else delete window.__fs.errors[p]; }, [path, words]);
  const restart = async (page) => { await page.evaluate(() => { reconnectActiveTab(); }); await answerConfirm(page, 'ok'); };
  const reconnect = (page) => () => page.click(RECONNECT);
  const inView = async (page) => (await logView(page))[1].map((l) => l.replace(/[\u2068\u2069]/g, ''));

  await withCuts(browser, server, 'the log of a tab that keeps its files', async (app) => {
    const { page } = app;
    await resize(page, 880, 560);
    await failsFor(page, '/home/u/docs', NO_FOLDER);
    await failsFor(page, '/home/me/Documents', 'read_dir failed: gone');
    await page.click(navBtn('connect'));
    await hold(page, 'terminal_connect');
    await openFiles(page);
    const LOCAL_GONE = GONE('/home/me/Documents', 'your home folder', 'read_dir failed: gone');
    await soon('"Open files": the local side begins while the tab connects', () => logLines(page), [LOG_CONNECT[0], LOCAL_GONE]);
    await letGo(page, 'terminal_connect');
    await soon('a remote folder that is gone, and then the one that is shown', () => logLines(page), [LOG_CONNECT[0], LOCAL_GONE, LOG_CONNECT[1], GONE('/home/u/docs', '/home/u', NO_FOLDER), OPENED('/home/u')]);
    await failsFor(page, '/home/u/docs');

    await logs(page, '(set-up) both sides move together', () => page.click(tool('sync')), [IN_STEP]);
    await logs(page, 'the connection is lost', () => cut(page), [NOT_IN_STEP, LOST]);
    check('the log of one line shows why', await inView(page), [LOST[0]]);
    await logs(page, 'Reconnect', reconnect(page), [...LOG_CONNECT, OPENED('/home/u')]);
    await logs(page, '(set-up) another folder', () => page.dblclick(inRow('remote', 'docs')), [OPENED('/home/u/docs')]);
    await cut(page);
    await failsFor(page, '/home/u/docs', NO_FOLDER);
    await logs(page, 'Reconnect, and the folder is gone meanwhile', reconnect(page), [...LOG_CONNECT, GONE('/home/u/docs', '/home/u', NO_FOLDER), OPENED('/home/u')]);

    await logs(page, '(set-up) both sides move together again', () => page.click(tool('sync')), [IN_STEP]);
    await logs(page, 'a restart', () => restart(page), [NOT_IN_STEP, LEFT, ...LOG_CONNECT, OPENED('/home/u')]);
    await hold(page, 'terminal_connect');
    await logs(page, 'one that is cancelled while it connects', async () => {
      await restart(page);
      await soon('(set-up) it connects', async () => (await placeOf(page))[1], ON_THE_WAY);
      await page.click('#termCancelBtn');
    }, [LEFT, LOG_CONNECT[0], ['Connecting was cancelled', '']]);
    await logs(page, 'whose session comes later: nothing', () => letGo(page, 'terminal_connect'), []);
    await showsPlace(page, 'the files are still there', ['sftp', GIVEN_UP, HOME_L, cutOff(HOME_R)]);

    await refuses(page, 'terminal_connect', 'Connection refused (os error 111)');
    await logs(page, 'a connection that is refused', reconnect(page), [LOG_CONNECT[0], [`Could not connect to ${LOG_HOST}: Connection refused (os error 111)`, 'error']]);
    await answers(page, 'terminal_connect');
    await hold(page, 'sftp_open');
    await logs(page, 'one that ends while SFTP opens', async () => { await page.click(RECONNECT); await soon('(set-up) SFTP is asked for', async () => (await logLines(page)).pop(), LOG_CONNECT[1]); await cut(page); }, [...LOG_CONNECT, LOST]);
    await refuses(page, 'sftp_open', 'Session closed.');
    await logs(page, 'and the late failure of SFTP: nothing', () => letGo(page, 'sftp_open'), []);
    await answers(page, 'sftp_open');
    await holdPath(page, '/home/u');
    await logs(page, 'one that ends while the first folder is listed', async () => { await page.click(RECONNECT); await soon('(set-up) the folder is slow', () => page.isVisible('.sftp-remote .sftp-busy'), true); await cut(page); }, [...LOG_CONNECT, LOST]);
    await failsFor(page, '/home/u', 'Session closed.');
    await logs(page, 'and the late failure of the folder: nothing', () => letPath(page, '/home/u'), []);
    await failsFor(page, '/home/u');
    yes('all of it is on screen, one element for each line', await logOnScreen(page));

    await reconnect(page)();
    await showsPlace(page, '(set-up) connected', ['sftp', null, HOME_L, HOME_R]);
    await failsFor(page, '/home/u/docs');
    await refuses(page, 'settings_set', 'disk full');
    await logs(page, 'a folder that cannot be remembered', async () => { await page.dblclick(inRow('remote', 'docs')); await afterScheduledTimers(page, FOLDER_WAIT_MS); }, [OPENED('/home/u/docs'), ['Could not remember the folder: disk full', 'error']]);
    await cut(page);
    await page.evaluate(() => { sftpLog(state.activeTabId, 'one more line'); window.__backend.unlocked = false; window.__emit('vault-locked-by-watchdog', {}); });
    await soon('a lock without a connection takes the log with the tab, also a line that is not drawn yet', () => page.evaluate(() => [state.sessions.size, document.querySelectorAll('.sftp-log').length, document.documentElement.outerHTML.includes('one more line')]), [0, 0, false]);
  }, { settings: KEPT });

  await withCuts(browser, server, 'a server that is edited while its tab has no connection', async (app) => {
    const { page } = app;
    await connect(page);
    await soon('(set-up) the first folder', async () => (await logLines(page)).length, 3);
    await cut(page);
    await page.evaluate(() => { Object.assign(state.servers.find((s) => s.id === 's1'), { host: '10.0.0.99', port: 2222 }); });
    const HOST = '10.0.0.99:2222';
    await logs(page, 'Reconnect goes to its new address', reconnect(page), [...LOG_CONNECT.map(([t, k]) => [t.replace(LOG_HOST, HOST), k]), OPENED('/home/u')]);
    check('which the header has', await page.textContent('#termBadge'), HOST);
    await logs(page, 'and so has the end', () => cut(page), [[`Disconnected from ${HOST}: ${LOG_LOST}`, 'error']]);
  });

  await withCuts(browser, server, 'the log after "Open files"', async (app) => {
    const { page } = app;
    await page.click(navBtn('connect'));
    await hold(page, 'terminal_connect');
    await page.evaluate((s) => { openSessionTab(s); }, WEB);
    await soon('(set-up) Connect, which has not finished', () => logLines(page), [LOG_CONNECT[0]]);
    await logs(page, 'of a tab that connects: the connection is there once', async () => { await openFiles(page); await letGo(page, 'terminal_connect'); }, [LOG_CONNECT[1], OPENED('/home/u')]);
    check('for it is the same tab and the same session', await spent(app), [1, 1, 1]);
    await page.click(modeBtn('ssh'));
    await logs(page, 'of a tab that is connected: nothing', () => openFiles(page), []);

    const NO_SFTP = ['Could not open the file browser: no such subsystem', 'error'];
    await replies(page, 'sftp_open', { $reject: 'no such subsystem' });
    await openFiles(page, 's2');
    await soon('of a server without SFTP: the reason comes last', async () => [await placeOf(page), await logLines(page)], [['ssh'], [...LOG_CONNECT.map(([t, k]) => [t.replace('10.0.0.1', '10.0.0.2'), k]), NO_SFTP]]);
    await logs(page, 'and once more when Files is pressed', () => page.click(modeBtn('sftp')), [NO_SFTP]);
    check('the tab stays in its shell', await placeOf(page), ['ssh']);
  });

  await withCuts(browser, server, 'two tabs of one server, and one loses its connection', async (app) => {
    const { page } = app;
    const other = await connect(page);
    await connect(page);
    await replies(page, 'system_pick_files', { canceled: false, paths: ['/tmp/x.txt'] });
    await replies(page, 'system_pick_save_path', { canceled: false, path: '/home/me/x.txt' });
    const quiet = await logLines(page, other);
    const pickers = async () => [await app.count('system_pick_files'), await app.count('system_pick_save_path')];
    const file = () => page.click(inRow('remote', 'a.txt'), { button: 'right' });
    const empty = async () => { const r = await page.locator(listOf('remote')).boundingBox(); await page.mouse.click(r.x + 100, r.y + r.height - 40, { button: 'right' }); };
    const WHY = 'Not connected.';
    for (const [where, open, label, lines] of [
      ['a file', file, 'Download', []],
      ['a file', file, 'Download as...', []],
      ['a file', file, 'Open with system app', [[`Could not open /home/u/a.txt for editing: ${WHY}`, 'error']]],
      ['a file', file, 'File permissions...', [[`Could not read the current permissions of /home/u/a.txt: ${WHY}`, 'error']]],
      ['the empty space', empty, 'Upload...', []],
      ['More', () => page.click(tool('more')), 'Upload files...', []],
    ]) {
      await open();
      await cut(page);
      await logs(page, `${label}, from a menu of ${where} that was open: what the log says`, async () => { yes('(set-up) the item is there', await clickMenuItem(page, label)); }, lines);
      check('no file is asked for, and the other tab says nothing of it', [await pickers(), await logLines(page, other)], [[0, 0], quiet]);
      await press(page, 'Escape');
      await page.click(RECONNECT);
      await showsPlace(page, '(set-up) connected again', ['sftp', null, HOME_L, HOME_R]);
    }

    await hold(page, 'system_pick_save_path');
    await file();
    await clickMenuItem(page, 'Download as...');
    await cut(page);
    await logs(page, 'a connection that ends while a file is asked for: the failure is in the log of its tab', () => letGo(page, 'system_pick_save_path'),
      [['Download started: /home/u/a.txt', ''], [`Download failed: /home/u/a.txt - ${WHY}`, 'error']]);
    const old = await page.evaluate(() => state.sessions.get(state.activeTabId).lastSessionId);
    await page.click(RECONNECT);
    await showsPlace(page, '(set-up) connected again', ['sftp', null, HOME_L, HOME_R]);
    await logs(page, 'and so is a transfer of the session before, which fails when Reconnect has made a new one',
      () => emitJobs(page, [LOGGED(1, 'x.txt', 'failed', { sessionId: old, startedAt: 1, endedAt: 2, error: 'Session closed.' })]), [['Upload failed: /home/u/x.txt - Session closed.', 'error']]);
    check('the other tab still says nothing', await logLines(page, other), quiet);
  });
}

/// The line, the log, both lists and the transfers together, in every window.
async function scenarioLineAndLogRoom(browser, server) {
  await withSessions(browser, server, 'the line and the log together', async (app) => {
    const { page } = app;
    await connect(page);
    await page.evaluate(() => { window.__backend.sessions = []; });
    await page.waitForFunction(() => !window.tabSessionLive(state.activeTabId));
    /// The heights of the toolbar, the line and the log; whether each part begins where
    /// the one above it ends; whether the line, its button and the last line of the log
    /// are whole in view, on top. In the lowest windows the panel scrolls to the log.
    const parts = () => page.evaluate(() => {
      const panel = document.getElementById('sftpPanel-' + state.activeTabId);
      panel.scrollTop = 0;
      const of = (sel) => panel.querySelector(sel);
      const box = (n) => n.getBoundingClientRect();
      const stack = ['.sftp-toolbar', '.sftp-offline', '.sftp-log', '.sftp-panes'].map(of);
      const whole = (n) => [box(n).top + 2, box(n).bottom - 2].every((y) => n.contains(document.elementFromPoint(box(n).left + 4, y)));
      const inSight = (n) => { n.scrollIntoView({ block: 'center' }); return whole(n); };
      return [stack.slice(0, 3).map((n) => box(n).height), stack.slice(1).every((n, i) => Math.abs(box(n).top - box(stack[i]).bottom) < 1),
        [whole(of('.sftp-offline')), whole(of('.sftp-offline button')), inSight(of('.sftp-log').lastElementChild)]];
    });
    /// How many local rows are whole in view, once the panel has scrolled to the list.
    const localRows = () => page.evaluate(() => {
      const panel = document.getElementById('sftpPanel-' + state.activeTabId);
      const wrap = panel.querySelector('.sftp-local .sftp-tablewrap');
      wrap.scrollIntoView({ block: 'end' });
      const top = Math.max(wrap.querySelector('th').getBoundingClientRect().bottom, panel.getBoundingClientRect().top);
      const bottom = Math.min(wrap.getBoundingClientRect().top + wrap.clientHeight, panel.getBoundingClientRect().bottom);
      return [...wrap.querySelectorAll('tr.sftp-up, tr.sftp-entry')].map((r) => r.getBoundingClientRect()).filter((r) => r.top >= top - 0.5 && r.bottom <= bottom + 0.5).length;
    });
    for (const jobs of [false, true]) {
      if (jobs) await emitJobs(page, LAYOUT_JOBS);
      for (const [mode, windows] of [['sftp', [[1100, 720, 58, 20, 13], [880, 560, 24, 14, 8], [704, 448, 24, 9, 4], [440, 280, 24, 2, 2]]], ['split', [[1100, 720, 24, 8, 3], [880, 560, 24, 4, 2], [704, 448, 24, 3, 2], [440, 280, 24, 2, 2]]]]) {
        await page.evaluate((m) => setSessionMode(m), mode);
        if (!await isOn(page, 'log')) await page.click(tool('log'));
        for (const [w, h, log, ...rows] of windows) {
          await resize(page, w, h);
          await clearToasts(page);
          const at = `${mode === 'sftp' ? 'Files' : 'Split'} at ${w}x${h}${jobs ? ' with transfers' : ''}`;
          await soon(`${at}: the line and the log lie one under the other, both can be read, and Reconnect is whole`, parts, [[33, 32, log], true, [true, true, true]]);
          const local = await localRows();
          yes(`and the local list has ${rows[+jobs]} whole rows or more`, local >= rows[+jobs], String(local));
        }
      }
    }
  });
}

// ─── the layout is remembered ───────────────────────────────────────────────

/// The borders as they are drawn, in px: the width of the local side, the heights of
/// the log, the transfers and the terminal. Null for one that is not there.
const bordersOf = (page) => page.evaluate(() => {
  const at = (s) => [...document.querySelectorAll(s)].find((n) => n.getClientRects().length)?.getBoundingClientRect();
  return { local: at('.sftp-local')?.width ?? null, log: at('.sftp-log')?.height ?? null, transfers: at('#sftpQueuePanel')?.height ?? null, terminal: at('#terminalBody')?.height ?? null };
});
/// The same borders, to the pixel.
const sameBorders = (a, b) => Object.keys(a).every((k) => (a[k] === null ? b[k] === null : Math.abs(a[k] - b[k]) <= 1));
const bordersAre = async (page, name, want) => { const is = await bordersOf(page); yes(name, sameBorders(is, want), JSON.stringify([is, want])); };
/// The title each list is sorted by, and which way.
const ordersOf = (page) => page.evaluate(() => ['local', 'remote'].map((side) => {
  const th = [...document.querySelectorAll(`.sftp-${side} th[aria-sort]`)].find((n) => n.getClientRects().length);
  return th && [th.dataset.sort, th.getAttribute('aria-sort')];
}));
const BY_NAME = [['name', 'ascending'], ['name', 'ascending']];
const LOG_HANDLE = '.sftp-loghandle:visible';
const TRANSFER_HANDLE = '#sftpQueuePanel .sftp-queuehandle';
const SIDES = '.sftp-splitter:visible';
/// Drag a border by `dx`, `dy` px.
const dragBorder = async (page, sel, dx, dy) => {
  const box = await page.locator(sel).boundingBox();
  const at = { x: box.x + box.width / 2, y: box.y + box.height / 2 };
  await mouseDrag(page, at, { x: at.x + dx, y: at.y + dy });
  await drawn(page);
};
/// The settings, once the layout that is on the screen is saved.
const keptLayout = async (page) => {
  await page.waitForFunction(() => window.__backend.settings.sftpLayout === JSON.stringify(sftpLayout), null, { polling: 25 });
  return page.evaluate(() => ({ ...window.__backend.settings }));
};
const layoutWrites = async (app) => (await app.calls('settings_set')).filter((c) => c.args.key === 'sftpLayout').length;
/// Longer than the page waits before it saves the layout.
const LAYOUT_WAIT_MS = 700;

/// The borders, what is switched off, and the order of the lists are there again.
async function scenarioLayoutKept(browser, server) {
  let settings, files, split;
  await withSessions(browser, server, 'before the restart', async (app) => {
    const { page } = app;
    await resize(page, 1600, 1000);
    await connect(page);
    await emitJobs(page, LAYOUT_JOBS);
    await afterScheduledTimers(page, LAYOUT_WAIT_MS);
    check('a start saves nothing', await layoutWrites(app), 0);
    const was = await bordersOf(page);
    await dragBorder(page, SIDES, 200, 0);
    await dragBorder(page, LOG_HANDLE, 0, 70);
    await dragBorder(page, TRANSFER_HANDLE, 0, -90);
    files = await bordersOf(page);
    yes('(set-up) each border went with the mouse', Math.abs(files.local - was.local - 200) <= 1 && files.log === was.log + 68 && Math.abs(files.transfers - was.transfers - 90) <= 1, JSON.stringify([was, files]));
    await page.click('.sftp-local th[data-sort="modified"]:visible');
    await page.click('.sftp-local th[data-sort="modified"]:visible');
    await page.click('.sftp-remote th[data-sort="size"]:visible');
    await keptLayout(page);
    const writes = await layoutWrites(app);
    await dragBorder(page, SIDES, 30, 0);
    files = await bordersOf(page);
    await keptLayout(page);
    check('a drag is saved once', (await layoutWrites(app)) - writes, 1);
    await page.click(modeBtn('split'));
    await page.click(tool('log'));
    await dragBorder(page, LOG_HANDLE, 0, 34);
    await dragBorder(page, '#surfaceSplitter', 0, 80);
    split = await bordersOf(page);
    check('(set-up) in Split the log has a height of its own', [split.log, files.log], [58, 126]);
    settings = await keptLayout(page);
    const text = settings.sftpLayout;
    check('what is saved is small, and has no path and no server in it', [text.length < 1000, ['home', 'Documents', 'web-1', '10.0.0', 's1', '/'].filter((t) => text.includes(t))], [true, []]);
  });

  await withSessions(browser, server, 'after a restart', async (app) => {
    const { page } = app;
    await resize(page, 1600, 1000);
    await connect(page);
    await emitJobs(page, LAYOUT_JOBS);
    await bordersAre(page, 'every border of Files is where it was', files);
    check('each list is sorted as it was', await ordersOf(page), [['modified', 'descending'], ['size', 'ascending']]);
    await page.click(modeBtn('split'));
    await bordersAre(page, 'so is every border of Split, and its log is open', split);
    await page.click(modeBtn('sftp'));
    await afterScheduledTimers(page, LAYOUT_WAIT_MS);
    check('it saves nothing by itself', await layoutWrites(app), 0);
    for (const name of ['log', 'queue', 'local']) await page.click(tool(name));
    settings = await keptLayout(page);
  }, { settings });

  await withSessions(browser, server, 'after a restart with parts switched off', async (app) => {
    const { page } = app;
    await resize(page, 1600, 1000);
    await connect(page);
    await emitJobs(page, LAYOUT_JOBS);
    const on = async () => [await isOn(page, 'log'), await isOn(page, 'queue'), await isOn(page, 'local')];
    const off = await bordersOf(page);
    check('the log, the transfers and the local side are off', [await on(), off.log, off.local, off.transfers < 40], [[false, false, false], null, null, true]);
    for (const name of ['log', 'queue', 'local']) await page.click(tool(name));
    check('(set-up) on again', await on(), [true, true, true]);
    await bordersAre(page, 'each with the size it had', files);
  }, { settings });
}

/// A size of a large window in small ones: the lists stay of use, and it comes back.
async function scenarioLayoutFits(browser, server) {
  const rowsOf = async (page) => (await listsOf(page)).map((l) => l.whole);
  let plain;
  await withSessions(browser, server, 'the smallest window with no layout saved', async (app) => {
    const { page } = app;
    await resize(page, 440, 280);
    await connect(page);
    await emitJobs(page, LAYOUT_JOBS);
    plain = await rowsOf(page);
  });
  await withSessions(browser, server, 'sizes of a large window', async (app) => {
    const { page } = app;
    await resize(page, 1600, 1000);
    await connect(page);
    await emitJobs(page, LAYOUT_JOBS);
    await dragBorder(page, LOG_HANDLE, 0, 17 * 12);
    await dragBorder(page, TRANSFER_HANDLE, 0, -260);
    const large = await bordersOf(page);
    check('(set-up) a log of 15 lines and transfers of more than 400 px', [large.log, large.transfers > 400], [17 * 15 + 7, true]);
    await keptLayout(page);
    const writes = await layoutWrites(app);
    await resize(page, 880, 560);
    yes('at 880x560 each list still has five whole rows or more', (await rowsOf(page)).every((n) => n >= 5), JSON.stringify([await rowsOf(page), await bordersOf(page)]));
    await resize(page, 440, 280);
    check('at 440x280 as many as with no layout saved', await rowsOf(page), plain);
    await resize(page, 1600, 1000);
    await bordersAre(page, 'in the large window each has its size again', large);

    // There the log and the lists share what there is. What the user does with a border
    // that cannot go further is no choice of another size.
    await emitJobs(page, []);
    await tellAll(page);
    await resize(page, 1100, 560);
    const low = await bordersOf(page);
    yes('(set-up) a low window leaves the log fewer lines', low.log < large.log && low.log > 58, JSON.stringify(low));
    await page.focus(LOG_HANDLE);
    check('its border says that it can go no further down', await page.evaluate((s) => { const h = document.querySelector(s); return h.getAttribute('aria-valuenow') === h.getAttribute('aria-valuemax'); }, `#sftpPanel-${await page.evaluate(() => state.activeTabId)} .sftp-loghandle`), true);
    for (const [what, act] of [['Down', () => press(page, 'ArrowDown')], ['a click', () => dragBorder(page, LOG_HANDLE, 0, 0)], ['a drag down', () => dragBorder(page, LOG_HANDLE, 0, 30)], ['a drag sideways', () => dragBorder(page, LOG_HANDLE, 40, 0)]]) {
      await act();
      await bordersAre(page, `${what} on it changes nothing there`, low);
    }
    await afterScheduledTimers(page, LAYOUT_WAIT_MS);
    check('and nothing of it is saved', await layoutWrites(app), writes);
    await press(page, 'ArrowUp');
    yes('Up makes it lower from where it is', (await bordersOf(page)).log < low.log && (await bordersOf(page)).log > low.log - 34, JSON.stringify([low, await bordersOf(page)]));
  });
  await withSessions(browser, server, 'the terminal of a large window', async (app) => {
    const { page } = app;
    await resize(page, 1600, 1000);
    await connect(page, WEB, 'split');
    await dragBorder(page, '#surfaceSplitter', 0, -250);
    const large = await bordersOf(page);
    await resize(page, 880, 560);
    const low = await bordersOf(page);
    await page.focus('#surfaceSplitter');
    await press(page, 'ArrowUp');
    await bordersAre(page, '(set-up) the terminal gets no larger there', low);
    await resize(page, 1600, 1000);
    await bordersAre(page, 'and in the large window the terminal has its size again', large);
  });
}

/// The setting is only text: whatever is in it, the screen is one that works. It is read
/// anew when a backup is restored.
async function scenarioLayoutDamaged(browser, server) {
  await withSessions(browser, server, 'values that are no layout', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await emitJobs(page, LAYOUT_JOBS);
    const plain = await bordersOf(page);
    check('a damaged setting gives the screen of a first start', [plain.log, await ordersOf(page)], [58, BY_NAME]);
    const restore = async (sftpLayout) => {
      await page.evaluate((v) => applyStoredSettings({ sftpLayout: typeof v === 'string' ? v : JSON.stringify(v) }), sftpLayout);
      await drawn(page);
      return bordersOf(page);
    };
    const moved = await restore({ size: { local: 30, log: 5, queue: 200, queueMost: 60 }, sort: { remote: { key: 'size', desc: true } } });
    yes('a restored backup shows at once', Math.abs(moved.local / plain.local - 0.6) < 0.02 && moved.log === 92 && moved.transfers === 200, JSON.stringify([plain, moved]));
    await restore({ closed: { log: true, queue: true } });
    check('what is switched off too', [(await bordersOf(page)).log, await isOn(page, 'log'), await isOn(page, 'queue')], [null, false, false]);
    for (const [what, value] of [['nothing', '{}'], ['null', 'null'], ['a list', '[]'], ['a text', '"x"'], ['a number', '7'], ['half an object', '{"size":'], ['an empty text', ''],
      ['values of another kind', { size: { local: '30', terminal: null, queue: -5, queueMost: 0, log: '3', splitLog: [] }, closed: { log: 1, queue: 'yes' }, sort: { remote: 5, local: { key: 7, desc: 'yes' } } }],
      ['absurd numbers', { size: { local: 1e9, terminal: -3, queue: 1e300, queueMost: 1e9, log: 1e6 } }],
      ['names that this version does not know', { v: 9, size: { trees: 40 }, closed: { trees: true }, trees: {}, sort: { remote: { key: 'constructor', desc: true } } }]]) {
      const now = await restore(value);
      yes(`${what}: the screen of a first start`, sameBorders(now, plain), JSON.stringify([now, plain]));
      await connect(page, DB);
      check('and the order too', await ordersOf(page), BY_NAME);
    }
    const partly = await restore({ size: { local: 30, log: 'x', queue: -1 }, closed: 7, sort: { local: { key: 'size', desc: true }, remote: { key: 'gone', desc: true } } });
    yes('of a partly damaged one the good part counts', Math.abs(partly.local / plain.local - 0.6) < 0.02 && partly.log === 58 && partly.transfers === plain.transfers, JSON.stringify([partly, plain]));
    await connect(page);
    check('in the order as well', await ordersOf(page), [['size', 'descending'], ['name', 'ascending']]);
    const far = await restore({ size: { local: 99, queue: 9999, queueMost: 9999, log: 9999, terminal: 99 } });
    yes('sizes that no window has leave both sides and the lists', far.local < plain.local * 1.62 && (await listsOf(page)).every((l) => l.whole >= 2), JSON.stringify([far, await listsOf(page)]));
    await page.focus(TRANSFER_HANDLE);
    await press(page, 'ArrowUp');
    await bordersAre(page, 'the transfers are as high as they can be made: Up changes nothing', far);
  }, { settings: { sftpLayout: '{"size":' } });
}

/// A layout that cannot be saved.
async function scenarioLayoutRefused(browser, server) {
  await withSessions(browser, server, 'a layout that is refused', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await refuses(page, 'settings_set', 'the disk is full');
    await dragBorder(page, SIDES, 100, 0);
    const moved = await bordersOf(page);
    await soon('it is said, with the reason', () => toasts(page), ['The layout was not saved: the disk is full']);
    await bordersAre(page, 'and the screen stays as the user has it', moved);
    await answers(page, 'settings_set');
    await dragBorder(page, LOG_HANDLE, 0, 34);
    const { sftpLayout } = await keptLayout(page);
    check('the next change saves both', Object.keys(JSON.parse(sftpLayout).size).sort(), ['local', 'log']);
  });
}

/// The border of the activity log.
async function scenarioLogBorder(browser, server) {
  await withSessions(browser, server, 'the border of the log', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await logSay(page, 40, 'line ');
    const log = async () => (await bordersOf(page)).log;
    const told = () => page.evaluate(() => {
      const h = [...document.querySelectorAll('.sftp-loghandle')].find((n) => n.getClientRects().length);
      return h && [h.getAttribute('role'), h.getAttribute('aria-label'), h.title, h.getAttribute('aria-valuetext'), Number(h.getAttribute('aria-valuenow'))];
    });
    const says = (n) => ['separator', 'Resize the activity log', 'Drag to resize the activity log', n === 1 ? '1 line' : `${n} lines`, n];
    await page.focus(LOG_HANDLE);
    check('three lines at first, and it says so', [await log(), await told()], [58, says(3)]);
    await press(page, 'ArrowDown', 'ArrowDown');
    check('Down gives it a line each', [await log(), await told()], [92, says(5)]);
    check('the newest line stays in view, above it whole ones', await logView(page), [true, [35, 36, 37, 38, 39].map((n) => 'line ' + n)]);
    for (let i = 0; i < 6; i++) await press(page, 'ArrowUp');
    check('Up takes one, down to one line', [await log(), await told(), await logView(page)], [24, says(1), [true, ['line 39']]]);
    const heights = new Set();
    const box = await page.locator(LOG_HANDLE).boundingBox();
    await page.mouse.move(box.x + 300, box.y + 3);
    await page.mouse.down();
    for (let dy = 0; dy <= 60; dy += 3) { await page.mouse.move(box.x + 300, box.y + 3 + dy); heights.add(await log()); }
    await page.mouse.up();
    check('the mouse moves it from line to line, so that none is cut', [...heights], [24, 41, 58, 75, 92]);
    const lists = await page.evaluate(() => ['.sftp-log', '.sftp-panes'].map((s) => [...document.querySelectorAll(s)].find((n) => n.getClientRects().length).getBoundingClientRect()).map((r, i) => (i ? r.top : r.bottom)));
    check('it takes no room of the lists', lists[0], lists[1]);
    await page.click(tool('log'));
    check('a closed log has no border', [await log(), await told()], [null, undefined]);
    await page.click(modeBtn('split'));
    await page.click(tool('log'));
    check('in Split it begins with one line', await log(), 24);
    await page.focus(LOG_HANDLE);
    await press(page, 'ArrowDown');
    check('and has a height of its own', [await log(), await told()], [41, says(2)]);
    await page.click(modeBtn('sftp'));
    await page.click(tool('log'));
    check('in Files it is as it was', await log(), 92);

    // A failure has its reason at the end: it wraps where the log has three lines or more.
    const reason = 'Could not upload ' + 'folder/'.repeat(40) + 'x - disk full ';
    await logSay(page, 1, reason, 'error');
    /// Whether the last line, that failure, is cut to one line.
    const isCut = () => page.evaluate(() => document.getElementById('sftpLog-' + state.activeTabId).lastChild.getBoundingClientRect().height < 20);
    const seen = [];
    for (const [mode, keys] of [['sftp', ['ArrowUp', 'ArrowUp']], ['split', ['ArrowDown', 'ArrowDown']]]) {
      await page.click(modeBtn(mode));
      await drawn(page);
      seen.push([mode, await log(), await isCut(), (await logView(page))[0]]);
      await page.focus(LOG_HANDLE);
      for (const key of [...keys, keys[0]]) {
        await press(page, key);
        await drawn(page);
        seen.push([mode, await log(), await isCut(), (await logView(page))[0]]);
      }
    }
    check('a failure is cut in a log of one or two lines and whole in a higher one, in Files and in Split; the end stays in view', seen, [
      ['sftp', 92, false, true], ['sftp', 75, false, true], ['sftp', 58, false, true], ['sftp', 41, true, true],
      ['split', 41, true, true], ['split', 58, false, true], ['split', 75, false, true], ['split', 92, false, true]]);
    await page.click(modeBtn('sftp'));
    await page.focus(LOG_HANDLE);
    await press(page, 'ArrowUp');
    await drawn(page);
    check('of one that is cut the beginning is in view', [await log(), await logView(page)], [24, [true, [reason + '0']]]);
  });
}

/// A press on a border: what is open over the files closes, and the border goes with the
/// mouse only as long as it is on the screen.
async function scenarioBorderPress(browser, server) {
  await withSessions(browser, server, 'a press on a border', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await emitJobs(page, LAYOUT_JOBS);
    /// The middle of a border; for the one between the sides a place that no menu covers.
    const at = async (sel) => { const b = await page.locator(sel).boundingBox(); return { x: b.x + b.width / 2, y: b.y + (sel === SIDES ? b.height - 20 : b.height / 2) }; };
    for (const [name, sel, dx, dy] of [['the two sides', SIDES, 20, 0], ['the log', LOG_HANDLE, 0, 40], ['the transfers', TRANSFER_HANDLE, 0, -40]]) {
      const { x, y } = await at(sel);
      await page.mouse.move(x, y);
      await page.click('.sftp-remote .sftp-pathmenu:visible');
      const menu = () => page.evaluate(() => !!document.getElementById('keyConnectMenu'));
      const open = [await menu()];
      await page.mouse.move(x, y);
      await page.mouse.down();
      open.push(await menu());
      await page.mouse.up();
      await page.evaluate(() => setServerDrawer(true));
      open.push(await page.evaluate(() => serverDrawerOpen()));
      await page.mouse.down();
      open.push(await page.evaluate(() => serverDrawerOpen()));
      await page.mouse.up();
      check(`${name}: a press on the border closes a menu, and the list of servers`, open, [true, false, true, false]);

      await page.focus(listOf('remote'));
      await page.mouse.move(x, y);
      await page.mouse.down();
      await page.mouse.move(x + dx, y + dy);
      const moved = await bordersOf(page);
      check('it takes the focus from no list, and selects no text', [await focusOf(page), await page.evaluate(() => String(getSelection()))], ['remote list', '']);
      await press(page, 'Control+Shift+Digit1');
      check('(set-up) Shell is there, and the button is still down', await page.evaluate(() => state.sessions.get(state.activeTabId).mode), 'ssh');
      for (const n of [2, 3]) await page.mouse.move(x + dx * n, y + dy * n);
      await page.mouse.up();
      await press(page, 'Control+Shift+Digit2');
      await drawn(page);
      await bordersAre(page, 'when Shell comes in the middle of a drag, the border is where it was then', moved);
    }
  });
}

/// The borders are one layout for every tab; the order of the lists is the tab's.
async function scenarioLayoutTabs(browser, server) {
  await withSessions(browser, server, 'the layout of two tabs', async (app) => {
    const { page } = app;
    await resize(page, 1600, 1000);
    const web = await connect(page);
    const db = await connect(page, DB);
    await dragBorder(page, SIDES, -150, 0);
    await dragBorder(page, LOG_HANDLE, 0, 51);
    await page.click('.sftp-remote th[data-sort="modified"]:visible');
    const at = await bordersOf(page);
    await page.click(chip(web) + ' .term-tab-name');
    await bordersAre(page, 'the other tab has the same borders at once', at);
    check('its lists keep their order', await ordersOf(page), BY_NAME);
    await dragColumn(page, 'remote', 'size', 12); // this saves the layout, and not the order of this tab
    await page.focus(SIDES);
    yes('and its splitter says where it is', Math.abs(Number(await page.getAttribute(SIDES, 'aria-valuenow')) - at.local / (await page.evaluate(() => [...document.querySelectorAll('.sftp-panes')].find((n) => n.getClientRects().length).getBoundingClientRect().width)) * 100) <= 1);
    await connect(page);
    check('a new tab begins with the order chosen last', await ordersOf(page), [['name', 'ascending'], ['modified', 'ascending']]);
    await page.click(chip(db) + ' .term-tab-name');
    check('(set-up) so has the tab it was chosen in', await ordersOf(page), [['name', 'ascending'], ['modified', 'ascending']]);
  });
}

// ─── the columns ────────────────────────────────────────────────────────────

/// The columns of a list in the active tab as they are drawn, in order: [key, px].
const columnsOf = (page, side) => page.evaluate((s) => {
  const wrap = [...document.querySelectorAll(`.sftp-${s} .sftp-tablewrap`)].find((n) => n.getClientRects().length);
  return [...wrap.querySelectorAll('th')].map((th) => [th.dataset.sort, Math.round(th.getBoundingClientRect().width)]);
}, side);
const keysOf = async (page, side) => (await columnsOf(page, side)).map(([key]) => key);
const widthsOf = async (page, side) => Object.fromEntries(await columnsOf(page, side));
/// How far a list goes past its right end, how far it is scrolled, and what is blank there.
const sidewaysOf = (page, side) => page.evaluate((s) => {
  const wrap = [...document.querySelectorAll(`.sftp-${s} .sftp-tablewrap`)].find((n) => n.getClientRects().length);
  const taken = [...wrap.querySelectorAll('th')].reduce((sum, th) => sum + th.getBoundingClientRect().width, 0);
  return { over: wrap.scrollWidth - wrap.clientWidth, at: Math.round(wrap.scrollLeft), blank: Math.max(0, Math.round(wrap.clientWidth - taken)) };
}, side);
const titleOf = (side, key) => `.sftp-${side} th[data-sort="${key}"]:visible`;
/// The right border of a title.
const borderOf = async (page, side, key) => {
  const box = await page.locator(titleOf(side, key)).boundingBox();
  return { x: box.x + box.width, y: box.y + box.height / 2 };
};
/// Drag it by `dx` px, in steps; `each` runs after every one, with how far the mouse is.
const dragColumn = async (page, side, key, dx, each) => {
  const at = await borderOf(page, side, key);
  await page.mouse.move(at.x, at.y);
  await page.mouse.down();
  for (let i = 1; i <= 8; i++) {
    await page.mouse.move(at.x + dx * i / 8, at.y);
    if (each) await each(dx * i / 8, at);
  }
  await page.mouse.up();
  await drawn(page);
};
/// Press on it twice, with `shake` px of movement in the first press.
const doublePress = async (page, side, key, shake = 0) => {
  const at = await borderOf(page, side, key);
  await page.mouse.move(at.x, at.y);
  await page.mouse.down();
  if (shake) await page.mouse.move(at.x + shake, at.y);
  await page.mouse.up();
  await page.mouse.down();
  await page.mouse.up();
  await drawn(page);
};
/// The menu that is open: its name and its items, "[x] " before one that is ticked, "[ ] "
/// before one that is not, " (off)" after one that cannot be chosen.
const openMenuOf = (page) => page.evaluate(() => {
  const menu = document.getElementById('keyConnectMenu');
  return menu && [menu.getAttribute('aria-label'), ...[...menu.querySelectorAll('.ctx-item')].map((b) => {
    const tick = { true: '[x] ', false: '[ ] ' }[b.getAttribute('aria-checked')] || '';
    if ((b.getAttribute('role') === 'menuitemcheckbox') !== !!tick) return `${b.textContent}: role ${b.getAttribute('role')}`;
    return tick + b.textContent + (b.disabled ? ' (off)' : '');
  })];
});
/// Open the menu of a title and choose an item of it.
const onTitleMenu = async (page, side, key, item) => {
  await page.click(titleOf(side, key), { button: 'right' });
  yes(`(set-up) the menu of ${key} has ${item}`, await clickMenuItem(page, item));
  await drawn(page);
};
const LOCAL_FIT = ['name', 'size', 'type', 'modified'];
const REMOTE_ALL = ['name', 'size', 'type', 'modified', 'permissions', 'owner'];
const WITHOUT = (keys, ...out) => keys.filter((k) => !out.includes(k));

/// The mouse on the border of a title.
async function scenarioColumnBorder(browser, server) {
  await withSessions(browser, server, 'the border of a title', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    for (const side of ['local', 'remote']) {
      const row = `.sftp-${side} tr[data-name="file-03.txt"]:visible`;
      await page.click(row);
      await keptLayout(page).catch(() => {});
      const writes = await layoutWrites(app);
      const look = async () => [await columnsOf(page, side), await ordersOf(page), await tabField(page, side === 'local' ? 'localSelected' : 'sftpSelected', await page.evaluate(() => state.activeTabId))];
      const before = await look();
      for (const shake of [0, 1, 2]) {
        const at = await borderOf(page, side, 'size');
        await page.mouse.move(at.x, at.y);
        await page.mouse.down();
        if (shake) await page.mouse.move(at.x + shake, at.y);
        await page.mouse.up();
        await afterScheduledTimers(page, LAYOUT_WAIT_MS); // no double-click with the next one
      }
      check(`${side}: a click on a border, also with a hand that shakes, sorts, selects and changes nothing`, [await look(), await layoutWrites(app)], [before, writes]);
      const tips = [];
      for (const dx of [-20, -3, 0, 3, 20]) {
        const at = await borderOf(page, side, 'size');
        await page.mouse.move(at.x + dx, at.y);
        tips.push(await page.evaluate(([x, y]) => { const n = document.elementFromPoint(x, y); return [getComputedStyle(n).cursor, n.closest('tr').title]; }, [at.x + dx, at.y]));
      }
      const [SORT, BORDER] = [['pointer', 'Click to sort, right-click to choose and move columns'], ['col-resize', 'Drag to change the width, double-click to fit the content']];
      check(`${side}: near the border the mouse says that it can be dragged, on the title what a click does`, tips, [SORT, BORDER, BORDER, BORDER, SORT]);

      await page.evaluate((s) => { for (const tr of document.querySelectorAll(`.sftp-${s} tbody tr`)) tr._mine = true; }, side);
      const was = await widthsOf(page, side);
      const off = [];
      await dragColumn(page, side, 'size', 40, async (dx, at) => { if (dx >= 3) off.push(Math.abs((await borderOf(page, side, 'size')).x - at.x - dx)); });
      check(`${side}: a drag makes this column wider and leaves the others as they are`, await widthsOf(page, side), { ...was, size: was.size + 40 });
      yes('its border is where the mouse is', off.length > 5 && off.every((d) => d <= 1), JSON.stringify(off));
      check('no row was drawn again for it, and the list is not sorted by the title', [await page.evaluate((s) => [...document.querySelectorAll(`.sftp-${s} tbody tr`)].filter((n) => n.getClientRects().length).every((tr) => tr._mine), side), (await look())[1]], [true, before[1]]);
      check('what has no room now scrolls sideways', (await sidewaysOf(page, side)).over, 40);
      await page.evaluate((s) => document.querySelector(`.sftp-${s} th[data-sort="modified"]`).click(), side);
      check('a click that is not of the mouse still sorts after it', (await ordersOf(page))[side === 'local' ? 0 : 1], ['modified', 'ascending']);
      await page.click(titleOf(side, 'name'));

      await dragColumn(page, side, 'size', -300);
      check(`${side}: a column stays 40 px wide or more`, (await widthsOf(page, side)).size, 40);
      await dragColumn(page, side, 'name', -500);
      check('and Name 130 px', (await widthsOf(page, side)).name, 130);
      const { blank } = await sidewaysOf(page, side);
      yes('(set-up) now there is blank room at the right', blank > 60, String(blank));
      const box = await page.locator(listOf(side)).boundingBox();
      const end = box.x + box.width - 40;
      const y = (await page.locator(`.sftp-${side} tr[data-name="file-07.txt"]:visible`).boundingBox()).y + 10;
      check('the bar of the titles goes on across it', await page.evaluate(([x, h]) => { const n = document.elementFromPoint(x, h); return [n.closest('thead') !== null, getComputedStyle(n.closest('tr'), '::after').backgroundColor === getComputedStyle(document.querySelector('.sftp-table th')).backgroundColor]; }, [end, box.y + 8]), [true, true]);
      await page.mouse.click(end, y);
      check('and a click there is one on the row', (await look())[2], ['file-07.txt']);
      await page.mouse.click(end, box.y + 8);
      check('one in the bar of the titles leaves the selection and the order', [(await look())[2], (await look())[1]], [['file-07.txt'], (await ordersOf(page))]);
    }
  });

  await withSessions(browser, server, 'a drag, and what comes meanwhile', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await page.click(titleOf('local', 'modified'), { button: 'right' });
    const { x, y } = await borderOf(page, 'local', 'size');
    await page.mouse.move(x, y);
    const menu = [(await openMenuOf(page)) !== null];
    await page.mouse.down();
    menu.push((await openMenuOf(page)) !== null);
    check('a press on a border closes the menu of the titles', menu, [true, false]);
    await page.mouse.move(x + 20, y);
    const { width, rest } = await page.evaluate(() => JSON.parse(JSON.stringify(sftpLayout.columns.local)));
    await press(page, 'Control+Shift+Digit1');
    check('(set-up) Shell is there, and the button is still down', [await page.evaluate(() => state.sessions.get(state.activeTabId).mode), width.size], ['ssh', 110]);
    for (const dx of [40, 60]) await page.mouse.move(x + dx, y);
    await page.mouse.up();
    check('a list that is not on the screen any more keeps its widths', await page.evaluate(() => { const c = sftpLayout.columns.local; return [c.width, c.rest]; }), [width, rest]);
  });

  await withSessions(browser, server, 'a finger on a border', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    // A drag with a finger, after which no mousedown comes.
    await page.evaluate(({ x, y }) => {
      const say = (type, dx) => document.elementFromPoint(x, y).dispatchEvent(new PointerEvent(type, { pointerId: 1, button: 0, clientX: x + dx, clientY: y, bubbles: true, cancelable: true }));
      for (const [type, dx] of [['pointerdown', 0], ['pointermove', 10], ['pointerup', 10]]) say(type, dx);
    }, await borderOf(page, 'local', 'size'));
    check('(set-up) it changes the width', (await widthsOf(page, 'local')).size, 100);
    await page.click(titleOf('local', 'modified'));
    check('the next click on a title gives the list the focus, as ever', [await focusOf(page), (await ordersOf(page))[0]], ['local list', ['modified', 'ascending']]);
    // Touches as the browser itself gets them: it can take a drag for a pan of the list.
    const cdp = await page.context().newCDPSession(page);
    const finger = async ({ x, y }, dx, dy) => {
      const touch = (type, ...touchPoints) => cdp.send('Input.dispatchTouchEvent', { type, touchPoints });
      await touch('touchStart', { x, y });
      for (let i = 1; i <= 8; i++) await touch('touchMove', { x: x + dx * i / 8, y: y + dy * i / 8 });
      await touch('touchEnd');
    };
    const { x, y } = await page.locator('.sftp-local tr[data-name="file-05.txt"]:visible').boundingBox();
    await finger(await borderOf(page, 'local', 'size'), 60, 0);
    await finger({ x: x + 60, y }, 0, -80);
    await soon('a finger drags a border all the way, and pans the list from the rows', async () => [(await widthsOf(page, 'local')).size, await page.locator(listOf('local')).evaluate((n) => n.scrollTop > 40)], [160, true]);
  });

  await withSessions(browser, server, 'the widest window', async (app) => {
    const { page } = app;
    await resize(page, 3840, 1200);
    await connect(page);
    await page.click(tool('local'));
    await drawn(page);
    const was = await widthsOf(page, 'remote');
    yes('(set-up) Name is very wide there', was.name > 3000, JSON.stringify(was));
    await dragColumn(page, 'remote', 'size', 10);
    check('a drag leaves it as it is there too', await widthsOf(page, 'remote'), { ...was, size: 100 });
  });

  // A list as wide as half a pixel more than its clientWidth says, and as high as its rows.
  const nine = { remote: SCREEN_SPEC.remote, local: { ...SCREEN_SPEC.local, '/home/me': MANY(9) } };
  await withSessions(browser, server, 'rows that just fit', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    const box = () => page.evaluate(() => {
      const wrap = [...document.querySelectorAll('.sftp-local .sftp-tablewrap')].find((n) => n.getClientRects().length);
      return { part: wrap.getBoundingClientRect().width % 1, spare: wrap.clientHeight - wrap.firstChild.offsetHeight, bars: [wrap.offsetWidth - wrap.clientWidth, wrap.offsetHeight - wrap.clientHeight] };
    });
    for (let i = 0; i < 2; i++) await resize(page, 1100, page.viewportSize().height - (await box()).spare + 5); // the log gives way too
    check('(set-up) the width has a part of a pixel, and a scroll bar would cover the last row', [Math.round((await box()).part * 100), (await box()).spare], [98, 5]);
    /// The scroll bars of the list and the width of its table, picture after picture.
    const still = async () => new Set(await page.evaluate(async () => {
      const wrap = [...document.querySelectorAll('.sftp-local .sftp-tablewrap')].find((n) => n.getClientRects().length);
      const seen = [];
      for (let i = 0; i < 12; i++) {
        await new Promise((r) => requestAnimationFrame(r));
        seen.push([wrap.offsetWidth - wrap.clientWidth, wrap.offsetHeight - wrap.clientHeight, wrap.firstChild.style.minWidth].join(' '));
      }
      return seen;
    }));
    const bars = [];
    for (const dx of [-20, 20]) {
      await dragColumn(page, 'local', 'size', dx, async () => { await drawn(page); bars.push(...(await box()).bars); });
      check('after a drag there is no scroll bar, and the list is still', [(await box()).bars, (await still()).size], [[0, 0], 1]);
    }
    check('nor was there one in the drag, for all of it fits', [...new Set(bars)], [0]);
  }, { spec: nine, settings: { sftpLayout: '{"size":{"local":51.9}}' } });

  await withSessions(browser, server, 'a list that is scrolled sideways', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await dragColumn(page, 'remote', 'name', 200);
    const toEnd = () => page.evaluate(() => { const w = [...document.querySelectorAll('.sftp-remote .sftp-tablewrap')].find((n) => n.getClientRects().length); w.scrollLeft = 9999; });
    await toEnd();
    await drawn(page);
    const off = [];
    await dragColumn(page, 'remote', 'modified', -48, async (dx, at) => { if (dx <= -3) off.push(Math.abs((await borderOf(page, 'remote', 'modified')).x - at.x - dx)); });
    yes('at its right end too the border goes with the mouse', off.length > 5 && off.every((d) => d <= 1), JSON.stringify(off));
    check('and after it nothing is left there', [(await sidewaysOf(page, 'remote')).over, (await sidewaysOf(page, 'remote')).blank], [152, 0]);
    await toEnd();
    await page.focus(listOf('remote'));
    await press(page, 'ArrowDown', 'ArrowDown');
    yes('(set-up) the arrow keys leave it there', (await sidewaysOf(page, 'remote')).at > 100);
    await page.keyboard.type('file-2');
    check('typing to a name shows the names', (await sidewaysOf(page, 'remote')).at, 0);
    await toEnd();
    await page.dblclick(inRow('remote', 'docs'));
    await soon('another folder begins at the left', async () => [(await placeOf(page))[3][1], (await sidewaysOf(page, 'remote')).at], ['in-docs.txt', 0]);
  });
}

/// A double-click on a border: as wide as the content.
async function scenarioColumnFit(browser, server) {
  /// Whether a text of the column is cut, and whether one is when it is 10 px narrower: 8 px
  /// are the padding after a text, which counts as room for it here. After a title it is 20,
  /// the place of the arrow of the order.
  const cuts = (page, side, key) => page.evaluate(([s, k]) => {
    const wrap = [...document.querySelectorAll(`.sftp-${s} .sftp-tablewrap`)].find((n) => n.getClientRects().length);
    const th = wrap.querySelector(`th[data-sort="${k}"]`);
    const title = document.createRange();
    title.selectNodeContents(th);
    const cut = () => title.getBoundingClientRect().width > th.clientWidth - 28 || [...wrap.querySelectorAll('tbody tr[role="row"]')].map((tr) => tr.cells[th.cellIndex])
      .some((c) => { const n = c.querySelector('.sftp-name') || c; return n.scrollWidth > n.clientWidth; });
    const px = parseFloat(th.style.width);
    const now = cut();
    th.style.width = px - 10 + 'px';
    const less = cut();
    th.style.width = px + 'px';
    return [now, less];
  }, [side, key]);
  await withSessions(browser, server, 'to the content', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    for (const [side, key, shake] of [['remote', 'size', 1], ['remote', 'permissions', 2], ['remote', 'name', 0], ['local', 'type', 0], ['local', 'modified', 1]]) {
      const was = await widthsOf(page, side);
      await doublePress(page, side, key, shake);
      const now = await widthsOf(page, side);
      check(`${side} ${key}: all of it can be read, and it is no wider than that`, await cuts(page, side, key), [false, true]);
      check('the other columns are as they were', { ...now, [key]: 0 }, { ...was, [key]: 0 });
    }
    await onTitleMenu(page, 'local', 'size', 'Fit Size to its content');
    check('the menu of the title does the same', await cuts(page, 'local', 'size'), [false, true]);
  });
  await withSessions(browser, server, 'without a file', async (app) => {
    const { page } = app;
    await resize(page, 1600, 1000);
    await connect(page);
    await typeRemote(page, '/empty');
    await soon('(set-up) a folder without a file', () => page.textContent('.sftp-remote .sftp-emptyrow:visible'), 'This folder is empty.');
    await page.click(listOf('local'));
    await press(page, 'Control+f');
    await page.keyboard.type('zz');
    for (const [side, what] of [['remote', 'an empty folder'], ['local', 'a filter that nothing passes']]) {
      await doublePress(page, side, 'name');
      check(`${what}: the text that says so is no name, so Name is as narrow as it can be`, [(await widthsOf(page, side)).name, (await sidewaysOf(page, side)).over], [130, 0]);
    }
  }, { spec: { remote: { ...SCREEN_SPEC.remote, '/empty': [] }, local: SCREEN_SPEC.local } });

  await withSessions(browser, server, 'the arrow of the order', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    /// How many points of a title are blue: its arrow is.
    const blue = async (side, key) => {
      const png = (await page.locator(titleOf(side, key)).screenshot()).toString('base64');
      return page.evaluate(async (b) => {
        const img = await createImageBitmap(new Blob([Uint8Array.from(atob(b), (c) => c.charCodeAt(0))]));
        const g = new OffscreenCanvas(img.width, img.height).getContext('2d');
        g.drawImage(img, 0, 0);
        const px = g.getImageData(0, 0, img.width, img.height).data;
        let n = 0;
        for (let i = 0; i < px.length; i += 4) if (px[i + 2] - px[i] > 80) n++;
        return n;
      }, png);
    };
    await doublePress(page, 'remote', 'permissions');
    await dragColumn(page, 'remote', 'modified', -300);
    await dragColumn(page, 'remote', 'size', -300);
    for (const key of ['permissions', 'modified', 'size']) {
      const seen = [await blue('remote', key) > 0];
      for (let i = 0; i < 2; i++) { await page.click(titleOf('remote', key), { position: { x: 12, y: 10 } }); await page.mouse.move(5, 5); seen.push(await blue('remote', key) > 5); }
      check(`${key}, ${(await widthsOf(page, 'remote'))[key]} px wide: both arrows are in view`, seen, [false, true, true]);
    }
  });

  const many = Array.from({ length: 20000 }, (_, i) => `file-${i}${i === 15000 ? '-' + 'x'.repeat(60) : ''}.txt`);
  await withSessions(browser, server, 'in a folder of 20,000 files', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await typeRemote(page, '/many');
    await soon('(set-up) they are listed', () => page.textContent('.sftp-remote .sftp-status-text:visible'), '20000 files. Total size: 195.3 KB');
    const top = (y) => page.evaluate((v) => { const w = [...document.querySelectorAll('.sftp-remote .sftp-tablewrap')].find((n) => n.getClientRects().length); if (v) w.scrollTop = v; return Math.round(w.scrollTop); }, y);
    await top(15000 * 23 - 100);
    await drawn(page);
    const at = await top();
    await doublePress(page, 'remote', 'name');
    check('it fits the rows that are drawn, and the list stays where it is', [await cuts(page, 'remote', 'name'), (await widthsOf(page, 'remote')).name > 400, await top()], [[false, true], true, at]);
  }, { spec: { remote: { ...SCREEN_SPEC.remote, '/many': many }, local: SCREEN_SPEC.local } });
}

/// The menu of the titles.
async function scenarioColumnMenu(browser, server) {
  await withSessions(browser, server, 'the menu of the titles', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await page.click(titleOf('local', 'size'), { button: 'right' });
    check('it has a tick for each column that is shown, and what can be done with this one', await openMenuOf(page),
      ['Columns: Local files', '[x] Name (off)', '[x] Size', '[x] Type', '[x] Modified', 'Move Size left (off)', 'Move Size right', 'Fit Size to its content', 'Default columns (off)']);
    yes('whole in the window', await menuInWindow(page));
    await press(page, 'Escape');
    check('a right-click sorts nothing', await ordersOf(page), BY_NAME);
    const START = ['name', 'size', 'modified', 'permissions'];
    check('(set-up) the remote columns at first', await keysOf(page, 'remote'), START);
    await onTitleMenu(page, 'remote', 'size', 'Modified');
    check('without its tick a column is gone, and no other one comes for it', await keysOf(page, 'remote'), WITHOUT(START, 'modified'));
    check('its cells too', await page.evaluate((s) => [...new Set([...document.querySelectorAll(s)].map((tr) => tr.cells.length))], '.sftp-remote tbody tr[role="row"]'), [3]);
    for (const w of [1150, 1100]) await resize(page, w, 720);
    check('the local side is as it was', await keysOf(page, 'local'), LOCAL_FIT);
    await onTitleMenu(page, 'remote', 'size', 'Owner');
    await onTitleMenu(page, 'remote', 'size', 'Type');
    check('a tick brings a column to its place', await keysOf(page, 'remote'), WITHOUT(REMOTE_ALL, 'modified'));
    await onTitleMenu(page, 'remote', 'size', 'Move Size right');
    check('Move goes past one column', await keysOf(page, 'remote'), ['name', 'type', 'size', 'permissions', 'owner']);
    await onTitleMenu(page, 'remote', 'permissions', 'Move Permissions left');
    await onTitleMenu(page, 'remote', 'size', 'Modified');
    check('also past one that is hidden', await keysOf(page, 'remote'), ['name', 'type', 'permissions', 'size', 'modified', 'owner']);
    const under = await page.evaluate(() => {
      const row = document.querySelector('.sftp-remote tr[data-name="file-03.txt"]');
      return [...document.querySelectorAll('.sftp-remote th')].map((th) => {
        const [t, c] = [th, row.cells[th.cellIndex]].map((n) => n.getBoundingClientRect());
        return [th.dataset.sort, row.cells[th.cellIndex].textContent.slice(0, 8), Math.abs(t.left - c.left) < 1 && Math.abs(t.right - c.right) < 1];
      });
    });
    check('each cell is under its title', under, [['name', 'file-03.', true], ['type', 'TXT file', true], ['permissions', '-rw-r--r', true], ['size', '10 B', true], ['modified', '2023-11-', true], ['owner', '1000:100', true]]);
    await page.click(titleOf('remote', 'owner'), { button: 'right' });
    check('the last one cannot go further', (await openMenuOf(page)).slice(7, 10), ['Move Owner left', 'Move Owner right (off)', 'Fit Owner to its content']);
    await press(page, 'Escape');
    await page.click(titleOf('remote', 'name'), { button: 'right' });
    check('Name stays the first one', (await openMenuOf(page)).slice(7, 9), ['Move Name left (off)', 'Move Name right (off)']);
    await press(page, 'Escape');

    await page.click(titleOf('remote', 'size'));
    await page.click(titleOf('remote', 'size'));
    const order = () => page.evaluate(() => [...document.querySelectorAll('.sftp-remote tr.sftp-entry')].map((r) => r.dataset.name));
    const sorted = await order();
    await onTitleMenu(page, 'remote', 'size', 'Size');
    check('the rows keep their order when the column they are sorted by is hidden', [await order(), (await ordersOf(page))[1]], [sorted, undefined]);
    await page.click(titleOf('remote', 'modified'));
    await onTitleMenu(page, 'remote', 'name', 'Size');
    check('when it comes back its title has no old arrow', [(await ordersOf(page))[1][0], await page.evaluate(() => document.querySelectorAll('.sftp-remote th.sorted').length)], ['modified', 1]);
    await onTitleMenu(page, 'remote', 'size', 'Default columns');
    check('Default columns brings back what was there first', await columnsOf(page, 'remote'), (await columnsOf(page, 'remote')).map(([k, px]) => [k, { size: 90, modified: 138, permissions: 98 }[k] || px]));
    check('in the same order', await keysOf(page, 'remote'), START);

    await page.click(tool('more'));
    yes('(set-up) More has the columns of the list used last', await clickMenuItem(page, 'Columns... of the remote list'));
    check('it opens the same menu, without a title', await openMenuOf(page), ['Columns: Remote files', '[x] Name (off)', '[x] Size', '[ ] Type', '[x] Modified', '[x] Permissions', '[ ] Owner', 'Default columns (off)']);
    await clickMenuItem(page, 'Size');
    await page.click(tool('log'));
    await clearToasts(page);
    await replies(page, 'sftp_dir_size', { bytes: 2048, files: 3, dirs: 1, truncated: false });
    await page.click(inRow('remote', 'docs'), { button: 'right' });
    await clickMenuItem(page, 'Calculate size');
    await soon('without the column Size and the log a message has the size of a folder', async () => (await toasts(page)).map(plain), ['Size of /home/u/docs: 2.0 KB in 3 files and 1 folder']);
    await page.focus(listOf('local'));
    await page.click(tool('more'));
    check('More goes with the side', (await menuItems(page))[4], 'Columns... of the local list');
  });
}

/// Which columns there is room for, and what becomes of those that the user chose.
async function scenarioColumnRoom(browser, server) {
  const short = { remote: { ...SCREEN_SPEC.remote, '/short': ['a.txt'] }, local: SCREEN_SPEC.local };
  await withSessions(browser, server, 'the columns that nobody has changed', async (app) => {
    const { page } = app;
    await connect(page);
    for (const [w, h, local, remote] of [[440, 280, 3, ['name', 'size', 'modified']], [704, 448, 3, ['name', 'size', 'modified']], [880, 560, 3, ['name', 'size', 'modified']],
      [1100, 720, 4, WITHOUT(REMOTE_ALL, 'type', 'owner')], [1366, 768, 4, WITHOUT(REMOTE_ALL, 'type')], [1600, 1000, 4, REMOTE_ALL]]) {
      await resize(page, w, h);
      check(`${w}x${h}: those that there is room for`, [await keysOf(page, 'local'), await keysOf(page, 'remote')], [local === 4 ? LOCAL_FIT : WITHOUT(LOCAL_FIT, 'type'), remote]);
      for (const side of ['local', 'remote']) {
        const { name } = await widthsOf(page, side);
        const { over, blank } = await sidewaysOf(page, side);
        yes(`the ${side} list is full, and Name has 130 px or more; only then it scrolls sideways`, name >= 130 && blank === 0 && (over <= 0 || name === 130), JSON.stringify([name, over, blank]));
      }
    }
    await resize(page, 1090, 720); // here the scroll bar makes the difference for Permissions
    const long = await keysOf(page, 'remote');
    await typeRemote(page, '/short');
    await soon('a short folder, without a scroll bar, has the same columns', async () => [(await placeOf(page))[3][1], await keysOf(page, 'remote')], ['a.txt', long]);
    await resize(page, 440, 480);
    const lies = await page.evaluate(() => {
      const wrap = [...document.querySelectorAll('.sftp-local .sftp-tablewrap')].find((n) => n.getClientRects().length);
      wrap.scrollTo(60, 200);
      return new Promise((done) => requestAnimationFrame(() => {
        const row = [...wrap.querySelectorAll('tr.sftp-entry')].find((r) => r.getBoundingClientRect().top > wrap.getBoundingClientRect().top + 40);
        done([wrap.scrollLeft, wrap.scrollTop, Math.round(wrap.querySelector('th').getBoundingClientRect().top - wrap.getBoundingClientRect().top),
          [...wrap.querySelectorAll('th')].every((th) => Math.abs(th.getBoundingClientRect().left - row.cells[th.cellIndex].getBoundingClientRect().left) < 1)]);
      }));
    });
    check('scrolled sideways and down the titles stay on top, over their cells', lies, [60, 200, 0, true]);
  }, { spec: short });

  let settings;
  await withSessions(browser, server, 'a width changed in a large window', async (app) => {
    const { page } = app;
    await resize(page, 1920, 1080);
    await connect(page);
    for (const side of ['local', 'remote']) await dragColumn(page, side, 'size', 10);
    settings = await keptLayout(page);
  });
  await withSessions(browser, server, 'and used in a small one', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    for (const [side, keys] of [['local', LOCAL_FIT], ['remote', WITHOUT(REMOTE_ALL, 'type', 'owner')]]) {
      const now = await widthsOf(page, side);
      check(`${side}: the width is there, and the columns that there is room for`, [now.size, Object.keys(now)], [100, keys]);
      const seen = await page.evaluate((s) => { const wrap = document.querySelector(`.sftp-${s} .sftp-tablewrap`).getBoundingClientRect(); return [...document.querySelectorAll(`.sftp-${s} th`)].slice(0, 3).every((th) => th.getBoundingClientRect().right <= wrap.right); }, side);
      yes('Name gives the room, and is readable', now.name >= 130 && now.name < 300 && seen, JSON.stringify(now));
    }
  }, { settings });

  await withSessions(browser, server, 'a width changed in a small window', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await dragColumn(page, 'remote', 'size', 10);
    const small = await columnsOf(page, 'remote');
    await resize(page, 1920, 1080);
    check('the columns that had no room come in a large one', await keysOf(page, 'remote'), REMOTE_ALL);
    check('Name takes the rest, and nothing is out of view', [(await widthsOf(page, 'remote')).size, await sidewaysOf(page, 'remote')], [100, { over: 0, at: 0, blank: 0 }]);
    await resize(page, 1100, 720);
    check('back in the small one it is as before', await columnsOf(page, 'remote'), small);
    await dragColumn(page, 'remote', 'name', -30);
    const { blank } = await sidewaysOf(page, 'remote');
    await resize(page, 1366, 768);
    check('room that was left blank stays so', [blank > 10, (await sidewaysOf(page, 'remote')).blank], [true, blank]);
    // Room for another column is a matter of the window alone.
    await onTitleMenu(page, 'remote', 'size', 'Default columns');
    const keys = await keysOf(page, 'remote');
    await dragColumn(page, 'remote', 'size', 200);
    for (const w of [1376, 1366]) await resize(page, w, 768);
    check('no column goes because another one gets wider', await keysOf(page, 'remote'), keys);
    await onTitleMenu(page, 'remote', 'size', 'Default columns');
    await dragColumn(page, 'remote', 'size', -8);
    await clearToasts(page);
    for (const dx of [160, -160]) await dragBorder(page, SIDES, dx, 0);
    check('the border between the sides can be moved then without a word', [await toasts(page), await page.evaluate(() => window.__bootErrors)], [[], []]);
  });

  await withSessions(browser, server, 'the columns that the user chose', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await onTitleMenu(page, 'remote', 'size', 'Type');
    await onTitleMenu(page, 'remote', 'size', 'Permissions');
    for (const [w, h] of [[440, 280], [880, 560], [1920, 1080]]) {
      await resize(page, w, h);
      check(`${w}x${h}: one that was ticked stays, one that was unticked does not come`, (await keysOf(page, 'remote')).filter((k) => ['type', 'permissions'].includes(k)), ['type']);
    }
    await resize(page, 1600, 1000);
    await page.click(titleOf('local', 'type'));
    await page.click(titleOf('remote', 'owner'));
    await resize(page, 880, 560);
    check('the column that a list is sorted by stays in a small window', [await ordersOf(page), (await keysOf(page, 'local')).length], [[['type', 'ascending'], ['owner', 'ascending']], 4]);
    settings = await keptLayout(page);
    await page.click(titleOf('local', 'name'));
    check('and goes when the list is sorted by another one', await keysOf(page, 'local'), WITHOUT(LOCAL_FIT, 'type'));
  });
  await withSessions(browser, server, 'after a restart in a small window', async (app) => {
    const { page } = app;
    await resize(page, 880, 560);
    await connect(page);
    check('no list is in an order that no title shows', await ordersOf(page), [['type', 'ascending'], ['owner', 'ascending']]);
    await onTitleMenu(page, 'remote', 'owner', 'Owner');
    check('(set-up) the column of the order is hidden', (await ordersOf(page))[1], undefined);
    await connect(page, DB);
    check('then a new tab begins by name', await ordersOf(page), [['type', 'ascending'], ['name', 'ascending']]);
  }, { settings });
}

/// The titles with the keyboard: F8.
async function scenarioColumnKeys(browser, server) {
  await withSessions(browser, server, 'the titles from the keyboard', async (app) => {
    const { page } = app;
    await resize(page, 1100, 720);
    await connect(page);
    await page.focus(listOf('remote'));
    await press(page, 'ArrowDown', 'ArrowDown');
    /// What the keyboard is on, as a screen reader has it, whether it is framed, and the
    /// selection.
    const on = () => page.evaluate(() => {
      const wrap = document.activeElement;
      if (!wrap.matches('.sftp-tablewrap')) return wrap.className || wrap.id;
      const n = document.getElementById(wrap.getAttribute('aria-activedescendant'));
      const framed = [...wrap.querySelectorAll('.sftp-cur')];
      return [n.dataset.sort || n.dataset.name || '..', n.getAttribute('role'), framed.length === 1 && framed[0] === n && getComputedStyle(n).outlineStyle === 'solid', wrap.querySelectorAll('tr.selected').length];
    });
    const ROW = ['src', 'row', true, 1];
    const title = (key) => [key, 'columnheader', true, 1];
    check('(set-up) on a row', await on(), ROW);
    await press(page, 'F8');
    check('F8 goes to the titles, and the selection stays', await on(), title('name'));
    const seen = [];
    for (const key of ['ArrowRight', 'End', 'ArrowRight', 'ArrowLeft', 'Home', 'ArrowLeft']) { await press(page, key); seen.push((await on())[0]); }
    check('Left, Right, Home and End go from one to the other', seen, ['size', 'permissions', 'permissions', 'modified', 'name', 'name']);
    await press(page, 'ArrowRight', 'Enter');
    check('Enter sorts by it', (await ordersOf(page))[1], ['size', 'ascending']);
    await press(page, 'Space');
    check('Space too', (await ordersOf(page))[1], ['size', 'descending']);
    const says = () => page.evaluate(() => { const n = document.activeElement.closest('.sftp-pane').querySelector('.sftp-live'); return [n.getAttribute('role'), n.textContent]; });
    await press(page, 'Shift+ArrowRight', 'Shift+ArrowRight', 'Shift+ArrowLeft');
    check('Shift with Left and Right changes the width, and says it', [(await widthsOf(page, 'remote')).size, await says()], [100, ['status', 'Size: 100 pixels wide']]);
    const calls = await app.count();
    await press(page, 'Delete', 'F2', 'Backspace');
    await afterScheduledTimers(page, 100);
    check('Delete, F2 and Backspace do nothing on a title', [await app.openIds(), (await app.calls()).slice(calls).filter((c) => !/settings_set|terminal_|sftp_queue/.test(c.cmd)).map((c) => c.cmd), await on()], [[], [], title('size')]);
    await press(page, 'Shift+F10');
    check('Shift+F10 opens the menu of the title', (await openMenuOf(page)).slice(0, 2).concat((await openMenuOf(page))[7]), ['Columns: Remote files', '[x] Name (off)', 'Move Size left (off)']);
    await press(page, 'Escape');
    check('and after it the keyboard is on the title again', await on(), title('size'));
    await press(page, 'Shift+F10');
    await clickMenuItem(page, 'Size');
    check('when that column goes it is on Name', await on(), title('name'));
    await press(page, 'ArrowDown');
    check('Down goes back to the row', await on(), ROW);
    await press(page, 'F8', 'Escape');
    check('so does Escape', await on(), ROW);
    await press(page, 'F8', 'Tab', 'Shift+Tab');
    check('and leaving the list', await on(), ROW);
    await press(page, 'F8', 'f');
    check('a letter goes to a name', await on(), ['file-44.txt', 'row', true, 1]);
    await press(page, 'F8', 'Control+a');
    const [cur, role, , selected] = await on();
    check('Ctrl+A selects all rows, and Delete is for them again', [cur, role, selected > 40], ['file-44.txt', 'row', true]);
    await press(page, 'Delete');
    yes('it asks', await waitVisible(page, '#deleteModal'));
    await press(page, 'Escape');
    await resize(page, 440, 480);
    const at = async () => (await sidewaysOf(page, 'remote')).at;
    for (const key of ['Escape', 'ArrowDown', 'PageDown', 'Control+a']) {
      await press(page, 'F8', 'End');
      yes('(set-up) the last title is out at the right', (await at()) > 30);
      await press(page, key);
      check(`${key} goes back to the rows, and to their names`, [(await on())[1], await at()], ['row', 0]);
    }
    await press(page, 'F8', 'End', ...Array(3).fill('Shift+ArrowRight'));
    const inside = () => page.evaluate(() => { const w = document.activeElement; const [a, b] = [w, w.querySelector('th.sftp-cur')].map((n) => n.getBoundingClientRect()); return [b.left >= a.left - 1, b.right <= a.left + w.clientWidth + 1]; });
    check('a title that gets wider with the keys stays in view', await inside(), [true, true]);
    check('a list is still one Tab stop', await page.evaluate(() => document.querySelector('.sftp-remote .sftp-tablewrap').querySelectorAll('[tabindex], a, button, input').length), 0);
    check('the keys are told of the titles', await page.evaluate(() => [...new Set([...document.querySelectorAll('.sftp-remote th')].map((th) => th.getAttribute('aria-keyshortcuts')))]), ['Shift+ArrowLeft Shift+ArrowRight']);
  });
}

/// The column Type, and the icon of a file.
async function scenarioColumnType(browser, server) {
  const F = (name, more) => Object.assign({ name, isDir: false, isLink: false, size: 1, modifiedMs: 1700000000000, permissions: 0o100644, uid: 0, gid: 0 }, more);
  const TYPES = [
    ['dir.zip', 'Folder', 'folder', { isDir: true }], ['link.php', 'Link', 'file-code', { isLink: true }],
    ['a.php', 'PHP file', 'file-code'], ['photo.JPG', 'JPG file', 'file-image'], ['song.mp3', 'MP3 file', 'file-media'], ['site.tar.gz', 'GZ file', 'file-archive'], ['read me.txt', 'TXT file', 'file-text'], ['data.xyz', 'XYZ file', 'file'],
    ['Makefile', 'File', 'file'], ['.bashrc', 'File', 'file'], ['.env.local', 'LOCAL file', 'file'], ['access.log.1', 'File', 'file'], ['x.', 'File', 'file'], ['Dr. Smith', 'File', 'file'], ['a.7z', '7Z file', 'file-archive'],
    ['a.verylongending', 'File', 'file'], ['report.\u202egnp', 'File', 'file'], ['b.<b>', 'File', 'file'],
  ];
  const entries = TYPES.map(([name, , , more]) => F(name, more));
  await withSessions(browser, server, 'the types', async (app) => {
    const { page } = app;
    await resize(page, 1600, 1000);
    const tabId = await connect(page);
    for (const side of ['local', 'remote']) {
      const seen = await page.evaluate((s) => Object.fromEntries([...document.querySelectorAll(`.sftp-${s} tr.sftp-entry`)].map((tr) => {
        const at = document.querySelector(`.sftp-${s} th[data-sort="type"]`).cellIndex;
        const svg = tr.querySelector('.sftp-eicon svg').innerHTML;
        const plain = document.createElement('div');
        const icon = ['folder', 'file', 'file-text', 'file-image', 'file-media', 'file-archive', 'file-code'].find((n) => { plain.innerHTML = ico(n); return plain.firstChild.innerHTML === svg; });
        return [tr.dataset.name, [tr.cells[at].textContent, icon, tr.cells[at].title === tr.cells[at].textContent]];
      })), side);
      check(`the ${side} types and icons`, TYPES.map(([name]) => [name, ...(seen[name] || [])]), TYPES.map(([name, type, icon]) => [name, type, icon, true]));
    }
    check('the seven icons are seven pictures', await page.evaluate(() => new Set(['folder', 'file', 'file-text', 'file-image', 'file-media', 'file-archive', 'file-code'].map(ico)).size), 7);
    await page.click(titleOf('remote', 'type'));
    check('by type: folders and links first, then the texts in order', await page.evaluate(() => [...new Set([...document.querySelectorAll('.sftp-remote tr.sftp-entry')].map((tr) => tr.cells[document.querySelector('.sftp-remote th[data-sort="type"]').cellIndex].textContent))]),
      ['Folder', 'Link', ...[...new Set(TYPES.map(([, type]) => type).filter((t) => !['Folder', 'Link'].includes(t)))].sort()]);
    await page.evaluate((t) => { const tab = state.sessions.get(t); sftpRenameShown(tab, 'remote', 'a.php', 'a.aaa'); }, tabId);
    check('a file with another name has another type at once', (await page.evaluate(() => [...document.querySelectorAll('.sftp-remote tr.sftp-file:not([data-islink="1"])')].map((tr) => tr.dataset.name))).slice(0, 2), ['a.7z', 'a.aaa']);
  }, { spec: { remote: { ...SCREEN_SPEC.remote, '/home/u': entries }, local: { ...SCREEN_SPEC.local, '/home/me': entries } } });
}

/// What the user made of the columns is there after a restart, for each side.
async function scenarioColumnsKept(browser, server) {
  let settings, before;
  await withSessions(browser, server, 'before the restart', async (app) => {
    const { page } = app;
    await resize(page, 1600, 1000);
    await connect(page);
    await dragColumn(page, 'local', 'name', -120);
    await onTitleMenu(page, 'local', 'modified', 'Move Modified left');
    await dragColumn(page, 'remote', 'modified', 25);
    await onTitleMenu(page, 'remote', 'type', 'Type');
    await onTitleMenu(page, 'remote', 'owner', 'Move Owner left');
    before = [await columnsOf(page, 'local'), await columnsOf(page, 'remote')];
    const writes = await layoutWrites(app);
    await dragColumn(page, 'remote', 'owner', 15);
    before[1] = await columnsOf(page, 'remote');
    settings = await keptLayout(page);
    yes('a drag is saved once', (await layoutWrites(app)) - writes <= 1);
    yes('it is small', settings.sftpLayout.length < 1000, settings.sftpLayout);
  });
  await withSessions(browser, server, 'after the restart', async (app) => {
    const { page } = app;
    await resize(page, 1600, 1000);
    await connect(page);
    check('each side has its widths, its order and its columns again', [await columnsOf(page, 'local'), await columnsOf(page, 'remote')], before);
    await connect(page, DB);
    check('so has every tab', [await columnsOf(page, 'local'), await columnsOf(page, 'remote')], before);
    await dragColumn(page, 'local', 'size', 20);
    const now = await columnsOf(page, 'local');
    await page.click(chip(await page.evaluate(() => [...state.sessions.keys()][0])) + ' .term-tab-name');
    await drawn(page);
    check('and what is done in one is done in all', await columnsOf(page, 'local'), now);
    await afterScheduledTimers(page, LAYOUT_WAIT_MS);
    const { sftpLayout } = await page.evaluate(() => window.__backend.settings);
    for (const [what, remote] of [['no columns', undefined], ['a text', 'x'], ['values of another kind', { order: 'name', shown: [], width: { size: 'x', name: null }, rest: {} }],
      ['a rest that is a text', { width: { name: 700 }, rest: '-500' }],
      ['absurd ones', { order: [1, null, 'gone'], shown: { name: false, gone: true, size: 'no' }, width: { size: -5, modified: 1e300, gone: 80 }, rest: 1e300 }]]) {
      await page.evaluate(([kept, r]) => applyStoredSettings({ sftpLayout: JSON.stringify({ ...JSON.parse(kept), columns: { remote: r } }) }), [sftpLayout, remote]);
      await drawn(page);
      check(`${what}: the columns of a first start`, [await keysOf(page, 'remote'), (await widthsOf(page, 'remote')).size, (await sidewaysOf(page, 'remote')).over], [REMOTE_ALL, 90, 0]);
    }
    await page.evaluate(() => applyStoredSettings({ sftpLayout: JSON.stringify({ columns: { remote: { order: ['owner', 'owner', 'new', 'name'], width: { name: 1, size: 3, modified: 9000 } } } }) }));
    await drawn(page);
    const odd = await widthsOf(page, 'remote');
    check('widths that no column can have are brought to the nearest one', [odd.name, odd.size, odd.modified], [130, 40, 5000]);
    check('of an order what is known counts, with Name first', await keysOf(page, 'remote'), ['name', 'owner', 'size', 'type', 'modified', 'permissions']);
  }, { settings });

  for (const [stored, what, want] of [['0', 'turned off', WITHOUT(REMOTE_ALL, 'type', 'permissions', 'owner')], ['1', 'left on', REMOTE_ALL]]) {
    await withSessions(browser, server, `Permissions and Owner ${what} in an earlier version`, async (app) => {
      const { page } = app;
      await resize(page, 1600, 1000);
      await connect(page);
      check('the remote list has the columns that go with it', [await keysOf(page, 'remote'), await keysOf(page, 'local')], [want, LOCAL_FIT]);
      if (stored === '1') return;
      await onTitleMenu(page, 'remote', 'size', 'Owner');
      settings = await keptLayout(page);
      check('from then on the choice for each column counts', [await keysOf(page, 'remote'), settings.sftpShowOwnerCols], [[...want, 'owner'], '0']);
      await page.evaluate((v) => applyStoredSettings(v), settings);
      check('also when it is read again', await keysOf(page, 'remote'), [...want, 'owner']);
      await onTitleMenu(page, 'remote', 'size', 'Default columns');
      await page.evaluate((v) => applyStoredSettings(v), await keptLayout(page));
      check('and Default columns ends it', await keysOf(page, 'remote'), REMOTE_ALL);
    }, { settings: { sftpShowOwnerCols: stored } });
  }
}

// ─── runner ─────────────────────────────────────────────────────────────────

const SCENARIOS = [
  ['navigation: transactional, sequenced, path box, dot segments (A3-04 A3-09 A3-15 A3-16)', scenarioNavigation],
  ['selection: only what is on screen in this folder (A3-05)', scenarioSelection],
  ['focus: refreshes do not steal it (A3-07)', scenarioFocus],
  ['local pane: Windows paths, listing errors, delete prompts (A3-17 A3-18 A3-29)', scenarioLocalPane],
  ['conflicts: free names, case, safe defaults, fail closed (A3-06 A3-19 A5-47)', scenarioConflicts],
  ['a file that exists is replaced only by an answer', scenarioNothingReplacedUnasked],
  ['exists: overwrite only if newer or if the size differs', scenarioExistsRules],
  ['chmod dialog (A3-20)', scenarioChmod],
  ['transfer queue (A3-02 A3-03 A3-12 A3-21 A3-33 A3-34)', scenarioQueue],
  ['transfer queue: names a server chooses, spelled out', scenarioQueueNames],
  ['activity log: names a server chooses, spelled out', scenarioLogNames],
  ['toasts, questions, lists and errors: names a server chooses, spelled out', scenarioShownNames],
  ['shortcuts and OS drops (A5-46 A3-22)', scenarioShortcuts],
  ['background tabs (A3-37)', scenarioBackgroundTab],
  ['search ids (Task 10 contract, A3-34)', scenarioSearch],
  ['edit-in-editor sync (Task 10 contract)', scenarioEditSync],
  ['list details (A3-34)', scenarioListDetails],
  ['panel controls and menus (A3-01 A5-40 A1-04)', scenarioPanel],
  ['JU6b layout: rows, queue, Split, More (A1-01 A1-02 A1-03 A5-07)', scenarioLayout],
  ['JU6b splitters (A1-15)', scenarioSplitters],
  ['JU6b cells, styles and dialog bits (A1-16 A1-17 A1-31 A1-28 A1-34)', scenarioTableCells],
  ['JU6b pointer drag and drop (Task 16 A3-23 SC 2.5.7)', scenarioPointerDnd],
  ['JU6b one sftp_open per tab (A5-12)', scenarioSessionMode],
  ['JU6b edit conflicts (A7-19)', scenarioEditConflict],
  ['JU6b settings that cannot be saved (JU2 leftover)', scenarioSettingsRevert],
  ['JU6b item 8: every setting the file browser saves reverts when refused', scenarioEverySettingReverts],
  ['JU6b the cache after a change (JU1 leftover)', scenarioMutationCache],
  ['JU6b fix round: edit conflicts one file at a time (H1 L2 F3 L7)', scenarioEditConflictQueue],
  ['JU6b fix round: the cache after a move, chmod and rename (L7)', scenarioCacheAfterChanges],
  ['JU6b fix round 2: the questions, the vault lock and closed tabs (H1-lock N2)', scenarioEditConflictLock],
  ['JU6b fix round 2: the transfer panel\'s height in a small window (N3)', scenarioQueueHeight],
  ['JU6b fix round 2: names that pass for dots (F4)', scenarioDotNames],
  ['stop editing: asked when changes are not on the server', scenarioStopEditAsks],
  ['edit texts spelled out (J7)', scenarioEditSpelled],
  ['menus from the keyboard: the file, folder and local menus (A2-50)', scenarioMenusKeyboard],
  ['search caps and Send to: saying what happened', scenarioSearchCapsSendTo],
  ['blank names: no letter or digit, U+2800 (F4)', scenarioBlankNames],
  ['refresh: F5 lists both sides again', scenarioRefreshKey],
  ['busy sign: a slow listing shows it', scenarioBusySign],
  ['empty folders: the list says so', scenarioEmptyFolder],
  ['failed listings: the folder, the reason, the log', scenarioFailedListing],
  ['list header: above scrolled icons', scenarioStickyHeader],
  ['search results: readable rows', scenarioSearchRows],
  ['lists: moving and selecting with the keyboard', onBoth(scenarioListKeys)],
  ['lists: open, rename, delete and menu keys', onBoth(scenarioListActKeys)],
  ['lists: the ".." row', onBoth(scenarioListUpRow)],
  ['lists: the root, with synchronized browsing', onBoth(scenarioListRootSync)],
  ['lists: sorting', onBoth(scenarioListSort)],
  ['lists: Enter and a double-click send the selection', onBoth(scenarioListSend)],
  ['lists: pairs of clicks', onBoth(scenarioListClickPairs)],
  ['lists: the empty area, and a drop on ".."', onBoth(scenarioListEdges)],
  ['lists: a long folder', onBoth(scenarioListLongFolder)],
  ['lists: they keep their place', scenarioKeepsPlace],
  ['lists: focus and assistive tools', onBoth(scenarioListFocus)],
  ['lists: F6 and F7', scenarioPanelKeys],
  ['lists: typing goes to a name', onBoth(scenarioTypeToJump)],
  ['lists: the filter bar', onBoth(scenarioFilterBar)],
  ['lists: which filter bar Ctrl+F opens', scenarioFilterWhich],
  ['lists: a refresh keeps what the user has set up', onBoth(scenarioRefreshKeeps)],
  ['lists: the Hidden switch', scenarioHiddenSwitch],
  ['lists: comparing what is shown', scenarioCompareShown],
  ['lists: Alt with the arrow keys', onBoth(scenarioListAltKeys)],
  ['keys: compare, synchronized browsing, transfers, search', scenarioSwitchKeys],
  ['keys: the menus and tooltips name them', scenarioKeysShown],
  ['rename: the name as typed, or nothing', onBoth(scenarioRenameAsTyped)],
  ['local list: a rename whose listing fails', scenarioLocalRenameShown],
  ['remote path: the focus after a choice in its drop-down', scenarioPathFocus],
  ['file-exists dialog: the answers of a file are a named group', scenarioExistsGroups],
  ['local list: ways up from odd places', scenarioLocalUpOdd],
  ['local list: where a Windows path has a way up', scenarioLocalUpWindows],
  ['local list: links', scenarioLocalLinks],
  ['local list: a menu over a folder that was replaced', scenarioLocalMenuStale],
  ['local list: a folder that changes while the pane is closed', scenarioLocalWhileClosed],
  ['local list: a download that opens the pane', scenarioDownloadWaits],
  ['remote list: what is begun in a folder stays with it', scenarioRemoteStays],
  ['remote list: links', scenarioRemoteLinks],
  ['remote list: its columns, and up by the path box', scenarioRemoteSort],
  ['sftp-list.js knows no backend and no tab', scenarioListFile],
  ['files screen: its frame comes and goes', scenarioFrame],
  ['files screen: the servers as a drawer', scenarioDrawer],
  ['files screen: the rail', scenarioRail],
  ['files screen: nothing is out of reach', scenarioInReach],
  ['files screen: both sides from the start', scenarioBothSides],
  ['files screen: the toolbar', scenarioToolbar],
  ['files screen: Disconnect', scenarioDisconnect],
  ['files screen: whole rows', withScrollBars(scenarioWholeRows)],
  ['files screen: the lists start at one height', withScrollBars(scenarioSameHeight)],
  ['files screen: the path boxes', onBoth(scenarioPathBox)],
  ['files screen: the folders of a path box', onBoth(scenarioPathFolders)],
  ['files screen: the first folder of a session', scenarioFirstFolder],
  ['files screen: synchronized browsing by a path box', onBoth(scenarioSyncByPath)],
  ['files screen: the status lines', onBoth(scenarioStatusLines)],
  ['files screen: free space', scenarioFreeSpace],
  ['files screen: Split', scenarioSplit],
  ['files screen: the log and the transfers', scenarioLogAndTransfers],
  ['files screen: the cells of a row', withScrollBars(scenarioCells)],
  ['files screen: a double-click', scenarioDoubleClick],
  ['files screen: the end of a long path', scenarioPathEnd],
  ['files screen: many tabs', scenarioManyTabs],
  ['files screen: a question while the servers are read', scenarioLateQuestion],
  ['files screen: a file dropped with the servers open', scenarioDropWithDrawer],
  ['files screen: the side used last', scenarioLitSide],
  ['files screen: a failure with the transfers closed', scenarioFailureShown],
  ['message log: a connection, from its start to its end', scenarioLogConnection],
  ['message log: the folders', scenarioLogFolders],
  ['message log: the transfers', scenarioLogTransfers],
  ['message log: transfers that the user removes', scenarioLogRemove],
  ['message log: a transfer that fails with its connection', scenarioLogWhose],
  ['message log: many lines at once', scenarioLogMany],
  ['message log: its room', scenarioLogRoom],
  ['message log: scrolled up', scenarioLogScroll],
  ['message log: selecting with the mouse', withScrollBars(scenarioLogSelect)],
  ['message log: Copy and Clear', scenarioLogCopy],
  ['message log: actions that fail', scenarioLogActions],
  ['files screen: messages cover no line of controls', scenarioMessages],
  ['files screen: the tooltip of a status line', scenarioStatusTooltip],
  ['files screen: looks that follow a state', scenarioStateLooks],
  ['transfers: their order, and how many are in view', scenarioTransferOrder],
  ['transfers: what an event changes', scenarioTransferEvents],
  ['transfers: a click on a row that moves', scenarioTransferClicks],
  ['transfers: the focus', scenarioTransferFocus],
  ['transfers: the counts, and Clear', scenarioTransferCounts],
  ['transfers: the message at the end', scenarioTransferRuns],
  ['transfers: long paths, and both servers of a "Send to"', scenarioTransferPaths],
  ['transfers: the column Server', scenarioTransferServers],
  ['transfers: every window has room for them', withScrollBars(scenarioTransferFit)],
  ['transfers: what a row says', scenarioTransferTexts],
  ['transfers: a server that is connected again', scenarioTransferReconnect],
  ['transfers: a scrolled list', scenarioTransferScroll],
  ['transfers: many that end at once', scenarioTransferBurst],
  ['transfers: selecting', scenarioTransferSelect],
  ['transfers: Delete', scenarioTransferDelete],
  ['transfers: Delete of a file that is not seen', scenarioTransferUnseen],
  ['transfers: the menu', scenarioTransferMenu],
  ['transfers: several at once', scenarioTransferSeveral],
  ['transfers: a selection while files move', scenarioTransferFollow],
  ['transfers: a paused file that has begun', scenarioTransferBegun],
  ['connection: Reconnect goes back to the same place', scenarioReconnect],
  ['connection: without one nothing reaches the server', scenarioOffline],
  ['connection: the local side works without one', scenarioLocalAlone],
  ['connection: without one there is a way out', scenarioWayOut],
  ['connection: what the line says, and the focus', scenarioLine],
  ['connection: the transfers without one', scenarioOfflineTransfers],
  ['connection: "Open files" of a server', scenarioOpenFiles],
  ['connection: the next session begins in the last folders', scenarioKeptFolders],
  ['connection: folders are stored for saved servers only', scenarioFoldersNotKept],
  ['connection: the last folder is gone', scenarioGoneFolder],
  ['connection: it ends while something is under way', scenarioCutMeanwhile],
  ['connection: files that are open for editing when it ends', scenarioEditsEnd],
  ['connection: no upload before the folder is there', scenarioUploadWaits],
  ['connection: out of sight, and a lock', scenarioOutOfSight],
  ['connection: what the log says of it', scenarioLineInLog],
  ['connection: the line and the log, in every window', scenarioLineAndLogRoom],
  ['layout: the same after a restart', scenarioLayoutKept],
  ['layout: a size of a large window', withScrollBars(scenarioLayoutFits)],
  ['layout: damaged values, and a restored backup', scenarioLayoutDamaged],
  ['layout: a refused save', scenarioLayoutRefused],
  ['layout: the border of the log', scenarioLogBorder],
  ['layout: a press on a border', scenarioBorderPress],
  ['layout: several tabs', scenarioLayoutTabs],
  ['columns: the border of a title', withScrollBars(scenarioColumnBorder)],
  ['columns: as wide as the content', scenarioColumnFit],
  ['columns: the menu of the titles', withScrollBars(scenarioColumnMenu)],
  ['columns: the room for them, and those that the user chose', withScrollBars(scenarioColumnRoom)],
  ['columns: the titles from the keyboard', scenarioColumnKeys],
  ['columns: Type, and the icons of files', scenarioColumnType],
  ['columns: the same after a restart', scenarioColumnsKept],
];

(async () => {
  const only = process.argv.includes('--only') ? process.argv[process.argv.indexOf('--only') + 1] : null;
  const server = await serve(rendererDir());
  const browser = await chromium.launch();
  try {
    for (const [title, fn] of SCENARIOS) {
      if (only && !title.toLowerCase().includes(String(only).toLowerCase())) continue;
      console.log(title);
      await part(title, () => fn(browser, server));
    }
  } finally {
    await browser.close();
    server.close();
  }
  if (failures.length) {
    console.error(`\n${failures.length} SFTP check(s) failed.`);
    process.exit(1);
  }
  console.log('\nAll SFTP checks passed.');
})().catch((e) => { console.error(e); process.exit(1); });
