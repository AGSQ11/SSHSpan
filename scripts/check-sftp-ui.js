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
 *     never moves the tab; breadcrumbs follow; `.`/`..` are resolved;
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
 *     inside its column, the toolbar's More menu, working splitters,
 *     single-line rows;
 *   - pointer-event drag and drop (HTML5 drops never reach the page on
 *     Windows - A3-23), Escape to cancel, and the menu alternatives;
 *   - one sftp_open per tab, the edit-conflict prompt, settings that revert
 *     when they cannot be saved, caches dropped for the folder that changed;
 * and the local list (sftp-list.js), with real keys, clicks and drags: moving
 * and selecting, the '..' row, sorting, sending the selection, links, a folder
 * of 20,000 files, and what assistive tools are told.
 *
 * Run with `npm run test:sftp`. Needs playwright (see check-renderer-ui.js);
 * without it this skips with exit 0. `--only <text>` runs the scenarios whose
 * title contains <text>; SSHSPAN_RENDERER_DIR points the run at another copy
 * of the renderer (a pristine `git archive` of an older commit, to watch these
 * checks fail where they should).
 */
'use strict';

const {
  failures, check, yes, loadChromium, rendererDir, serve, part, PASSWORD, pauseClockAhead,
  withApp, waitVisible, focusIs, openLiveTab, toasts, hold, letGo, emulateWindowsDragDrop, mouseDrag,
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
  for (const c of ['sftp_queue_cancel', 'sftp_queue_pause', 'sftp_queue_resume', 'sftp_queue_resume_all',
    'sftp_queue_retry', 'sftp_queue_pause_all', 'sftp_queue_clear_finished', 'sftp_remove', 'sftp_rename',
    'sftp_mkdir', 'sftp_touch', 'sftp_local_remove', 'sftp_local_mkdir', 'sftp_local_rename',
    'sftp_close_edit', 'sftp_close', 'sftp_keepalive_start', 'system_open_external']) {
    R[c] = { ok: true };
  }
}

// ─── helpers ────────────────────────────────────────────────────────────────

/// A fresh app with the fake file systems in place.
async function withFiles(browser, server, spec, title, fn) {
  await withApp(browser, server, Object.assign({ dragDrop: true }, spec.app || {}), title, async (app) => {
    await app.page.evaluate(installFs, spec);
    await fn(app);
  });
}

/// A session tab on its file surface, built and listed the way the app does it
/// (setSessionMode: queue events wired, activateSessionSurface -> showSftpForTab,
/// then the first listing).
async function openFilesTab(page, o = {}) {
  return page.evaluate(async (opt) => {
    const tabId = opt.tabId || 't1';
    state.sessions.set(tabId, Object.assign({
      tabId, sessionId: 'sess-' + tabId, serverId: 'srv-' + tabId, serverName: 'host-' + tabId,
      host: '10.0.0.1', port: 22, mode: 'sftp', sftpReady: true, sftpPath: '/home/u', ended: false,
    }, opt.tab || {}));
    if (state.view !== 'connect') await switchView('connect');
    wireQueueEvents();
    activateSessionSurface(tabId);
    if ((opt.tab && opt.tab.mode) !== 'ssh') await refreshSftpPanel(tabId);
    return tabId;
  }, o);
}

const rowNames = (page, tabId) => page.evaluate((t) =>
  [...document.querySelectorAll(`#sftpTbody-${t} tr.sftp-entry`)].map((r) => r.dataset.name), tabId || 't1');
const localRowNames = (page, tabId) => page.evaluate((t) =>
  [...document.querySelectorAll(`#sftpLocalTbody-${t} tr.sftp-entry`)].map((r) => r.dataset.name), tabId || 't1');
const crumbsOf = (page, tabId) => page.evaluate((t) => {
  const bar = document.getElementById('sftpCrumbs-' + t);
  const cur = bar && bar.querySelector('.sftp-crumb.current');
  return {
    parts: bar ? [...bar.querySelectorAll('.sftp-crumb')].map((b) => b.textContent) : null,
    current: cur ? cur.textContent : null,
  };
}, tabId || 't1');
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
const logOf = (page, tabId) => page.evaluate((t) => state.sessions.get(t).log.map((l) => l.replace(/^\[[^\]]*\] /, '')), tabId || 't1');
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
  await page.evaluate((id) => editRemotePath(id), t);
  await page.fill(`#sftpPath-${t}`, value);
  await page.press(`#sftpPath-${t}`, 'Enter');
}

/// A3-04 / A3-09 / A3-15 / A3-16: the tab only moves to a folder whose listing
/// arrived, the newest request wins, and the breadcrumb follows.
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
    check('A3-04 and so is the breadcrumb', (await crumbsOf(page)).current, 'u');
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
    check('A3-09 so is the breadcrumb', (await crumbsOf(page)).current, 'fast');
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

  await withFiles(browser, server, spec, 'A3-15 breadcrumb', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tab: { sftpPath: '/srv/api/releases' } });
    check('the breadcrumb starts at the tab\'s folder', await crumbsOf(page), { parts: ['/', 'srv', 'api', 'releases'], current: 'releases' });
    await page.evaluate(() => [...document.querySelectorAll('#sftpCrumbs-t1 .sftp-crumb')].find((b) => b.textContent === 'srv').click());
    await settle(page);
    check('A3-15 clicking a breadcrumb segment redraws the breadcrumb', await crumbsOf(page), { parts: ['/', 'srv'], current: 'srv' });
    check('A3-15 next to the right rows', await rowNames(page), ['api', 'in-srv.txt']);
    await typePath(page, '/etc/nginx');
    await settle(page);
    check('A3-15 a typed path redraws it too', await crumbsOf(page), { parts: ['/', 'etc', 'nginx'], current: 'nginx' });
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
    check('A3-16 with a breadcrumb free of dots', (await crumbsOf(page)).parts, ['/', 'var']);
    await page.click('#sftpPanel-t1 .sftp-toolbar button[title="Parent directory"]');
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
  const hiddenBtn = '#sftpPanel-t1 .sftp-toolbar button[title="Show/hide dotfiles"]';

  await withFiles(browser, server, { remote, local: HOME_ONLY }, 'A3-05 hidden files and quick-find', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.click(hiddenBtn);
    await settle(page);
    check('dotfiles are listed once shown', await rowNames(page), ['.ssh', '.bashrc', 'a.txt', 'b.txt', 'c.txt', 'd.txt']);
    await rowEvent(page, 'contextmenu', 'a.txt');
    await clickMenuItem(page, 'Select all');
    check('Select all takes every listed row', await tabField(page, 'sftpSelected'),
      ['.bashrc', '.ssh', 'a.txt', 'b.txt', 'c.txt', 'd.txt']);
    await page.click(hiddenBtn);
    await settle(page);
    check('A3-05 hiding dotfiles drops them from the selection', await tabField(page, 'sftpSelected'),
      ['a.txt', 'b.txt', 'c.txt', 'd.txt']);
    yes('A3-05 the status bar counts what is selected on screen',
      /4 selected/.test(await page.textContent('#sftpStatusLeft-t1')), await page.textContent('#sftpStatusLeft-t1'));
    await rowEvent(page, 'contextmenu', 'a.txt');
    check('A3-05 the menu offers to delete the four visible files', (await menuItems(page) || []).filter((l) => /^Delete/.test(l)), ['Delete 4 items']);
    await clickMenuItem(page, 'Delete 4 items');
    yes('the delete prompt opens', await waitVisible(page, '#deleteModal'));
    const msg = await page.textContent('#deleteMessage');
    yes('A3-05 the delete prompt names the first items and counts the rest',
      /a\.txt/.test(msg) && /b\.txt/.test(msg) && /c\.txt/.test(msg) && /1 more/.test(msg) && !/\.ssh|\.bashrc/.test(msg), msg);
    await page.click('#deleteCancelBtn');
    check('Cancel deletes nothing', await app.count('sftp_remove'), 0);
    // Type-to-filter narrows the view; the selection narrows with it.
    await page.click('#sftpTbody-t1 tr.sftp-entry[data-name="b.txt"]');
    await rowEvent(page, 'contextmenu', 'b.txt');
    await clickMenuItem(page, 'Select all');
    await page.focus('#sftpTbody-t1 tr.sftp-entry[data-name="b.txt"]');
    await page.keyboard.type('a');
    await settle(page);
    check('quick-find shows the matching row', await rowNames(page), ['a.txt']);
    check('A3-05 rows hidden by quick-find leave the selection', await tabField(page, 'sftpSelected'), ['a.txt']);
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
    const focusedRow = () => page.evaluate(() => {
      const a = document.activeElement;
      return a && a.matches && a.matches('tr.sftp-entry') ? a.dataset.name : null;
    });
    await page.click('#sftpTbody-t1 tr.sftp-entry[data-name="a.txt"]');
    check('a clicked row takes the focus', await focusedRow(), 'a.txt');
    await page.evaluate(() => editRemotePath('t1'));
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
    await page.evaluate(() => editRemotePath('t1'));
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
    check('a keyboard user in the list keeps their row across a refresh', await focusedRow(), 'b.txt');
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

/// The Dual button, or - where the toolbar folds it away (A5-07: secondary
/// buttons go into More on a narrow panel) - the same action from More.
const openDual = async (page, tabId) => {
  const t = tabId || 't1';
  const btn = page.locator(`#sftpPanel-${t} .sftp-toolbar button[title="Toggle local pane"]`);
  if (await btn.isVisible()) {
    await btn.click();
  } else {
    await page.click(`#sftpPanel-${t} .sftp-more-btn`);
    await clickMenuItem(page, 'Show local pane');
  }
  await settle(page, 200);
};
const localUp = async (page) => {
  await page.click('#sftpLocalPane-t1 .sftp-panehead button[title="Parent directory"]');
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
    check('a remembered default that no longer exists still opens home', await tabField(page, 'localPath'), 'C:\\Users\\u');
    yes('A3-18 and the user is told which folder was missing', (await toasts(page)).some((t) => /D:\\gone/.test(t)));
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
  targetServerId: null, attempts: 0, retryAt: null, verify: false,
}, extra || {});
const emitJobs = (page, jobs) => page.evaluate((j) => window.__emit('sftp-queue', { jobs: j }), jobs);
const queueRowNames = (page) => page.evaluate(() =>
  [...document.querySelectorAll('#sftpQueueList .sftp-queueitem .q-name')].map((n) => n.textContent.trim()));
const showQueueTab = async (page, t) => { await page.click(`.sftp-queuetab[data-tab="${t}"]`); await settle(page, 80); };

/// A3-02 / A3-03 / A3-12 / A3-33 / A3-21 / A3-34: the transfer queue panel.
async function scenarioQueue(browser, server) {
  const spec = { remote: { '/home/u': ['a.txt'] }, local: HOME_ONLY };

  await withFiles(browser, server, spec, 'A3-02 no list loop', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await settle(page, 200);
    check('A3-02 the queue snapshot is asked for once when the queue is wired', await app.count('sftp_queue_list'), 1);
    // An empty queue shows the panel's header alone (JU6b, A1-01), so the tabs
    // and "Clear finished" are not on screen: their handlers are run directly,
    // which is what the loop came from.
    const clickHidden = (sel) => page.evaluate((s) => document.querySelector(s).click(), sel);
    check('(JU6b) an empty queue is collapsed to its header', await page.evaluate(() =>
      document.getElementById('sftpQueuePanel').classList.contains('empty')), true);
    const before = await app.count('sftp_queue_list');
    await clickHidden('.sftp-queuetab[data-tab="done"]');
    await settle(page, 600);
    const afterTab = (await app.count('sftp_queue_list')) - before;
    yes('A3-02 showing the Done tab of an empty queue asks at most once', afterTab <= 1, `${afterTab} sftp_queue_list calls`);
    const before2 = await app.count('sftp_queue_list');
    await clickHidden('#sftpQueuePanel .sftp-queueactions-head button:last-child');
    await settle(page, 600);
    const afterClear = (await app.count('sftp_queue_list')) - before2;
    yes('A3-02 Clear finished on an empty queue does not start a loop either', afterClear <= 1, `${afterClear} sftp_queue_list calls`);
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
    yes('A3-03 with the new numbers', /300 B \/ 1000 B/.test(await page.textContent('#sftpQueueList .sftp-queueitem')));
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
      (await app.calls('sftp_queue_cancel')).map((c) => c.args), [{ jobId: 7 }]);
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
      (await app.calls('sftp_queue_pause')).map((c) => c.args), [{ jobId: 7 }]);
    check('and the new job is listed after it', await queueRowNames(page), ['big.iso', 'zz-late.bin']);
    // Every state still renders, in the right tab.
    await emitJobs(page, [JOB(7, 'big.iso', 'paused', { bytesDone: 600 })]);
    await settle(page);
    // This tab has no live shell, so Resume is the disabled "Reconnect to ..."
    // form (scenario A3-21 covers a connected server).
    check('a paused row offers Resume and Cancel',
      await page.evaluate(() => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem')]
        .filter((r) => r.querySelector('.q-name').textContent.trim() === 'big.iso')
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
    check('a finished job shows under Done', await queueRowNames(page), ['small.txt']);
    await page.click('#sftpQueuePanel .sftp-queueactions-head button:has-text("Clear finished")');
    await settle(page);
    check('Clear finished empties Done', await queueRowNames(page), []);
    await showQueueTab(page, 'failed');
    check('and Failed', await queueRowNames(page), []);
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
    const moreText = () => page.evaluate(() =>
      [...document.querySelectorAll('#sftpQueueList > :not(.sftp-queueitem):not(.sftp-queuegroup)')].map((n) => n.textContent).join(' | '));
    yes('A3-12 and says how many it left out', /\+ 52 more\b/.test(await moreText()), await moreText());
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
    yes('A3-12 and the ones left out are counted', /\+ 201 more\b/.test(await page.textContent('#sftpQueueList')),
      await page.evaluate(() => [...document.querySelectorAll('#sftpQueueList .sftp-queuemore')].map((n) => n.textContent).join(' | ')));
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
        .find((r) => r.querySelector('.q-name').textContent.trim() === 'later.bin');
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
    check('A3-33 and its Retry button works', (await app.calls('sftp_queue_retry')).map((c) => c.args), [{ jobId: 40 }]);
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
    yes('A3-21 a paused job of a connected server can be resumed although its old session is gone',
      await page.evaluate((s) => { const b = document.querySelector(s); return !!b && !b.disabled; }, resume));
    yes('A3-21 the reconnect banner stays hidden', await page.evaluate(() => document.getElementById('sftpQueueRestoredBanner').hidden));
    await page.click(resume);
    await settle(page);
    check('A3-21 Resume goes to the backend, which rebinds the session', (await app.calls('sftp_queue_resume')).map((c) => c.args), [{ jobId: 31 }]);
    await page.click('#sftpQueuePanel .sftp-queueactions-head button:has-text("Resume all")');
    await settle(page);
    check('Resume all is one sftp_queue_resume_all call', await app.count('sftp_queue_resume_all'), 1);
    await emitJobs(page, [JOB(32, 'elsewhere.iso', 'paused', { sessionId: 'OLD-2', serverId: 'srv-gone', serverName: 'gone-1' })]);
    await settle(page);
    check('A3-21 a job whose server is not connected waits for a reconnect',
      await page.evaluate(() => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem')]
        .filter((r) => r.textContent.includes('elsewhere.iso'))
        .map((r) => { const b = r.querySelector('button[title^="Reconnect"]'); return !!b && b.disabled; })), [true]);
    yes('and the banner says so', await page.evaluate(() => !document.getElementById('sftpQueueRestoredBanner').hidden));
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'A3-34 queue log and speed', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    for (let i = 0; i < 4; i++) {
      await emitJobs(page, [JOB(50, 'broken.bin', 'failed', { error: 'disk full' })]);
      await settle(page, 40);
    }
    check('A3-34 a failed job is logged once, not once per snapshot',
      await page.evaluate(() => state.sessions.get('t1').log.filter((l) => /transfer failed/.test(l)).length), 1);
    await emitJobs(page, [JOB(51, 'fast.bin', 'active', { bytesDone: 10, size: 1e9, speed: 10 * 1024 * 1024 })]);
    await showQueueTab(page, 'queued');
    check('A3-34 a fast transfer shows its speed in MB/s',
      await page.evaluate(() => [...document.querySelectorAll('#sftpQueueList .sftp-queueitem')]
        .filter((r) => r.textContent.includes('fast.bin')).map((r) => r.querySelector('.q-speed').textContent.trim())), ['10.0 MB/s']);
    yes('A3-34 so does the summary', /10\.0 MB\/s/.test(await page.textContent('#sftpQueueSummary')), await page.textContent('#sftpQueueSummary'));
    check('no page errors', app.errors, []);
  });
}

// ─── the transfer queue: names a server chooses ─────────────────────────────
//
// A job's remote path is named by the server's owner, like any name in the
// listing, and the queue shows it the way the listing does (sftpSpell): the
// file in its row and the row's tooltip, the folders in their group rows, the
// path in the activity log when a transfer fails. sftp_queue_add's notes
// quote the paths they are about (what it skipped or renamed), so they are
// spelled out in their toast and log lines (spellOut). The queue still sorts
// and groups by the names as they are.

async function scenarioQueueNames(browser, server) {
  const RLO = 'invoice\u202Etxt.exe'; // reads as "invoiceexe.txt"
  const ZWSP = 'a\u200Bb.txt';
  const PADDED = ' padded.txt ';
  const LISU = '\uA4F8\uA4F8'; // LISU LETTER TONE MYA TI, twice: reads as ".."
  const GAPS = 'two  spaces';
  const spec = { remote: { '/home/u': ['a.txt'] }, local: HOME_ONLY };
  /// The list from the top: a group row as [its label], a job row as [its
  /// name, the name's tooltip].
  const listed = (page) => page.evaluate(() => [...document.getElementById('sftpQueueList').children].map((el) => {
    if (el.classList.contains('sftp-queuegroup')) return [el.querySelector('.q-grouplabel').textContent];
    const name = el.querySelector('.q-name');
    return [name.textContent, name.title];
  }));

  await withFiles(browser, server, spec, 'queue names spelled out', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await emitJobs(page, [
      JOB(1, RLO, 'active', { bytesDone: 10 }),
      JOB(2, ZWSP, 'queued'),
      JOB(3, PADDED, 'queued', { verify: true }),
      JOB(4, 'notes.txt', 'queued'),
      JOB(5, 'app.conf', 'queued', { remotePath: `/home/u/${LISU}/app.conf` }),
      JOB(6, 'x.txt', 'queued', { remotePath: `/srv/${GAPS}/x.txt` }),
    ]);
    await settle(page);
    check('a file\'s name is spelled out in its row and its tooltip, a folder\'s in its row', await listed(page), [
      ['host-t1'],
      ['home/u'],
      ['<U+A4F8><U+A4F8>'],
      ['app.conf', 'app.conf'],
      ['<U+0020>padded.txt<U+0020>', '<U+0020>padded.txt<U+0020>'],
      ['a<U+200B>b.txt', 'a<U+200B>b.txt'],
      ['invoice<U+202E>txt.exe', 'invoice<U+202E>txt.exe'],
      ['notes.txt', 'notes.txt'],
      // A run of folders is one row, spelled out name by name.
      ['srv/two<U+0020><U+0020>spaces'],
      ['x.txt', 'x.txt'],
    ]);
    await emitJobs(page, [JOB(1, RLO, 'failed', { bytesDone: 10, error: `write failed: /home/u/${RLO}` })]);
    await settle(page);
    check('a failed transfer\'s path is spelled out in the activity log, and so is the backend\'s reason',
      (await logOf(page)).filter((l) => l.startsWith('transfer failed')),
      [`transfer failed: ${inText('/home/u/invoice<U+202E>txt.exe')} - write failed: /home/u/invoice<U+202E>txt.exe`]);
    check('no page errors', app.errors, []);
  });

  // A folder row can name a run of folders ("var/www/html"). Its label is
  // spelled out name by name, as a path is (sftpSpell takes it apart at "/"),
  // so a folder with a space at its end, or named with look-alike dots, is
  // spelled out inside a run too.
  await withFiles(browser, server, spec, 'queue folder runs spelled out name by name', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await emitJobs(page, [
      JOB(1, 'y.txt', 'queued', { remotePath: '/data/docs /sub/y.txt' }),
      JOB(2, 'z.txt', 'queued', { remotePath: `/var/${LISU}/www/z.txt` }),
    ]);
    await settle(page);
    check('each folder in a run is spelled out on its own: one with a space at its end, one of look-alike dots', await listed(page), [
      ['host-t1'],
      ['data/docs<U+0020>/sub'],
      ['y.txt', 'y.txt'],
      ['var/<U+A4F8><U+A4F8>/www'],
      ['z.txt', 'z.txt'],
    ]);
    check('no page errors', app.errors, []);
  });

  // A job without a note (null from the backend while it runs, or none at
  // all) or without a server name has those cells empty - spellOut (app.js)
  // gives "" for null and undefined - and a cancelled one without a note says
  // "Cancelled".
  await withFiles(browser, server, spec, 'queue fields a job does not have', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    check('a job without a server name or a note shows neither, never "null" or "undefined"', await page.evaluate(() => {
      const bare = (id, state, extra) => Object.assign({ id, kind: 'download', sessionId: 'sess-t1', remotePath: `/home/u/${id}.txt`, size: 10, bytesDone: 0, state }, extra);
      return [
        bare('q', 'queued', { serverName: null, error: null }),
        bare('a', 'active'),
        bare('c', 'cancelled'),
        bare('s', 'queued', { kind: 'serverCopy', targetServerName: 'host-b' }),
      ].map((j) => {
        const row = sftpQueueBuildRow(j);
        sftpQueueFillRow(row, j, 0);
        const route = row.querySelector('.q-route');
        const note = row.querySelector('.q-err');
        return [route.textContent, route.title, note.textContent, note.title];
      });
    }), [
      ['', '', '', ''],
      ['', '', '', ''],
      ['', '', 'Cancelled', ''],
      [' → host-b', inText('') + ' → ' + inText('host-b'), '', ''],
    ]);
    check('no page errors', app.errors, []);
  });

  // A literal "<U+202E>abc" and a real U+202E before "abc" read the same once
  // spelled out, but they are two folders. In the order a U+202E counts for
  // nothing (Intl collation), where a spelled-out "<U+202E>" sorts first. The
  // real one's job comes first, where an order by the spelled-out names (a
  // tie) would keep it.
  await withFiles(browser, server, spec, 'queue grouped and sorted by the names as they are', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await emitJobs(page, [
      JOB(1, 'aa.txt', 'queued'),
      JOB(2, '\u202Ezz.txt', 'queued'),
      JOB(4, 'f2.txt', 'queued', { remotePath: '/home/u/\u202Eabc/f2.txt' }),
      JOB(3, 'f1.txt', 'queued', { remotePath: '/home/u/<U+202E>abc/f1.txt' }),
    ]);
    await settle(page);
    check('two folders that read the same are two rows, and files sort by their names as they are', await listed(page), [
      ['host-t1'],
      ['home/u'],
      ['<U+202E>abc'],
      ['f1.txt', 'f1.txt'],
      ['<U+202E>abc'],
      ['f2.txt', 'f2.txt'],
      ['aa.txt', 'aa.txt'],
      ['<U+202E>zz.txt', '<U+202E>zz.txt'],
    ]);
    await page.evaluate(() => document.querySelectorAll('#sftpQueueList .q-group-dir')[1].click());
    await settle(page);
    check('and each folds on its own', (await listed(page)).filter((r) => r.length === 2).map((r) => r[0]),
      ['f2.txt', 'aa.txt', '<U+202E>zz.txt']);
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
    check('and in the activity log, every one', (await logOf(page)).filter((l) => l.startsWith('queue: ')),
      [`queue: ${unusable}`, `queue: ${renamed}`]);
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
    check('and in the activity log', (await logOf(page)).filter((l) => /^(upload | {2})/.test(l)), [
      `upload queued: ${inText('/home/me/proj')} (2 transfers)`,
      '  skipped /home/me/proj/<U+202E>knil: it is a link to a folder',
      'upload not queued: skipped /home/me/fi<U+200B>fo: it is not a regular file',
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
// and keeps each name in a line to itself (sftpInText): the folder SFTP
// opened at, what New folder and New file made, a rename, the size of a
// folder, a search and the folder it looked in, a bookmark, the two folders
// synchronized browsing is anchored at - the local one as well, as a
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
    const text = log.firstChild;
    const from = text ? text.data.indexOf('] ' + s) : -1;
    if (from < 0) return null;
    const end = text.data.indexOf('\n', from);
    const to = end < 0 ? text.data.length : end;
    const lefts = [];
    let at = from;
    for (const p of ps) {
      at = text.data.indexOf(p, at);
      if (at < 0 || at >= to) return null;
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

  await withFiles(browser, server, spec, 'the folder SFTP opens at, spelled out', async (app) => {
    const { page } = app;
    await page.evaluate(() => switchView('connect'));
    const tabId = await openLiveTab(app);
    await page.evaluate((cwd) => { window.__replies.sftp_open = { ok: true, cwd }; }, HERE);
    await page.click('#termModeSeg .seg-btn[data-mode="sftp"]');
    await settle(page, 400);
    check('the folder SFTP opened at is spelled out in the activity log and kept to itself', await lines(page, 'SFTP opened', tabId), [`SFTP opened at ${inText(SHOWN)}`]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'activity log names spelled out', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tab: { sftpPath: HERE } });
    await page.evaluate(() => sftpMkdirPrompt('t1'));
    await answer(page, 'new\u200Bdir');
    await page.evaluate(() => sftpTouchPrompt('t1'));
    await answer(page, 'x\u202Etxt.exe');
    check('New folder and New file: the path is spelled out in the log and kept to itself', (await logOf(page)).filter((l) => /^(mkdir|touch) /.test(l)),
      [`mkdir ${inText(SHOWN + '/new<U+200B>dir')}`, `touch ${inText(SHOWN + '/x<U+202E>txt.exe')}`]);
    check('and made as it is', [...await app.calls('sftp_mkdir'), ...await app.calls('sftp_touch')].map((c) => c.args.path),
      [HERE + '/new\u200Bdir', HERE + '/x\u202Etxt.exe']);

    // A file used for nothing else: the fake server keeps listing a name it
    // was asked to rename.
    await page.evaluate((n) => sftpRenamePrompt('t1', state.sessions.get('t1')._entryMap.get(n)), PADDED);
    await answer(page, 'up\u200B');
    check('a rename: the old name and the new, spelled out, each kept to itself', await lines(page, 'rename '),
      [`rename ${inText('<U+0020>padded.txt<U+0020>')} \u2192 ${inText('up<U+200B>')}`]);
    check('and renamed as they are', (await app.calls('sftp_rename')).map((c) => [c.args.from, c.args.to]), [[HERE + '/' + PADDED, HERE + '/up\u200B']]);

    await page.evaluate(() => { window.__replies.sftp_dir_size = { ok: true, bytes: 2048, files: 2, dirs: 1, truncated: false }; });
    await page.evaluate((n) => sftpCalcDirSize('t1', n), GAPS);
    check('the size of a folder: its name spelled out and kept to itself', await lines(page, 'size '),
      [`size ${inText('two<U+0020><U+0020>spaces')}: 2.0 KB (2 files, 1 dirs)`]);

    const QUERY = 'in\u202Evoice';
    await page.evaluate((q) => runSearch('t1', q), QUERY);
    check('a search: what it looks for and the folder it looks in, each spelled out and kept to itself', await lines(page, 'search '),
      [`search "${inText('in<U+202E>voice')}" under ${inText(SHOWN)}`]);
    check('and it looks for the text as it is, in the folder as it is', (await app.calls('sftp_search')).map((c) => [c.args.query, c.args.rootPath]), [[QUERY, HERE]]);

    // A bookmark is offered the folder's own name.
    await page.evaluate(() => openBookmarkMenu({ currentTarget: [...document.querySelectorAll('#sftpPanel-t1 button')].find((b) => b.title === 'Bookmarks') }, 't1'));
    await settle(page, 80);
    await clickMenuItem(page, 'Bookmark this directory...');
    await answer(page);
    check('a bookmark: its name and its folder, each spelled out and kept to itself', await lines(page, 'bookmark '),
      [`bookmark "${inText('reports<U+202E>fdp.exe')}" \u2192 ${inText(SHOWN)}`]);
    check('and saved as they are', (await app.calls('sftp_bookmarks_save')).map((c) => c.args.bookmarks.map((b) => [b.name, b.remotePath])), [[[RLO, HERE]]]);

    await page.evaluate(() => { window.__replies.system_pick_files = { canceled: true, paths: [] }; });
    await page.evaluate(() => sftpUploadSelected('t1'));
    check('the Upload... picker names the folder in its title, spelled out', (await app.calls('system_pick_files')).map((c) => c.args.title), [`Upload to ${SHOWN}`]);

    await openDual(page);
    await page.evaluate(() => sftpSyncToggle('t1'));
    check('synchronized browsing: the two folders it is anchored at, spelled out - the Windows one name by name - each kept to itself',
      await lines(page, 'synchronized browsing: on'),
      [`synchronized browsing: on (anchored at ${inText('C:\\Users\\me\\<U+202E>dl\\<U+A4F8><U+A4F8>')} \u21C4 ${inText(SHOWN)})`]);
    // A folder with no mirror on this computer: the remote side goes in, and
    // synchronized browsing stops.
    yes('(set-up) the folder is listed, to double-click', await rowEvent(page, 'dblclick', LISU));
    await settle(page, 250);
    check('and when it stops, the folder with no mirror kept to itself', await lines(page, 'synchronized browsing suspended'),
      [`synchronized browsing suspended: local "${inText('<U+A4F8><U+A4F8>')}" has no mirror`]);
    // A failed transfer with no remote path is named by its local one, spelled
    // out name by name as well.
    await emitJobs(page, [JOB(1, 'f.txt', 'failed', { remotePath: '', localPath: LOCAL + '\\f.txt', error: 'gone' })]);
    await settle(page);
    check('a failed transfer named by its local path: spelled out name by name and kept to itself', await lines(page, 'transfer failed'),
      [`transfer failed: ${inText('C:\\Users\\me\\<U+202E>dl\\<U+A4F8><U+A4F8>\\f.txt')} - gone`]);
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
      (await logOf(page)).filter((l) => /editing|saved|reloaded|save of|stopped/.test(l)), [
        `editing ${inText('reports<U+202E>fdp.exe')} (auto-sync on save)`,
        `${inText('reports<U+202E>fdp.exe')} is already open for editing - opened the same copy again`,
        `saved ${inText(SHOWN)} to the server`,
        `reloaded ${inText(SHOWN)} from the server`,
        `save of ${inText(SHOWN)} FAILED: write failed: disk full`,
        `stopped syncing ${inText(SHOWN)}`,
      ]);
    await sync({ ok: false, conflict: true, conflictId: 'c1', reason: 'changed', error: 'It changed on the server.', remoteSize: 9, remoteModifiedMs: 1700000000000 });
    await settle(page);
    check('and a change on the server meanwhile', await lines(page, inText(SHOWN)), [`${inText(SHOWN)}: changed on the server since it was opened - asking`]);
    check('no page errors', app.errors, []);
  });

  // Two right-to-left names on either side of an arrow. Loose, the bidi
  // algorithm took the arrow into one right-to-left run with them: a rename
  // was drawn as a rename the other way round, and so was a move into a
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
    const renamed = await drawnAt(page, 'rename ', [SHALOM, '\u2192', OLAM]);
    yes('a rename between two right-to-left names is drawn in order: the old name, the arrow, the new one',
      leftToRight(renamed), JSON.stringify(renamed));
    await page.evaluate(({ n, to }) => sftpMoveRemote('t1', [{ name: n, path: '/home/u/' + n, isDir: true }], to), { n: SHALOM, to: '/' + OLAM });
    await settle(page, 250);
    const moved = await drawnAt(page, 'move ', [SHALOM, '\u2192', OLAM]);
    yes('so is a move into a right-to-left folder: what moved, the arrow, where it went',
      leftToRight(moved), JSON.stringify(moved));
    await page.evaluate(() => { window.__replies.sftp_dir_size = { ok: true, bytes: 2048, files: 2, dirs: 1, truncated: false }; });
    await page.evaluate((n) => sftpCalcDirSize('t1', n), SHALOM);
    await settle(page);
    const sized = await drawnAt(page, 'size ', [SHALOM, '2.0 KB']);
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
    await page.evaluate((p) => sftpDownloadTo('t1', p, 'x.txt'), HERE);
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
    check('a download: the folder it goes to, spelled out and kept to itself in the log', (await logOf(page)).filter((l) => l.startsWith('queued ')),
      [`queued 1 download(s) \u2192 ${inText(DL_SHOWN)}`]);
    yes('and in its toast', await toasted(page, `1 download(s) \u2192 ${inText(DL_SHOWN)}`), JSON.stringify(await toasts(page)));
    await page.evaluate((p) => {
      window.__replies.system_pick_save_path = { canceled: false, path: p };
      window.__replies.sftp_download = { ok: true };
    }, DL + '\\x.txt');
    await page.evaluate(() => sftpDownloadTo('t1', '/home/u/x.txt', 'x.txt'));
    await settle(page);
    yes('Download as...: where the file went', await toasted(page, `Downloaded to ${inText(DL_SHOWN + '\\x.txt')}`), JSON.stringify(await toasts(page)));
    await page.evaluate(() => sftpSetLocalDirDefault('t1'));
    await settle(page);
    yes('a default local folder: which one it is now', await toasted(page, `Default local directory for ${inText('host-t1')} set to ${inText(DL_SHOWN)}`),
      JSON.stringify(await toasts(page)));
    // A picked file the backend walked and left out without a word: the
    // reason written here names its path.
    await page.evaluate((p) => {
      window.__replies.system_pick_files = { canceled: false, paths: [p] };
      window.__replies.sftp_queue_add = { ok: true, added: 0, warnings: [], items: [{ path: p, status: 'queued', added: 0, warnings: [] }] };
    }, DL + '\\fifo');
    await page.evaluate(() => sftpUploadSelected('t1'));
    await settle(page);
    check('an upload that queued nothing: the reason names the path name by name, kept to itself',
      (await logOf(page)).filter((l) => l.startsWith('upload not queued')), [`upload not queued: ${inText(DL_SHOWN + '\\fifo')}: nothing to upload`]);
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
      yes('a remembered local folder that is gone: which one, spelled out and kept to itself',
        await toasted(page, `Local folder "${inText(DL_SHOWN)}" is not available - showing your home folder instead. ${GONE}`), JSON.stringify(await toasts(page)));
      check('and why, in the log as well', (await logOf(page)).filter((l) => l.startsWith('listing failed')), [`listing failed: ${inText(DL_SHOWN)} - ${GONE}`]);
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
    await page.evaluate(() => editRemotePath('t1'));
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
    const syncOn = () => page.evaluate(() => document.querySelector('#sftpPanel-t1 .sftp-sync-btn').classList.contains('active'));
    await page.evaluate(() => { window.__answer = confirmModal('Sure?', 'Something else is being asked', 'OK'); });
    await focusIs(page, 'confirmCancelBtn');
    await page.keyboard.press('Control+Y');
    await page.keyboard.press('Control+Shift+B');
    await page.keyboard.press('Control+A');
    await settle(page);
    check('Ctrl+Y does not toggle comparison behind a dialog', await cmpWrites(), 0);
    check('Ctrl+Shift+B does not toggle synchronized browsing behind a dialog', await syncOn(), false);
    check('Ctrl+A selects no files behind a dialog', await tabField(page, 'sftpSelected'), []);
    yes('the dialog is still up', await app.open('confirmModal'));
    await page.keyboard.press('Escape');
    await page.evaluate(() => switchView('keys'));
    await page.evaluate(() => document.activeElement && document.activeElement.blur());
    await page.keyboard.press('Control+Y');
    await settle(page);
    check('A3-22 Ctrl+Y does nothing while the Files view is not on screen', await cmpWrites(), 0);
    await page.evaluate(() => switchView('connect'));
    await page.evaluate(() => document.activeElement && document.activeElement.blur());
    await page.keyboard.press('Control+Y');
    await page.keyboard.press('Control+Shift+B');
    await settle(page);
    check('with nothing in the way Ctrl+Y works', await cmpWrites(), 1);
    check('and so does Ctrl+Shift+B', await syncOn(), true);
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

/// A3-34: quick-find Backspace, and a download does not rewrite the layout.
async function scenarioListDetails(browser, server) {
  const spec = { remote: { '/home/u': ['alpha.txt', 'alps.txt', 'beta.txt'] }, local: HOME_ONLY };
  await withFiles(browser, server, spec, 'A3-34 quick-find and layout', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.click('#sftpTbody-t1 tr.sftp-entry[data-name="alpha.txt"]');
    await page.keyboard.type('alx');
    await settle(page, 60);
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
      state.sessions.get('t1').log.filter((l) => /Skipped symbolic link|Renamed alps/.test(l)).length), 2);
    check('no page errors', app.errors, []);
  });
}

/// A3-01 / A5-40 / A1-04: what the panel offers, wired to a panel the app built.
async function scenarioPanel(browser, server) {
  const spec = { remote: { '/home/u': ['docs/', 'a.txt'], '/home/u/docs': [] }, local: { '/home/me': ['l1.txt', 'l2.txt'] } };
  await withFiles(browser, server, spec, 'A3-01 / A5-40 panel controls', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    const ts = await page.evaluate(() => { const b = document.getElementById('sftpPreserveTsBtn-t1'); return b ? b.textContent.trim() : null; });
    yes('A3-01 the preserve-timestamps toggle is on the toolbar of a panel built by the app', ts !== null);
    yes('A3-01 and says what it is in words', !!ts && /time/i.test(ts), ts);
    if (ts !== null) await page.click('#sftpPreserveTsBtn-t1');
    check('A3-01 the toggle saves the preference',
      (await app.calls('settings_set')).filter((c) => c.args.key === 'sftpPreserveTs').map((c) => c.args.value), ['1']);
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

    const uploadBtn = await page.evaluate(() => {
      const b = [...document.querySelectorAll('#sftpPanel-t1 .sftp-toolbar button')].find((x) => /^upload/i.test(x.textContent.trim()));
      return b ? b.textContent.trim() : null;
    });
    yes('A5-40 the toolbar has an Upload button', uploadBtn !== null, uploadBtn);
    check('Upload for a tab that is gone does nothing (no exception)',
      await page.evaluate(() => { try { sftpUploadSelected('no-such-tab'); return 'ok'; } catch (e) { return String(e); } }), 'ok');
    // Upload opens the native picker for several files and queues the picks
    // into the folder on screen with one call (A5-40, JU5); the per-file
    // report and the refusals are pinned in check-servers-ui.js.
    const clickUpload = () => page.evaluate(() =>
      [...document.querySelectorAll('#sftpPanel-t1 .sftp-toolbar button')].find((x) => /^upload/i.test(x.textContent.trim())).click());
    await page.evaluate(() => {
      window.__replies.system_pick_files = { canceled: false, paths: ['/home/me/l1.txt', '/home/me/l2.txt'] };
    });
    const adds = (await queueAdds(app)).length;
    if (uploadBtn !== null) await clickUpload();
    await settle(page, 300);
    check('A5-40 Upload asks for files with the native picker', (await app.calls('system_pick_files')).map((c) => c.args.multiple), [true]);
    check('A5-40 and sends the picked files to the remote folder in one batch',
      (await queueAdds(app)).slice(adds).map((a) => a.items.map((i) => [i.local, i.remote])),
      [[['/home/me/l1.txt', '/home/u/l1.txt'], ['/home/me/l2.txt', '/home/u/l2.txt']]]);
    await page.evaluate(() => { window.__replies.system_pick_files = { canceled: true, paths: [] }; });
    const before = (await queueAdds(app)).length;
    if (uploadBtn !== null) await clickUpload();
    await settle(page);
    check('A5-40 a cancelled pick uploads nothing', (await queueAdds(app)).length, before);
    await page.evaluate(() => document.querySelector('#sftpPanel-t1 .sftp-remote .sftp-tablewrap')
      .dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: 600, clientY: 600 })));
    await settle(page, 60);
    check('A5-40 right-clicking empty space in the remote list opens a folder menu', await menuItems(page),
      ['Upload...', 'New folder...', 'New file...', 'Refresh']);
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
/// The toolbar buttons More takes over on a narrow panel (A5-07).
const SECONDARY = ['Show/hide permissions & owner columns', 'Toggle local pane', 'Activity log'];

/// Measured rects of the file surface (CSS px). Rows count as visible when
/// they sit wholly inside the list, below its sticky header.
const layoutOf = (page, tabId) => page.evaluate((t) => {
  const R = (n) => (n ? n.getBoundingClientRect() : null);
  const panel = document.getElementById('sftpPanel-' + t);
  const wrap = panel.querySelector('.sftp-remote .sftp-tablewrap');
  const wr = R(wrap);
  const head = wrap.querySelector('thead');
  const headH = head ? R(head).height : 0;
  const rows = [...wrap.querySelectorAll('tr.sftp-entry')].map(R);
  const body = document.getElementById('sftpBody');
  const q = document.getElementById('sftpQueuePanel');
  const list = document.getElementById('sftpQueueList');
  const lr = R(list);
  const acts = [...document.querySelectorAll('#sftpQueueList .sftp-queueitem .q-act')];
  const firstBtn = acts.length ? acts[0].querySelector('button') : null;
  // The list scrolls vertically - in a small window the first job can sit
  // below its fold (under the server and folder rows and a reconnect note).
  // What A1-02 is about is that, once scrolled to, nothing covers its buttons
  // and they are not off to the side - so the list is scrolled down only,
  // never sideways.
  if (firstBtn && list) {
    const below = firstBtn.getBoundingClientRect().bottom - list.getBoundingClientRect().bottom;
    if (below > 0) list.scrollTop += Math.ceil(below);
  }
  const fb = R(firstBtn);
  const topAt = fb ? document.elementFromPoint(fb.left + fb.width / 2, fb.top + fb.height / 2) : null;
  // A whole job row is its box, and never less than its min-height (28px):
  // the list squeezes rows down to it when they do not all fit.
  const jobRow = list ? list.querySelector('.sftp-queueitem') : null;
  const jobRowH = jobRow ? Math.max(R(jobRow).height, parseFloat(getComputedStyle(jobRow).minHeight) || 0) : null;
  // The restored-transfer note: on screen and on top, inside the panel, and
  // on one line - counted from its text's line boxes, whatever the font.
  const note = document.getElementById('sftpQueueRestoredBanner');
  const nr = R(note);
  const qr = R(q);
  const hr = q ? R(q.querySelector('.sftp-queuehead')) : null;
  const noteAt = nr && nr.height > 0 ? document.elementFromPoint(nr.left + Math.min(20, nr.width / 2), nr.top + nr.height / 2) : null;
  const noteText = document.createRange();
  if (note) noteText.selectNodeContents(note);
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
    jobRowH: jobRowH === null ? null : Math.round(jobRowH * 10) / 10,
    note: note ? {
      shown: !note.hidden && !!nr && nr.width > 0 && nr.height > 0,
      onTop: !!(noteAt && note.contains(noteAt)),
      inside: !!(nr && qr) && nr.top >= qr.top - 1 && nr.bottom <= qr.bottom + 1 && nr.left >= 0 && nr.right <= innerWidth,
      lines: new Set([...noteText.getClientRects()].map((x) => Math.round(x.top))).size,
      whole: note.textContent.length > 0 && note.title === note.textContent,
      // A line of the head to itself: as wide as the head.
      ownLine: !!(nr && hr) && Math.abs(nr.width - hr.width) <= 1,
    } : null,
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

/// The toolbar as seen: which buttons show, on how many rows, and More.
const toolbarOf = (page, tabId) => page.evaluate((t) => {
  const bar = document.querySelector(`#sftpPanel-${t} .sftp-toolbar`);
  const shown = [...bar.querySelectorAll('button')].filter((b) => b.getClientRects().length > 0);
  const more = bar.querySelector('.sftp-more-btn');
  return {
    titles: shown.map((b) => b.title),
    rows: new Set(shown.map((b) => Math.round(b.getBoundingClientRect().top))).size,
    more: !!more && more.getClientRects().length > 0,
    moreLast: !!more && shown[shown.length - 1] === more,
  };
}, tabId || 't1');

/// Put a Files tab into Split (as setSessionMode does once SFTP is open).
const toSplit = (page, tabId) => page.evaluate((t) => {
  state.sessions.get(t).mode = 'split';
  activateSessionSurface(t);
}, tabId || 't1');

/// A1-02 with the restored-transfer note showing (LAYOUT_JOBS has a paused
/// job whose server is not connected): the job list keeps room for a whole
/// job, so the first one's Pause/Cancel/Retry can be scrolled to and used,
/// and the note stays on screen - one line, the whole of it in its tooltip.
/// CI on Linux: the head wrapped to a second line there, the note took the
/// rest and the list was 0px high.
function jobListKeepsARow(at, how, m) {
  yes(`A1-02 ${at}: ${how}the job list keeps room for one whole job row`, m.jobRowH !== null && m.listH + 0.5 >= m.jobRowH, JSON.stringify(m));
  yes(`A1-02 ${at}: ${how}the reconnect note stays on screen, on one line, whole in its tooltip`,
    !!m.note && m.note.shown && m.note.onTop && m.note.inside && m.note.lines === 1 && m.note.whole, JSON.stringify(m.note));
}

/// Wider and taller text than the fonts of any platform give: the letter
/// spacing wraps the transfer panel's head the way Linux fonts (DejaVu Sans)
/// do, and every line is taller - so the layout is checked past what CI
/// found, on whatever fonts the machine has.
const LARGER_TEXT = '#sftpQueuePanel * { letter-spacing: 1px !important; line-height: calc(1em + 8px) !important; }';

async function scenarioLayout(browser, server) {
  for (const [w, h, minRows] of [[880, 560, 3], [1100, 720, 5], [1600, 1000, 5]]) {
    const at = `${w}x${h}`;
    await withFiles(browser, server, LAYOUT_SPEC, `A1-01 / A1-02 / A1-03 layout at ${at}`, async (app) => {
      const { page } = app;
      await page.setViewportSize({ width: w, height: h });
      await openFilesTab(page);
      await settle(page, 250);
      let m = await layoutOf(page);
      yes(`A1-01 ${at}: with an empty queue the file list shows at least ${minRows} whole rows`, m.visibleRows >= minRows, JSON.stringify(m));
      yes(`A1-01 ${at}: the empty transfer panel is collapsed to its header`, m.queueH !== null && m.queueH <= 48, JSON.stringify(m));
      yes(`A1-02 ${at}: the SFTP body does not scroll sideways`, m.bodyOverflowX <= 0, JSON.stringify(m));

      await emitJobs(page, LAYOUT_JOBS);
      await settle(page, 200);
      m = await layoutOf(page);
      yes(`A1-01 ${at}: the panel opens for the first job`, m.queueH !== null && m.queueH > 70, JSON.stringify(m));
      yes(`A1-01 ${at}: and takes at most about 35% of the surface`, m.queueH <= m.bodyH * 0.35 + 2, JSON.stringify(m));
      yes(`A1-02 ${at}: every job's Pause/Cancel/Retry sits inside the window and the list`, m.actsInside, JSON.stringify(m));
      yes(`A1-02 ${at}: the first job's buttons are not covered`, m.firstActOnTop, JSON.stringify(m));
      jobListKeepsARow(at, '', m);
      // Only a short file surface makes the note share a line (styles.css):
      // with room, it reads as it did, whole on a line of its own.
      if (w !== 880) yes(`A1-02 ${at}: with room for it the reconnect note keeps a line of its own`, m.note && m.note.ownLine, JSON.stringify(m.note));
      yes(`A1-02 ${at}: the job list does not scroll sideways`, m.queueOverflowX <= 0, JSON.stringify(m));
      check(`A1-02 ${at}: the summary stays on one line`, m.summaryLines, 1);
      yes(`A1-02 ${at}: still no sideways scroll of the SFTP body`, m.bodyOverflowX <= 0, JSON.stringify(m));
      // With jobs listed the file list keeps its floor too (review L5): at
      // 880x560 it was down to one row. Two there - a third would leave the
      // job list no room for a job (the checks above) - three above it.
      const jobRows = w === 880 ? 2 : 3;
      yes(`L5 ${at}: with jobs listed the file list still shows at least ${jobRows} whole rows`, m.visibleRows >= jobRows, JSON.stringify(m));
      yes(`L5 ${at}: and the file panel needs no scrolling of its own`, m.panelOverflowY <= 1, JSON.stringify(m));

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
      // Split's head takes two lines on any fonts: at 880x560 the note left
      // the list a few pixels there, with the first job's buttons under it.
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

  await withFiles(browser, server, LAYOUT_SPEC, 'A5-07 the toolbar folds into More', async (app) => {
    const { page } = app;
    await page.setViewportSize({ width: 1100, height: 720 });
    await openFilesTab(page);
    await settle(page, 200);
    let tb = await toolbarOf(page);
    check('A5-07 at 1100x720 the toolbar is a single row', tb.rows, 1);
    check('A5-07 the secondary buttons are folded away', tb.titles.filter((x) => SECONDARY.includes(x)), []);
    check('A5-07 into a More button, last on the row', [tb.more, tb.moreLast], [true, true]);
    await page.click('#sftpPanel-t1 .sftp-more-btn');
    await settle(page, 80);
    const labels = (await menuItems(page)) || [];
    // Each item says what choosing it does now (review L6: "Compare
    // directories off" read as the action that turns it off).
    check('A5-07 More offers what was folded away, each as the action it takes', labels.map((l) => l.replace(/\s+/g, ' ')), [
      'Hide permissions and owner', 'Show local pane', 'Show activity log', 'Compare directories by size', 'Turn on synchronized browsing']);
    check('the More button says its menu is open', await page.getAttribute('#sftpPanel-t1 .sftp-more-btn', 'aria-expanded'), 'true');
    await clickMenuItem(page, 'Show local pane');
    await settle(page, 250);
    check('A5-07 an action chosen from More does what its button does', await tabField(page, 'dualPane'), true);
    await page.click('#sftpPanel-t1 .sftp-more-btn');
    await settle(page, 80);
    check('the menu follows the state it toggles', ((await menuItems(page)) || []).filter((l) => /local pane/.test(l)), ['Hide local pane']);
    await clickMenuItem(page, 'Show activity log');
    await settle(page, 80);
    check('Show activity log opens the log', await page.evaluate(() => document.getElementById('sftpLog-t1').hidden), false);
    await page.click('#sftpPanel-t1 .sftp-more-btn');
    await settle(page, 80);
    await clickMenuItem(page, 'Turn on synchronized browsing');
    await settle(page, 80);
    await page.click('#sftpPanel-t1 .sftp-more-btn');
    await settle(page, 80);
    await clickMenuItem(page, 'Compare directories by size');
    await settle(page, 80);
    await page.click('#sftpPanel-t1 .sftp-more-btn');
    await settle(page, 80);
    check('L6 once on, the items offer the next step', ((await menuItems(page)) || []).slice(3).map((l) => l.replace(/\s+/g, ' ')),
      ['Compare directories by modified time', 'Turn off synchronized browsing']);
    await page.keyboard.press('Escape');

    await page.setViewportSize({ width: 1600, height: 1000 });
    await settle(page, 200);
    tb = await toolbarOf(page);
    check('A5-07 with room for them the secondary buttons are back and More is gone',
      [SECONDARY.every((x) => tb.titles.includes(x)), tb.more], [true, false]);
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

  for (const [w, h] of [[1100, 720], [1600, 1000]]) {
    await withFiles(browser, server, LAYOUT_SPEC, `A1-15 the terminal/files splitter at ${w}x${h}`, async (app) => {
      const { page } = app;
      await page.setViewportSize({ width: w, height: h });
      await openFilesTab(page);
      await toSplit(page);
      await settle(page, 200);
      const sp = '#surfaceSplitter';
      const termW = () => page.evaluate(() => Math.round(document.getElementById('terminalBody').getBoundingClientRect().width));
      const s0 = await separatorOf(page, sp);
      check('A1-15 the Split splitter is a separator the keyboard can reach',
        s0 && [s0.role, s0.orientation, s0.tabIndex, s0.label, s0.now !== null], ['separator', 'vertical', 0, true, true]);
      const t0 = await termW();
      const box = await page.locator(sp).boundingBox();
      await mouseDrag(page, sp, { x: box.x + box.width / 2 - 100, y: box.y + box.height / 2 });
      await settle(page, 120);
      const t1 = await termW();
      yes('A1-15 dragging it left narrows the terminal', t1 < t0 - 60, JSON.stringify([t0, t1]));
      const s1 = await separatorOf(page, sp);
      yes('A1-15 aria-valuenow follows', s1.now < s0.now, JSON.stringify([s0, s1]));
      let m = await layoutOf(page);
      yes('A1-03 and Split still fits its column', m.surfaceOverflowX <= 0 && m.bodyRight <= m.colRight + 1, JSON.stringify(m));
      await mouseDrag(page, sp, { x: box.x + 2000, y: box.y + box.height / 2 });
      await settle(page, 120);
      m = await layoutOf(page);
      yes('A1-03 a drag far right stops before the file browser is squeezed out', m.surfaceOverflowX <= 0 && m.bodyRight <= m.colRight + 1, JSON.stringify(m));
      await page.focus(sp);
      const k0 = (await separatorOf(page, sp)).now;
      await page.keyboard.press('ArrowLeft');
      await page.keyboard.press('ArrowLeft');
      await settle(page, 80);
      const k1 = (await separatorOf(page, sp)).now;
      yes('A1-15 ArrowLeft moves it from the keyboard', k1 < k0, JSON.stringify([k0, k1]));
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
    await page.click('#sftpTbody-t1 tr.sftp-entry[data-name="notes.txt"]');
    await page.keyboard.type('not');
    await settle(page, 80);
    const qf = await page.evaluate(() => {
      const q = document.getElementById('sftpQuickFind-t1');
      const c = getComputedStyle(q);
      const alpha = (c.backgroundColor.match(/rgba?\(([^)]+)\)/) || [])[1];
      const parts = alpha ? alpha.split(',').map((x) => x.trim()) : [];
      return { shown: !q.hidden && q.getClientRects().length > 0, position: c.position, opaque: parts.length === 3 || (parts.length === 4 && Number(parts[3]) === 1), text: q.textContent };
    });
    check('A1-17 the quick-find indicator is shown over the pane, opaque', [qf.shown, qf.position, qf.opaque], [true, 'absolute', true]);
    check('A1-17 and takes no room from the list', await wrapH(), h0);
    await page.keyboard.press('Escape');

    await openDual(page);
    const local = await page.evaluate(() => ({
      head: document.querySelectorAll('#sftpLocalPane-t1 thead th').length,
      shownHead: [...document.querySelectorAll('#sftpLocalPane-t1 thead th')].filter((th) => th.getClientRects().length > 0).length,
      cells: [...new Set([...document.querySelectorAll('#sftpLocalTbody-t1 tr.sftp-entry')].map((r) => r.children.length))],
    }));
    check('A1-31 the local table has only the columns its rows fill (with Columns on)', [local.head, local.shownHead, local.cells], [3, 3, [3]]);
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
    await openDual(page);
    await settle(page, 200);
    const shown = await page.evaluate(() => ({
      dual: state.sessions.get('t1').dualPane,
      pane: !document.getElementById('sftpLocalPane-t1').hidden,
      button: document.querySelector('#sftpPanel-t1 .sftp-toolbar button[title="Toggle local pane"]').classList.contains('active'),
      saved: state.sftpDualPane === true,
    }));
    check('JU2 a dual-pane toggle that could not be saved is put back', shown, { dual: false, pane: false, button: false, saved: false });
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
    check('and is no answer', await page.$$eval('#conflictList input[type="radio"]', (r) => r.map((x) => x.value)), ['overwrite', 'skip', 'rename']);
    await page.click('#conflictCancelBtn');
    await page.evaluate(() => switchView('settings'));
    const rows = page.locator('#settingsRows .settings-row', { hasText: 'would overwrite a file' });
    check('the settings do not offer it, and show "ask" for it',
      [await rows.locator('option').allTextContents(), await rows.first().locator('select').inputValue()],
      [['Ask every time', 'Overwrite', 'Skip', 'Rename (auto)', 'Ask every time', 'Overwrite', 'Skip', 'Rename (auto)'], 'ask']);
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
    const strip = () => page.textContent('#termStrip');
    for (const [name, saved] of [['a.txt', false], ['link.txt', false], ['a.txt', true]]) {
      await page.evaluate((s) => {
        terminalSetStatus('before');
        if (s) state.settings.sftpConflictUpload = 'skip';
      }, saved);
      await send(name);
      if (!saved) {
        await waitVisible(page, '#conflictModal');
        await page.click('#conflictApplyBtn');
      }
      await settle(page, 200);
      check(`Skip sends nothing and says so (${name}${saved ? ', saved default' : ''})`, [(await sent()).length, await strip()],
        [2, `Not sent: ${inText(name)} already exists on ${inText('two')}.`]);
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
      check('Replace sends "overwrite", which follows no link', (await retried()).slice(before), [{ jobId: id, onExists: 'overwrite' }]);
      check('and asks nothing more', await app.open('confirmModal'), false);
    }
    await page.locator('#sftpQueueList .sftp-queueitem', { hasText: 'a.txt' }).locator('button[title="Retry"]').click();
    check('Retry chooses nothing', (await retried()).pop(), { jobId: 7 });
    check('no page errors', app.errors, []);
  });
}

/// Item 8 (final review): EVERY preference the file browser saves - Columns,
/// Keep times, Dual, Compare and the conflict dialog's "Always use this
/// action" - is put back on screen, with the backend's message, when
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
    const btn = (title) => `#sftpPanel-t1 .sftp-toolbar button[title="${title}"]`;
    const looks = () => page.evaluate(() => {
      const t = state.sessions.get('t1');
      const panel = document.getElementById('sftpPanel-t1');
      const active = (sel) => { const b = panel.querySelector(sel); return !!b && b.classList.contains('active'); };
      return {
        columns: [!!t.showOwnerCols, panel.classList.contains('show-owner-cols'), active('button[title="Show/hide permissions & owner columns"]')],
        keepTimes: [!!t.sftpPreserveTs, active('#sftpPreserveTsBtn-t1')],
        dual: [!!t.dualPane, !document.getElementById('sftpLocalPane-t1').hidden, active('button[title="Toggle local pane"]')],
        compare: [sftpCmpModeOf('t1'), active('.sftp-cmp-btn')],
      };
    });
    const saved = () => page.evaluate(() => ['sftpShowOwnerCols', 'sftpPreserveTs', 'sftpDualPane', 'sftpCmpMode', 'sftpConflictUpload']
      .map((k) => state.settings[k] === undefined ? null : state.settings[k]));
    const savedBefore = await saved();
    // Each refusal is checked as it happens: toasts expire.
    const unsaid = [];
    const said = async (key) => {
      if (!(await toasts(page)).includes(`Could not save ${key}: the settings store is read-only.`)) unsaid.push(key);
    };
    const before = await looks();
    check('(set-up) Columns on, Keep times off, one pane, no comparison', before, {
      columns: [true, true, true], keepTimes: [false, false], dual: [false, false, false], compare: [null, false] });

    await page.click(btn('Show/hide permissions & owner columns'));
    await settle(page, 150);
    check('item 8 Columns that could not be saved is put back', (await looks()).columns, before.columns);
    await said('sftpShowOwnerCols');
    await page.click('#sftpPreserveTsBtn-t1');
    await settle(page, 150);
    check('item 8 Keep times that could not be saved is put back', (await looks()).keepTimes, before.keepTimes);
    await said('sftpPreserveTs');
    await page.click(btn('Toggle local pane'));
    await settle(page, 200);
    check('item 8 Dual that could not be saved is put back', (await looks()).dual, before.dual);
    await said('sftpDualPane');
    // Compare needs both panes: opened the way a download opens them (no
    // save) - unless a Dual that was not put back left them open.
    await page.evaluate(() => { if (!state.sessions.get('t1').dualPane) toggleDualPane('t1', { persist: false }); });
    await settle(page, 250);
    await page.click('#sftpPanel-t1 .sftp-cmp-btn');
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
    await page.click('#sftpPanel-t1 .sftp-toolbar button[title="Parent directory"]');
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
    await page.click('#sftpPanel-t1 .sftp-toolbar button[title="New folder"]');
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
      await page.click('#sftpPanel-t1 .sftp-toolbar button[title="Parent directory"]');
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
  await withFiles(browser, server, LAYOUT_SPEC, 'N3 the transfer panel at a small height', async (app) => {
    const { page } = app;
    await page.setViewportSize({ width: 1600, height: 1000 });
    await openFilesTab(page);
    await emitJobs(page, LAYOUT_JOBS);
    await settle(page, 200);
    const roomy = await queueOf(page);
    await page.setViewportSize({ width: 880, height: 560 });
    await settle(page, 200);
    await page.focus(handle);
    const small = await queueOf(page);
    check('N3 at 880x560 the handle says the panel cannot grow there: its maximum is its height',
      [small.now, small.max], [small.h, small.h]);
    for (let i = 0; i < 3; i++) await page.keyboard.press('ArrowUp');
    await settle(page, 80);
    check('N3 ArrowUp there changes nothing', (await queueOf(page)).h, small.h);
    await page.setViewportSize({ width: 1600, height: 1000 });
    await settle(page, 200);
    check('N3 and leaves no height behind: in a larger window the panel is as tall as before', (await queueOf(page)).h, roomy.h);

    await page.setViewportSize({ width: 1100, height: 720 });
    await settle(page, 200);
    await page.focus(handle);
    const mid = await queueOf(page);
    await page.keyboard.press('ArrowUp');
    await settle(page, 60);
    const up = await queueOf(page);
    yes('N3 with room, ArrowUp raises the panel and the handle follows', up.h > mid.h && up.now === up.h, JSON.stringify([mid, up]));
    for (let i = 0; i < 25; i++) await page.keyboard.press('ArrowUp');
    await settle(page, 60);
    const top = await queueOf(page);
    check('N3 up to the maximum the handle gives, and no further', [top.h, top.now], [top.max, top.max]);
    check('no page errors', app.errors, []);
  });

  // A1-02 keeps the panel at its head and one job even above those bounds
  // (Split in the smallest window). The handle must say so and keep no
  // height there: one it kept would change nothing on screen, then make the
  // panel shorter than the default in a larger window.
  await withFiles(browser, server, LAYOUT_SPEC, 'N3 the transfer panel held at its head and one job', async (app) => {
    const { page } = app;
    await page.setViewportSize({ width: 1600, height: 1000 });
    await openFilesTab(page);
    await toSplit(page);
    await emitJobs(page, LAYOUT_JOBS);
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
    await openFilesTab(page, { tab: { showHidden: true } });
    check('F4 a leading space is spelled out, and the name flagged', await cell(page, SPACE_DOTS), ['<U+0020>..', true]);
    check('F4 so is a trailing one (shown with hidden files on)', await cell(page, DOTS_SPACE), ['..<U+0020>', true]);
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

    await page.evaluate((p) => sftpUiNavigateRemote('t1', p), '/home/u/' + LISU);
    await settle(page, 250);
    check('F4 inside such a folder, the path above the list spells it out too', (await crumbsOf(page)).current, '<U+A4F8><U+A4F8>');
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
  // A check that takes longer than a second is said, in the strip under the
  // panes, until its answer comes.
  await withFiles(browser, server, spec, 'stop editing: a slow check is said', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openEdit(page);
    const before = await page.textContent('#termStrip');
    await hold(page, 'sftp_close_edit');
    await stop(page);
    check('within the first second nothing is said yet', await page.textContent('#termStrip'), before);
    await page.waitForTimeout(1100);
    check('after a second the wait is said, the name kept to itself',
      await page.textContent('#termStrip'), 'Checking \u{2068}app.conf\u{2069} for changes that are not on the server\u{2026}');
    await stop(page);
    check('a second Stop editing meanwhile still sends nothing', (await closes(app)).length, 1);
    await letGo(page, 'sftp_close_edit');
    await settle(page);
    check('the answer takes it away', await page.textContent('#termStrip'), before);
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
  // J3: two slow checks at once. Whichever answers last puts back the text
  // the strip had before the first one - not "Checking <the other>...".
  const TWO = { remote: { '/home/u': ['a.conf', 'b.conf'] }, local: HOME_ONLY };
  const CHECKING = (n) => `Checking \u{2068}${n}\u{2069} for changes that are not on the server\u{2026}`;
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
    const strip = () => page.textContent('#termStrip');
    const answer = (n) => page.evaluate((x) => window.__closing['/home/u/' + x](), n);
    await page.evaluate(() => {
      window.__closing = {};
      window.__replies.sftp_close_edit = (a) => new Promise((res) => { window.__closing[a.remote] = () => res({ ok: true }); });
    });
    const before = await strip();
    for (const [first, last] of [['a.conf', 'b.conf'], ['b.conf', 'a.conf']]) {
      await editOf(page, 'a.conf');
      await editOf(page, 'b.conf');
      await stopOf(page, 'a.conf');
      await page.waitForTimeout(1100);
      await stopOf(page, 'b.conf');
      await page.waitForTimeout(1100);
      check(`(set-up) both checks running, the later said (${first} answers first)`, await strip(), CHECKING('b.conf'));
      await answer(first);
      await settle(page, 100);
      check(`J3 ${first} answered first: the strip says the check still running`, await strip(), CHECKING(last));
      await answer(last);
      await settle(page, 100);
      check(`J3 ${last} answered too: the text from before the first check is back`, await strip(), before);
    }
    check('no page errors', app.errors, []);
  });
  // J3: a lock within the first second - no "Checking..." over the locked page.
  await withFiles(browser, server, spec, 'stop editing: a lock in the first second', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openEdit(page);
    await hold(page, 'sftp_close_edit');
    await stop(page);
    await page.evaluate(() => { window.__backend.unlocked = false; window.__emit('vault-lock-requested', {}); });
    await page.waitForTimeout(1200);
    check('J3 a lock within the first second cancels the "Checking..." line',
      /Checking/.test((await page.evaluate(() => (document.getElementById('termStrip') || {}).textContent || ''))), false);
    await letGo(page, 'sftp_close_edit');
    await settle(page);
    check('no page errors', app.errors, []);
  });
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
    const log = await page.evaluate(() => sftpTab('t1').log.join('\n'));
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
    await page.focus('#sftpTbody-t1 tr.sftp-entry[data-name="notes.txt"]');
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
      [await menu(page), await page.evaluate(() => document.activeElement && document.activeElement.dataset && document.activeElement.dataset.name)], [null, 'notes.txt']);
    await page.evaluate(() => {
      const wrap = document.getElementById('sftpTbody-t1').closest('.sftp-tablewrap');
      const r = wrap.getBoundingClientRect();
      wrap.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: r.left + 20, clientY: r.bottom - 10 }));
    });
    await settle(page, 80);
    const m2 = await menu(page);
    check('the folder menu (empty space) is a menu too, focused', m2 && [m2.role, m2.focus], ['menu', 'Upload...']);
    await page.keyboard.press('Escape');
    check('and Escape closes it', await menu(page), null);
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
    check('"Send to" says the file is queued, not sent', await page.textContent('#termStrip'), 'Queued \u2068notes.txt\u2069 for sending to \u2068host-t2\u2069.');
    yes('and so does its toast', (await toasts(page)).includes('Queued \u2068notes.txt\u2069 for sending to \u2068host-t2\u2069 - see Transfers.'), JSON.stringify(await toasts(page)));
    // A name that is not what it shows: spelled out there too, so the
    // override cannot turn the rest of the sentence around.
    await page.evaluate(() => sftpSendTo('t1', '/home/u/invoice\u202Etxt.exe', state.sessions.get('t2')));
    await settle(page);
    check('a name with a direction override is spelled out in the status line', await page.textContent('#termStrip'),
      'Queued \u2068invoice<U+202E>txt.exe\u2069 for sending to \u2068host-t2\u2069.');
    yes('and in its toast', (await toasts(page)).includes('Queued \u2068invoice<U+202E>txt.exe\u2069 for sending to \u2068host-t2\u2069 - see Transfers.'),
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
    await openFilesTab(page, { tab: { showHidden: true } });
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
    await page.evaluate((p) => sftpUiNavigateRemote('t1', p), '/home/u/' + DOTS_BLANK);
    await settle(page, 250);
    check('inside it, the path above the list spells it out', (await crumbsOf(page)).current, '..<U+2800>');
    check('no page errors', app.errors, []);
  });
}

// ─── refreshing, slow, empty and failed folders ─────────────────────────────

const paneSel = (side) => (side === 'local' ? '#sftpLocalPane-t1' : '#sftpPanel-t1 .sftp-remote');
/// Put a pane's list at `top`, and read where it is.
const scrollList = (page, side, top) => page.evaluate(({ s, t }) => { document.querySelector(s + ' .sftp-tablewrap').scrollTop = t; }, { s: paneSel(side), t: top });
const scrollOf = (page, side) => page.evaluate((s) => Math.round(document.querySelector(s + ' .sftp-tablewrap').scrollTop), paneSel(side));
const focusedName = (page) => page.evaluate(() => {
  const a = document.activeElement;
  return a && a.matches && a.matches('tr.sftp-entry') ? a.dataset.name : null;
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
  const names = MANY(60);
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
    await withFiles(browser, server, { remote: { '/home/u': MANY(n) }, local: HOME_ONLY }, `F5 with a type filter on, in a folder of ${n} files`, async (app) => {
      const { page } = app;
      await openFilesTab(page);
      await page.click(remoteRow('file-00.txt'));
      await page.keyboard.type(filter);
      await settle(page, 100);
      await page.click(remoteRow(name));
      const place = async () => ({
        filter: await tabField(page, '_quickFind'), rows: (await rowNames(page)).length, focus: await focusedName(page),
        selected: await tabField(page, 'sftpSelected'), top: await scrollOf(page, 'remote'),
      });
      const was = await place();
      check('a filtered row is selected and has the focus', [was.filter, was.focus, was.selected], [filter, name, [name]]);
      await page.keyboard.press('F5');
      await settle(page, 300);
      check('the filter, the focus, the selection and the scroll position stay', await place(), was);
      if (n === 60) { // narrowed to one row, the list leaves room under it
        await page.keyboard.type('5');
        await settle(page, 100);
        const narrow = await place();
        check('the list is narrowed to one row', [narrow.filter, narrow.rows], ['55', 1]);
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
        const now = await place();
        check('and keeps the filter', [now.filter, now.rows], [narrow.filter, narrow.rows]);
        await page.click(remoteRow(name)); // back on a row, for Escape
      }
      await page.keyboard.press('Escape');
      await settle(page, 100);
      check('Escape still takes the filter off', (await place()).filter, '');

      // Halfway down a filtered list.
      await page.click(remoteRow('file-00.txt'));
      await page.keyboard.type('file');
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

  await withFiles(browser, server, { remote: { '/home/u': ['sub/', ...MANY(20)], '/home/u/sub': ['file-01.txt'] }, local: HOME_ONLY }, 'what drops a type filter', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.click(remoteRow('file-03.txt'));
    await holdPath(page, '/home/u');
    await page.keyboard.press('F5');
    await page.keyboard.type('1');
    await letPath(page, '/home/u');
    await settle(page);
    check('not the answer of an F5 it was typed under', [await tabField(page, '_quickFind'), await focusedName(page)], ['1', 'file-01.txt']);
    await page.keyboard.type('9');
    await settle(page, 80);
    check('so the next key extends it', await rowNames(page), ['file-19.txt']);
    await page.evaluate(() => { window.__fs.remote['/home/u'].push(window.__fs.entry('made/')); return refreshSftpPanel('t1', { forceFresh: true }); });
    check('the refresh after a change does, so what is new shows', [await tabField(page, '_quickFind'), (await rowNames(page)).includes('made')], ['', true]);
    await page.click(remoteRow('sub'));
    await page.keyboard.type('sub');
    await page.keyboard.press('Enter');
    await settle(page);
    check('and so does another folder', [await tabField(page, '_quickFind'), await rowNames(page)], ['', ['file-01.txt']]);
    check('no page errors', app.errors, []);
  });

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
    await page.evaluate(() => editRemotePath('t1'));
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
    check('a session that ends takes both signs along', await busyOf(page), IDLE);
    await letPath(page, ...SLOW);
    await slowBoth();
    await endSession('sess-t1-3'); // within the short moment
    check('and one that was still to come does not come', await busyLater(page), IDLE);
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
  const hiddenBtn = '#sftpPanel-t1 .sftp-toolbar button[title="Show/hide dotfiles"]';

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
    check('it is no file: not listed, not counted', [await rowNames(page), await page.textContent('#sftpStatusLeft-t1')], [[], '0 items · local: 2 items']);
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
    await page.keyboard.press('Enter');
    await page.keyboard.press('F2');
    await settle(page, 100);
    check('a double-click, Enter and F2 do nothing', (await app.count()) - calls, 0);
    await page.click(emptyRow('remote'), { button: 'right' });
    check('a right click opens the menu of the folder', await menuItems(page), ['Upload...', 'New folder...', 'New file...', 'Refresh']);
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
    check('it is no file there either', [await localRowNames(page), await page.textContent('#sftpStatusLeft-t1')],
      [[], '4 items  ·  Ctrl+click to select · Shift+click for a range · Ctrl+A for all']);
    await page.click(emptyRow('local'));
    await page.keyboard.press('Control+A');
    check('a click and Ctrl+A select nothing there', await tabField(page, 'localSelected'), []);
    await page.click(emptyRow('local'), { button: 'right' });
    check('a right click opens the menu of the local folder', await menuItems(page),
      ['Parent directory', 'Copy current path', 'Set as default local directory', 'New folder...', 'Refresh']);
    await page.keyboard.press('Escape');
    await mouseDrag(page, remoteRow('a.txt'), emptyRow('local'));
    await settle(page, 250);
    check('a remote file dropped on it is downloaded into the folder',
      (await queueAdds(app)).map((a) => [a.destDir, a.items.map((i) => i.remote)]), [['/home/me/empty', ['/home/u/a.txt']]]);
    // The local list hides nothing, so hidden items are never the reason there.
    await page.evaluate(() => sftpLocalNavigate('t1', '/home/me/dots'));
    check('the local list shows hidden items as ever', [await emptyText(page, 'local'), await localRowNames(page)], [null, ['.config']]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'only hidden items, and a filter that matches nothing', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tab: { sftpPath: '/home/u/dots' } });
    check('a folder of hidden items says how many there are', await emptyText(page, 'remote'), 'Only hidden items in this folder: 3.');
    await page.click(hiddenBtn);
    check('shown, they take its place', [await emptyText(page, 'remote'), await rowNames(page)], [null, ['.ssh', '.bashrc', '.profile']]);
    await page.click(hiddenBtn);
    check('hidden again, it is back', await emptyText(page, 'remote'), 'Only hidden items in this folder: 3.');
    // The smallest window, with columns wider than the pane.
    await page.setViewportSize({ width: 880, height: 560 });
    await openDual(page);
    check('the text stays inside a pane narrower than its columns', await page.evaluate((s) => {
      const wrap = document.querySelector('#sftpPanel-t1 .sftp-remote .sftp-tablewrap');
      const [w, r] = [wrap, document.querySelector(s)].map((n) => n.getBoundingClientRect());
      return [wrap.scrollWidth > wrap.clientWidth, r.left >= w.left && r.right <= w.right + 0.5];
    }, emptyRow('remote')), [true, true]);
    await page.setViewportSize({ width: 1400, height: 900 });
    await page.evaluate(() => refreshSftpPanel('t1', { path: '/home/u' }));
    await page.click(remoteRow('a.txt'));
    await page.keyboard.type('zz');
    await settle(page, 80);
    check('a filter that matches nothing says so', [await rowNames(page), await emptyText(page, 'remote')], [[], 'No name contains "zz".']);
    check('next to the filter itself', await page.textContent('#sftpQuickFind-t1'), 'Filter: "zz" - 0 of 4');
    await page.setViewportSize({ width: 880, height: 560 });
    const textFits = () => page.evaluate((s) => {
      const span = document.querySelector(s);
      return [span.scrollWidth <= span.clientWidth, span.closest('.sftp-tablewrap').scrollWidth];
    }, emptyRow('remote'));
    const [, width] = await textFits();
    await page.evaluate(() => { state.sessions.get('t1')._quickFind = 'abcdefghij'.repeat(9); renderEntries('t1'); });
    check('a long filter without a space wraps inside the pane', await textFits(), [true, width]);
    await page.evaluate(() => { state.sessions.get('t1')._quickFind = 'zz'; renderEntries('t1'); });
    await page.setViewportSize({ width: 1400, height: 900 });
    await page.keyboard.press('Backspace');
    await page.keyboard.press('Backspace');
    await settle(page, 80);
    check('Backspace still takes it back', [(await rowNames(page)).length, await emptyText(page, 'remote')], [4, null]);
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
  const listFailures = async (page) => (await logOf(page)).filter((l) => /^listing failed/.test(l));

  await withFiles(browser, server, spec, 'a remote folder that cannot be listed', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.evaluate((m) => { window.__fs.errors['/home/u/secret'] = m; }, DENIED);
    await rowEvent(page, 'dblclick', 'secret');
    await settle(page, 200);
    check('the message names the folder and the reason', await toasts(page), [`Could not open ${inText('/home/u/secret')}: ${DENIED}`]);
    check('the activity log has it, worded as a failed transfer is', await listFailures(page), [`listing failed: ${inText('/home/u/secret')} - ${DENIED}`]);
    yes('on screen too', (await page.textContent('#sftpLog-t1')).includes('listing failed: '));
    check('the old list and path stay', [await rowNames(page), await tabField(page, 'sftpPath'), (await crumbsOf(page)).current], [['fast', 'secret', 'a.txt'], '/home/u', 'u']);
    await typePath(page, '/home/u/secret');
    await settle(page, 200);
    await page.evaluate(() => editRemotePath('t1'));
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
    check('and so does the log', await listFailures(page), [`listing failed: ${inText('/home/me/locked')} - ${LOCAL_DENIED}`]);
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
      [`Could not open ${inText('/home/me/sub')}: ${gone}`, `listing failed: ${inText('/home/me/sub')} - ${gone}`]);
    await page.evaluate((m) => { window.__fs.errors['/home/me'] = m; }, LOCAL_DENIED);
    await page.click('#sftpLocalPane-t1 .sftp-panehead button[title="Home"]');
    await settle(page, 200);
    check('Home that fails is named in words', (await toasts(page)).pop(), `Could not open your home folder: ${LOCAL_DENIED}`);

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
  const remembered = Object.assign({ app: { settings: { 'sftpLocalDir:srv-t1': '/data/gone' } } }, spec);
  await withFiles(browser, server, remembered, 'a remembered local folder that is gone, and no home folder either', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await page.evaluate((m) => { window.__fs.errors['/home/me'] = m; }, LOCAL_DENIED);
    await openDual(page);
    check('both are named, with the reason', await toasts(page),
      [`Could not open ${inText('/data/gone')}: ${GONE}`, `Could not open your home folder: ${LOCAL_DENIED}`]);
    check('in the log as well', await listFailures(page),
      [`listing failed: ${inText('/data/gone')} - ${GONE}`, `listing failed: your home folder - ${LOCAL_DENIED}`]);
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
    check('the overtaken home folder says nothing', await toasts(page), []);
    await letPath(page, '/home/me/sub');
    await settle(page);
    check('and the other one shows', [await localRowNames(page), await toasts(page)], [['s.txt'], []]);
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

// ─── the local list: keyboard, '..', sorting, sending, long folders ─────────

const LOCAL_LIST = '#sftpLocalPane-t1 .sftp-tablewrap';
const UP_ROW = '#sftpLocalTbody-t1 tr.sftp-up';
const localHead = (key) => `#sftpLocalPane-t1 th[data-sort="${key}"]`;
/// The local list as the user and assistive tools have it: the row the keyboard
/// is on ('..' for the way up), whether all of that row is in view, what is
/// selected, and whether the list has the focus.
const localAt = (page) => page.evaluate((sel) => {
  const wrap = document.querySelector(sel);
  const row = document.getElementById(wrap.getAttribute('aria-activedescendant') || '');
  const r = row && row.getBoundingClientRect();
  const top = wrap.querySelector('thead').getBoundingClientRect().bottom;
  return {
    on: !row ? null : row.matches('tr.sftp-up') ? '..' : row.dataset.name,
    seen: !!r && r.top >= top - 1 && r.bottom <= wrap.getBoundingClientRect().top + wrap.clientHeight + 1,
    selected: [...state.sessions.get('t1').localSelected].sort(),
    focus: document.activeElement === wrap,
  };
}, LOCAL_LIST);
/// The same in short: the current row and the selection, or 'out of view'.
const localNow = async (page) => {
  const at = await localAt(page);
  return [at.seen ? at.on : 'out of view: ' + at.on, at.selected];
};
/// Every row the local list shows, '..' and the text of an empty folder too.
const localRows = (page) => page.evaluate(() => [...document.querySelectorAll('#sftpLocalTbody-t1 tr')].map((r) =>
  (r.matches('.sftp-up') ? '..' : r.matches('.sftp-emptyrow') ? '(empty)' : r.dataset.name)));
const press = async (page, ...keys) => { for (const k of keys) await page.keyboard.press(k); };
const fileNo = (from, to) => MANY(to + 1).slice(from);
const openLocalList = async (page) => {
  await openFilesTab(page);
  await openDual(page);
  await page.focus(LOCAL_LIST);
};
/// Renames and deletes on this computer that change the fake disk as well.
const liveLocalDisk = (page) => page.evaluate(() => {
  const at = (path) => { const i = path.lastIndexOf('/'); return [window.__fs.local[path.slice(0, i)], path.slice(i + 1)]; };
  window.__replies.sftp_local_remove = (a) => { const [list, name] = at(a.path); list.splice(list.findIndex((e) => e.name === name), 1); return { ok: true }; };
  window.__replies.sftp_local_rename = (a) => { const [list, name] = at(a.from); list.find((e) => e.name === name).name = at(a.to)[1]; return { ok: true }; };
});

const KEYS_SPEC = {
  remote: { '/home/u': ['a.txt'] },
  local: { '/home/me': ['docs/', ...MANY(60)], '/home/me/docs': ['in-docs.txt'], '/home': ['alex/', 'me/', 'zoe/'], '/': ['etc/', 'home/', 'usr/'] },
};

/// Moving, extending and toggling with the keyboard.
async function scenarioLocalKeys(browser, server) {
  await withFiles(browser, server, KEYS_SPEC, 'moving in the local list', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    await page.focus('#sftpLocalPane-t1 .sftp-panehead button[title^="Set as default"]');
    await press(page, 'Tab');
    check('Tab reaches the list, on its first row, with nothing selected', await localAt(page), { on: '..', seen: true, selected: [], focus: true });
    await press(page, 'Tab');
    check('the next Tab leaves it: one stop for the whole list', await page.evaluate(() => document.activeElement.id), 'sftpSplitter-t1');
    await press(page, 'Shift+Tab');
    check('and Shift+Tab comes back', (await localAt(page)).focus, true);
    const sent = { list: await app.count('sftp_local_list'), add: await app.count('sftp_queue_add') };

    await press(page, 'ArrowDown');
    check('Down selects the next row', await localNow(page), ['docs', ['docs']]);
    await press(page, 'ArrowDown', 'ArrowDown');
    check('and only that', await localNow(page), ['file-01.txt', ['file-01.txt']]);
    await press(page, 'ArrowUp');
    check('Up goes back', await localNow(page), ['file-00.txt', ['file-00.txt']]);
    await press(page, 'End');
    check('End is the last row, scrolled into view', await localNow(page), ['file-59.txt', ['file-59.txt']]);
    await press(page, 'ArrowDown');
    check('Down stops there', await localNow(page), ['file-59.txt', ['file-59.txt']]);
    await press(page, 'Home');
    check('Home is the first row, which is never selected', await localNow(page), ['..', []]);
    await press(page, 'ArrowUp');
    check('Up stops there', await localNow(page), ['..', []]);

    const rows = ['..', 'docs', ...MANY(60)];
    const visible = await page.evaluate((s) => {
      const wrap = document.querySelector(s);
      return Math.floor((wrap.clientHeight - wrap.querySelector('thead').offsetHeight) / wrap.querySelector('tbody tr').getBoundingClientRect().height);
    }, LOCAL_LIST);
    await press(page, 'PageDown');
    const page1 = await localAt(page);
    const step = rows.indexOf(page1.on);
    yes('PageDown goes one screen of rows down', step >= visible - 2 && step <= visible && page1.seen, `${step} of ${visible} visible, ${JSON.stringify(page1)}`);
    check('and selects the row it lands on', page1.selected, [page1.on]);
    await press(page, 'PageDown', 'PageUp');
    check('PageUp goes the same way back', (await localNow(page))[0], page1.on);
    await press(page, 'End', 'PageUp');
    check('PageUp from the end', (await localNow(page))[0], rows[rows.length - 1 - step]);
    await press(page, 'PageDown', 'PageDown');
    check('PageDown stops at the last row', (await localNow(page))[0], 'file-59.txt');

    await press(page, 'Home');
    const lost = [];
    for (const [key, times] of [['ArrowDown', 61], ['ArrowUp', 61]]) {
      for (let i = 0; i < times; i++) {
        await press(page, key);
        const at = await localAt(page);
        const want = rows[key === 'ArrowDown' ? i + 1 : 60 - i];
        if (at.on !== want || !at.seen) lost.push([key, want, at.on, at.seen]);
      }
    }
    check('the current row is in view after every single step, down and up', lost, []);

    // Shift
    await page.click(localRow('file-05.txt'));
    await press(page, 'Shift+ArrowDown', 'Shift+ArrowDown', 'Shift+ArrowDown');
    check('Shift+Down extends the selection', await localNow(page), ['file-08.txt', fileNo(5, 8)]);
    await press(page, 'Shift+ArrowUp');
    check('Shift+Up takes the last row back out', await localNow(page), ['file-07.txt', fileNo(5, 7)]);
    await press(page, 'Shift+ArrowUp', 'Shift+ArrowUp', 'Shift+ArrowUp', 'Shift+ArrowUp');
    check('and past the start it extends the other way', await localNow(page), ['file-03.txt', fileNo(3, 5)]);
    await press(page, 'Shift+End');
    check('Shift+End selects to the end', await localNow(page), ['file-59.txt', fileNo(5, 59)]);
    await press(page, 'Shift+Home');
    check('Shift+Home to the top, without the way up', await localNow(page), ['docs', ['docs', ...fileNo(0, 5)]]);
    await press(page, 'Shift+PageDown');
    check('Shift+PageDown selects a screen of rows', [(await localAt(page)).selected.length, (await localAt(page)).seen], [Math.abs(step + 1 - 7) + 1, true]);
    await press(page, 'Home', 'Shift+ArrowDown', 'Shift+ArrowDown');
    check('a range begun on ".." does not hold it', await localNow(page), ['file-00.txt', ['docs', 'file-00.txt']]);
    await press(page, 'Shift+ArrowUp', 'Shift+ArrowUp');
    check('and taken back it ends there, with nothing selected', await localNow(page), ['..', []]);
    await press(page, 'Shift+ArrowUp', 'Shift+Home');
    check('above which there is nothing to select', await localNow(page), ['..', []]);

    // Ctrl
    await page.click(localRow('file-05.txt'));
    await press(page, 'Control+ArrowDown', 'Control+ArrowDown');
    check('Ctrl+Down moves the current row and selects nothing', await localNow(page), ['file-07.txt', ['file-05.txt']]);
    await press(page, 'Control+Space');
    check('Ctrl+Space adds it', await localNow(page), ['file-07.txt', ['file-05.txt', 'file-07.txt']]);
    await press(page, 'Control+ArrowUp', 'Control+ArrowUp', 'Control+Space');
    check('Ctrl+Space on a selected row takes it out', await localNow(page), ['file-05.txt', ['file-07.txt']]);
    await press(page, 'Control+End');
    check('Ctrl+End moves too', await localNow(page), ['file-59.txt', ['file-07.txt']]);
    await press(page, 'Control+PageUp');
    check('so does Ctrl+PageUp', await localNow(page), [rows[rows.length - 1 - step], ['file-07.txt']]);
    await press(page, 'Control+Home', 'Control+Space');
    check('Ctrl+Home reaches "..", which Ctrl+Space does not select', await localNow(page), ['..', ['file-07.txt']]);

    await press(page, 'Control+A');
    const all = await localAt(page);
    check('Ctrl+A selects every entry, not the way up, and moves nothing', [all.selected.length, all.on, all.seen], [61, '..', true]);
    yes('the status line counts them', /local: 61 items, 61 selected/.test(await page.textContent('#sftpStatusLeft-t1')), await page.textContent('#sftpStatusLeft-t1'));
    check('they are drawn as selected, and ".." is not', await page.evaluate(() => [
      document.querySelectorAll('#sftpLocalTbody-t1 tr.selected').length, document.querySelectorAll('#sftpLocalTbody-t1 tr.sftp-up.selected').length]), [61, 0]);
    check('the remote side is left alone', await tabField(page, 'sftpSelected'), []);
    check('none of these keys listed or sent anything', { list: await app.count('sftp_local_list'), add: await app.count('sftp_queue_add') }, sent);

    // The mouse and the keyboard share the current row and the start of a range.
    await page.click(localRow('file-04.txt'));
    await page.click(localRow('file-06.txt'), { modifiers: ['Shift'] });
    check('Shift+click selects a range', await localNow(page), ['file-06.txt', fileNo(4, 6)]);
    await press(page, 'Shift+ArrowDown');
    check('which Shift+Down goes on with', await localNow(page), ['file-07.txt', fileNo(4, 7)]);
    await page.click(localRow('file-02.txt'), { modifiers: ['Control'] });
    check('Ctrl+click adds a row and moves there', await localNow(page), ['file-02.txt', ['file-02.txt', ...fileNo(4, 7)]]);
    await page.click(localRow('file-02.txt'), { modifiers: ['Control'] });
    check('and takes it out again', await localNow(page), ['file-02.txt', fileNo(4, 7)]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, { remote: { '/home/u': ['a.txt'] }, local: { '/home/me': [], '/home': ['me/'] } }, 'the keys in an empty folder', async (app) => {
    const { page } = app;
    await openLocalList(page);
    await press(page, 'ArrowDown', 'Shift+End', 'Control+A', 'Control+Space', 'Delete', 'F2');
    check('there is only ".." to stand on', [await localNow(page), await app.openIds()], [['..', []], []]);
    await press(page, 'Enter');
    await settle(page);
    check('and Enter goes up', await tabField(page, 'localPath'), '/home');
    check('no page errors', app.errors, []);
  });
}

/// Keys that open, rename, delete and show the menu.
async function scenarioLocalActKeys(browser, server) {
  await withFiles(browser, server, KEYS_SPEC, 'opening and going up by key', async (app) => {
    const { page } = app;
    await openLocalList(page);
    await press(page, 'ArrowDown', 'Enter');
    await settle(page);
    check('Enter opens a folder', [await tabField(page, 'localPath'), await localRows(page)], ['/home/me/docs', ['..', 'in-docs.txt']]);
    check('and stands on its first row, nothing selected', await localAt(page), { on: '..', seen: true, selected: [], focus: true });
    await press(page, 'Backspace');
    await settle(page);
    check('Backspace goes to the parent folder, back on the folder left', [await tabField(page, 'localPath'), await localAt(page)],
      ['/home/me', { on: 'docs', seen: true, selected: [], focus: true }]);
    await press(page, 'Enter');
    await settle(page);
    check('Enter opens the current row when nothing is selected', await tabField(page, 'localPath'), '/home/me/docs');
    await press(page, 'Alt+ArrowUp');
    await settle(page);
    check('Alt+Up goes up as well', [await tabField(page, 'localPath'), (await localAt(page)).on], ['/home/me', 'docs']);
    await press(page, 'Home', 'Enter');
    await settle(page);
    check('Enter on ".." goes up', [await tabField(page, 'localPath'), (await localAt(page)).on], ['/home', 'me']);
    await press(page, 'Backspace', 'Backspace');
    await settle(page);
    check('up to the root, which has no ".."', [await tabField(page, 'localPath'), await localRows(page), (await localAt(page)).on], ['/', ['etc', 'home', 'usr'], 'home']);
    const lists = await app.count('sftp_local_list');
    await press(page, 'Backspace', 'Alt+ArrowUp');
    await settle(page);
    check('where Backspace has nowhere to go', [await tabField(page, 'localPath'), (await app.count('sftp_local_list')) - lists], ['/', 0]);

    // A key held down repeats: open the folder, not the folder and then "..".
    await page.evaluate(() => sftpLocalNavigate('t1', '/home/me'));
    await press(page, 'ArrowDown');
    const opened = await app.count('sftp_local_list');
    await page.keyboard.down('Enter');
    for (let i = 0; i < 4; i++) { await settle(page, 60); await page.keyboard.down('Enter'); }
    await page.keyboard.up('Enter');
    await settle(page);
    check('a held Enter opens one folder', [await tabField(page, 'localPath'), (await app.count('sftp_local_list')) - opened], ['/home/me/docs', 1]);
    check('nothing was sent to the server', await queueAdds(app), []);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, KEYS_SPEC, 'F2 in the local list', async (app) => {
    const { page } = app;
    await openLocalList(page);
    await liveLocalDisk(page);
    await page.click(localRow('file-03.txt'));
    await press(page, 'F2');
    yes('F2 opens the rename prompt', await waitVisible(page, '#promptModal'));
    check('with the name in it', await page.inputValue('#promptInput'), 'file-03.txt');
    await press(page, 'Escape');
    await settle(page);
    check('Escape renames nothing, and the list has the focus again', [await app.count('sftp_local_rename'), (await localAt(page)).focus], [0, true]);
    await press(page, 'F2');
    await waitVisible(page, '#promptModal');
    await page.fill('#promptInput', 'file-55-b.txt');
    await press(page, 'Enter');
    await settle(page);
    check('a new name renames it', (await app.calls('sftp_local_rename')).map((c) => c.args), [{ from: '/home/me/file-03.txt', to: '/home/me/file-55-b.txt' }]);
    check('and the current row follows the file to its new place', [(await localNow(page))[0], (await localAt(page)).focus], ['file-55-b.txt', true]);
    await press(page, 'Home', 'F2');
    await settle(page);
    check('F2 on ".." does nothing', await app.openIds(), []);

    // The folder a slow listing opens meanwhile is not the one renamed in.
    await page.evaluate(() => { window.__fs.delays['/home/me/docs'] = 400; });
    await press(page, 'ArrowDown', 'Enter', 'ArrowDown', 'F2');
    await waitVisible(page, '#promptModal');
    await settle(page, 600);
    check('another folder opened under the prompt', await tabField(page, 'localPath'), '/home/me/docs');
    await page.fill('#promptInput', 'late.txt');
    await press(page, 'Enter');
    await settle(page);
    check('the rename is of the file it named', (await app.calls('sftp_local_rename')).pop().args, { from: '/home/me/file-00.txt', to: '/home/me/late.txt' });
    await page.evaluate(() => { window.__fs.delays = {}; return sftpLocalNavigate('t1', '/home/me'); });
    await holdPath(page, '/home/me/docs');
    await press(page, 'Enter', 'Home', 'Shift+F10');
    await clickMenuItem(page, 'New folder...');
    await waitVisible(page, '#promptModal');
    await letPath(page, '/home/me/docs');
    await settle(page);
    check('another folder opened under the New folder prompt', await tabField(page, 'localPath'), '/home/me/docs');
    await page.fill('#promptInput', 'made-here');
    await press(page, 'Enter');
    await settle(page);
    check('the new folder is made where it was asked for', (await app.calls('sftp_local_mkdir')).map((c) => c.args.path), ['/home/me/made-here']);

    // A slow rename leaves alone what the user went on to meanwhile.
    await page.evaluate(async () => {
      await sftpLocalNavigate('t1', '/home/me');
      const rename = window.__replies.sftp_local_rename;
      window.__replies.sftp_local_rename = async (a) => { await new Promise((r) => { window.__letRename = r; }); return rename(a); };
    });
    await page.click(localRow('file-10.txt'));
    await press(page, 'F2');
    await waitVisible(page, '#promptModal');
    await page.fill('#promptInput', 'zz.txt');
    await press(page, 'Enter');
    await page.click(localRow('file-08.txt'));
    await page.evaluate(() => window.__letRename());
    await settle(page);
    yes('a slow rename is done in the end', (await localRowNames(page)).includes('zz.txt'));
    await press(page, 'Shift+ArrowUp');
    check('and the keyboard is still where the user went meanwhile', await localNow(page), ['file-07.txt', fileNo(7, 8)]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, KEYS_SPEC, 'Delete in the local list', async (app) => {
    const { page } = app;
    await openLocalList(page);
    await liveLocalDisk(page);
    const removed = async () => (await app.calls('sftp_local_remove')).map((c) => [c.args.path, c.args.isDir]);
    await page.click(localRow('file-05.txt'));
    await press(page, 'Delete');
    yes('Delete asks first', await waitVisible(page, '#deleteModal'));
    check('naming the file', plain(await page.textContent('#deleteMessage')), 'Delete the local file "file-05.txt"? This cannot be undone.');
    await focusIs(page, 'deleteCancelBtn');
    await press(page, 'Enter');
    await settle(page);
    check('Enter there is Cancel: nothing is deleted, and the list has the focus', [await removed(), (await localAt(page)).focus], [[], true]);
    await press(page, 'Shift+ArrowDown', 'Shift+ArrowDown', 'Delete');
    await waitVisible(page, '#deleteModal');
    check('a selection is counted and named', plain(await page.textContent('#deleteMessage')),
      'Delete these 3 local items ("file-05.txt", "file-06.txt", "file-07.txt")? This cannot be undone.');
    await page.click('#deleteYesBtn');
    await settle(page, 250);
    check('Yes deletes just those', await removed(), [['/home/me/file-05.txt', false], ['/home/me/file-06.txt', false], ['/home/me/file-07.txt', false]]);
    check('the list keeps the focus and stands on the row that took their place', await localAt(page), { on: 'file-08.txt', seen: true, selected: [], focus: true });
    await press(page, 'Enter');
    await settle(page, 250);
    check('which Enter does not send: nobody chose it', await queueAdds(app), []);
    await page.click(localRow('file-20.txt'));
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
    check('after the last row, on the one before it', await localNow(page), ['file-58.txt', []]);
    await press(page, 'Home', 'Delete');
    await settle(page);
    check('".." cannot be deleted', await app.openIds(), []);
    await press(page, 'ArrowDown', 'Delete');
    await waitVisible(page, '#deleteModal');
    check('a folder is named as one', plain(await page.textContent('#deleteMessage')), 'Delete the local folder "docs" and everything inside it? This cannot be undone.');
    await press(page, 'Escape');
    await settle(page);

    // "Don't ask again" is for the menu. A key is pressed by mistake more easily.
    await page.click(localRow('file-10.txt'), { button: 'right' });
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
    await page.click(localRow('file-12.txt'), { button: 'right' });
    await clickMenuItem(page, 'Delete');
    await settle(page, 250);
    check('the menu does not ask any more', (await removed()).slice(before), [['/home/me/file-12.txt', false]]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, KEYS_SPEC, 'the menu keys in the local list', async (app) => {
    const { page } = app;
    await openLocalList(page);
    const menuAt = () => page.evaluate(() => {
      const m = document.getElementById('keyConnectMenu');
      const r = m && m.getBoundingClientRect();
      const wrap = document.querySelector('#sftpLocalPane-t1 .sftp-tablewrap');
      const row = document.getElementById(wrap.getAttribute('aria-activedescendant') || '');
      const at = row && row.getBoundingClientRect();
      return m ? { label: m.getAttribute('aria-label'), near: !!at && Math.abs(r.left - at.left) < 60 && r.top - at.top > 0 && r.top - at.top < 60 } : null;
    });
    await press(page, 'ArrowDown', 'ArrowDown', 'ArrowDown');
    for (const key of ['Shift+F10', 'ContextMenu']) {
      await press(page, key);
      await settle(page, 80);
      check(`${key} opens the menu of the current row, at that row`, await menuAt(), { label: 'Local file file-01.txt', near: true });
      check('with the focus in it', await page.evaluate(() => document.activeElement.textContent.trim()), 'Upload');
      await press(page, 'Escape');
      check('Escape closes it and the list has the focus again', [await menuAt(), (await localAt(page)).focus], [null, true]);
    }
    await press(page, 'Shift+ArrowDown', 'Shift+F10');
    check('it acts on the selection', (await menuItems(page) || [])[0], 'Upload 2 items');
    await press(page, 'Escape', 'Control+ArrowDown', 'Control+ArrowDown', 'Shift+F10');
    check('or on the current row when that is not part of it, as a right click does', [(await menuItems(page) || [])[0], await localNow(page)], ['Upload', ['file-04.txt', ['file-04.txt']]]);
    await press(page, 'Escape');
    await scrollList(page, 'local', 900);
    await settle(page, 80);
    await press(page, 'Shift+F10');
    await settle(page, 80);
    check('a current row scrolled away comes back first', [(await localNow(page))[0], await menuAt()], ['file-04.txt', { label: 'Local file file-04.txt', near: true }]);
    await press(page, 'Escape');
    // A pane so narrow that the list is scrolled sideways.
    await page.setViewportSize({ width: 880, height: 560 });
    await page.evaluate((s) => { document.querySelector(s).scrollLeft = 200; }, LOCAL_LIST);
    await press(page, 'Shift+F10');
    await settle(page, 80);
    yes('scrolled sideways, the menu still opens over the list', await page.evaluate((s) => {
      const [wrap, menu] = [document.querySelector(s), document.getElementById('keyConnectMenu')];
      return wrap.scrollLeft > 20 && menu.getBoundingClientRect().left >= wrap.getBoundingClientRect().left;
    }, LOCAL_LIST));
    await press(page, 'Escape');
    await page.setViewportSize({ width: 1400, height: 900 });
    await press(page, 'Home', 'Shift+F10');
    check('on ".." it is the menu of the folder', await menuItems(page), ['Parent directory', 'Copy current path', 'Set as default local directory', 'New folder...', 'Refresh']);
    await press(page, 'Escape');

    // A slow folder arrives under the open menu, with a file of the same name.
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
      check(`"${item}" does nothing to it`, [await tabField(page, 'localPath'), await app.openIds(), await queueAdds(app)], ['/home/me/docs', [], []]);
      yes('and says why', (await toasts(page)).pop().includes('shows another folder now'), JSON.stringify(await toasts(page)));
    }
    check('no page errors', app.errors, []);
  });

  // What the list uses, it keeps. What it has no use for goes on to the page.
  await withFiles(browser, server, KEYS_SPEC, 'keys the page would use too', async (app) => {
    const { page } = app;
    await openLocalList(page);
    const maximized = () => page.evaluate(() => document.getElementById('app').classList.contains('term-max'));
    await page.evaluate(() => {
      window.__passed = [];
      document.addEventListener('keydown', (ev) => { window.__passed.push(ev.key); });
      toggleTermMax();
    });
    await page.focus(LOCAL_LIST);
    const passed = async (...keys) => {
      await page.evaluate(() => { window.__passed = []; });
      await press(page, ...keys);
      await settle(page);
      return page.evaluate(() => window.__passed.filter((k) => !['Control', 'Shift', 'Alt'].includes(k)));
    };
    check('no key the list uses gets past it', await passed('ArrowDown', 'ArrowUp', 'End', 'Home', 'PageDown', 'PageUp', 'Shift+ArrowDown',
      'Control+ArrowDown', 'Control+Space', 'Control+A', 'Home', 'Backspace', 'Alt+ArrowUp'), []);
    check('F5 and Ctrl+Y do', await passed('F5', 'Control+y'), ['F5', 'y']);
    await press(page, 'Shift+F10', 'Escape');
    yes('Escape in its menu closes the menu only', await maximized());
    await page.evaluate(() => sftpLocalNavigate('t1', '/home/me'));
    const row = await centre(page, localRow('file-00.txt'));
    await mouseDrag(page, row, { x: row.x, y: row.y + 60 }, { escape: true });
    yes('Escape while a row is dragged ends the drag only', await maximized());
    await page.focus(LOCAL_LIST);
    check('Escape with nothing to end is the page\'s: it leaves Maximize', [await passed('Escape'), await maximized()], [['Escape'], false]);
    check('no page errors', app.errors, []);
  });
}

/// '..', the way up.
async function scenarioLocalUpRow(browser, server) {
  const LEADERS = '\u2024\u2024';
  const spec = {
    remote: { '/home/u': ['a.txt', 'docs/'], '/home/u/docs': [], '/home': ['u/'] },
    local: {
      '/home/me': ['docs/', 'a.txt', 'z.txt', LEADERS + '/', { name: '..', isDir: false, isLink: false, size: 5, modifiedMs: 1700000000000 }],
      ['/home/me/' + LEADERS]: ['trap.txt'], '/home/me/docs': [], '/home': ['me/'], '/': ['home/'],
    },
  };
  await withFiles(browser, server, spec, 'the ".." row', async (app) => {
    const { page } = app;
    await emulateWindowsDragDrop(page);
    await openFilesTab(page);
    await openDual(page);
    const up = await page.evaluate((s) => {
      const row = document.querySelector(s);
      return row && {
        first: !row.previousElementSibling, text: row.textContent.trim(), name: 'name' in row.dataset, title: row.title,
        entry: row.matches('.sftp-entry'), height: row.getBoundingClientRect().height - row.nextElementSibling.getBoundingClientRect().height,
      };
    }, UP_ROW);
    check('it is the first row, no entry, and as high as the others', up, { first: true, text: '..', name: false, title: 'Parent folder', entry: false, height: 0 });
    yes('it is not counted', /local: 5 items$/.test(await page.textContent('#sftpStatusLeft-t1')), await page.textContent('#sftpStatusLeft-t1'));
    const same = await page.evaluate(({ up: s, names }) => names.map((n) => {
      const row = [...document.querySelectorAll('#sftpLocalTbody-t1 tr.sftp-entry')].find((r) => r.dataset.name === n);
      return [row.querySelector('.sftp-name').textContent === document.querySelector(s).textContent.trim(), !!row.querySelector('.sftp-name-flag')];
    }), { up: UP_ROW, names: [LEADERS, '..'] });
    check('names that look like it are flagged, and the look-alike reads otherwise', same, [[false, true], [true, true]]);

    await page.click(localRow('a.txt'));
    await page.click(UP_ROW);
    check('a click on it clears the selection, as one beside the files does', await localNow(page), ['..', []]);
    await page.click(localRow('a.txt'));
    await page.click(UP_ROW, { modifiers: ['Control'] });
    check('Ctrl+click on it selects nothing', await localNow(page), ['..', ['a.txt']]);
    await page.click(localRow('a.txt'));
    await page.click(UP_ROW, { modifiers: ['Shift'] });
    check('a Shift range up to it stops below it', (await localAt(page)).selected.length, (await localRows(page)).indexOf('a.txt'));
    await page.click(UP_ROW, { button: 'right' });
    check('a right click on it opens the menu of the folder', (await menuItems(page) || [])[0], 'Parent directory');
    await page.keyboard.press('Escape');
    const ghost = await mouseDrag(page, UP_ROW, remoteRow('docs'), { during: () => page.evaluate(() => !!document.querySelector('.drag-ghost')) });
    await settle(page, 250);
    check('it cannot be dragged', [ghost, await queueAdds(app)], [false, []]);

    await page.click(UP_ROW);
    await page.keyboard.press('Control+y');
    await settle(page);
    check('a comparison marks the files, not the way up', await page.evaluate((s) => [
      document.querySelectorAll('#sftpLocalTbody-t1 tr[class*="sftp-cmp-"]').length > 0, /sftp-cmp/.test(document.querySelector(s).className)], UP_ROW), [true, false]);

    // A folder and a file that pass for it.
    await rowEvent(page, 'dblclick', LEADERS, { local: true });
    await settle(page);
    check('a folder that looks like it opens as itself', await tabField(page, 'localPath'), '/home/me/' + LEADERS);
    await page.dblclick(UP_ROW);
    await settle(page);
    check('a double-click on ".." goes up, back on that folder', [await tabField(page, 'localPath'), (await localAt(page)).on], ['/home/me', LEADERS]);
    await page.evaluate(() => [...document.querySelectorAll('#sftpLocalTbody-t1 tr.sftp-entry')].find((r) => r.dataset.name === '..').scrollIntoView());
    await rowEvent(page, 'click', '..', { local: true });
    await page.focus(LOCAL_LIST);
    await page.keyboard.press('Enter');
    await settle(page, 250);
    check('a file named ".." is a file: Enter uploads it', [(await queueAdds(app)).map((a) => a.items.map((i) => i.local)), await tabField(page, 'localPath')],
      [[['/home/me/..']], '/home/me']);
    check('no page errors', app.errors, []);
  });

  const names = Array.from({ length: 500 }, (_, i) => `d-${String(i).padStart(3, '0')}/`);
  const deep = { remote: { '/srv': ['w/'], '/srv/w': ['d-250/'], '/srv/w/d-250': [] }, local: { '/data': ['w/'], '/data/w': names, '/data/w/d-250': [] }, home: '/data/w' };
  await withFiles(browser, server, deep, 'back on the folder the user came from', async (app) => {
    const { page } = app;
    await openFilesTab(page, { tab: { sftpPath: '/srv/w/d-250' } });
    await openDual(page);
    const button = '#sftpLocalPane-t1 .sftp-panehead button[title="Parent directory"]';
    const ways = [
      ['Backspace', async () => { await page.focus(LOCAL_LIST); await press(page, 'Backspace'); }],
      ['a double-click on ".."', () => page.dblclick(UP_ROW)],
      ['the Up button', () => page.click(button)],
      ['the folder menu', async () => { await page.click(emptyRow('local'), { button: 'right' }); await clickMenuItem(page, 'Parent directory'); }],
      ['a typed path', async () => { await page.fill('#sftpLocalPath-t1', '/data/w'); await page.press('#sftpLocalPath-t1', 'Enter'); }],
    ];
    for (const [title, up] of ways) {
      await page.evaluate(() => sftpLocalNavigate('t1', '/data/w/d-250'));
      await up();
      await settle(page, 200);
      check(`${title}: in view among 500 folders, not selected`, await localNow(page), ['d-250', []]);
    }
    await page.evaluate(() => sftpLocalNavigate('t1', '/data/w/d-250'));
    await page.click(button);
    await settle(page, 200);
    check('the Up button keeps the focus', await page.evaluate(() => document.activeElement.title), 'Parent directory');
    await page.evaluate(() => { sftpSyncToggle('t1'); return sftpLocalNavigate('t1', '/data/w/d-250'); });
    await page.focus(LOCAL_LIST);
    await press(page, 'Backspace');
    await settle(page, 250);
    check('with synchronized browsing both sides go up', [await tabField(page, 'sftpPath'), await localNow(page)], ['/srv/w', ['d-250', []]]);
    await page.evaluate(() => sftpLocalNavigate('t1', '/data'));
    check('into another folder the list starts at its top', [await localNow(page), await scrollOf(page, 'local')], [['w', []], 0]);
    await press(page, 'Enter');
    await settle(page, 200);
    check('also when the last one was scrolled', [await localNow(page), await scrollOf(page, 'local')], [['..', []], 0]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, { remote: { '/home/u': ['a.txt'] }, local: WIN_LOCAL, home: 'C:\\Users\\u' }, 'where a Windows path has a ".."', async (app) => {
    const { page } = app;
    await openFilesTab(page);
    await openDual(page);
    const has = async (path) => {
      await page.evaluate((p) => { window.__fs.local[p] = window.__fs.local[p] || [window.__fs.entry('x.txt')]; return sftpLocalNavigate('t1', p); }, path);
      return (await page.locator(UP_ROW).count()) === 1;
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
    await openLocalList(page);
    for (const key of ['Enter', 'Backspace', 'Alt+ArrowUp']) {
      await page.evaluate(() => sftpLocalNavigate('t1', '/home/me/a\\b'));
      await press(page, key);
      await settle(page);
      check(`${key} goes to the folder it is in, back on it`, [await tabField(page, 'localPath'), (await localAt(page)).on], ['/home/me', 'a\\b']);
    }
    check('no page errors', app.errors, []);
  });
  await withFiles(browser, server, Object.assign({ home: '/' }, spec), 'the root, with synchronized browsing', async (app) => {
    const { page } = app;
    await openLocalList(page);
    await page.evaluate(() => sftpSyncToggle('t1'));
    await press(page, 'Backspace', 'Alt+ArrowUp');
    await page.click('#sftpLocalPane-t1 .sftp-panehead button[title="Parent directory"]');
    await settle(page, 200);
    check('there is no way up, for the remote side neither', [await tabField(page, 'localPath'), await tabField(page, 'sftpPath')], ['/', '/home/u']);
    check('no page errors', app.errors, []);
  });
}

/// Sorting the local list by its column headers.
async function scenarioLocalSort(browser, server) {
  const F = (name, size, day, isDir) => ({ name, isDir: !!isDir, isLink: false, size, modifiedMs: Date.UTC(2023, 10, day) });
  const spec = {
    remote: { '/home/u': ['b.txt', 'a.txt', 'docs/'] },
    local: {
      '/home/me': [F('image10.png', 30, 4), F('image2.png', 10, 9), F('Image1.png', 30, 2), F('beta', 0, 3, true), F('Alpha', 0, 8, true), F('zeta.txt', 5, 7), F('alpha.txt', 200, 1)],
      '/home/me/beta': [F('b10.txt', 1, 1), F('b9.txt', 2, 2)],
      '/home': ['me/'],
    },
  };
  await withFiles(browser, server, spec, 'sorting the local list', async (app) => {
    const { page } = app;
    await openLocalList(page);
    const heads = () => page.evaluate(() => Object.fromEntries([...document.querySelectorAll('#sftpLocalPane-t1 th')].map((th) => [th.dataset.sort, [
      th.getAttribute('aria-sort'), getComputedStyle(th, '::after').content.replace(/[" ]/g, '')]])));
    const ASC = ['ascending', '\u2191'], DESC = ['descending', '\u2193'], NONE = [null, 'none'];
    check('names in natural order, without regard to case, folders first', await localRows(page),
      ['..', 'Alpha', 'beta', 'alpha.txt', 'Image1.png', 'image2.png', 'image10.png', 'zeta.txt']);
    check('the header says so', await heads(), { name: ASC, size: NONE, modified: NONE });
    await page.click(localRow('image2.png'));
    await page.click(localHead('name'));
    check('the same header again reverses, with the folders last and ".." first', await localRows(page),
      ['..', 'zeta.txt', 'image10.png', 'image2.png', 'Image1.png', 'alpha.txt', 'beta', 'Alpha']);
    check('and says that', await heads(), { name: DESC, size: NONE, modified: NONE });
    await page.click(localHead('size'));
    check('another header keeps the direction; names break ties', await localRows(page),
      ['..', 'alpha.txt', 'image10.png', 'Image1.png', 'image2.png', 'zeta.txt', 'beta', 'Alpha']);
    check('it is the one marked', await heads(), { name: NONE, size: DESC, modified: NONE });
    await page.click(localHead('size'));
    check('size, smallest first', await localRows(page), ['..', 'Alpha', 'beta', 'zeta.txt', 'image2.png', 'Image1.png', 'image10.png', 'alpha.txt']);
    await page.click(localHead('modified'));
    check('the time, oldest first', await localRows(page), ['..', 'beta', 'Alpha', 'alpha.txt', 'Image1.png', 'image10.png', 'zeta.txt', 'image2.png']);
    check('the same header marked for it', (await heads()).modified, ASC);
    check('the selection, the current row and the focus outlast it all', await localAt(page), { on: 'image2.png', seen: true, selected: ['image2.png'], focus: true });
    await press(page, 'ArrowUp');
    check('the keyboard follows the order on screen', await localNow(page), ['zeta.txt', ['zeta.txt']]);

    await page.click(localHead('name'));
    await page.evaluate((e) => { window.__fs.local['/home/me'].push(e); }, F('image3.png', 1, 1));
    await press(page, 'F5');
    await settle(page, 250);
    check('a new file is sorted in', (await localRows(page)).slice(4), ['Image1.png', 'image2.png', 'image3.png', 'image10.png', 'zeta.txt']);
    await page.click(localHead('name'));
    await rowEvent(page, 'dblclick', 'beta', { local: true });
    await settle(page);
    check('the next folder is sorted the same way', [await localRows(page), (await heads()).name], [['..', 'b10.txt', 'b9.txt'], DESC]);
    check('the remote list has its own order', await rowNames(page), ['docs', 'a.txt', 'b.txt']);
    check('sorting listed nothing again', (await app.calls('sftp_local_list')).filter((c) => c.args.path === '/home/me/beta').length, 1);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, KEYS_SPEC, 'a sort brings the current row into view', async (app) => {
    const { page } = app;
    await openLocalList(page);
    await press(page, 'End');
    await page.click(localHead('name'));
    check('from the end of the list to its top', await localNow(page), ['file-59.txt', ['file-59.txt']]);
    await page.click(localHead('name'));
    check('and back', await localNow(page), ['file-59.txt', ['file-59.txt']]);
    check('no page errors', app.errors, []);
  });
}

/// Enter and a double-click send what is selected.
async function scenarioLocalSend(browser, server) {
  const spec = {
    remote: { '/home/u': ['c.txt', 'other.txt'] },
    local: { '/home/me': ['docs/', 'a.txt', 'b.txt', 'c.txt', 'd.txt', 'e.txt', ...MANY(60)], '/home/me/docs': ['in-docs.txt'] },
  };
  const batches = async (app) => (await queueAdds(app)).map((a) => a.items.map((i) => [i.local, i.remote]));
  const pair = (n) => ['/home/me/' + n, '/home/u/' + n];
  const pick = async (page, ...names) => {
    await page.click(localRow(names[0]));
    for (const n of names.slice(1)) await page.click(localRow(n), { modifiers: ['Control'] });
  };

  await withFiles(browser, server, spec, 'Enter sends the selection', async (app) => {
    const { page } = app;
    await openLocalList(page);
    await pick(page, 'a.txt', 'b.txt', 'd.txt', 'docs', 'e.txt');
    await press(page, 'Enter');
    await settle(page, 300);
    check('four files and a folder go as one batch', (await batches(app)).map((b) => b.sort()), [['a.txt', 'b.txt', 'd.txt', 'docs', 'e.txt'].map(pair)]);
    check('the folder is not opened', await tabField(page, 'localPath'), '/home/me');
    check('and stays selected with the rest', (await localAt(page)).selected.length, 5);

    await press(page, 'End', 'Shift+ArrowUp', 'Control+Home', 'Control+ArrowDown', 'Control+ArrowDown', 'Enter');
    await settle(page, 300);
    check('from a row that is not selected, Enter still sends what is', (await batches(app)).pop().sort(), ['file-58.txt', 'file-59.txt'].map(pair));
    await page.click(UP_ROW);
    await press(page, 'Control+ArrowDown', 'Control+ArrowDown', 'Enter');
    await settle(page, 300);
    check('with nothing selected it sends nothing', [(await localNow(page)), (await batches(app)).length], [['a.txt', []], 2]);

    // The selected file goes while the user looks at it: the next is no choice.
    await page.click(localRow('b.txt'));
    await page.evaluate(() => { window.__fs.local['/home/me'] = window.__fs.local['/home/me'].filter((e) => e.name !== 'b.txt'); return refreshLocalPane('t1'); });
    await press(page, 'Enter');
    await settle(page, 300);
    check('nor the file a refresh put in the place of the selected one', [(await localNow(page)), (await batches(app)).length], [['c.txt', []], 2]);

    await page.click(localRow('docs'));
    await press(page, 'Enter');
    await settle(page);
    check('one folder alone opens', [await tabField(page, 'localPath'), (await batches(app)).length], ['/home/me/docs', 2]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'the file-exists question of a batch', async (app) => {
    const { page } = app;
    await openLocalList(page);
    await page.click(localRow('b.txt'));
    await press(page, 'Shift+ArrowDown', 'Shift+ArrowDown', 'Enter');
    yes('a file that exists on the server asks', await waitVisible(page, '#conflictModal'));
    check('about that one', await page.locator('.conflict-item').count(), 1);
    check('with nothing sent yet', await batches(app), []);
    await press(page, 'Escape');
    await settle(page, 200);
    check('Escape sends none of the batch, and the list has the focus again', [await batches(app), (await localAt(page)).focus], [[], true]);
    await press(page, 'Enter');
    await waitVisible(page, '#conflictModal');
    await page.check('#conflict-0-overwrite');
    await page.click('#conflictApplyBtn');
    await settle(page, 300);
    check('an answer sends all three, each with its rule', (await queueAdds(app)).map((a) => a.items.map((i) => [i.remote, i.onExists])),
      [[['/home/u/b.txt', 'ask'], ['/home/u/c.txt', 'overwrite'], ['/home/u/d.txt', 'ask']]]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'a double-click sends the selection', async (app) => {
    const { page } = app;
    await openLocalList(page);
    await pick(page, 'a.txt', 'docs', 'd.txt');
    await page.dblclick(localRow('docs'));
    await settle(page, 300);
    check('on a row of the selection: all of it, as one batch, the folder too', (await batches(app)).map((b) => b.sort()), [['a.txt', 'd.txt', 'docs'].map(pair)]);
    check('which stays selected', [await tabField(page, 'localPath'), (await localAt(page)).selected], ['/home/me', ['a.txt', 'd.txt', 'docs']]);
    await page.dblclick(localRow('e.txt'));
    await settle(page, 300);
    check('on any other row: that row alone', [(await batches(app)).slice(1), (await localAt(page)).selected], [[[pair('e.txt')]], ['e.txt']]);
    await pick(page, 'a.txt', 'b.txt');
    await page.waitForTimeout(700); // past any double-click
    await page.click(localRow('b.txt'));
    check('a single click on a selected row still leaves it alone selected', (await localAt(page)).selected, ['b.txt']);
    await page.waitForTimeout(700); // past any double-click
    await page.dblclick(localRow('b.txt'));
    await settle(page, 300);
    check('and a later double-click there sends only that', (await batches(app)).slice(2), [[pair('b.txt')]]);
    await page.dblclick(localRow('docs'));
    await settle(page);
    check('a folder alone opens', [await tabField(page, 'localPath'), (await batches(app)).length], ['/home/me/docs', 3]);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, spec, 'a double-click on a row that is half in view', async (app) => {
    const { page } = app;
    await openLocalList(page);
    await scrollList(page, 'local', 40);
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
    }, LOCAL_LIST);
    yes('the last row is cut off by the edge of the list', half.shows > 6 && half.shows < 20, JSON.stringify(half));
    await page.mouse.dblclick(half.x, half.y);
    await settle(page, 300);
    check('the click brings all of it into view', await localNow(page), [half.name, [half.name]]);
    check('and the double-click is about it, not about the row that came under the pointer', await batches(app), [[pair(half.name)]]);
    check('no page errors', app.errors, []);
  });
}

/// Two quick clicks of which the first was not on the row, or the row moved.
async function scenarioLocalClickPairs(browser, server) {
  const spec = {
    remote: { '/home/u': ['x.txt'] },
    local: { '/home/me': ['docs/', 'a.txt', ...MANY(12)], '/home/me/docs': ['a.txt', ...MANY(12)], '/home': ['me/'] },
  };
  const done = async (app) => [await tabField(app.page, 'localPath'), (await queueAdds(app)).map((a) => a.items.map((i) => i.local))];
  const NOTHING = ['/home/me', []];
  /// Longer than any double-click takes, so the next click begins a new pair.
  const pause = (page) => page.waitForTimeout(700);

  await withFiles(browser, server, spec, 'a double-click that is not on a row', async (app) => {
    const { page } = app;
    await openLocalList(page);
    for (const [what, row] of [['a file', localRow('a.txt')], ['a folder', localRow('docs')], ['".."', UP_ROW]]) {
      await page.click(row);
      await pause(page);
      await page.dblclick(localHead('size'));
      await settle(page, 250);
      check(`on a header, after a click on ${what}: it only sorts`, await done(app), NOTHING);
      await pause(page);
    }
    await page.click(localRow('a.txt'));
    await press(page, 'Control+A');
    await pause(page);
    await page.dblclick(localHead('name'));
    await settle(page, 250);
    check('also with everything selected', [await done(app), (await localAt(page)).selected.length], [NOTHING, 14]);

    // The first click closes what lay over the list, the second one hits a row.
    const under = (at) => page.evaluate(({ x, y }) => { const tr = document.elementFromPoint(x, y).closest('tr'); return tr && tr.dataset.name; }, at);
    await page.click(localRow('a.txt'));
    await pause(page);
    await press(page, 'Delete');
    await waitVisible(page, '#deleteModal');
    const cancel = await centre(page, '#deleteCancelBtn');
    // Lay the list under the button, which a larger window may not do.
    await page.evaluate(({ s, at }) => {
      const wrap = document.querySelector(s);
      Object.assign(wrap.style, { position: 'fixed', left: at.x - 200 + 'px', top: at.y - 160 + 'px', width: '400px', height: '320px', background: '#000', zIndex: 1 });
    }, { s: LOCAL_LIST, at: cancel });
    await page.mouse.dblclick(cancel.x, cancel.y);
    await settle(page, 250);
    yes('(set-up) a row is under the Cancel button', !!(await under(cancel)));
    check('on Cancel of a question: nothing is sent or opened', [await done(app), await app.openIds()], [NOTHING, []]);
    await pause(page);
    await page.click(localRow('file-02.txt'));
    await pause(page);
    await page.click(localRow('file-02.txt'), { button: 'right' });
    const item = await page.evaluate(() => {
      const r = [...document.querySelectorAll('#keyConnectMenu .ctx-item')].find((b) => b.textContent.trim() === 'Copy path').getBoundingClientRect();
      return { x: r.left + 20, y: r.top + r.height / 2 };
    });
    await page.mouse.dblclick(item.x, item.y);
    await settle(page, 250);
    yes('(set-up) a row is under the menu', !!(await under(item)));
    check('on a menu item: nothing is sent or opened', await done(app), NOTHING);
    await pause(page);
    await page.dblclick(localRow('a.txt'));
    await settle(page, 250);
    check('a real one works after all that', await done(app), ['/home/me', [['/home/me/a.txt']]]);
    check('no page errors', app.errors, []);
  });

  // Between the two clicks a listing arrives.
  const between = async (page, name, change) => {
    const at = await centre(page, localRow(name));
    await page.mouse.click(at.x, at.y);
    await change();
    await page.mouse.move(at.x, at.y);
    await page.mouse.down({ clickCount: 2 });
    await page.mouse.up({ clickCount: 2 });
    await settle(page, 250);
  };
  const relist = (page, next) => page.evaluate((names) => { window.__fs.local['/home/me'] = names.map(window.__fs.entry); return refreshLocalPane('t1'); }, next);
  await withFiles(browser, server, spec, 'a listing that arrives within a double-click', async (app) => {
    const { page } = app;
    await openLocalList(page);
    await between(page, 'file-03.txt', () => relist(page, ['docs/', 'a.txt', 'aaa.txt', ...MANY(12)]));
    check('a file more above it: the file clicked first is sent', [await done(app), await localNow(page)], [['/home/me', [['/home/me/file-03.txt']]], ['file-03.txt', ['file-03.txt']]]);
    await pause(page);
    await between(page, 'file-04.txt', () => relist(page, ['docs/', 'a.txt', ...MANY(12).filter((n) => n !== 'file-04.txt')]));
    check('the file is gone: nothing is sent in its place', (await done(app))[1].length, 1);
    await pause(page);
    await between(page, 'a.txt', () => page.evaluate(() => sftpLocalNavigate('t1', '/home/me/docs')));
    check('another folder with a file of that name: nor there', [(await done(app))[0], (await done(app))[1].length], ['/home/me/docs', 1]);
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
    await openLocalList(page);
    await setUp(page);
    yes('its tooltip is true of a linked folder and of a linked file', /open its folder or upload its file/.test(await page.getAttribute(localRow('conf'), 'title')), await page.getAttribute(localRow('conf'), 'title'));
    check('a link is marked as one, and nothing else is', await page.evaluate(() => [...document.querySelectorAll('#sftpLocalTbody-t1 tr.sftp-entry')]
      .filter((r) => r.querySelector('.sftp-eicon.is-link')).map((r) => [r.dataset.name, /^Link/.test(r.title)])), [['conf', true], ['current', true], ['locked', true]]);
    await page.dblclick(localRow('current'));
    await settle(page);
    check('a double-click enters a linked folder', [await tabField(page, 'localPath'), await localRows(page)], ['/home/me/current', ['..', 'in-current.txt']]);
    await press(page, 'Backspace');
    await settle(page);
    check('Backspace comes back to the link, not to where it leads', [await tabField(page, 'localPath'), (await localNow(page))[0]], ['/home/me', 'current']);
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
    check('but not when it is not selected', [(await localNow(page)), (await queueAdds(app)).length], [['conf', []], sent + 1]);
    yes('which is said', (await toasts(page)).some((t) => /Could not open .*conf.*Not a directory/.test(t)), JSON.stringify(await toasts(page)));
    await page.click(localRow('locked'));
    await press(page, 'Enter');
    await settle(page, 250);
    yes('a linked folder that may not be read is refused by name', (await toasts(page)).some((t) => /Could not open .*locked.*Permission denied/.test(t)), JSON.stringify(await toasts(page)));
    check('and is not sent instead', (await queueAdds(app)).length, sent + 1);
    await page.click(localRow('conf'), { button: 'right' });
    await clickMenuItem(page, 'Open');
    await settle(page, 250);
    check('Open in the menu sends nothing, though the link is selected', [await localNow(page), (await queueAdds(app)).length], [['conf', ['conf']], sent + 1]);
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
    await openLocalList(page);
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
    await openLocalList(page);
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
      await openLocalList(page);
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
    await openLocalList(page);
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
    await openLocalList(page);
    const paths = async () => [await tabField(page, 'localPath'), await tabField(page, 'sftpPath')];
    const start = () => page.evaluate(() => refreshSftpPanel('t1', { path: '/home/u', localPath: '/home/me' }));
    const enter = async (name) => { await page.click(localRow(name)); await press(page, 'Enter'); };
    await page.evaluate(() => sftpSyncToggle('t1'));
    for (const [what, go, slow, end] of [
      ['a folder', () => enter('beta'), '/home/u/beta', ['/home/me/beta', '/home/u/beta']],
      ['the way up', () => press(page, 'Backspace'), '/home', ['/home', '/home']],
      ['another link', () => enter('lnk2'), '/home/me/lnk2', ['/home/me/lnk2', '/home/u/lnk2']],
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
async function scenarioLocalLongFolder(browser, server) {
  const N = 20000;
  const name = (i) => `f-${String(i).padStart(5, '0')}.txt`;
  await withFiles(browser, server, { remote: { '/home/u': ['a.txt'] }, local: { '/home/me': ['big/'], '/home/me/big': Array.from({ length: N }, (_, i) => name(i)) } }, 'a folder of 20,000 files', async (app) => {
    const { page } = app;
    page.setDefaultTimeout(15000);
    await openLocalList(page);
    const drawn = () => page.evaluate(() => document.querySelectorAll('#sftpLocalTbody-t1 tr').length);
    await press(page, 'ArrowDown', 'Enter');
    await page.waitForFunction(() => state.sessions.get('t1').localPath === '/home/me/big');
    yes('only a window of rows is drawn', (await drawn()) < 100, String(await drawn()));
    yes('the status line counts them all', /local: 20000 items/.test(await page.textContent('#sftpStatusLeft-t1')), await page.textContent('#sftpStatusLeft-t1'));
    check('the current row is told as one of all of them', await page.evaluate((s) => {
      const wrap = document.querySelector(s);
      return [wrap.getAttribute('aria-rowcount'), document.getElementById(wrap.getAttribute('aria-activedescendant')).getAttribute('aria-rowindex')];
    }, LOCAL_LIST), [String(N + 2), '2']);
    const quick = async (keys) => { await press(page, ...keys); const at = await localAt(page); return [at.seen ? at.on : 'out of view: ' + at.on, at.selected.length, (await drawn()) < 100]; };
    check('End', await quick(['End']), [name(N - 1), 1, true]);
    check('the last row is the last one drawn, at the end of the scroll range', await page.evaluate((s) => {
      const wrap = document.querySelector(s);
      return [document.querySelector('#sftpLocalTbody-t1 tr:last-child').dataset.name, Math.abs(wrap.scrollHeight - wrap.clientHeight - wrap.scrollTop) <= 1];
    }, LOCAL_LIST), [name(N - 1), true]);
    check('PageUp, three times', (await quick(['PageUp', 'PageUp', 'PageUp']))[2], true);
    yes('each in view', (await localAt(page)).seen);
    check('Shift+End over rows that are not drawn', await quick(['Home', 'ArrowDown', 'Shift+End']), [name(N - 1), N, true]);
    check('Shift+Home back', await quick(['Shift+Home']), [name(0), 1, true]);
    check('Ctrl+A', await quick(['Control+A']), [name(0), N, true]);

    // The middle, by the wheel.
    await page.hover(LOCAL_LIST);
    await page.evaluate((s) => { document.querySelector(s).scrollTop = 300000; }, LOCAL_LIST);
    await page.mouse.wheel(0, 400);
    await settle(page, 200);
    const mid = await page.evaluate((s) => {
      const wrap = document.querySelector(s).getBoundingClientRect();
      return [...document.querySelectorAll('#sftpLocalTbody-t1 tr.sftp-entry')].filter((r) => r.getBoundingClientRect().top > wrap.top + 60).slice(0, 2).map((r) => r.dataset.name);
    }, LOCAL_LIST);
    const at = Number(mid[0].slice(2, 7));
    yes('the wheel reaches the middle', at > 5000 && at < 12000, mid[0]);
    check('where rows are drawn as selected', await page.evaluate(() => [...document.querySelectorAll('#sftpLocalTbody-t1 tr.sftp-entry')].every((r) => r.classList.contains('selected'))), true);
    const row = await page.evaluate((s) => document.querySelector(s).getAttribute('aria-activedescendant'), LOCAL_LIST);
    check('a current row that is not drawn is not named', row, null);
    await page.click(localRow(mid[0]));
    check('a click there selects one row', await localNow(page), [mid[0], [mid[0]]]);
    await press(page, 'ArrowDown');
    check('and Down the next', await localNow(page), [mid[1], [mid[1]]]);
    await page.evaluate((s) => { document.querySelector(s).scrollTop = 0; }, LOCAL_LIST);
    await settle(page, 200);
    await page.click(localRow(name(3)), { modifiers: ['Shift'] });
    check('a Shift+click far away selects all between', (await localAt(page)).selected.length, at + 1 - 3 + 1);
    await page.click(localRow(name(3)));
    await press(page, 'Control+End', 'Control+Space', 'Enter');
    await settle(page, 400);
    check('Enter sends the two selected at both ends', (await queueAdds(app)).map((a) => a.items.map((i) => i.local)), [['/home/me/big/' + name(3), '/home/me/big/' + name(N - 1)]]);
    await page.click(localHead('name'));
    check('sorted the other way the current row is in view again', (await localNow(page))[0], name(N - 1));
    yes('near the top now', (await scrollOf(page, 'local')) < 40, String(await scrollOf(page, 'local')));
    await page.setViewportSize({ width: 1400, height: 600 });
    await settle(page, 200);
    yes('a lower window still draws what it shows', (await localAt(page)).seen && (await drawn()) < 100);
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
    await openLocalList(page);
    await emulateScrollReset(page);
    await press(page, 'End');
    check('End reaches the last of 900 local files', (await localNow(page))[0], 'f-1899.txt');
    const place = (side) => page.evaluate((s) => {
      const wrap = document.querySelector(s + ' .sftp-tablewrap');
      return [Math.round(wrap.scrollTop), Math.round(wrap.scrollLeft)];
    }, paneSel(side));
    const scrolled = async (side) => {
      await page.evaluate((s) => { document.querySelector(s + ' .sftp-tablewrap').scrollTo(20, 9000); }, paneSel(side));
      await settle(page);
      return place(side);
    };
    check('a long local list stays where it is scrolled to, sideways too', await scrolled('local'), [9000, 20]);
    check('so does a long remote one', await scrolled('remote'), [9000, 20]);
    yes('with the files of that place', (await rowNames(page)).includes('f-1270.txt'), (await rowNames(page)).slice(0, 2).join());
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
    for (const [title, to, first] of [['a long folder', '/home/u/more', 'f-1000.txt'], ['a short folder', '/home/u/few', 'file-00.txt']]) {
      await page.evaluate(() => refreshSftpPanel('t1', { path: '/home/u' }));
      await scrollList(page, 'remote', 6000);
      await settle(page);
      await holdPath(page, to);
      await page.evaluate((p) => { refreshSftpPanel('t1', { path: p }); }, to);
      await openFilesTab(page, { tabId: 't2' });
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
async function scenarioLocalFocus(browser, server) {
  await withFiles(browser, server, KEYS_SPEC, 'the focus in the local list', async (app) => {
    const { page } = app;
    await openLocalList(page);
    await page.click(localRow('file-08.txt'));
    await press(page, 'Shift+ArrowDown');
    const was = await localAt(page);
    await page.evaluate(() => { window.__fs.local['/home/me'].push(window.__fs.entry('file-08-b.txt')); });
    await press(page, 'F5');
    await settle(page, 250);
    check('F5 keeps the focus, the current row and the selection', await localAt(page), was);
    yes('and shows the new file', (await localRowNames(page)).includes('file-08-b.txt'));
    await press(page, 'Shift+ArrowUp', 'Shift+ArrowUp');
    check('the start of the range outlasts it too', (await localNow(page)), ['file-08-b.txt', ['file-08-b.txt', 'file-08.txt']]);
    await page.evaluate(() => { window.__fs.local['/home/me'] = window.__fs.local['/home/me'].filter((e) => !/^file-(08|09)/.test(e.name)); });
    await page.evaluate(() => refreshSftpPanel('t1', { forceFresh: true }));
    await settle(page, 250);
    check('when the current file is gone, the row after it takes over', await localAt(page), { on: 'file-10.txt', seen: true, selected: [], focus: true });
    await page.click(localHead('size'));
    check('a click on a header leaves the focus in the list', (await localAt(page)).focus, true);
    await press(page, 'End');
    await scrollList(page, 'local', 300);
    await press(page, 'F5');
    await settle(page, 250);
    check('a refresh does not scroll back to a row the user scrolled away from', [await scrollOf(page, 'local'), (await localAt(page)).on === 'file-59.txt'], [300, true]);

    // Elsewhere: nothing the list does takes the focus.
    for (const [title, sel] of [['the path box', '#sftpLocalPath-t1'], ['the remote list', remoteRow('a.txt')]]) {
      const kept = () => page.evaluate((s) => document.activeElement === document.querySelector(s), sel);
      await page.focus(sel);
      await page.evaluate(() => refreshLocalPane('t1'));
      const seen = [await kept()];
      await page.evaluate((s) => document.querySelector(s).click(), localHead('size'));
      seen.push(await kept());
      await page.evaluate(async () => { await sftpLocalNavigate('t1', '/home/me/docs'); await sftpLocalNavigate('t1', '/home/me'); });
      seen.push(await kept());
      check(`a refresh, a sort and another folder leave the focus in ${title}`, seen, [true, true, true]);
    }
    check('no page errors', app.errors, []);
  });

  const shared = { remote: { '/home/u': ['x.txt'] }, local: { '/home/me': ['docs/', 'same.txt'], '/home/me/docs': ['a.txt', 'same.txt'] } };
  await withFiles(browser, server, shared, 'another local folder while the pane is closed', async (app) => {
    const { page } = app;
    await openLocalList(page);
    await page.click(localRow('same.txt'));
    await page.evaluate(() => toggleDualPane('t1', { persist: false }));
    // What a bookmark with a local folder does.
    await page.evaluate(() => refreshSftpPanel('t1', { path: '/home/u', localPath: '/home/me/docs' }));
    await page.evaluate(() => toggleDualPane('t1', { persist: false }));
    check('nothing is selected in it, not even a file of the same name', [await tabField(page, 'localPath'), await localNow(page)], ['/home/me/docs', ['..', []]]);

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
    check('until it is listed, no file is shown or selected', [await tabField(page, 'localPath'), await localRowNames(page), await tabField(page, 'localSelected')], ['/home/me', [], []]);
    check('and it is not called empty', /empty/.test(await page.textContent('#sftpLocalTbody-t1')), false);
    check('the path box names it already', await page.inputValue('#sftpLocalPath-t1'), '/home/me');
    await letPath(page, '/home/me');
    await settle(page);
    check('then its files are', await localRowNames(page), ['docs', 'same.txt']);
    await page.evaluate(() => { for (const p of ['/gone', '/home/me']) window.__fs.errors[p] = 'read_dir failed: No such file or directory (os error 2)'; });
    await reopen('/gone');
    check('nor when neither it nor the home folder can be listed', [await tabField(page, 'localPath'), await localRowNames(page)], ['/gone', []]);
    check('no page errors', app.errors, []);
  });

  const long = { remote: { '/home/u': ['a.txt'] }, local: { '/home/me': [...MANY(400), 'sub/'], '/home/me/sub': MANY(400), '/home': ['me/'] } };
  await withFiles(browser, server, long, 'a folder that arrives while another tab is in front', async (app) => {
    const { page } = app;
    await openLocalList(page);
    for (const [title, from, to, on] of [['a subfolder', '/home/me', '/home/me/sub', '..'], ['the folder above', '/home/me/sub', '/home/me', 'sub']]) {
      await page.evaluate((p) => sftpLocalNavigate('t1', p), from);
      await scrollList(page, 'local', 6000);
      await settle(page);
      await holdPath(page, to);
      await page.evaluate((p) => { sftpLocalNavigate('t1', p); }, to);
      await openFilesTab(page, { tabId: 't2' });
      await letPath(page, to);
      await settle(page);
      await page.evaluate(() => activateSessionSurface('t1'));
      await settle(page, 200);
      check(`${title} is shown from its current row`, [await tabField(page, 'localPath'), await localNow(page)], [to, [on, []]]);
    }
    await scrollList(page, 'local', 6000);
    await settle(page);
    await page.evaluate(() => activateSessionSurface('t2'));
    await page.evaluate(() => activateSessionSurface('t1'));
    await settle(page, 200);
    check('once shown, a change of tab keeps the place', await scrollOf(page, 'local'), 6000);
    check('no page errors', app.errors, []);
  });

  await withFiles(browser, server, KEYS_SPEC, 'what assistive tools are told', async (app) => {
    const { page } = app;
    await openLocalList(page);
    await page.click(localRow('file-01.txt'));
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
    }, LOCAL_LIST);
    check('a grid of rows with one current row, and no other Tab stop in it', told, {
      grid: ['grid', 'Local files', 'true', 0], between: ['table:rowgroup', 'thead:none', 'tbody:none'], heads: ['columnheader', 'columnheader', 'columnheader'],
      row: ['row', 'true', '5', ['gridcell', 'gridcell', 'gridcell']], up: ['row', 'Parent folder', null], ids: true, stops: 0,
    });
    const frame = () => page.evaluate((s) => {
      const c = getComputedStyle(document.querySelector(s + ' .sftp-cur'));
      return [c.outlineStyle, parseFloat(c.outlineWidth)];
    }, LOCAL_LIST);
    check('the current row has a frame while the list has the focus', await frame(), ['solid', 2]);
    check('no page errors', app.errors, []);
  });

  yes('sftp-list.js calls no backend and knows no tab', (() => {
    const file = require('path').join(rendererDir(), 'sftp-list.js');
    if (!require('fs').existsSync(file)) return false;
    const src = require('fs').readFileSync(file, 'utf8');
    return !/__TAURI__|\binvoke\b|sftpCall|\bcall\(|tabId|state\./.test(src);
  })());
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

// ─── runner ─────────────────────────────────────────────────────────────────

const SCENARIOS = [
  ['navigation: transactional, sequenced, breadcrumb, dot segments (A3-04 A3-09 A3-15 A3-16)', scenarioNavigation],
  ['selection: only what is on screen in this folder (A3-05)', scenarioSelection],
  ['focus: refreshes do not steal it (A3-07)', scenarioFocus],
  ['local pane: Windows paths, listing errors, delete prompts (A3-17 A3-18 A3-29)', scenarioLocalPane],
  ['conflicts: free names, case, safe defaults, fail closed (A3-06 A3-19 A5-47)', scenarioConflicts],
  ['a file that exists is replaced only by an answer', scenarioNothingReplacedUnasked],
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
  ['local list: moving and selecting with the keyboard', scenarioLocalKeys],
  ['local list: open, rename, delete and menu keys', scenarioLocalActKeys],
  ['local list: the ".." row', scenarioLocalUpRow],
  ['local list: ways up from odd places', scenarioLocalUpOdd],
  ['local list: sorting', scenarioLocalSort],
  ['local list: Enter and a double-click send the selection', scenarioLocalSend],
  ['local list: pairs of clicks', scenarioLocalClickPairs],
  ['local list: links', scenarioLocalLinks],
  ['local list: a long folder', scenarioLocalLongFolder],
  ['local list: keeps its place, as the remote one', scenarioKeepsPlace],
  ['local list: focus and assistive tools', scenarioLocalFocus],
  ['local list: a download that opens the pane', scenarioDownloadWaits],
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
