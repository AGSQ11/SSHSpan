/**
 * app.js - SSHSpan renderer controller (Tauri v2).
 * ---------------------------------------------------------------------------
 * Plain DOM + Tauri's invoke(). No Node, no require, no framework.
 * Every IPC call goes through invoke() which returns the Rust Result<T, String>.
 * Private key material enters this process on one path only: the explicit
 * key import, where the user pastes a key or picks a key file for it (see
 * docs/SECURITY.md). Private-key exports and vault backups are written to
 * disk by Rust behind its own save dialogs, a restore reads its file in Rust,
 * and the server form's .pem browse returns a path without reading the file.
 * ---------------------------------------------------------------------------
 */

'use strict';

// ─── Tauri IPC bridge ─────────────────────────────────────────────────────
// The Rust commands return Result<T, String>; invoke() resolves the Ok
// value directly (no { ok, data } wrapper).  We build a thin shim so the
// rest of the code can stay nearly identical to the Electron version.

const { invoke } = window.__TAURI__.core;
const { listen }   = window.__TAURI__.event;

/** Call a Tauri command, throw on error. */
async function call(cmd, args) {
  return await invoke(cmd, args ?? {});
}

// ─── tiny helpers ──────────────────────────────────────────────────────────

function el(id) { return document.getElementById(id); }

/// What an error says, as text - the one place an error is turned into a
/// message, for every renderer script: the bare string a Rust Err(String)
/// rejects with, an Error's message, an { error } object's error. Anything
/// else - null, an object with neither, a null-prototype object, one whose
/// getters throw - gets a short text of its own: never "[object Object]",
/// "null" or a throw. The copies this replaces read e.message off a null
/// rejection (a TypeError of their own) or showed "[object Object]".
function errText(e) {
  try {
    if (typeof e === 'string' && e.trim()) return e;
    if (typeof e === 'number' || typeof e === 'bigint') return String(e);
    if (e && typeof e === 'object') {
      for (const said of [e.message, e.error]) {
        if (typeof said === 'string' && said.trim()) return said;
      }
    }
  } catch (_) { /* a getter that throws says nothing */ }
  return 'Something went wrong, and no reason was given.';
}

/// Characters spelled out ("<U+202E>") wherever text from outside is shown as
/// text: controls, format and default-ignorable characters (direction marks,
/// overrides and isolates, zero-width ones), line and paragraph separators,
/// spaces other than U+0020, BRAILLE PATTERN BLANK and MUSICAL SYMBOL NULL
/// NOTEHEAD (U+1D159 - a symbol that shows as nothing).
const SPELLED_CHARS = /[\x00-\x1F\x7F-\x9F\p{Cf}\p{Default_Ignorable_Code_Point}\u{2028}\u{2029}\xA0\u{1680}\u{2000}-\u{200A}\u{202F}\u{205F}\u{3000}\u{2800}\u{1D159}]/gu;

/// One character spelled out: "\n", "\r", "\t" or "<U+XXXX>".
function spellChar(ch) {
  if (ch === '\n') return '\\n';
  if (ch === '\r') return '\\r';
  if (ch === '\t') return '\\t';
  return '<U+' + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0') + '>';
}

/// `text` with every character of SPELLED_CHARS spelled out (spellChar). A
/// missing value - null or undefined - is the empty string, so a field that
/// may be absent is passed as it is.
function spellOut(text) {
  return String(text == null ? '' : text).replace(SPELLED_CHARS, spellChar);
}

/// A backend error as text from outside (errText, then spellOut): a sentence
/// that can quote a name the server or the page chose - a file name, an
/// account email, a host - with its direction and invisible characters
/// spelled out. A whole sentence cannot sit in a <bdi> around just the name;
/// spelled out, it holds no control to turn the rest around.
function errSpelled(e) {
  return spellOut(errText(e));
}

/// `text` cut to at most `max` characters (whole characters, never half of a
/// pair), the last an ellipsis when it was cut.
function capText(text, max) {
  const chars = Array.from(String(text == null ? '' : text));
  return chars.length > max ? chars.slice(0, max).join('') + '\u{2026}' : chars.join('');
}

/// Characters that show as nothing on their own: white space, BRAILLE
/// PATTERN BLANK, MUSICAL SYMBOL NULL NOTEHEAD, the Hangul fillers, marks,
/// format and other default-ignorable characters (tags among them) and
/// controls.
const BLANK_CHARS = /[\s\u{2800}\u{1D159}\u{115F}\u{1160}\u{3164}\u{FFA0}\p{M}\p{Cf}\p{Default_Ignorable_Code_Point}\p{Cc}]/gu;

/// Whether `text` shows nothing at all: empty, or BLANK_CHARS only.
function showsNothing(text) {
  return !String(text == null ? '' : text).replace(BLANK_CHARS, '');
}

/// A <bdi> holding `text`: kept to itself in its line, so text written right
/// to left cannot turn the words around it.
function bdiOf(text) {
  const b = document.createElement('bdi');
  b.textContent = text;
  return b;
}

/// A saved server's name, host or user name inside a sentence of plain text
/// (a toast, a question, the status line, a tooltip). They come from outside
/// as much as from the server form - the ~/.ssh/config import, a Bitwarden
/// sync, a backup - and a direction override or a zero-width character in
/// one would let it read as another server's. So it is spelled out
/// (spellOut), then kept to itself between FIRST STRONG ISOLATE and POP
/// DIRECTIONAL ISOLATE, as bdiOf keeps it in a line of the page. Alone in an
/// element it is shown as spellOut gives it; in a line of nodes, in a <bdi>
/// (bdiOf). Only what is shown changes: the vault and the server form's
/// fields keep the value as it is.
function serverInText(text) {
  return '\u2068' + spellOut(text) + '\u2069';
}

/// Boolean settings read. The backend's collect_settings returns every
/// value as a JSON string, so a stored false arrives as "false" - and the
/// strict comparisons this replaces ("!== false") never matched it, which
/// made the confirm-before-delete and update-check toggles impossible to
/// turn off. On means true, "true", "1", or unset; off means false, "false",
/// "0". Everything else is truthy-preserving.
function settingOn(v) {
  return v !== false && v !== 'false' && v !== '0' && v !== 0;
}

// Toasts stack instead of overwriting one another. A batch operation that
// reports several failures used to show only the last one, because a single
// #toast element had its text replaced each time.
//
// SECURITY: toast text routinely carries remote-controlled strings - SFTP
// error messages, server names, filenames from a listing. It is built with
// textContent and never innerHTML, so markup in any of them can never render.
const TOAST_TTL_MS = { err: 9000, warn: 6000, ok: 3800, info: 3800 };
const TOAST_MAX = 4;
/// Where the pointer is while a dialog is open, the pending frame, and
/// whether anything is being followed (see toastsOverDialogs below).
const toastPeek = { x: null, y: null, frame: 0, watching: false };

/// Show a toast; returns it, with dismiss(). opts.sticky keeps it until it is
/// dismissed (a notice that arrives while the window is hidden); opts.ttlMs
/// gives it a lifetime of its own; opts.pinned keeps newer toasts from pushing
/// it out of the stack (the idle-lock warning).
function toast(msg, kind, opts) {
  const host = el('toast');
  if (!host) return null;
  kind = kind || 'info';
  // The same message again while it is still on screen - a load failing on
  // every poll, a batch failing the same way N times - counts on that toast
  // instead of stacking copies that push everything else out (A5-21).
  const same = [...host.children].find((n) => !n._done && n._kind === kind && n._text === String(msg));
  if (same) { same._repeat(); return same; }
  const item = document.createElement('div');
  item.className = 'toast-item ' + kind;
  item._kind = kind;
  item._text = String(msg);
  item._count = 1;
  item._pinned = !!(opts && opts.pinned);
  // role=alert for errors so a screen reader interrupts; status for the rest.
  item.setAttribute('role', kind === 'err' ? 'alert' : 'status');

  const text = document.createElement('span');
  text.className = 'toast-text';
  text.textContent = msg;           // never innerHTML - see SECURITY above
  item.appendChild(text);

  const dismiss = document.createElement('button');
  dismiss.className = 'toast-dismiss';
  dismiss.type = 'button';
  dismiss.title = 'Dismiss';
  dismiss.setAttribute('aria-label', 'Dismiss notification');
  dismiss.textContent = '×';
  item.appendChild(dismiss);

  const remove = () => {
    if (item._done) return;
    item._done = true;
    clearTimeout(item._timer);
    item.classList.add('leaving');
    // The toasts above it move down when it goes.
    setTimeout(() => { item.remove(); toastPeekSoon(); }, 180);
  };
  dismiss.addEventListener('click', remove);
  // Errors linger longer than confirmations - they are the ones worth reading.
  const ttl = opts && opts.sticky ? 0 : ((opts && opts.ttlMs) || TOAST_TTL_MS[kind] || TOAST_TTL_MS.info);
  if (ttl) item._timer = setTimeout(remove, ttl);
  // Arrived again: show how many times, give it a fresh lifetime, and make it
  // the newest - it is the message being reacted to.
  item._repeat = () => {
    item._count += 1;
    let badge = item.querySelector('.toast-count');
    if (!badge) {
      badge = document.createElement('span');
      badge.className = 'toast-count';
      item.insertBefore(badge, dismiss);
    }
    badge.textContent = '×' + item._count;
    clearTimeout(item._timer);
    if (ttl) item._timer = setTimeout(remove, ttl);
    host.appendChild(item);
    toastPeekSoon();
  };
  item.dismiss = remove;

  host.appendChild(item);
  // Cap the stack so a failing batch cannot bury the whole window; the oldest
  // goes first, since the newest message is the one being reacted to - but
  // never a pinned one.
  while (host.children.length > TOAST_MAX) {
    const oldest = [...host.children].find((n) => !n._pinned);
    if (!oldest) break;
    oldest.remove();
  }
  // Over an open dialog, which toasts are see-through: now, and again once
  // this one has slid into place (its entry animation starts it 8px lower).
  item.addEventListener('animationend', toastPeekSoon);
  toastPeekSoon();
  return item;
}

// A toast over an open dialog (the reason is in styles.css, "Over an open
// dialog": a dialog's footer reaches the bottom of the window, under the
// toasts). While a dialog is open #toast carries .over-dialog, so a toast lets
// clicks through to the dialog everywhere but on its ×, and a toast under the
// pointer or over the control with the keyboard focus turns see-through
// (.peek): the focused control is never hidden (WCAG 2.4.11). With the pointer
// on its × a toast stays solid - a click there dismisses it, and the pointer
// should show that. Nothing in the dialog moves.

/// The modal stack changed: mark the toasts while a dialog is open, and
/// follow the pointer, the focus, scrolling and the window size only then.
/// Nothing is followed while no dialog is open, so where the pointer is stays
/// unknown until it first moves: a dialog opened from the keyboard or by a
/// timer while the pointer rests on a toast leaves that toast solid - though
/// it already lets clicks through - until the pointer moves.
function toastsOverDialogs() {
  const host = el('toast');
  if (!host) return;
  const open = modalStack.length > 0;
  host.classList.toggle('over-dialog', open);
  if (open !== toastPeek.watching) {
    toastPeek.watching = open;
    const method = open ? 'addEventListener' : 'removeEventListener';
    document[method]('pointermove', toastPointerMoved, { passive: true });
    document[method]('pointerout', toastPointerLeft, { passive: true });
    document[method]('focusin', toastPeekSoon);
    // The focus can also leave for the page itself - a click on a dialog's
    // title - and no focusin comes then.
    document[method]('focusout', toastPeekSoon);
    // Scrolling moves a focused control under a toast, or out from under it.
    document[method]('scroll', toastPeekSoon, { capture: true, passive: true });
    window[method]('resize', toastPeekSoon);
    document[method]('mousedown', toastShieldsBackdrop, true);
    document[method]('click', toastShieldsBackdrop, true);
  }
  if (open) {
    toastPeekSoon();
    return;
  }
  toastPeek.x = null;
  toastPeek.y = null;
  for (const n of host.children) n.classList.remove('peek');
}

function toastPointerMoved(ev) {
  toastPeek.x = ev.clientX;
  toastPeek.y = ev.clientY;
  toastPeekSoon();
}

/// The pointer left the window (or the finger lifted): it is over no toast.
function toastPointerLeft(ev) {
  if (ev.relatedTarget) return;
  toastPeek.x = null;
  toastPeek.y = null;
  toastPeekSoon();
}

/// A press or click on a toast where it lies over a dialog's backdrop, outside
/// the dialog itself, goes nowhere - as it did before toasts let clicks
/// through. A dialog takes a click on its backdrop for a click outside it and
/// closes, dropping what was typed (a pasted key, a password): not what a
/// click on a notification should do. The window-level activity listeners
/// run before this, so the press still counts as the user being there.
function toastShieldsBackdrop(ev) {
  const target = ev.target;
  if (!target || !target.classList || !target.classList.contains('modal-backdrop')) return;
  const host = el('toast');
  if (!host) return;
  const onToast = [...host.children].some((n) => {
    const r = n.getBoundingClientRect();
    return ev.clientX >= r.left && ev.clientX < r.right && ev.clientY >= r.top && ev.clientY < r.bottom;
  });
  if (!onToast) return;
  ev.preventDefault();
  ev.stopPropagation();
}

/// Work out which toasts are see-through on the next frame: once per frame
/// however many pointer moves arrive, and after the browser has scrolled a
/// newly focused control into view.
function toastPeekSoon() {
  if (!toastPeek.watching || toastPeek.frame) return;
  toastPeek.frame = requestAnimationFrame(() => {
    toastPeek.frame = 0;
    toastPeekNow();
  });
}

function toastPeekNow() {
  const host = el('toast');
  if (!host || !modalStack.length) return;
  const { x, y } = toastPeek;
  const pointerIn = (r) => x !== null && x >= r.left && x < r.right && y >= r.top && y < r.bottom;
  // The control with the keyboard focus - not a toast's own × after a click,
  // and not one with no box on screen.
  const active = document.activeElement;
  const box = active && active !== document.body && !host.contains(active) ? active.getBoundingClientRect() : null;
  const focus = box && (box.width > 0 || box.height > 0) ? box : null;
  // Every box is read before any class changes, so the page works its style
  // out once for all the toasts instead of once for each.
  const peeks = [...host.children].map((item) => {
    const r = item.getBoundingClientRect();
    const dismiss = item.querySelector('.toast-dismiss');
    const onDismiss = !!dismiss && pointerIn(dismiss.getBoundingClientRect());
    const overFocus = !!focus && r.left < focus.right && focus.left < r.right && r.top < focus.bottom && focus.top < r.bottom;
    return [item, !onDismiss && (pointerIn(r) || overFocus)];
  });
  for (const [item, on] of peeks) item.classList.toggle('peek', on);
}

/// Run `fn` while `button` shows that it is working: disabled, aria-busy,
/// relabelled when a label is given. A second click - or a second call -
/// while it runs is ignored instead of starting the work again (A2-18). The
/// button's own content and state come back afterwards.
async function withBusy(button, busyLabel, fn) {
  if (!button) return fn();
  if (button.getAttribute('aria-busy') === 'true') return undefined;
  const content = [...button.childNodes];
  const returnFocus = busyFocusReturn(button);
  button.setAttribute('aria-busy', 'true');
  setDisabledFor(button, 'busy', true);
  if (busyLabel) button.textContent = busyLabel;
  try {
    return await fn();
  } finally {
    button.removeAttribute('aria-busy');
    if (busyLabel) button.replaceChildren(...content);
    setDisabledFor(button, 'busy', false);
    returnFocus();
  }
}

/// Disabling a focused button blurs it to body (A5-23). After the work, when
/// the button had the focus: focus that has since moved to a control still
/// on screen (a validation field, wherever the user went) stays there; focus
/// left on body or on a control that went away goes back to the button, or -
/// for a key action whose button the result hid (a closed dialog, a hidden
/// pane) - to the key search box, never to body. (Tracking every focus move
/// during the work changed the outcome only by leaving the focus on body
/// once the user's control had vanished, so it is not done.)
function busyFocusReturn(button) {
  const ownedFocus = document.activeElement === button;
  // Key dialogs close or hide their own action buttons on success.
  const keyAction = !!button.closest('#view-keys, #modalBackdrop, #deployModal');
  return () => {
    if (!ownedFocus) return;
    const current = document.activeElement;
    if (current !== button && current !== document.body && focusTargetAvailable(current)) return;
    const target = focusTargetAvailable(button) ? button : keyAction ? el('searchInput') : null;
    if (focusTargetAvailable(target)) target.focus({ preventScroll: true });
  };
}

/// Hidden, detached or disabled controls cannot own usable keyboard focus.
function focusTargetAvailable(node) {
  return !!node && node instanceof HTMLElement && node.isConnected && !node.disabled
    && !node.closest('[hidden]') && node.getClientRects().length > 0;
}

/// A change the backend made but whose audit row it could not write comes
/// back with `warning` - a sentence that says what was done and what failed
/// after (key_delete, key_rename, category_create, category_delete,
/// key_set_categories, key_create_with_categories, bitwarden_save_config).
/// Shown as a warning, as it is: the change did happen, so nothing is
/// retried. Returns it ('' when there is none).
function showAuditWarning(r) {
  const warning = r && r.warning ? String(r.warning) : '';
  if (warning) toast(warning, 'warn');
  return warning;
}

/// A backend `warning`, as text from outside: the backend's words, spelled
/// out ('' when there is none). server_save's (A5-26: a key file protected by
/// a passphrase, which SSHSpan cannot ask for when connecting - the server is
/// saved either way, so the save says so as before and this follows as a
/// warning); a Bitwarden save's or "Allow syncing..."'s (the backend's warning
/// texts - why the sync stays off - or an audit warning).
function warningSpelled(r) {
  return r && typeof r.warning === 'string' && r.warning.trim() ? spellOut(r.warning) : '';
}

/// Backend array fields may be absent in older replies. Normalise them once,
/// without mutating the reply (deploy/undeploy and loaders share this rule).
function arrayOrEmpty(value) { return Array.isArray(value) ? value : []; }

/// "1 transfer", "2 transfers".
function plural(n, word) { return n + ' ' + word + (n === 1 ? '' : 's'); }

/// Of the files in the transfer queue whose name is taken.
const filesAskText = (n) => `${plural(n, 'file')} ${n === 1 ? 'waits' : 'wait'} for your answer`;

/// Field-level messages share the same safe rendering and clearing rule.
function showFieldMessage(id, message) {
  const node = el(id);
  if (!node) return;
  node.textContent = message || '';
  node.hidden = !message;
}

/// A control can be disabled for more than one reason at once - the vault is
/// locked (lockGate) and its action is running (withBusy) - and each reason is
/// lifted on its own schedule. Each is recorded on the control
/// (data-disabled-for), the control is disabled while any is set, and it gets
/// back the state it had before the first: a status refresh no longer
/// re-enables a button that is still running, nor does the end of a run
/// re-enable one the lock disabled meanwhile.
function setDisabledFor(control, reason, on) {
  const reasons = new Set((control.dataset.disabledFor || '').split(' ').filter(Boolean));
  if (on && !reasons.size) control.dataset.disabledBase = control.disabled ? '1' : '';
  if (on) reasons.add(reason); else reasons.delete(reason);
  if (reasons.size) {
    control.dataset.disabledFor = [...reasons].join(' ');
    control.disabled = true;
  } else if (control.dataset.disabledFor !== undefined) {
    control.disabled = control.dataset.disabledBase === '1';
    delete control.dataset.disabledFor;
    delete control.dataset.disabledBase;
  }
}

/// A list that could not be loaded says so where the list would be - the
/// backend's own message and a Retry - instead of the first-run empty state,
/// which read as "your keys are gone" and invited re-creating them (A5-21).
/// Everything dynamic goes in through textContent.
function renderLoadError(host, title, message, retry) {
  const card = document.createElement('div');
  card.className = 'empty-state load-error';
  card.setAttribute('role', 'alert');
  const icon = document.createElement('div');
  icon.className = 'empty-ico';
  icon.innerHTML = ico('triangle-alert');
  const heading = document.createElement('h3');
  heading.textContent = title;
  const text = document.createElement('p');
  text.className = 'load-error-msg';
  text.textContent = message;
  const again = document.createElement('button');
  again.type = 'button';
  again.className = 'ghost-btn';
  again.innerHTML = `${ico('refresh-cw')}<span>Retry</span>`;
  again.addEventListener('click', () => withBusy(again, 'Retrying…', () => retry()));
  card.append(icon, heading, text, again);
  host.replaceChildren(card);
}

/// A tablist or radiogroup is ONE tab stop (A1-36): the selected item takes
/// Tab (its owner keeps tabindex 0 on it and -1 on the rest), and the arrow
/// keys, Home and End move along the group. By default the item reached is
/// pressed too (selection follows focus), so the group's own click handlers
/// do the switching; `manual` groups - where switching starts a connection -
/// only move the focus, and Enter or Space press the button.
function wireRovingGroup(container, itemSelector, manual) {
  if (!container) return;
  container.addEventListener('keydown', (ev) => {
    if (!['ArrowRight', 'ArrowDown', 'ArrowLeft', 'ArrowUp', 'Home', 'End'].includes(ev.key)) return;
    const items = [...container.querySelectorAll(itemSelector)].filter((b) => !b.disabled && b.offsetParent !== null);
    const i = items.indexOf(document.activeElement);
    if (i === -1) return;
    const n = items.length;
    const step = ev.key === 'ArrowRight' || ev.key === 'ArrowDown' ? 1 : -1;
    const next = ev.key === 'Home' ? items[0] : ev.key === 'End' ? items[n - 1] : items[(i + step + n) % n];
    ev.preventDefault();
    next.focus();
    if (!manual) next.click();
  });
}

// \u2500\u2500\u2500 modal focus management \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
//
// Every modal is a .modal-backdrop toggled by setting .hidden from ~15 call
// sites across app.js and sftp.js. Rather than touch each one (and rely on
// every future modal remembering to opt in), a MutationObserver watches the
// `hidden` attribute and applies the behaviour centrally:
//
//   - focus moves into the dialog when it opens, and returns to whatever
//     opened it when it closes;
//   - Tab and Shift+Tab cycle within the topmost dialog instead of walking
//     out into the page behind it, which they previously did after ~13 tabs.
//
// The stack is keyed on open order, so a dialog opened on top of another (the
// category picker over the host form) traps first and hands control back when
// it closes.

const modalStack = [];

// Every dialog that can be dismissed registers HOW, so two things can settle
// it without knowing what it holds: Escape (topmost layer only) and a vault
// lock. A closer must leave nothing pending - it resolves the dialog's promise
// or callback with the "no" answer and blanks any secret field. A dialog that
// has no closer is left to handle its own Escape.
//
// A dialog whose answer to a lock is not its answer to Escape registers that
// too (`onLock`): the lock settles every dialog while the vault still reads as
// unlocked (lockNow does it before the round trip), so a closer cannot tell
// the two apart by state.unlocked.
const modalClosers = new Map();
const modalLockClosers = new Map();

function registerModalCloser(node, fn, onLock) {
  if (!node || typeof fn !== 'function') return;
  modalClosers.set(node, fn);
  if (typeof onLock === 'function') modalLockClosers.set(node, onLock);
  else modalLockClosers.delete(node);
}

function unregisterModalCloser(node) {
  modalClosers.delete(node);
  modalLockClosers.delete(node);
}

/// Stacking follows open order, not document order. Every .modal-backdrop used
/// to share z-index 50, so whichever was declared last in index.html painted on
/// top: a vault gate or palette opened over the server form rendered BEHIND it
/// while still taking the keyboard focus. Renumbered after every open and
/// close, so a layer opened after a lower one closed can never tie with one
/// that is still up.
function layerModals() {
  modalStack.forEach((m, i) => { m.node.style.zIndex = String(50 + i); });
}

/// Escape closes the topmost dialog and nothing else, wherever focus is inside
/// it. Capture phase on the document so it runs before a dialog's own handlers
/// and before the page-level shortcuts; a layer without a closer is left alone.
function onModalEscapeKey(ev) {
  if (ev.key !== 'Escape' || ev.isComposing || !modalStack.length) return;
  const top = modalStack[modalStack.length - 1].node;
  const close = modalClosers.get(top);
  if (!close) return;
  ev.preventDefault();
  ev.stopPropagation();
  ev.stopImmediatePropagation();
  try {
    close();
  } catch (e) {
    // Never trap the user in a dialog because its closer is broken - but say so.
    console.warn('[sshspan] a dialog closer threw; hiding the dialog instead:', e);
    top.hidden = true;
  }
}

const FOCUSABLE = [
  'a[href]', 'button:not([disabled])', 'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])', 'textarea:not([disabled])', '[tabindex]:not([tabindex="-1"])',
].join(',');

function modalFocusable(root) {
  return [...root.querySelectorAll(FOCUSABLE)].filter((n) => {
    if (n.closest('[hidden]') !== null && n.closest('[hidden]') !== root) return false;
    // offsetParent is null for display:none subtrees; position:fixed elements
    // report null too, so fall back to a rect check for those.
    return n.offsetParent !== null || n.getBoundingClientRect().width > 0;
  });
}

function onModalTabKey(ev) {
  if (ev.key !== 'Tab' || !modalStack.length) return;
  const top = modalStack[modalStack.length - 1];
  const items = modalFocusable(top.node);
  if (!items.length) return;
  const first = items[0];
  const last = items[items.length - 1];
  const active = document.activeElement;
  // Focus outside the dialog (or on the backdrop itself) means the previous
  // Tab already escaped \u2014 pull it back to the appropriate edge.
  if (!top.node.contains(active)) {
    ev.preventDefault();
    (ev.shiftKey ? last : first).focus();
    return;
  }
  if (ev.shiftKey && active === first) { ev.preventDefault(); last.focus(); }
  else if (!ev.shiftKey && active === last) { ev.preventDefault(); first.focus(); }
}

function modalDidOpen(node) {
  if (modalStack.some((m) => m.node === node)) return;
  const opener = document.activeElement;
  modalStack.push({ node, opener: opener && opener !== document.body ? opener : null });
  layerModals();
  toastsOverDialogs();
  // Focus that has been inside the dialog since it opened was put there on
  // purpose. When the frame below runs late, the button that had it may be
  // disabled for its work by then (focus falls to body), and moving focus to
  // the first control would leave it on the dialog's close button after the
  // work - withBusy keeps focus that moved to a visible control.
  let focusedInside = false;
  const noteFocus = () => { focusedInside = true; };
  node.addEventListener('focusin', noteFocus, { once: true });
  // Only take focus if the dialog's own open path has not already placed it
  // somewhere deliberate (the picker focuses its search box, the delete
  // prompt focuses Cancel) \u2014 a rAF lets those run first.
  requestAnimationFrame(() => {
    node.removeEventListener('focusin', noteFocus);
    if (node.hidden || focusedInside || node.contains(document.activeElement)) return;
    const items = modalFocusable(node);
    if (items.length) items[0].focus();
  });
}

function modalDidClose(node) {
  const i = modalStack.findIndex((m) => m.node === node);
  if (i === -1) return;
  const [entry] = modalStack.splice(i, 1);
  node.style.zIndex = '';
  layerModals();
  toastsOverDialogs();
  // A password shown in this dialog is masked again for next time (A5-35).
  remaskSecrets(node);
  // Restore focus to the control that opened the dialog, so keyboard users
  // are not dropped at the top of the document. Skipped when something else
  // has already claimed focus inside a dialog still on the stack.
  const top = modalStack[modalStack.length - 1];
  if (top && top.node.contains(document.activeElement)) return;
  if (entry.opener && document.contains(entry.opener)) entry.opener.focus();
  focusFilesIfLost(); // the opener can be on a side whose connection ended meanwhile
}

function initModalFocusManagement() {
  document.addEventListener('keydown', onModalTabKey, true);
  document.addEventListener('keydown', onModalEscapeKey, true);
  const obs = new MutationObserver((records) => {
    for (const r of records) {
      const node = r.target;
      if (!node.classList || !node.classList.contains('modal-backdrop')) continue;
      if (node.hidden) modalDidClose(node);
      else modalDidOpen(node);
    }
  });
  for (const m of document.querySelectorAll('.modal-backdrop')) {
    obs.observe(m, { attributes: true, attributeFilter: ['hidden'] });
    if (!m.hidden) modalDidOpen(m);
  }
}

// \u2500\u2500\u2500 interface scale \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
//
// The default 13px base is too small on a lot of 1080p displays and the
// stylesheet has no relative sizing to lean on, so scaling is done with the
// webview's own zoom \u2014 the same mechanism as Ctrl+= \u2014 which scales layout and
// text together. Stored as a percentage under the `uiScale` setting.

const UI_SCALE_MIN = 75;
const UI_SCALE_MAX = 200;

function clampUiScale(v) {
  const n = parseInt(v, 10);
  if (!Number.isFinite(n)) return 100;
  return Math.max(UI_SCALE_MIN, Math.min(UI_SCALE_MAX, n));
}

function currentUiScale() {
  return clampUiScale(state.settings && state.settings.uiScale ? state.settings.uiScale : 100);
}

/// Apply a scale percentage to the live window. Best-effort: if the webview
/// zoom API is unavailable the UI simply stays at 100% rather than throwing
/// during boot.
function applyUiScale(pct) {
  const factor = clampUiScale(pct) / 100;
  try {
    const wv = window.__TAURI__ && window.__TAURI__.webviewWindow;
    const win = wv && wv.getCurrentWebviewWindow && wv.getCurrentWebviewWindow();
    if (win && typeof win.setZoom === 'function') {
      const r = win.setZoom(factor);
      if (r && typeof r.catch === 'function') r.catch(() => {});
    }
  } catch {
    /* zoom unavailable \u2014 keep the default scale */
  }
}

function fmtTime(iso) {
  if (!iso) return '\u2014';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString();
}

function safeFileName(name) {
  return String(name || 'key').replace(/[^\w.\-]+/g, '-').slice(0, 64) || 'key';
}

// Copy via Tauri's clipboard plugin first, the browser API second.
//
// Under WebKitGTK (every Linux build, and the AppImage in particular)
// navigator.clipboard.writeText rejects even when the text reaches the
// clipboard, so the old browser-only path reported "Clipboard unavailable"
// on copies that had in fact worked. tauri_plugin_clipboard_manager is
// already registered (src-tauri/src/lib.rs) and terminal.js already uses it;
// this path simply never did.
const clipboardPlugin = (window.__TAURI__ && window.__TAURI__.clipboardManager) || null;

async function copyText(text) {
  if (clipboardPlugin && typeof clipboardPlugin.writeText === 'function') {
    try {
      await clipboardPlugin.writeText(text);
      return true;
    } catch {
      // fall through to the browser API
    }
  }
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

// ─── branding ──────────────────────────────────────────────────────────────

function loadBrandIcon() {
  const img = el('brandIcon');
  if (!img) return;
  img.addEventListener('error', () => {
    img.remove();
    const fallback = document.createElement('div');
    fallback.className = 'logo';
    fallback.textContent = 'SSH';
    const brand = document.querySelector('.brand');
    if (brand) brand.insertBefore(fallback, brand.firstChild);
  });
  try {
    img.src = new URL('assets/icon-sidebar.png', document.baseURI).href;
  } catch {
    // leave the alt text in place
  }
}

/** Fill every [data-ico="name"] / [data-nav-ico="name"] element with an icon. */
function injectIcons() {
  for (const [ico, name] of Object.entries(ICONS)) {
    const targets = document.querySelectorAll('[data-ico="' + ico + '"], [data-nav-ico="' + ico + '"]');
    if (!targets.length) continue;
    for (const t of targets) if (name) t.innerHTML = name;
  }
  // close (x) buttons use data-ico-x (empty attr on a button)
  for (const b of document.querySelectorAll('[data-ico-x]')) {
    if (ICONS.x) b.innerHTML = ICONS.x;
  }
}

/** An icon's markup; never "undefined" text. A name ICONS does not have still
 *  takes an icon's place - an empty svg, sized by the same rules as a real one
 *  - so the row's text lines up with its neighbours instead of starting an
 *  icon's width further left (A1-28). */
function ico(name) {
  if (!name) return '';
  return ICONS[name] || '<svg aria-hidden="true" viewBox="0 0 24 24"></svg>';
}

/** 32-36px rounded key-type tile used by key rows and the detail pane. */
function keyAvatar(kind) {
  // By the type's family, as the detail pane and the type badge do: stored
  // ECDSA tags are ecdsa-p256/p384/p521, which a lookup of the whole tag
  // missed, so ECDSA keys got the grey tile (A2-28).
  const family = String(kind || '').split('-')[0];
  const k = ['ed25519', 'rsa', 'ecdsa'].includes(family) ? family : '';
  const span = document.createElement('span');
  span.className = 'key-avatar';
  span.dataset.type = k;
  span.setAttribute('aria-hidden', 'true');
  span.innerHTML = ico('key-square');
  return span;
}

/** Short uppercase type label used for key-type badges (rsa → RSA). */
function typeBadge(kind) {
  const t = document.createElement('span');
  t.className = 'badge';
  const base = kind.split('-')[0];
  t.dataset.kind = base;
  t.textContent = kind.replace('-', ' ');
  return t;
}

/** <a data-vault-state=...> pill for the sidebar vault indicator. */
function vaultStatusHTML(unlocked, hasVault) {
  const s = unlocked ? 'unlocked' : (hasVault ? 'locked' : 'novault');
  return {
    state: s,
    icon: ico(unlocked ? 'lock-open' : 'lock'),
    label: unlocked ? 'Unlocked' : (hasVault ? 'Locked' : 'No vault'),
  };
}

// ─── category tree helpers ─────────────────────────────────────────────────

function currentCategoryScope() { return state.view === 'connect' ? 'host' : 'key'; }

function rebuildCategoryIndex() {
  state.catsById = new Map();
  state.childrenOf = new Map();
  state.uiParentOf = new Map();
  const scoped = state.categories.filter(c => c.scope === state.categoryScope);
  for (const c of scoped) state.catsById.set(c.id, c);
  const cycleRoots = categoryCycleRoots(scoped, state.catsById);
  for (const c of scoped) {
    // A dangling parent is a UI root. A cycle also needs ONE UI root, so its
    // members have menus and can be moved to break it (A2-45). Only this index's
    // edge is cut: never change the restored parent links without an action.
    const key = !cycleRoots.has(c.id) && c.parent_id && state.catsById.has(c.parent_id) ? c.parent_id : '';
    if (!state.childrenOf.has(key)) state.childrenOf.set(key, []);
    state.childrenOf.get(key).push(c);
    // Where the row is SHOWN (null: top level) - what a drop beside it means.
    state.uiParentOf.set(c.id, key || null);
  }
  for (const list of state.childrenOf.values()) list.sort(categoryOrder);
}

function categoryOrder(a, b) {
  return a.sort_index - b.sort_index || a.name.localeCompare(b.name) || a.id.localeCompare(b.id);
}

/// One stable representative per parent cycle (including self-links). A
/// parent graph has at most one outgoing edge per node; finish each chain
/// once, and only cut an edge inside its repeated suffix, never an incoming
/// child's edge. The tree/picker can then render every member exactly once.
function categoryCycleRoots(categories, byId) {
  const done = new Set();
  const roots = new Set();
  for (const cat of categories) {
    const path = [];
    const at = new Map();
    let cur = cat;
    while (cur && !done.has(cur.id)) {
      if (at.has(cur.id)) {
        roots.add(path.slice(at.get(cur.id)).sort(categoryOrder)[0].id);
        break;
      }
      at.set(cur.id, path.length);
      path.push(cur);
      cur = byId.get(cur.parent_id);
    }
    for (const c of path) done.add(c.id);
  }
  return roots;
}

function catById(id) { return state.catsById.get(id) || state.categories.find(c => c.id === id); }

function childrenOf(parentId) {
  return state.childrenOf.get(parentId || '') || [];
}

/// Children of a category in an explicitly named scope. The index that
/// childrenOf() reads is rebuilt for whichever scope the sidebar is currently
/// showing, so anything that has to walk the *other* scope's tree - the host
/// picker, which opens from the Keys view - reads state.categories directly.
function childrenOfScoped(parentId, scope) {
  return state.categories
    .filter(c => c.scope === scope && (c.parent_id || '') === (parentId || ''))
    .sort((a, b) => a.sort_index - b.sort_index || a.name.localeCompare(b.name));
}

/// The names from the top of a category's parent chain down to it. A parent
/// cycle - a restored backup can hold one - ends the walk at the first repeat;
/// without that this grew an array until the engine gave up, freezing the
/// window for seconds and breaking the palette (A2-45).
function catPath(id) {
  const out = [];
  const seen = new Set();
  let cur = catById(id);
  while (cur && !seen.has(cur.id)) {
    seen.add(cur.id);
    out.push(cur.name);
    cur = cur.parent_id ? catById(cur.parent_id) : null;
  }
  out.reverse();
  return out;
}

function catPathString(id) { return catPath(id).join(' / '); }

/// The top of a category's parent chain: the first ancestor with no parent,
/// or whose parent no longer exists. null when the chain runs in a circle and
/// so has no top (A2-45).
function catRoot(cat) {
  const seen = new Set();
  let cur = cat;
  while (cur) {
    if (seen.has(cur.id)) return null;
    seen.add(cur.id);
    const parent = cur.parent_id ? catById(cur.parent_id) : null;
    if (!parent) return cur;
    cur = parent;
  }
  return null;
}

/// Said when a move would put a category under one whose SAVED parent chain
/// runs in a loop (A2-45).
const CATEGORY_LOOP_REFUSAL = 'That category is part of a loop - move one of its categories to the top level first.';

/// Whether `parentId` (null: the top level) may receive a category. Not a
/// category whose saved chain has no root: category_reparent walks the new
/// parent's chain upwards looking for the moved id, and a loop that does not
/// contain it never ends - on the main thread, so the whole app froze
/// (A2-45). Loop members are shown so they can be moved OUT; nothing moves IN.
function categoryCanHoldChildren(parentId) {
  if (!parentId) return true;
  const parent = catById(parentId);
  return !!parent && !!catRoot(parent);
}

/// A category and every category under it, each once - cycle-safe (A2-45).
/// `scope` names the tree to walk when it may not be the one the sidebar is
/// showing (the key list is rebuilt from the Servers view too).
function categoryAndDescendants(catId, scope) {
  const kids = scope && scope !== state.categoryScope ? (id) => childrenOfScoped(id, scope) : childrenOf;
  const seen = new Set();
  const stack = [catId];
  while (stack.length) {
    const id = stack.pop();
    if (seen.has(id)) continue;
    seen.add(id);
    for (const child of kids(id)) stack.push(child.id);
  }
  return seen;
}

function activeCategoryId() { return state.activeCategoryByScope[state.categoryScope] || 'all'; }

/// What selecting the category lists - its keys (or servers) and those of
/// every category under it, each counted once (A2-23). The badge counted only
/// direct members, so "Prod 0" opened a populated list.
function categoryCount(catId) {
  return state.categoryScope === 'host' ? hostsInCategoryRecursive(catId).length : keysInCategoryRecursive(catId).length;
}

/// Whether a key belongs under "Uncategorized": none of its categories leads
/// up to a root of the tree - it has none, they no longer exist, or a restored
/// vault left them in a parent cycle. Such a key used to render nowhere at all
/// in the default list (A2-45).
function keyIsUncategorized(k) {
  return !(state.keyCategories[k.id] || []).some((id) => {
    const c = catById(id);
    return !!c && c.scope === 'key' && !!catRoot(c);
  });
}

function uncategorizedKeyCount() {
  return state.keys.filter(keyIsUncategorized).length;
}

function keysInCategoryRecursive(catId) {
  const cats = categoryAndDescendants(catId, 'key');
  return state.keys.filter(k => (state.keyCategories[k.id] || []).some((id) => cats.has(id)));
}

/// The category the KEY list is filtered by, whichever tree the sidebar shows.
/// The list used the active category of the sidebar's scope, so a key list
/// rebuilt from the Servers view was filtered by a server category.
function activeKeyCategoryId() { return state.activeCategoryByScope.key || 'all'; }

/// The key list the UI renders: the active CATEGORY narrows the pool first,
/// then the search box and the type filter narrow it further.
///
/// There used to be a second `function filteredKeys()` further down this file
/// that applied only the search and type filters. Function declarations hoist,
/// so the later one silently replaced this one for the single caller
/// (renderKeyList) - and the category filter did nothing at all. Selecting a
/// category in the sidebar rendered every key in the vault, which also made
/// "All categories" and a specific category look identical.
function filteredKeys() {
  const q = el('searchInput').value.trim().toLowerCase();
  const type = el('typeFilter').value;
  let pool = state.keys;
  const activeCat = activeKeyCategoryId();
  if (activeCat === 'uncategorized') {
    pool = state.keys.filter(keyIsUncategorized);
  } else if (activeCat !== 'all') {
    pool = keysInCategoryRecursive(activeCat);
  }
  return pool.filter(k => {
    if (type && k.key_type !== type) {
      if (type !== 'ecdsa' || !k.key_type.startsWith('ecdsa')) return false;
    }
    if (!q) return true;
    const hay = [k.name, k.comment, k.fingerprint_sha256].filter(Boolean).join(' ').toLowerCase();
    return hay.includes(q);
  });
}

// ─── sidebar category tree render ──────────────────────────────────────────

function catNodeEl(cat, depth) {
  const wrap = document.createElement('div');
  const row = document.createElement('div');
  row.className = 'cat-node';
  row.dataset.id = cat.id;
  row.dataset.depth = String(depth);
  // A drop is category_reparent, which the backend refuses while the vault
  // is locked (A6-08); applyLockGates() keeps this in step afterwards. Not
  // the HTML5 `draggable` (A3-23): a native drag would take the pointer
  // events the drag below runs on.
  row.dataset.draggable = state.unlocked ? 'true' : 'false';
  if (activeCategoryId() === cat.id) row.classList.add('active');
  // Keyboard-operable (A1-11): a tab stop, Enter/Space filter by it. It is a
  // toggle - selecting the active category clears the filter - so it says
  // whether it is pressed.
  row.tabIndex = 0;
  row.setAttribute('role', 'button');
  row.setAttribute('aria-pressed', activeCategoryId() === cat.id ? 'true' : 'false');
  row.setAttribute('aria-label', cat.name);
  row.addEventListener('keydown', (ev) => {
    if (ev.target !== row || (ev.key !== 'Enter' && ev.key !== ' ')) return;
    ev.preventDefault();
    setActiveCategory(cat.id);
  });

  const kids = childrenOf(cat.id);
  // A real button when there is something to expand, so it is reachable and
  // named for the keyboard; a leaf keeps an empty spacer.
  const chev = document.createElement(kids.length ? 'button' : 'span');
  chev.className = 'cat-chevron';
  if (kids.length === 0) chev.classList.add('leaf');
  else {
    const open = state.expandedCatIds.has(cat.id);
    chev.type = 'button';
    chev.setAttribute('aria-expanded', open ? 'true' : 'false');
    chev.setAttribute('aria-label', (open ? 'Collapse ' : 'Expand ') + cat.name);
    chev.innerHTML = ico('chevron-right');
    if (open) chev.classList.add('expanded');
    chev.addEventListener('click', (e) => { e.stopPropagation(); toggleCatExpanded(cat.id); });
  }
  row.appendChild(chev);

  const catIco = document.createElement('span');
  catIco.className = 'cat-ico';
  catIco.innerHTML = ico(state.expandedCatIds.has(cat.id) ? 'folder-open' : 'folder');
  row.appendChild(catIco);

  const lbl = document.createElement('span');
  lbl.className = 'cat-label';
  lbl.textContent = cat.name;
  row.appendChild(lbl);

  const cnt = document.createElement('span');
  cnt.className = 'cat-count';
  const n = categoryCount(cat.id);
  cnt.textContent = n;
  row.appendChild(cnt);

  const menuBtn = document.createElement('button');
  menuBtn.className = 'cat-actions-btn';
  menuBtn.title = 'Category actions';
  menuBtn.setAttribute('aria-haspopup', 'menu');
  menuBtn.setAttribute('aria-expanded', 'false');
  menuBtn.innerHTML = ico('ellipsis');
  menuBtn.addEventListener('click', (e) => { e.stopPropagation(); openCatMenu(cat, menuBtn); });
  // Every item in that menu changes categories (A6-08).
  lockGate(menuBtn, 'categories');
  row.appendChild(menuBtn);

  row.addEventListener('click', () => { setActiveCategory(cat.id); });
  attachCatDnD(row, cat);

  wrap.appendChild(row);

  if (kids.length) {
    const childWrap = document.createElement('div');
    childWrap.className = 'cat-children';
    if (!state.expandedCatIds.has(cat.id)) childWrap.hidden = true;
    for (const c of kids) childWrap.appendChild(catNodeEl(c, depth + 1));
    wrap.appendChild(childWrap);
  }
  return wrap;
}

function renderCategoryTree() {
  const tree = el('catTree');
  if (!tree) return;
  // The tree is rebuilt on every change. Whatever in it had the focus - a row,
  // its chevron, its "..." button - gets it back afterwards, or a keyboard user
  // is dropped at the top of the page after every expand or filter (A1-26).
  const had = tree.contains(document.activeElement) ? document.activeElement : null;
  const hadNode = had && had.closest('.cat-node');
  const refocus = hadNode && {
    id: hadNode.dataset.id,
    part: had.classList.contains('cat-chevron') ? '.cat-chevron' : (had.classList.contains('cat-actions-btn') ? '.cat-actions-btn' : null),
  };
  tree.innerHTML = '';
  const panel = el('catPanel');
  /// The tree filters the list you are looking at, so it belongs to Keys and
  /// Servers and nowhere else - it used to sit under Settings too, offering to
  /// filter a view with nothing in it to filter.
  const relevant = state.view === 'keys' || state.view === 'connect';
  const title = el('catPanelTitle');
  if (title) title.textContent = state.categoryScope === 'host' ? 'Server categories' : 'Key categories';
  if (panel) {
    // Nothing while the vault is locked: category names are vault content.
    panel.hidden = !relevant || !state.unlocked
      || (state.categories.filter(c => c.scope === state.categoryScope).length === 0 && !state.orphans);
    // The narrow-window drawer shows this same panel: with nothing in it, its
    // buttons are disabled and say why - the vault first, if that is the
    // reason - and an open drawer closes.
    for (const b of document.querySelectorAll('.cat-drawer-btn')) {
      if (b.dataset.drawerTitle === undefined) b.dataset.drawerTitle = b.title;
      b.disabled = panel.hidden;
      b.title = !panel.hidden ? b.dataset.drawerTitle
        : !state.unlocked ? (state.hasVault ? 'Unlock the vault to see categories' : 'Create a vault to use categories')
          : 'No categories yet - add a ' + (state.categoryScope === 'host' ? 'server' : 'key') + ' first';
    }
    if (panel.hidden && catDrawerOpen()) setCatDrawer(false);
  }
  if (state.orphans) {
    const u = document.createElement('div');
    u.className = 'cat-node uncategorized';
    u.dataset.id = 'uncategorized';
    u.dataset.depth = '0';
    if (activeCategoryId() === 'uncategorized') u.classList.add('active');
    const chev = document.createElement('span'); chev.className = 'cat-chevron leaf'; u.appendChild(chev);
    const catIco = document.createElement('span'); catIco.className = 'cat-ico'; catIco.innerHTML = ico('folder'); u.appendChild(catIco);
    const lbl = document.createElement('span'); lbl.className = 'cat-label'; lbl.textContent = state.categoryScope === 'host' ? 'Uncategorized servers' : 'Uncategorized keys'; u.appendChild(lbl);
    const cnt = document.createElement('span'); cnt.className = 'cat-count'; cnt.textContent = state.categoryScope === 'host' ? state.servers.filter(s => !s.categoryId).length : uncategorizedKeyCount(); u.appendChild(cnt);
    u.addEventListener('click', () => setActiveCategory('uncategorized'));
    u.tabIndex = 0;
    u.setAttribute('role', 'button');
    u.setAttribute('aria-pressed', activeCategoryId() === 'uncategorized' ? 'true' : 'false');
    u.setAttribute('aria-label', lbl.textContent);
    u.addEventListener('keydown', (ev) => {
      if (ev.target !== u || (ev.key !== 'Enter' && ev.key !== ' ')) return;
      ev.preventDefault();
      setActiveCategory('uncategorized');
    });
    tree.appendChild(u);
  }
  for (const c of childrenOf(null)) tree.appendChild(catNodeEl(c, 0));
  if (refocus) {
    const node = [...tree.querySelectorAll('.cat-node')].find((n) => n.dataset.id === refocus.id);
    const target = node && (refocus.part ? node.querySelector(refocus.part) : node);
    if (target && target.offsetParent !== null) target.focus();
  }
}

/// Below 900px the category tree opens as a drawer over the page, from the
/// Keys toolbar or the server list (A1-06 / A5-13). Hiding it there took
/// filtering, creating, renaming, moving and deleting categories away at the
/// minimum window size - and at the default size with Interface scale 125%+.
function catDrawerOpen() { return el('app').classList.contains('cat-drawer-open'); }

function setCatDrawer(open, o) {
  if (open === catDrawerOpen()) return;
  // Nothing to show (renderCategoryTree hides the panel and disables the
  // buttons then): no empty drawer, no listener, no focus on a hidden node.
  if (open && el('catPanel').hidden) return;
  el('app').classList.toggle('cat-drawer-open', open);
  for (const b of document.querySelectorAll('.cat-drawer-btn')) b.setAttribute('aria-expanded', open ? 'true' : 'false');
  if (open) {
    document.addEventListener('mousedown', onCatDrawerOutside, true);
    const panel = el('catPanel');
    const first = panel.querySelector('.cat-node.active') || panel.querySelector('.cat-node') || el('catAddRootBtn');
    if (first) first.focus();
    return;
  }
  document.removeEventListener('mousedown', onCatDrawerOutside, true);
  if (o && o.focusButton) {
    const btn = el(state.view === 'connect' ? 'serverCatDrawerBtn' : 'catDrawerBtn');
    if (btn) btn.focus();
  }
}

/// A click outside the drawer closes it - but not one on its own toggle, on a
/// menu it opened or on a dialog one of its actions opened.
function onCatDrawerOutside(ev) {
  const t = ev.target;
  if (el('catPanel').contains(t) || (t.closest && t.closest('.cat-drawer-btn, .ctx-menu, .modal-backdrop'))) return;
  setCatDrawer(false);
}

/// The Files frame (styles.css): in Files and Split the file lists get the
/// window. One class, set from the active tab and the view, wherever one of
/// them changes: activateSessionSurface, switchView, updateTerminalHead.
function applyFilesFrame() {
  const tab = state.sessions.get(state.activeTabId);
  const on = state.view === 'connect' && !!tab && tab.mode !== 'ssh';
  if (on === el('app').classList.contains('files-mode')) return;
  setServerDrawer(false);
  setCatDrawer(false); // by key, with nothing clicked, it would stay open
  el('app').classList.toggle('files-mode', on);
  const nav = document.querySelector('.nav-item[data-view="connect"]');
  if (on) nav.setAttribute('aria-expanded', 'false'); // it opens the drawer now
  else nav.removeAttribute('aria-expanded');
  // Which category the servers are filtered by goes along with their list.
  document.querySelector(on ? '.server-list-head' : '.topbar-head').append(el('breadcrumb'));
  ignoreSecondClick();
}

/// A click on Shell, Files or a tab moves the page under the mouse, and so does a
/// connection that ends or comes back. The second click of a double-click would land
/// on what is there now, such as the search button of the top bar, a column title or
/// another file. It does nothing; the next single click ends the watch.
const FRAME_CLICKS = ['mousedown', 'mouseup', 'click', 'dblclick'];
function ignoreSecondClick() {
  for (const type of FRAME_CLICKS) window.addEventListener(type, onFrameSecondClick, true);
}
function onFrameSecondClick(ev) {
  if (ev.detail > 1) {
    ev.preventDefault();
    ev.stopPropagation();
  } else if (ev.type === 'mousedown') {
    for (const type of FRAME_CLICKS) window.removeEventListener(type, onFrameSecondClick, true);
  }
}

/// In the Files frame the list of servers is a drawer over the files. It opens
/// from the Servers button, Ctrl+2 and "+", and closes with a choice, Escape, or
/// a click or the focus outside it.
let serverDrawerOpener = null; // what had the focus before it opened
function serverDrawerOpen() { return el('app').classList.contains('servers-open'); }
function setServerDrawer(open, o) {
  if (open === serverDrawerOpen()) return;
  // Not behind a question that came up while the servers were read.
  if (open && (!el('app').classList.contains('files-mode') || modalStack.length)) return;
  if (open && el('app').classList.contains('term-max')) toggleTermMax(); // it opens beside the rail
  closeKeyConnectMenu(); // that of a server's row
  el('app').classList.toggle('servers-open', open);
  document.querySelector('.nav-item[data-view="connect"]').setAttribute('aria-expanded', open ? 'true' : 'false');
  for (const type of ['mousedown', 'focusin']) document[open ? 'addEventListener' : 'removeEventListener'](type, onServerDrawerOutside, true);
  if (open) {
    serverDrawerOpener = document.activeElement;
    el('serverSearch').select(); // the text of the last time, which typing replaces
    return;
  }
  setCatDrawer(false);
  const back = serverDrawerOpener;
  serverDrawerOpener = null;
  if (!o || !o.restoreFocus) return;
  if (back && document.contains(back)) back.focus();
  focusFilesIfLost(); // as after a dialog
}

function onServerDrawerOutside(ev) {
  const t = ev.target;
  if (!t.closest || t.closest('#serverCol, #catPanel, .nav-item[data-view="connect"], .ctx-menu, .modal-backdrop, #toast')) return;
  setServerDrawer(false);
}

/// The Servers button and Ctrl+2: a drawer in the Files frame, else the Servers
/// view.
function toggleServers() {
  if (el('app').classList.contains('files-mode')) setServerDrawer(!serverDrawerOpen(), { restoreFocus: true });
  else switchView('connect');
}

function toggleCatExpanded(id) {
  if (state.expandedCatIds.has(id)) state.expandedCatIds.delete(id);
  else state.expandedCatIds.add(id);
  renderCategoryTree();
}

function setActiveCategory(id) {
  if (activeCategoryId() === id) id = 'all';
  state.activeCategoryByScope[state.categoryScope] = id;
  renderCategoryTree();
  updateBreadcrumb();
  if (state.categoryScope === 'host') renderServerList();
  else renderKeyList();
  updateSelectionHint();
}

// ─── category CRUD ─────────────────────────────────────────────────────────

async function loadCategories() {
  let res;
  try {
    res = await call('category_list');
  } catch (e) {
    // Reported here, not thrown (A2-20): through loadKeys() a rejection here
    // used to abort refreshVaultStatus() and, at boot, main() itself - no 10 s
    // poll, no idle-activity listeners, no stored settings. The tree keeps
    // what it had.
    toast('Could not load categories: ' + errText(e), 'err');
    return;
  }
  state.categories = res.categories || [];
  state.categoryScope = currentCategoryScope();
  state.keyCategories = res.allKeyCategories || {};
  rebuildCategoryIndex();
  // The backend only counts empty category links. Keys under rootless
  // cycles or deleted ids are Uncategorized in this UI too (A2-45).
  state.orphans = state.categoryScope === 'host' ? !!res.hostOrphans : uncategorizedKeyCount() > 0;
  renderCategoryTree();
  updateBreadcrumb();
}

async function createCategory(name, parentId, color) {
  if (!name) return null;
  const cat = await call('category_create', { name, parentId, color, scope: state.categoryScope });
  await loadCategories();
  showAuditWarning(cat);
  return cat;
}

async function deleteCategory(id) {
  if (!lockGateOpen('categories')) return;
  const cat = catById(id);
  if (!cat) return;
  // What the backend does: subcategories move up to the parent, and so do the
  // servers of a server category (to Uncategorized at the top level); keys
  // just lose this category.
  const parent = cat.parent_id ? catById(cat.parent_id) : null;
  const up = parent ? `"${parent.name}"` : 'the top level';
  const ok = await confirmModal('Delete category', cat.scope === 'host'
    ? `Delete category "${cat.name}"? Its subcategories move up to ${up}, and its servers to ${parent ? up : 'Uncategorized'}.`
    : `Delete category "${cat.name}"? Its subcategories move up to ${up}; keys filed under it lose this category (a key with no other category becomes Uncategorized).`,
    'Delete');
  if (!ok) return;
  try {
    const res = await call('category_delete', { id });
    await loadCategories();
    if (activeCategoryId() === id) setActiveCategory('all');
    // Its servers point at another category now: read them again, or they
    // keep the deleted id - out of every category view, and not savable
    // (A2-54). loadServers re-renders the list.
    if (cat.scope === 'host') await loadServers();
    if (state.categoryScope === 'host') renderServerList(); else renderKeyList();
    // `reassigned` lists only the moved subcategories now (A2-31: it used to
    // hold every sibling as well).
    const moved = res && Array.isArray(res.reassigned) ? res.reassigned.length : 0;
    toast(`Category "${cat.name}" deleted.` + (moved ? ` ${moved} ${moved === 1 ? 'subcategory' : 'subcategories'} moved up.` : ''), 'ok');
    showAuditWarning(res);
  } catch (e) { toast(errText(e), 'err'); }
}

async function renameCategory(id) {
  if (!lockGateOpen('categories')) return;
  const cat = catById(id); if (!cat) return;
  promptModal(`Rename category`, 'Enter a new name.', cat.name, async (newName) => {
    if (!newName || newName === cat.name) return;
    try { await call('category_rename', { id, name: newName }); await loadCategories(); toast('Renamed.', 'ok'); }
    catch (e) { toast(errText(e), 'err'); }
  });
}

async function moveCategoryPrompt(id) {
  if (!lockGateOpen('categories')) return;
  // The category itself and what is under it cannot be its new parent, and
  // neither can a member of a restored loop (A2-45). The top level is
  // always offered: that is how a loop member is moved out to repair it.
  const own = categoryAndDescendants(id);
  // opens the picker in single-select mode for choosing a new parent
  openCategoryPicker({
    title: 'Move to...',
    scope: state.categoryScope,
    initial: [],
    single: true,
    topLevel: true,
    exclude: (cat) => own.has(cat.id) || !categoryCanHoldChildren(cat.id),
    onSave: async (parentIds) => {
      if (!parentIds.length) return;
      const parentId = parentIds[0] || null;  // '' is the top-level row
      // Whatever reached here, a loop is never sent as the destination.
      if (!categoryCanHoldChildren(parentId)) { toast(CATEGORY_LOOP_REFUSAL, 'err'); return; }
      try { await call('category_reparent', { id, newParentId: parentId }); await loadCategories(); toast('Moved.', 'ok'); }
      catch (e) { toast(errText(e), 'err'); }
    },
  });
}

async function addCategoryPrompt(parentId) {
  if (!lockGateOpen('categories')) return;
  promptModal('New category', 'Enter a name.', '', async (name) => {
    if (!name) return;
    // promptModal does not await this callback, so a rejection here was only
    // ever an "unhandled rejection" log line: a refused create looked like
    // nothing had happened (A2-20).
    try {
      const cat = await createCategory(name, parentId || null, null);
      if (cat) { state.expandedCatIds.add(parentId || ''); /* noop for roots */ if (parentId) state.expandedCatIds.add(parentId); renderCategoryTree(); toast(`Created "${cat.name}".`, 'ok'); }
    } catch (e) { toast(errText(e), 'err'); }
  });
}

// ─── menus ────────────────────────────────────────────────────────────────
//
// The vault, category "...", key-connect, server and terminal right-click
// menus and the ssh-config import menu are built by openMenu(): role=menu of
// menuitems, the focus on the first item, ArrowUp/ArrowDown/Home/End, Escape
// and a click outside close it, the focus goes back where it came from, the
// opener's aria-expanded is reset, and the menu is kept on screen
// (positionCtxMenuAt). They used to be ad-hoc builders that ignored the
// keyboard, opened at the raw pointer position off the window's edge and left
// aria-expanded="true" behind (A2-50 / A1-26 / A2-21 / A1-04). The SFTP file,
// folder, local-pane and bookmark menus are built by it too; the cascading
// host picker below builds its own. All of them use the one #keyConnectMenu,
// so closeKeyConnectMenu() closes whichever is open, and only one menu is
// ever open.

/// The open menu's bookkeeping: { anchor, opener, onClose, cleanup }, or null.
let activeMenu = null;

/// items: { label, icon, sub, title, danger, disabled, checked, key, onSelect } or 'sep'.
/// title: the tooltip, for a label that is cut. checked: true or false for an item that
/// is ticked or not; the tick takes the place of the icon. key: the key that does the same
/// without the menu ("Ctrl+F", "Alt+Down", "Del"), drawn at the item's right end
/// (styles.css).
/// at: the anchor element (the menu opens below it; above with opts.above,
/// right-aligned with opts.alignRight) or a { x, y } point.
/// opts.label names the menu for assistive tech; opts.onClose runs once when
/// it closes, however it closes. Activating the same anchor again closes it.
function openMenu(at, items, opts) {
  opts = opts || {};
  const anchor = at instanceof Element ? at : null;
  if (anchor && activeMenu && activeMenu.anchor === anchor) { closeKeyConnectMenu(); return null; }
  closeKeyConnectMenu();
  const active = document.activeElement;
  const opener = active && active !== document.body ? active : null;
  const menu = document.createElement('div');
  menu.className = 'ctx-menu';
  menu.id = 'keyConnectMenu';
  menu.setAttribute('role', 'menu');
  if (opts.label) menu.setAttribute('aria-label', opts.label);
  for (const it of items) {
    if (it === 'sep') {
      const sep = document.createElement('div');
      sep.className = 'ctx-sep';
      sep.setAttribute('role', 'separator');
      menu.appendChild(sep);
      continue;
    }
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'ctx-item' + (it.danger ? ' danger' : '');
    b.setAttribute('role', it.checked === undefined ? 'menuitem' : 'menuitemcheckbox');
    if (it.checked !== undefined) b.setAttribute('aria-checked', String(it.checked));
    b.tabIndex = -1;
    b.disabled = !!it.disabled;
    if (it.title) b.title = it.title;
    b.innerHTML = ico(it.checked === undefined ? it.icon : it.checked ? 'check' : 'blank');
    const text = document.createElement('span');
    text.textContent = it.label;
    if (it.sub) {
      const small = document.createElement('small');
      small.textContent = it.sub;
      text.append(' ', small);
    }
    b.appendChild(text);
    if (it.key) {
      b.dataset.key = it.key;
      b.setAttribute('aria-keyshortcuts', it.key.replace('Ctrl', 'Control').replace('Del', 'Delete').replace('Down', 'ArrowDown'));
    }
    b.addEventListener('click', () => {
      // Closed first, with the focus back where it was, so an action that
      // opens a dialog hands the focus on from there (and gets it back).
      closeKeyConnectMenu({ restoreFocus: true });
      it.onSelect();
    });
    menu.appendChild(b);
  }
  document.body.appendChild(menu);
  if (anchor) {
    const r = anchor.getBoundingClientRect();
    const x = opts.alignRight ? r.right - menu.offsetWidth : r.left;
    const y = opts.above ? r.top - menu.offsetHeight - 6 : r.bottom + 4;
    positionCtxMenuAt(menu, x, y);
    if (anchor.hasAttribute('aria-expanded')) anchor.setAttribute('aria-expanded', 'true');
  } else {
    positionCtxMenuAt(menu, at.x, at.y);
  }
  const enabledItems = () => [...menu.querySelectorAll('.ctx-item:not(:disabled)')];
  // Window, capture phase: ahead of the dialog Escape handler and the page
  // shortcuts, so Escape closes the menu and nothing under it.
  const onKey = (ev) => {
    if (ev.key === 'Escape') {
      ev.preventDefault();
      ev.stopImmediatePropagation();
      closeKeyConnectMenu({ restoreFocus: true });
      return;
    }
    if (!menu.contains(document.activeElement)) return;
    if (ev.key === 'Tab') {
      ev.preventDefault();
      closeKeyConnectMenu({ restoreFocus: true });
      return;
    }
    const list = enabledItems();
    const i = list.indexOf(document.activeElement);
    const next = { ArrowDown: list[(i + 1) % list.length], ArrowUp: list[(i - 1 + list.length) % list.length],
      Home: list[0], End: list[list.length - 1] }[ev.key];
    if (!next) return;
    ev.preventDefault();
    ev.stopImmediatePropagation();
    next.focus();
  };
  const onDown = (ev) => {
    if (menu.contains(ev.target)) return;
    // The opener's own click toggles the menu shut (see above); closing it
    // here on mousedown would make that click open it again.
    if (anchor && anchor.contains(ev.target)) return;
    closeKeyConnectMenu();
  };
  window.addEventListener('keydown', onKey, true);
  document.addEventListener('mousedown', onDown, true);
  activeMenu = {
    anchor, opener, onClose: opts.onClose,
    cleanup: () => {
      window.removeEventListener('keydown', onKey, true);
      document.removeEventListener('mousedown', onDown, true);
    },
  };
  const first = enabledItems()[0];
  if (first) first.focus();
  return menu;
}

// ─── cat row menu ─────────────────────────────────────────────────────────

function openCatMenu(cat, anchor) {
  // Move up / Move down do what a drag above or below a neighbour does, with
  // no drag (WCAG 2.2 SC 2.5.7); so does Alt+ArrowUp / Alt+ArrowDown on the
  // focused row (attachCatDnD).
  const { list, i } = catShownSiblings(cat.id);
  openMenu(anchor, [
    { label: 'Rename', icon: 'pencil', onSelect: () => renameCategory(cat.id) },
    { label: 'New subcategory', icon: 'folder-plus', onSelect: () => addCategoryPrompt(cat.id) },
    { label: 'Move to...', icon: 'move', onSelect: () => moveCategoryPrompt(cat.id) },
    { label: 'Move up', icon: 'arrow-up', disabled: i <= 0, onSelect: () => catMoveBy(cat.id, -1) },
    { label: 'Move down', icon: 'arrow-down', disabled: i < 0 || i >= list.length - 1, onSelect: () => catMoveBy(cat.id, 1) },
    { label: 'Delete', icon: 'x', danger: true, onSelect: () => deleteCategory(cat.id) },
  ], { alignRight: true, label: 'Category actions' });
}

/// The rows shown beside a category (under the parent its row is shown
/// under) and its place among them.
function catShownSiblings(id) {
  const list = childrenOf(state.uiParentOf.get(id) || null);
  return { list, i: list.findIndex((c) => c.id === id) };
}

/// Move a category one place up (-1) or down (+1) among the rows shown beside
/// it: before the one above, or after the one below - the drag's zones.
async function catMoveBy(id, step) {
  if (!lockGateOpen('categories')) return;
  const { list, i } = catShownSiblings(id);
  const other = i < 0 ? null : list[i + step];
  if (!other) return;
  try {
    await moveCategoryTo(id, other, step < 0 ? 'before' : 'after');
  } catch (err) { toast(errText(err), 'err'); }
  await catReadBack();
}

/// After a category move: read back whatever did change (a refused move
/// changes nothing; a failed renumbering may have changed some) - this never
/// rejects - then redraw the list the tree filters (server categories are
/// moved in Servers).
async function catReadBack() {
  await loadCategories();
  if (state.categoryScope === 'host') renderServerList(); else renderKeyList();
}

// ─── pointer drag and drop (the sidebar tree, the tabs; sftp.js uses it too) ─
//
// In-page drags run on pointer events, not HTML5 drag and drop (A3-23). On
// Windows the webview's drop handling belongs to Tauri while
// `dragDropEnabled` is on - and OS file drops onto the SFTP list need it on -
// so HTML5 `dragover` / `drop` never reach the page: a category drag, an SFTP
// move or a pane-to-pane transfer started (the cursor changed) and did nothing.
//
// A press that moves past POINTER_DRAG_THRESHOLD_PX is a drag: a ghost
// follows the pointer, the target under it is lit, Escape cancels, and only
// the release acts. Whatever is dragged can also be done without dragging
// (WCAG 2.2 SC 2.5.7): the category menu's Move to..., Move up and Move down
// (Alt+ArrowUp / Alt+ArrowDown on a focused row), Ctrl+Shift+PageUp / PageDown
// for a tab, and Move to... / Download / Upload in the SFTP menus.

const POINTER_DRAG_THRESHOLD_PX = 5;
/// So often a drag looks again at what is under the pointer, which can change while the
/// pointer rests, and a list that is dragged to its edge scrolls.
const DRAG_BEAT_MS = 100;
/// The press or drag being watched, or null: one at a time.
let pointerDrag = null;

/// Watch a press (`ev`, a pointerdown) that may become a drag.
///   o.label        what the ghost says; without it there is none;
///   o.begins(x, y) whether the press is a drag now, in place of the threshold;
///   o.over(x, y, beat)   lights the target under the pointer, true when there is one
///                  (the ghost dims over anything else), or { ok, says }: with a line for
///                  the ghost. `beat`: called by the clock, not by a move;
///   o.drop(x, y)   the release of a drag that was not cancelled;
///   o.cleanup(cancelled)   takes the lights down - once, however the gesture ends;
///                  `cancelled`: by Escape;
///   o.onStart()    the press became a drag.
/// Returns false (and watches nothing) while another gesture is under way.
function beginPointerDrag(ev, o) {
  if (pointerDrag) return false;
  const g = { id: ev.pointerId, x: ev.clientX, y: ev.clientY, started: false, cancelled: false, cleaned: false, ghost: null, timer: 0, stop: onCancel };
  pointerDrag = g;
  const tidy = () => {
    clearInterval(g.timer);
    if (g.ghost) { g.ghost.remove(); g.ghost = null; }
    document.body.classList.remove('pointer-dragging');
    if (g.started && !g.cleaned) {
      g.cleaned = true;
      if (typeof o.cleanup === 'function') o.cleanup(g.cancelled);
    }
  };
  const look = (beat) => {
    const to = o.over(g.x, g.y, beat);
    if (!g.ghost) return;
    g.ghost.lastChild.textContent = (to && to.says) || '';
    g.ghost.classList.toggle('no-drop', !(to === true || (to && to.ok)));
    // Beside the pointer, and where the window ends before it on the other side of it.
    const { offsetWidth: w, offsetHeight: h } = g.ghost;
    g.ghost.style.left = Math.min(g.x + 14, window.innerWidth - w - 4) + 'px';
    g.ghost.style.top = (g.y + 12 + h > window.innerHeight ? g.y - h - 8 : g.y + 12) + 'px';
  };
  const onMove = (e) => {
    if (e.pointerId !== g.id) return;
    if (!(e.buttons & 1)) { onCancel(e); return; } // let go, and the page was not told
    if (g.cancelled) return;
    if (!g.started) {
      if (o.begins ? !o.begins(e.clientX, e.clientY)
        : Math.hypot(e.clientX - g.x, e.clientY - g.y) < POINTER_DRAG_THRESHOLD_PX) return;
      g.started = true;
      if (o.label !== undefined) {
        g.ghost = document.createElement('div');
        g.ghost.className = 'drag-ghost';
        g.ghost.setAttribute('aria-hidden', 'true');
        g.ghost.append(document.createElement('div'), document.createElement('div'));
        g.ghost.firstChild.textContent = o.label;
        document.body.appendChild(g.ghost);
        document.body.classList.add('pointer-dragging');
      }
      g.timer = setInterval(look, DRAG_BEAT_MS, true);
      if (typeof o.onStart === 'function') o.onStart();
    }
    [g.x, g.y] = [e.clientX, e.clientY];
    look(false);
  };
  const onKey = (e) => {
    if (e.key !== 'Escape' || !g.started || g.cancelled) return;
    // Only the drag hears this Escape - not a filter bar, not a dialog.
    e.preventDefault();
    e.stopImmediatePropagation();
    g.cancelled = true;
    tidy();
  };
  const end = () => {
    if (pointerDrag === g) pointerDrag = null;
    window.removeEventListener('pointermove', onMove, true);
    window.removeEventListener('pointerup', onUp, true);
    window.removeEventListener('pointercancel', onCancel, true);
    window.removeEventListener('keydown', onKey, true);
    window.removeEventListener('blur', onCancel);
    tidy();
  };
  function onUp(e) {
    if (e.pointerId !== g.id) return;
    const drop = g.started && !g.cancelled;
    end();
    // The release of a drag - a cancelled one too - is not also a click on
    // what is under it: a row click selects, a tree click filters, and a
    // double-click (a press that ended a click, then dragged) downloads or
    // uploads the row.
    if (g.started) swallowNextClick();
    if (drop) o.drop(e.clientX, e.clientY);
  }
  // The window lost the pointer (blur), the system took the gesture
  // (pointercancel) or the vault locked (stop): the drag ends here. Its
  // release, if it still comes, is not a click either; a new press means it
  // never will.
  function onCancel(e) {
    if (e && e.pointerId !== undefined && e.pointerId !== g.id) return;
    const started = g.started;
    end();
    if (started) swallowReleaseOf(g.id);
  }
  window.addEventListener('pointermove', onMove, true);
  window.addEventListener('pointerup', onUp, true);
  window.addEventListener('pointercancel', onCancel, true);
  window.addEventListener('keydown', onKey, true);
  window.addEventListener('blur', onCancel);
  return true;
}

/// The click - and the double-click, when the press ended one - a browser
/// sends after a release: dispatched in the same task as the release, so
/// listeners taken down on the next tick see them.
function swallowNextClick() {
  const swallow = (e) => { e.stopPropagation(); e.preventDefault(); };
  window.addEventListener('click', swallow, { capture: true, once: true });
  window.addEventListener('dblclick', swallow, { capture: true, once: true });
  setTimeout(() => {
    window.removeEventListener('click', swallow, { capture: true });
    window.removeEventListener('dblclick', swallow, { capture: true });
  }, 0);
}

/// After a drag that was cut short: the release of pointer `id` - whenever
/// it comes - clicks nothing. A press first means the release happened
/// outside the window, and the wait ends there, so a later click is left
/// alone.
function swallowReleaseOf(id) {
  const stop = () => {
    window.removeEventListener('pointerup', up, true);
    window.removeEventListener('pointerdown', stop, true);
  };
  const up = (e) => {
    if (e.pointerId !== id) return;
    stop();
    swallowNextClick();
  };
  window.addEventListener('pointerup', up, true);
  window.addEventListener('pointerdown', stop, true);
}

/// A category row drags by the pointer (see beginPointerDrag); its chevron
/// and "..." button stay buttons. Focused, Alt+ArrowUp / Alt+ArrowDown move
/// it one place without a drag.
function attachCatDnD(row, cat) {
  row.addEventListener('keydown', (ev) => {
    if (ev.target !== row || !ev.altKey || ev.ctrlKey || ev.metaKey || ev.shiftKey) return;
    const step = ev.key === 'ArrowUp' ? -1 : ev.key === 'ArrowDown' ? 1 : 0;
    if (!step || row.dataset.draggable !== 'true') return;
    ev.preventDefault();
    catMoveBy(cat.id, step);
  });
  row.addEventListener('pointerdown', (ev) => {
    if (ev.button !== 0 || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) return;
    if (ev.target.closest('.cat-chevron, .cat-actions-btn')) return;
    // Locked, the tree is cleared; a row built before the lock carries the
    // gate (applyLockGates).
    if (row.dataset.draggable !== 'true') return;
    beginPointerDrag(ev, {
      label: cat.name,
      onStart: () => row.classList.add('dragging'),
      over: (x, y) => catDragOver(cat.id, x, y),
      cleanup: () => { row.classList.remove('dragging'); clearCatDropMarks(); },
      drop: (x, y) => catDropAt(cat.id, x, y),
    });
  });
}

function clearCatDropMarks() {
  for (const n of document.querySelectorAll('#catTree .cat-node.drop-before, #catTree .cat-node.drop-after, #catTree .cat-node.drop-into')) {
    n.classList.remove('drop-before', 'drop-after', 'drop-into');
  }
}

/// The category row at (x, y) that a drag of `draggedId` can be dropped on.
function catDropRowAt(draggedId, x, y) {
  const hit = document.elementFromPoint(x, y);
  const row = hit && hit.closest ? hit.closest('#catTree .cat-node') : null;
  if (!row || row.classList.contains('uncategorized') || row.dataset.id === draggedId) return null;
  return row;
}

/// Show where the dragged category would go: before, into or after the row
/// under the pointer (A2-07's zones).
function catDragOver(draggedId, x, y) {
  clearCatDropMarks();
  const row = catDropRowAt(draggedId, x, y);
  if (!row) return false;
  row.classList.add('drop-' + catDropZone(row, y));
  return true;
}

/// The release: where it landed is read from the pointer, by the same rule
/// that drew the highlight (reading the highlight after clearing it made
/// every drop "after" - A2-07).
async function catDropAt(draggedId, x, y) {
  const row = catDropRowAt(draggedId, x, y);
  const target = row && catById(row.dataset.id);
  if (!target) return;
  const zone = catDropZone(row, y);
  // A drag that started before the vault locked.
  if (!lockGateOpen('categories')) return;
  try {
    await moveCategoryTo(draggedId, target, zone);
  } catch (err) { toast(errText(err), 'err'); }
  await catReadBack();
}

/// Which part of a category row the pointer is over: the top quarter means
/// before it, the bottom quarter after it, the middle into it.
function catDropZone(row, clientY) {
  const rect = row.getBoundingClientRect();
  const y = clientY - rect.top;
  if (y < rect.height * 0.25) return 'before';
  if (y > rect.height * 0.75) return 'after';
  return 'into';
}

/// Move category `id` before, after or into `target` (A2-07) - the order
/// shown is the order kept, and no row the user did not move moves.
///
/// A parent changes only through category_reparent (it walks the new parent's
/// chain and refuses a loop); the order is written whole, in ONE
/// category_set_order: every category of the list the tree shows, numbered
/// 0, 1, 2 ... as it is shown with `id` in its new place. Rows beside a
/// promoted loop root are numbered like any other - the root's saved parent is
/// never written - so a drop lands where it was dropped, and the same drop
/// again changes nothing. (Renumbering only the "real" siblings around a
/// promoted root's own sort_index put drops one place out and moved rows the
/// user had not touched.)
async function moveCategoryTo(id, target, zone) {
  // Beside a row means under the parent it is SHOWN under: a promoted loop
  // member, or one whose parent no longer exists, is top level. Its saved
  // parent was taken before, so a drop beside CycA sent CycB - a loop - as the
  // new parent, and the backend's walk never ended.
  const parentId = zone === 'into' ? target.id : (state.uiParentOf.get(target.id) || null);
  if (!categoryCanHoldChildren(parentId)) throw new Error(CATEGORY_LOOP_REFUSAL);
  // Where the target is shown before anything changes: a loop member moved
  // out beside its own loop's promoted root breaks the loop, which nests the
  // root under it - the root is then no row to drop beside, and the moved one
  // takes its place (it landed last).
  const targetWasAt = childrenOf(parentId).filter((c) => c.id !== id).findIndex((c) => c.id === target.id);
  if ((state.uiParentOf.get(id) || null) !== parentId) {
    await call('category_reparent', { id, newParentId: parentId });
    // The tree as it is now: moving a loop member out breaks its loop, which
    // changes what the top level shows.
    await loadCategories();
  }
  const siblings = childrenOf(parentId).filter((c) => c.id !== id).map((c) => c.id);
  let at = siblings.length;
  if (zone !== 'into') {
    const i = siblings.indexOf(target.id);
    if (i !== -1) at = zone === 'before' ? i : i + 1;
    else if (targetWasAt !== -1) at = Math.min(targetWasAt, siblings.length);
  }
  const shown = [...siblings.slice(0, at), id, ...siblings.slice(at)];
  await call('category_set_order', { parentId, orderedIds: parentId === null ? shown.concat(categoriesNestedAtTop(shown)) : shown });
}

/// The categories the backend counts as top level that the tree shows
/// nested: a member of a parent loop other than its promoted root, and every
/// category below a loop (their chains never reach the top). category_set_order
/// takes the top level's whole list, so they are named too - after every row
/// shown at the top, in the order they are shown in: their own places among
/// their siblings stay as they are, and no promoted root changes.
function categoriesNestedAtTop(shown) {
  const named = new Set(shown);
  return [...state.catsById.values()]
    .filter((c) => !named.has(c.id) && state.uiParentOf.get(c.id) && !catRoot(c))
    .sort(categoryOrder)
    .map((c) => c.id);
}

// ─── breadcrumb + toolbar cat-filter button ───────────────────────────────

function updateBreadcrumb() {
  const bc = el('breadcrumb'); if (!bc) return;
  if (state.view !== 'keys' && state.view !== 'connect') { bc.hidden = true; return; }
  let path = [];
  const activeCat = activeCategoryId();
  if (activeCat === 'uncategorized') path = [state.categoryScope === 'host' ? 'Uncategorized servers' : 'Uncategorized keys'];
  else if (activeCat !== 'all') {
    const segs = catPath(activeCat);
    path = segs;
  }
  if (!path.length) { bc.hidden = true; return; }
  bc.hidden = false;
  bc.innerHTML = '';
  const rootLink = document.createElement('a');
  // "Servers", the name the nav and the view use (A5-31).
  rootLink.href = '#'; rootLink.textContent = state.categoryScope === 'host' ? 'Servers' : 'Keys';
  rootLink.addEventListener('click', (e) => { e.preventDefault(); setActiveCategory('all'); });
  bc.appendChild(rootLink);
  // for normal category path, walk segments and add clickable ancestors
  if (activeCat === 'uncategorized') {
    const sep = document.createElement('span'); sep.className = 'crumb-sep'; sep.textContent = '/'; bc.appendChild(sep);
    const cur = document.createElement('span'); cur.className = 'crumb-current'; cur.textContent = state.categoryScope === 'host' ? 'Uncategorized servers' : 'Uncategorized keys'; bc.appendChild(cur);
  } else {
    const segs = catPath(activeCat);
    // The same walk as catPath, ids instead of names; a cycle ends it (A2-45).
    const ids = []; let cur = catById(activeCat);
    while (cur && !ids.includes(cur.id)) { ids.unshift(cur.id); cur = cur.parent_id ? catById(cur.parent_id) : null; }
    for (let i = 0; i < segs.length; i++) {
      const sep = document.createElement('span'); sep.className = 'crumb-sep'; sep.textContent = '/'; bc.appendChild(sep);
      const isLast = i === segs.length - 1;
      if (isLast) {
        const sp = document.createElement('span'); sp.className = 'crumb-current'; sp.textContent = segs[i]; bc.appendChild(sp);
      } else {
        const a = document.createElement('a'); a.href = '#'; a.textContent = segs[i];
        a.addEventListener('click', (e) => { e.preventDefault(); setActiveCategory(ids[i]); });
        bc.appendChild(a);
      }
    }
  }
  const clear = document.createElement('button');
  clear.className = 'crumb-clear'; clear.textContent = 'Clear filter';
  clear.addEventListener('click', () => setActiveCategory('all'));
  bc.appendChild(clear);
}


// ─── multi-select picker (shared widget) ──────────────────────────────────

/// exclude(cat): leave that category (and what is under it) out; topLevel:
/// offer "Top level" first, which answers '' (no parent).
function openCategoryPicker({ title, initial, single, onSave, scope, exclude, topLevel }) {
  // The picker's scope is its own while it is open; the sidebar's comes back
  // when it closes (A2-15). It used to stay switched: the New key dialog
  // opened from Servers left the sidebar on KEY categories, so "+" created a
  // key category there and a click on the tree filtered the wrong list.
  if (el('pickerModal').hidden) state.pickerPrevScope = state.categoryScope;
  if (scope && scope !== state.categoryScope) {
    state.categoryScope = scope;
    rebuildCategoryIndex();
  }
  state.pickerSelected = new Set(initial || []);
  state.pickerSingle = !!single;
  state.pickerCallback = onSave;
  // Move to...: categories it may not offer (A2-45), and a top-level row.
  state.pickerExclude = typeof exclude === 'function' ? exclude : null;
  state.pickerTopLevel = !!topLevel;
  state.pickerActive = -1;
  state.pickerTrigger = document.activeElement;
  el('pickerTitle').textContent = title || 'Categories';
  el('pickerSaveBtn').textContent = single ? 'Select' : 'Save';
  el('pickerSearch').value = '';
  el('pickerTree').setAttribute('aria-multiselectable', String(!single));
  renderPickerTree('');
  el('pickerModal').hidden = false;
  setTimeout(() => el('pickerSearch').focus(), 0);
}

function closeCategoryPicker() {
  el('pickerModal').hidden = true;
  if (state.pickerPrevScope && state.pickerPrevScope !== state.categoryScope) {
    state.categoryScope = state.pickerPrevScope;
    rebuildCategoryIndex();
  }
  state.pickerPrevScope = null;
  state.pickerCallback = null;
  state.pickerSelected = new Set();
  state.pickerSingle = false;
  state.pickerExclude = null;
  state.pickerTopLevel = false;
  state.pickerActive = -1;
  if (state.pickerTrigger && document.contains(state.pickerTrigger)) state.pickerTrigger.focus();
  state.pickerTrigger = null;
}

function pickerToggle(id) {
  if (state.pickerSelected.has(id)) state.pickerSelected.delete(id);
  else {
    if (state.pickerSingle) state.pickerSelected.clear();
    state.pickerSelected.add(id);
  }
  if (state.pickerSingle) {
    const cb = state.pickerCallback;
    const ids = [...state.pickerSelected];
    closeCategoryPicker();
    if (cb) cb(ids);
    return;
  }
  renderPickerTree(el('pickerSearch').value);
}

function renderPickerSelection() {
  const host = el('pickerSelection');
  host.innerHTML = '';
  const ids = [...state.pickerSelected];
  host.hidden = ids.length === 0;
  if (!ids.length) return;
  const label = document.createElement('span');
  label.className = 'picker-selection-label';
  label.textContent = `${ids.length} selected`;
  host.appendChild(label);
  for (const id of ids) {
    const chip = document.createElement('span');
    chip.className = 'picker-chip';
    chip.title = catPathString(id);
    const text = document.createElement('span'); text.textContent = catPathString(id); chip.appendChild(text);
    const remove = document.createElement('button');
    remove.type = 'button'; remove.className = 'picker-chip-remove';
    remove.setAttribute('aria-label', `Remove ${catPathString(id)}`); remove.innerHTML = ico('x');
    remove.addEventListener('click', () => pickerToggle(id));
    chip.appendChild(remove); host.appendChild(chip);
  }
  const clear = document.createElement('button');
  clear.type = 'button'; clear.className = 'picker-clear'; clear.textContent = 'Clear';
  clear.addEventListener('click', () => { state.pickerSelected.clear(); renderPickerTree(el('pickerSearch').value); });
  host.appendChild(clear);
}

/// The Move to... picker's row for "no parent".
const PICKER_TOP_LEVEL = 'Top level (no parent)';

function renderPickerTree(filter) {
  const tree = el('pickerTree');
  tree.innerHTML = '';
  const lower = (filter || '').toLowerCase();
  const scopedCategories = state.categories.filter(c => c.scope === state.categoryScope);
  const rows = [];
  const matches = (name) => !lower || name.toLowerCase().includes(lower);
  const walk = (cat, depth) => {
    // A category the caller rules out goes with everything under it.
    if (state.pickerExclude && state.pickerExclude(cat)) return;
    const visible = matches(cat.name) || (depth === 0 && lower === '');
    const anyDesc = !lower ? true : treeHasMatchingDescendant(cat.id, lower);
    if (!visible && !anyDesc) return;
    rows.push({ cat, depth });
    for (const c of childrenOf(cat.id)) walk(c, depth + 1);
  };
  for (const c of childrenOf(null)) walk(c, 0);
  if (state.pickerTopLevel && matches(PICKER_TOP_LEVEL)) rows.unshift({ cat: { id: '', name: PICKER_TOP_LEVEL }, depth: 0 });
  if (!rows.length) {
    tree.innerHTML = scopedCategories.length === 0
      ? '<div class="picker-empty">No categories yet. Create one in the sidebar.</div>'
      : '<div class="picker-empty">No matching categories.</div>';
    el('pickerSearch').setAttribute('aria-expanded', 'false'); // nothing listed (A1-36)
    renderPickerSelection(); return;
  }
  rows.forEach(({ cat, depth }, index) => {
    const row = document.createElement('div');
    row.className = 'picker-row' + (state.pickerSelected.has(cat.id) ? ' checked' : '');
    row.dataset.depth = String(depth); row.dataset.index = String(index); row.dataset.id = cat.id;
    row.id = `picker-option-${cat.id || 'top-level'}`; row.setAttribute('role', 'option');
    row.setAttribute('aria-selected', String(state.pickerSelected.has(cat.id)));
    row.tabIndex = -1;
    if (index === state.pickerActive) row.classList.add('active');
    const indent = document.createElement('span'); indent.className = 'picker-indent'; indent.style.width = `${depth * 14}px`;
    const box = document.createElement('span'); box.className = 'picker-box';
    const name = document.createElement('span'); name.className = 'picker-name'; name.textContent = cat.name;
    row.append(indent, box, name);
    row.addEventListener('click', () => pickerToggle(cat.id));
    tree.appendChild(row);
  });
  renderPickerSelection();
  if (state.pickerActive >= rows.length) state.pickerActive = rows.length - 1;
  const active = tree.querySelector('.picker-row.active');
  el('pickerSearch').setAttribute('aria-activedescendant', active?.id || '');
  el('pickerSearch').setAttribute('aria-expanded', 'true'); // rows are listed (A1-36)
}

function treeHasMatchingDescendant(catId, lower) {
  // Every category below catId, each visited once (A2-45).
  for (const id of categoryAndDescendants(catId)) {
    if (id === catId) continue;
    const c = catById(id);
    if (c && c.name.toLowerCase().includes(lower)) return true;
  }
  return false;
}

// ─── prompt modal (rename / new category) ──────────────────────────────────

/// opts.secret marks the answer as a password (the backup restore). The field is
/// masked, the value is handed over exactly as typed - edge whitespace is part
/// of a password, so it is not trimmed - and the field is emptied and put back
/// to plain text whenever the prompt closes, however it closes.
///
/// opts.exact marks it as the name of a file that exists, whose spaces are part
/// of it: it is handed over as typed too, and as `initial` when the field was
/// not changed. The field itself may show another text: it drops line breaks.
///
/// What is typed replaces `initial`; opts.file: but not the ending of that file name.
function promptModal(title, message, initial, onOk, opts) {
  const secret = !!(opts && opts.secret);
  const input = el('promptInput');
  el('promptTitle').textContent = title;
  el('promptMessage').textContent = message || '';
  // Autofill and spellcheck are off in the markup for every use of the field
  // (names, and this password) (A1-34). The eye button shows only for a
  // password (A5-35).
  input.type = secret ? 'password' : 'text';
  if (secret) input.dataset.secret = '1'; else delete input.dataset.secret;
  const reveal = revealButtonFor(input);
  if (reveal) { reveal.hidden = !secret; paintRevealButton(reveal, false); }
  input.value = initial || '';
  state.promptExact = opts && opts.exact ? { initial, shown: input.value } : null;
  state.promptCallback = onOk;
  state.promptSecret = secret;
  el('promptModal').hidden = false;
  setTimeout(() => {
    input.focus();
    if (opts?.file) sftpSelectStem(input);
    else input.select();
  }, 0);
}
function closePrompt() {
  const input = el('promptInput');
  input.value = '';
  input.type = 'text';
  delete input.dataset.secret;
  const reveal = revealButtonFor(input);
  if (reveal) { reveal.hidden = true; paintRevealButton(reveal, false); }
  state.promptCallback = null;
  state.promptSecret = false;
  state.promptExact = null;
  el('promptModal').hidden = true;
}

// ─── generic confirm modal (promise-based) ─────────────────────────────────

// While the single shared confirmation dialog is up: the function that answers
// it. null otherwise.
let confirmPending = null;

/// Ask a yes/no question and resolve to the answer. This is THE confirmation
/// for the whole app: the native confirm() is not usable here. tauri-plugin-
/// dialog replaces window.confirm with an async function, so `confirm(...)`
/// returns a Promise - always truthy - and an `if (!confirm(...)) return;` guard
/// can never return; the dialog command is not granted either, so no dialog was
/// ever drawn and every guarded action simply ran. Always `await` this one.
///
/// Promise-based rather than callback-based because its callers are async and
/// branch on the answer inline. The SFTP delete dialog keeps its own modal:
/// that one carries a session-scoped "don't ask again" checkbox that this
/// deliberately does not offer.
///
/// Rules, all of them the safe way round:
///   - one question at a time. There is a single dialog element, so a second
///     question while one is open is refused (answered "no") instead of
///     rewriting the text under the user's cursor - or, as before, having one
///     click answer both.
///   - Cancel has the focus, so a reflexive Enter or Space is a "no" - unless
///     the yes is the safe answer (opts.focusOk: the lock question, where
///     locking is what protects the vault).
///   - Cancel, Escape, a backdrop click and a vault lock all answer "no", and
///     the answer is given exactly once.
/// opts.danger: false for a confirmation that is not destructive (the button is
/// then the primary colour instead of red). opts.other: a second yes, the text of a
/// button of its own, whose answer is 'other'.
function confirmModal(title, message, okLabel, opts) {
  if (confirmPending) {
    if (!el('confirmModal').hidden) return Promise.resolve(false);
    // Something hid the dialog without answering it. Answer it "no" now, so
    // its caller is not left waiting and this question is not refused forever.
    confirmPending(false);
  }
  return new Promise((resolve) => {
    const modal = el('confirmModal');
    const okBtn = el('confirmOkBtn');
    const cancelBtn = el('confirmCancelBtn');
    const otherBtn = el('confirmOtherBtn');
    otherBtn.textContent = (opts && opts.other) || '';
    otherBtn.hidden = !otherBtn.textContent;
    el('confirmTitle').textContent = title;
    el('confirmMessage').textContent = message || '';
    okBtn.textContent = okLabel || 'Confirm';
    okBtn.className = opts && opts.danger === false ? 'primary-btn' : 'danger-btn';
    let settled = false;
    const settle = (answer) => {
      if (settled) return;
      settled = true;
      if (confirmPending === settle) confirmPending = null;
      unregisterModalCloser(modal);
      modal.hidden = true;
      okBtn.removeEventListener('click', onOk);
      otherBtn.removeEventListener('click', onOther);
      cancelBtn.removeEventListener('click', onCancel);
      modal.removeEventListener('click', onBackdrop);
      resolve(answer);
    };
    // The second click of a double-click is no answer (detail > 1): a
    // question can open under the pointer within milliseconds of the click
    // that asked it (a menu item under OK), and the double-click's second half
    // then landed on OK and said yes, or beside the question and said no. A
    // single click (detail 1) and the keyboard (detail 0) answer as always. No
    // timing guard: none is needed.
    const onOk = (ev) => { if (ev && ev.detail > 1) return; settle(true); };
    const onOther = (ev) => { if (ev.detail > 1) return; settle('other'); };
    const onCancel = () => settle(false);
    const focusSafe = () => (opts && opts.focusOk ? okBtn : cancelBtn).focus();
    const onBackdrop = (ev) => {
      if (ev.target !== modal) return;
      if (ev.detail > 1) focusSafe(); // the press took it away
      else settle(false);
    };
    okBtn.addEventListener('click', onOk);
    otherBtn.addEventListener('click', onOther);
    cancelBtn.addEventListener('click', onCancel);
    modal.addEventListener('click', onBackdrop);
    confirmPending = settle;
    // Escape (topmost layer only) and the vault lock go through here.
    registerModalCloser(modal, () => settle(false));
    modal.hidden = false;
    // After the modal manager has noted what had the focus (it is the control
    // focus returns to), then onto the safe button.
    setTimeout(() => { if (!settled) focusSafe(); }, 0);
  });
}

/// confirmModal with one checkbox under the question - an extra that goes
/// with a yes, like removing a deleted key's deployed files. Resolves
/// { ok, option }: option is the box's state when OK was pressed, false
/// otherwise. Same rules as confirmModal (Cancel focused, Escape / a lock
/// answer no, one question at a time).
async function confirmWithOption(title, message, okLabel, option, opts) {
  if (confirmPending && !el('confirmModal').hidden) return { ok: false, option: false };
  const row = el('confirmOptionRow');
  const box = el('confirmOption');
  el('confirmOptionLabel').textContent = option.label;
  box.checked = !!option.checked;
  row.hidden = false;
  try {
    const ok = await confirmModal(title, message, okLabel, opts);
    return { ok, option: ok && box.checked };
  } finally {
    row.hidden = true;
    box.checked = false;
  }
}

// ─── category chip rendering (shared) ─────────────────────────────────────

function renderCategoryChips(targetEl, ids, { removable, onRemove, onClickPath } = {}) {
  targetEl.innerHTML = '';
  for (const id of ids) {
    const chip = document.createElement('span');
    chip.className = 'cat-chip' + (onClickPath ? ' cat-chip-path' : '');
    chip.title = catPathString(id);
    chip.textContent = catPathString(id);
    if (onClickPath) {
      chip.addEventListener('click', () => onClickPath(id));
    }
    if (removable) {
      const x = document.createElement('button');
      x.className = 'cat-chip-x';
      x.title = 'Remove from this category';
      x.innerHTML = ico('x');
      x.addEventListener('click', (e) => { e.stopPropagation(); onRemove(id); });
      chip.appendChild(x);
    }
    targetEl.appendChild(chip);
  }
}

// ─── app state ─────────────────────────────────────────────────────────────

const state = window.state = {
  hasVault: false,
  unlocked: false,
  vaultMode: 'unlock',
  // Which gate dialog the last status refresh asked for: 'create', 'unlock', or
  // null while unlocked (undefined until the first refresh). vaultDismissed is
  // set when the user cancels that gate and holds until they ask for it again
  // or the vault state changes - the 10 s poll must not re-open it.
  vaultGate: undefined,
  vaultDismissed: false,
  keys: [],
  // The backend's message when the last key/server list load failed, else
  // null: the list then shows an error card with Retry instead of the
  // first-run empty state (A5-21).
  keysLoadError: null,
  serversLoadError: null,
  selectedId: null,
  deploySelected: new Set(),
  deployPreview: null,       // the deploy sheet's last key_deploy_preview answer
  settings: {},
  view: 'keys',
  // category tree
  categories: [],            // current-scope categories, ordered for tree display
  catsById: new Map(),       // id -> category
  childrenOf: new Map(),     // parent_id (string|null) -> [category]
  categoryScope: 'key',
  activeCategoryByScope: { key: 'all', host: 'all' },
  keyCategories: {},         // keyId -> [catId]
  orphans: false,            // true when at least one key has no categories
  expandedCatIds: new Set(), // sidebar expanded nodes
  groupExpanded: new Set(),  // key-list group ids the user COLLAPSED (absent = expanded)
  // picker
  pickerCallback: null,
  pickerSelected: new Set(),  // ids the user has ticked
  pickerActive: -1,
  pickerTrigger: null,
  pickerPrevScope: null,      // the sidebar's scope while a picker of another scope is open
  pickerExclude: null,        // Move to...: categories that may not be offered
  pickerTopLevel: false,      // Move to...: offer "Top level" first
  uiParentOf: new Map(),      // category id -> the parent its row is SHOWN under (null: top level)
  // prompt
  promptCallback: null,
  promptSecret: false,
  promptExact: null,
  // connect / saved servers
  servers: [],
  // Quick connect's unsaved servers, by id (the backend holds the real
  // record; this copy lets a tab reconnect). Emptied on lock.
  ephemeral: new Map(),
  connectSelectedId: null,
  connectAuthMethod: 'publickey',
  _pendingConnectServer: null,  // server id set by openServerPickerForKey
  // multi-tab SSH sessions
  sessions: new Map(),   // tabId -> {tabId, sessionId, serverId, serverName, host, port, mode, sftpReady, sftpPath, ended, connecting, connectOpts, status}
  activeTabId: null,
  // R12: {version, platform} from app_info, null until it answers.
  appInfo: null,
};

// ─── vault gate ────────────────────────────────────────────────────────────

/// What the vault dialog says in each mode, and what it says while that
/// mode's request is running.
const VAULT_DIALOG_COPY = {
  create: {
    title: 'Create your vault',
    text: 'Choose a master password. It encrypts every private key at rest (Argon2id + AES-256-GCM). There is no recovery - if you lose it, the keys are gone.',
    primary: 'Create vault',
    busy: 'Creating vault…',
  },
  change: {
    title: 'Change master password',
    text: 'Every stored private key is re-encrypted with the new password before the vault accepts it.',
    primary: 'Change password',
    busy: 'Re-encrypting…',
    busyText: 'Re-encrypting your vault… This takes a few seconds per key; this dialog closes when it is done.',
  },
  unlock: {
    title: 'Unlock vault',
    text: 'Enter your master password to decrypt your keys for this session.',
    primary: 'Unlock',
    busy: 'Unlocking…',
  },
};

/// The submit that owns the vault dialog's busy state, and whether one is
/// running. A lock takes the dialog over in the middle of a request (see
/// closeDialogsForLock): it bumps the sequence, so the abandoned request's
/// late answer can neither close nor relabel the unlock gate that replaced it.
let vaultSubmitSeq = 0;
let vaultSubmitBusy = false;

/// Title, text and buttons for the current mode - and, while its request runs,
/// the busy state: the primary button says what is happening and takes no
/// second submit, and a master-password change cannot be cancelled while
/// the vault is re-sealed.
function paintVaultDialog() {
  const mode = state.vaultMode;
  const copy = VAULT_DIALOG_COPY[mode] || VAULT_DIALOG_COPY.unlock;
  const busy = vaultSubmitBusy;
  el('vaultModalTitle').textContent = copy.title;
  el('vaultModalText').textContent = busy && copy.busyText ? copy.busyText : copy.text;
  const primary = el('vaultPrimary');
  primary.textContent = busy ? copy.busy : copy.primary;
  primary.disabled = busy;
  if (busy) primary.setAttribute('aria-busy', 'true');
  else primary.removeAttribute('aria-busy');
  el('vaultCancelBtn').disabled = busy && mode === 'change';
}

/// A lock in the middle of a vault request: that request now belongs to a
/// vault that is locking, and its dialog is gone. Drop its busy state so the
/// unlock gate that follows is usable at once.
function releaseVaultSubmit() {
  if (!vaultSubmitBusy) return;
  vaultSubmitSeq += 1;
  vaultSubmitBusy = false;
  paintVaultDialog();
}

function showVaultModal(mode) {
  const backdrop = el('vaultModal');
  // refreshVaultStatus() runs on a 10s interval and calls straight back in
  // here while the dialog is already up. Clearing unconditionally therefore
  // wiped the master password every 10 seconds as the user typed it, which
  // made the vault impossible to create with anything longer than a short
  // password (and impossible to paste from a password manager). Only reset
  // the fields when the dialog is actually being opened, or switching mode.
  const reopening = backdrop.hidden || state.vaultMode !== mode;
  state.vaultMode = mode;
  const pw = el('vaultPassword');
  const confirmPw = el('vaultPasswordConfirm');
  const current = el('vaultPasswordCurrent');
  if (reopening) clearVaultFields();
  pw.hidden = false;
  confirmPw.hidden = mode !== 'create' && mode !== 'change';
  // The current password is re-typed instead of being cached in state, so the
  // master password is never retained in renderer memory after unlock.
  current.hidden = mode !== 'change';
  // In change mode the boxes run current, new, confirm (index.html keeps them
  // in that order) and say what they are. The first box used to be the NEW
  // password labelled "Master password", with "Current password" last - an easy
  // way to type the password you know into the wrong box, where a wrong guess
  // counts toward the unlock throttle.
  if (mode === 'change') {
    current.placeholder = 'Current master password';
    pw.placeholder = 'New master password';
    confirmPw.placeholder = 'Confirm new password';
  } else {
    current.placeholder = 'Current password';
    pw.placeholder = 'Master password';
    confirmPw.placeholder = 'Confirm password';
  }
  // The create copy names Argon2id, the KDF the vault really uses; it said
  // scrypt, at the one moment the user is told what protects the vault (A8-11).
  paintVaultDialog();
  backdrop.hidden = false;
  // Same reason as the field reset above: focusing on every poll would yank
  // the caret out of the confirm field back into the password field every
  // 10 seconds while the user is still filling the form in. In change mode the
  // first thing to type is the current password.
  if (reopening) (mode === 'change' ? current : pw).focus();
}

function clearVaultFields() {
  for (const id of ['vaultPassword', 'vaultPasswordConfirm', 'vaultPasswordCurrent']) el(id).value = '';
}

/// Close the vault dialog. Whatever was typed goes with it: a half-typed
/// master password must not sit in a hidden input.
function hideVaultModal() {
  clearVaultFields();
  el('vaultModal').hidden = true;
}

/// Cancel / Escape on the vault dialog. For the create and unlock gate this is
/// remembered (state.vaultDismissed): the status poll used to re-open the
/// dialog every 10 s and take the focus back, which made the app unusable
/// while locked and made the "Vault stays locked" toast a lie. The change-
/// password dialog is a deliberate request, not a gate, and just closes.
function dismissVaultModal() {
  // A master-password change that is running keeps its dialog:
  // closing it mid-rotation is how the rest of the app came to write vault
  // data that was being re-sealed. Cancel is disabled meanwhile; this is the
  // Escape path. A lock still closes it (closeDialogsForLock).
  if (vaultSubmitBusy && state.vaultMode === 'change') return;
  const wasGate = state.vaultMode !== 'change';
  hideVaultModal();
  if (!wasGate) return;
  state.vaultDismissed = true;
  if (!state.unlocked) toast('Vault stays locked - unlock it any time.', 'info');
}

/// An explicit request to see the vault dialog (menu item, Ctrl+N, palette,
/// the Settings button). Unlike the automatic gate it always opens, and it
/// clears a dismissal: the user has asked again.
function requestVaultModal(mode) {
  state.vaultDismissed = false;
  showVaultModal(mode);
}

async function refreshVaultStatus(silent) {
  const s = await call('vault_status');
  const wasUnlocked = state.unlocked;
  const prevGate = state.vaultGate;
  state.hasVault = s.hasVault;
  state.unlocked = s.unlocked;
  state.filesLeft = s.filesLeft || 0;
  state.filesWaiting = s.filesWaiting || 0;
  state.filesAsking = s.filesAsking || 0;

  const status = el('vaultStatus');
  const info = vaultStatusHTML(s.unlocked, s.hasVault);
  status.classList.remove('locked', 'unlocked', 'novault');
  status.classList.add(info.state);
  const vaultIcon = el('vaultIcon');
  if (vaultIcon) vaultIcon.innerHTML = info.icon;
  const lbl = el('vaultLabel');
  if (lbl) lbl.textContent = info.label;
  paintVaultChipName();
  const caret = el('vaultCaret');
  if (caret) caret.innerHTML = s.unlocked || s.hasVault ? ico('chevron-down') : '';
  el('newKeyBtn').disabled = !s.unlocked;
  applyNavLockState();
  applyLockGates();
  updateNavCounts();

  // The idle clock, BEFORE anything below that can wait or fail. Only a
  // TRANSITION touches it here: the poll runs every 10 s whatever the user is
  // doing, so letting it re-arm the timer (as this used to) pushed the deadline
  // out forever and the vault never auto-locked. And because the transition is
  // seen exactly once - the next poll finds the vault already unlocked - it must
  // not wait for the key load, which can take a while. When that load could
  // still reject (before loadCategories() caught its own failures), arming after
  // it left auto-lock off until Settings was opened.
  if (!s.unlocked) cancelAutoLockTimer();
  else if (!wasUnlocked) {
    noteUserActivity();   // unlocking is the user acting
    armAutoLockTimer();
  }

  // Which gate (if any) the vault state calls for. A CHANGE in that - the vault
  // locking, being created, being unlocked elsewhere - re-arms the dialog; the
  // same state seen again on the next poll must leave a dismissed one closed.
  const gate = !s.hasVault ? 'create' : (!s.unlocked ? 'unlock' : null);
  state.vaultGate = gate;
  if (wasUnlocked && !s.unlocked) onVaultLocked();
  if (gate !== prevGate) state.vaultDismissed = false;
  paintVaultFiles();
  // The answer is an event with the whole list (onQueueEvent).
  if (transfersMissed && !wasUnlocked && s.unlocked) call('sftp_queue_list').catch(() => {});
  if (s.unlocked) for (const go of unlockWaits.splice(0)) go();

  if (gate === 'create') {
    clearKeysUI(); // the Keys view says there is no vault yet (and the tree goes)
    if (!state.vaultDismissed) showVaultModal('create');
  } else if (gate === 'unlock') {
    clearKeysUI();
    clearConnectView();
    if (!state.vaultDismissed) showVaultModal('unlock');
  } else {
    // Unlocked. The create/unlock gate has done its job and goes; the change-
    // password dialog is open on purpose and must outlive every poll (it used
    // to be closed under the user's hands within 10 s).
    if (state.vaultMode !== 'change') hideVaultModal();
    if (!wasUnlocked || !silent) await loadKeys();
    // A link that waited for the unlock is taken now.
    if (!wasUnlocked) pullHandoff();
  }
}

/// Counts beside the two nav destinations. The Servers count is deliberately
/// the number of LIVE sessions, not of saved servers: how many shells you have
/// open is the thing you lose track of, and it is the only number that changes
/// while you are not looking at that view.
function updateNavCounts() {
  const keyCount = el('navKeyCount');
  if (keyCount) {
    const n = state.keys.length;
    keyCount.hidden = !state.unlocked || n === 0;
    keyCount.textContent = String(n);
  }
  const live = el('navSessionCount');
  if (live) {
    let n = 0;
    for (const tabId of state.sessions.keys()) {
      if (window.tabSessionLive && window.tabSessionLive(tabId)) n += 1;
    }
    live.hidden = n === 0;
    live.textContent = String(n);
  }
}
window.updateNavCounts = updateNavCounts;

/// The vault menu: state, countdown and both vault actions in one control.
function openVaultMenu(anchor) {
  let items;
  if (!state.hasVault) {
    items = [{ label: 'Create a vault...', icon: 'lock', onSelect: () => requestVaultModal('create') }];
  } else if (!state.unlocked) {
    items = [{ label: 'Unlock vault...', icon: 'lock-open', onSelect: () => requestVaultModal('unlock') }];
  } else {
    items = [
      { label: 'Lock now  (Ctrl+L)', icon: 'lock', onSelect: lockFromUser },
      { label: 'Change master password...', icon: 'key-round', onSelect: () => requestVaultModal('change') },
      'sep',
      { label: 'Auto-lock settings...', icon: 'settings', onSelect: () => { switchView('settings'); showSettingsSection('general'); } },
    ];
  }
  // Quit, whatever the vault's state (R11): closing the window only hides it
  // to the tray, and on a desktop without a visible tray that was no way out.
  items.push('sep', { label: 'Quit SSHSpan  (Ctrl+Q)', icon: 'x', onSelect: quitApp });
  // Anchored above the control: it sits at the bottom of the sidebar, so a
  // menu dropped below it would open off-screen.
  openMenu(anchor, items, { above: true, label: 'Vault' });
}

// Lock/unlock the nav buttons that require an unlocked vault (Servers).
function applyNavLockState() {
  for (const b of document.querySelectorAll('.nav-item[data-requires-unlock]')) {
    b.classList.toggle('locked', !state.unlocked);
    b.disabled = !state.unlocked;
    // A disabled item says why, not just its shortcut (A5-31).
    if (b.dataset.unlockedTitle === undefined) b.dataset.unlockedTitle = b.title;
    b.title = state.unlocked ? b.dataset.unlockedTitle : 'Unlock the vault to use ' + (b.getAttribute('aria-label') || 'this');
    if (!state.unlocked && b.classList.contains('active')) {
      switchView('keys');
    }
  }
}

/// Controls whose command the backend refuses while the vault is locked, with
/// a bare "Vault is locked." (A6-08): clearing the audit log, forgetting a
/// pinned host key, every category change, and the settings of
/// SECURITY_SETTINGS (commands/mod.rs), such as autoLockMinutes.
/// Settings and the known hosts stay on screen while locked; the category
/// tree is cleared. These controls are disabled then, with a tooltip that
/// says why, instead of offering a click that can only fail.
const LOCK_GATE_HINTS = {
  audit: 'Unlock the vault to clear the audit log.',
  hosts: 'Unlock the vault to forget a pinned host key.',
  categories: 'Unlock the vault to change categories.',
  settings: 'Unlock the vault to change this.',
  // ssh_config_list_hosts refuses while locked (R4): the user's ssh config is
  // an inventory of hosts, accounts and key paths.
  sshconfig: 'Unlock the vault to import servers from your SSH config.',
  // putty_list_sessions refuses while locked for the same reason: PuTTY's
  // saved sessions are an inventory of hosts, accounts and key paths.
  putty: 'Unlock the vault to import servers from PuTTY.',
  quick: 'Unlock the vault to connect.',
  pmximport: 'Unlock the vault to import servers from PMXSpan.',
  keys: 'Unlock the vault to create or import keys.',
  bitwarden: 'Unlock the vault to save, test or run the Bitwarden sync.',
  bitwardenAllow: 'Unlock the vault to allow the Bitwarden sync.',
  backup: 'Unlock the vault to create or restore a backup.',
  // Lock now, while there is nothing to lock.
  lock: 'The vault is already locked.',
};

/// Lock now with no vault at all: nothing is locked, and nothing can be.
const LOCK_GATE_NO_VAULT = 'There is no vault to lock yet.';

/// The reason a gated control gives while the vault is locked (or missing).
function lockGateHint(kind) {
  return kind === 'lock' && !state.hasVault ? LOCK_GATE_NO_VAULT : (LOCK_GATE_HINTS[kind] || '');
}

/// Mark `control` as needing an unlocked vault (`kind` picks the reason) and
/// set it for the current state. Its own tooltip comes back on unlock.
function lockGate(control, kind) {
  if (!control) return;
  control.dataset.lockGate = kind;
  if (control.dataset.unlockedTitle === undefined) control.dataset.unlockedTitle = control.title || '';
  applyLockGate(control);
}

function applyLockGate(control) {
  const locked = !state.unlocked;
  // One reason among others (setDisabledFor): unlocking lifts the lock's
  // reason only, so a control that is busy, or disabled for a reason of its
  // own, stays disabled.
  setDisabledFor(control, 'lock', locked);
  control.title = locked ? lockGateHint(control.dataset.lockGate) : control.dataset.unlockedTitle;
}

/// Re-apply every gate after a vault state change. Run from every status
/// refresh, so a lock from the tray or the idle watchdog is picked up too.
function applyLockGates() {
  for (const n of document.querySelectorAll('[data-lock-gate]')) applyLockGate(n);
  for (const n of document.querySelectorAll('[data-lock-hint]')) n.hidden = state.unlocked;
  for (const n of document.querySelectorAll('#catTree .cat-node:not(.uncategorized)')) n.dataset.draggable = state.unlocked ? 'true' : 'false';
}

/// The same rule for the actions behind those controls, for a menu or a drag
/// begun before the lock: false (with the reason) while locked.
function lockGateOpen(kind) {
  if (state.unlocked) return true;
  toast(lockGateHint(kind), 'info');
  return false;
}

// Called when the vault locks or while the connect view is shown without an unlocked vault.
function clearConnectView() {
  state.servers = [];
  // Quick connect's unsaved servers die with the vault (the backend clears
  // its registry on lock as well).
  state.ephemeral.clear();
  state.serversLoadError = null;
  state.connectSelectedId = null;
  if (typeof window.terminalResetActive === 'function') window.terminalResetActive();
  const list = el('serverList'); if (list) list.innerHTML = '';
  const empty = el('serverEmpty'); if (empty) empty.hidden = true;
  el('termStrip').textContent = state.unlocked ? 'Ready.' : 'Unlock the vault to connect.';
  state._pendingConnectServer = null;
  // Close every session tab.
  for (const tabId of [...state.sessions.keys()]) {
    const tab = state.sessions.get(tabId);
    // The session terminal.js really holds (liveSessionId), not app.js's copy.
    const sessionId = tab ? liveSessionId(tabId) : null;
    if (sessionId) call('terminal_disconnect', { sessionId }).catch(() => {});
    if (tab && tab.sftpReady) call('sftp_close', { sessionId: tab.sessionId || '' }).catch(() => {});
    window.destroyTabTerminal(tabId);
    state.sessions.delete(tabId);
    // Its assistant conversation, pending approval and access level go too.
    window.assistantClearTab?.(tabId);
  }
  // So does any question about a file edited over those sessions (sftp.js).
  window.sftpPruneEditConflicts?.();
  state.activeTabId = null;
  const sbody = document.getElementById('sftpBody');
  if (sbody) {
    sbody.classList.remove('visible');
    // closeSessionTab removes a closing tab's SFTP panel; the lock path only
    // hid them, so one DOM subtree per session accumulated across every
    // lock/unlock cycle. Remove them here too.
    for (const child of [...sbody.querySelectorAll('[id^="sftpPanel-"]')]) child.remove();
  }
  const tbody = document.getElementById('terminalBody');
  if (tbody) tbody.style.display = 'flex';
  window.clearSplit?.();
  updateTerminalHead();
  renderTermTabs();
}

/// The backend's answer when a lock lands while a master-password change, a
/// backup export or a restore is running and aborts it before anything is
/// committed or written.
const VAULT_LOCKED_MIDWAY = 'Vault was locked while the operation was in progress.';

async function submitVaultModal() {
  // Re-entrancy guard. The button was not disabled while the request was in
  // flight, so a double click - or Enter held down, which repeats - submitted
  // twice; a second vault_create answers "A vault already exists" right after
  // the success toast, and a second wrong guess counts toward the throttle.
  if (vaultSubmitBusy) return;
  const mode = state.vaultMode;
  const pwEl = el('vaultPassword');
  const currentEl = el('vaultPasswordCurrent');
  const pw = pwEl.value;
  const confirmPw = el('vaultPasswordConfirm').value;
  const current = currentEl.value;
  const seq = ++vaultSubmitSeq;
  // From here until the answer: busy button, no second submit, and in change
  // mode no Cancel - vault_change_password re-seals every record off the main
  // thread and can take seconds per key.
  const busy = () => { vaultSubmitBusy = true; paintVaultDialog(); };
  try {
    if (mode === 'create') {
      if (pw.length < 8) throw new Error('Master password must be at least 8 characters.');
      if (pw !== confirmPw) throw new Error('Passwords do not match.');
      busy();
      await call('vault_create', { password: pw });
      toast('Vault created. Welcome to SSHSpan.', 'ok');
    } else if (mode === 'change') {
      if (pw.length < 8) throw new Error('New password must be at least 8 characters.');
      if (pw !== confirmPw) throw new Error('Passwords do not match.');
      if (!current) throw new Error('Enter your current master password.');
      busy();
      await call('vault_change_password', { currentPassword: current, newPassword: pw });
      toast('Master password changed; all keys re-encrypted.', 'ok');
    } else {
      busy();
      await call('vault_unlock', { password: pw });
      toast('Vault unlocked.', 'ok');
    }
    // Never leave submitted passwords in the DOM inputs; this also closes the
    // dialog (the change-password dialog is not closed by the status refresh) -
    // unless a lock took the dialog over meanwhile: it is the unlock gate now.
    if (seq === vaultSubmitSeq) hideVaultModal();
    await refreshVaultStatus();
    if (mode === 'change' && !state.unlocked) {
      // The change committed, then a lock landed (tray, idle watchdog) before
      // the new password took over: the vault stays locked, and it is the NEW
      // password that opens it now.
      toast('The vault locked while the password was being changed - unlock it with the new master password.', 'info');
    }
  } catch (e) {
    const msg = errText(e);
    if (msg === VAULT_LOCKED_MIDWAY) {
      toast('The vault was locked while the password was being changed, so nothing was changed - your current master password still unlocks it.', 'err');
      refreshVaultStatus().catch(() => {});
    } else {
      toast(msg, 'err');
    }
    // Put the caret on the box that was wrong: a bad current password is the
    // first box in change mode, everything else is the (new) password. Not
    // once a lock has replaced this dialog with the unlock gate.
    if (seq === vaultSubmitSeq && state.vaultMode === mode) {
      (mode === 'change' && /current/i.test(msg) ? currentEl : pwEl).select();
    }
  } finally {
    if (seq === vaultSubmitSeq) {
      vaultSubmitBusy = false;
      paintVaultDialog();
    }
  }
}

// ─── keys view ─────────────────────────────────────────────────────────────

function clearKeysUI() {
  state.keys = [];
  state.keysLoadError = null;
  state.selectedId = null;
  state.deploySelected.clear();
  el('keyList').innerHTML = '';
  hideDetailPane();
  paintEmptyKeys();
  el('emptyState').hidden = false;
  clearCategoryTree();
  updateSelectionHint();
  updateBreadcrumb();
}

/// The card the Keys view shows with no keys in it, for the vault as it is:
/// unlocked, the first-run card ("No keys yet", + New key); locked, "The
/// vault is locked" with Unlock - it used to invite "Generate or import your
/// first SSH key pair" over a vault full of keys; with no vault yet, "No
/// vault yet" with Create vault. Text only.
function paintEmptyKeys() {
  const unlocked = !!state.unlocked;
  const [title, text] = unlocked ? ['No keys yet', 'Generate or import your first SSH key pair.']
    : state.hasVault ? ['The vault is locked', 'Unlock it to see and use your keys.']
      : ['No vault yet', 'Create a vault to keep your SSH keys in.'];
  el('emptyTitle').textContent = title;
  el('emptyText').textContent = text;
  el('emptyNewBtn').hidden = !unlocked;
  const unlock = el('emptyUnlockBtn');
  unlock.hidden = unlocked;
  unlock.textContent = state.hasVault ? 'Unlock' : 'Create vault';
}

/// The sidebar's category tree while the vault is locked or there is none:
/// empty - category names stayed on screen behind a locked vault - with its
/// drawer closed and its toggles disabled, saying why (renderCategoryTree).
/// At boot the toggles said "Show the category tree" and did nothing.
function clearCategoryTree() {
  state.categories = [];
  state.keyCategories = {};
  state.orphans = false;
  rebuildCategoryIndex();
  renderCategoryTree();
}

function openTerminalContextMenu(x, y, tabId) {
  closeKeyConnectMenu();
  const tab = state.sessions.get(tabId);
  if (!tab) return;
  // After an action on this terminal, hand the focus back to it so the user
  // can keep typing without re-clicking the surface. (Not after the session
  // items: they open another tab, a question or another surface.)
  const act = (fn) => () => {
    fn();
    if (typeof window.terminalFocusTab === 'function') window.terminalFocusTab(tabId);
  };
  const server = () => serverById(tab.serverId);
  // The mode item says where it goes (A3-31). It used to cycle shell, files,
  // split under a label naming one of them, so "Switch to SFTP" in Split took
  // the file browser away.
  const mode = tab.mode === 'ssh'
    ? { label: 'Open file browser', icon: 'folder-tree', to: 'sftp' }
    : { label: 'Show terminal only', icon: 'terminal', to: 'ssh' };
  openMenu({ x, y }, [
    { label: 'Copy', icon: 'copy', onSelect: act(() => window.terminalCopySelection(tabId)) },
    { label: 'Copy all to clipboard', icon: 'copy', onSelect: act(() => window.terminalCopyAll(tabId)) },
    { label: 'Paste', icon: 'clipboard', onSelect: act(async () => window.terminalPaste(tabId, await window.terminalReadClipboard())) },
    'sep',
    { label: 'Clear scrollback', icon: 'eraser', onSelect: act(() => window.terminalClearScrollback(tabId)) },
    { label: 'Reset terminal', icon: 'rotate-ccw', onSelect: act(() => window.terminalReset(tabId)) },
    'sep',
    // Another session to the same server, opened the way this one was (with
    // its key override). "Duplicate session" sat beside it doing exactly the
    // same thing (A5-33).
    { label: 'New session', icon: 'plus', onSelect: () => { const srv = server(); if (srv) openSessionTab(srv, tab.connectOpts || {}); } },
    // Not while the tab connects (A3-14); on a live session it asks (A3-13).
    { label: 'Restart session', icon: 'refresh-cw', disabled: !!tab.connecting, onSelect: () => reconnectActiveTab() },
    { label: mode.label, icon: mode.icon, disabled: !hasSurfaces(tab),
      onSelect: () => { if (typeof window.setSessionMode === 'function') window.setSessionMode(mode.to); } },
    // A Quick connect tab that was not saved: save it now, and the tab is
    // bound to the saved server.
    ...(isEphemeralId(tab.serverId) ? ['sep', { label: 'Save this server...', icon: 'server', onSelect: () => saveEphemeralServer(tab.serverId) }] : []),
  ], { label: 'Terminal' });
}

function markTerminalBell(tabId) {
  const tab = state.sessions.get(tabId);
  if (!tab) return;
  tab.bell = true;
  renderTermTabs();
}
window.markTerminalBell = markTerminalBell;

/// The visual bell (A3-26): the tab's chip flashes - the tab being watched
/// too, which nothing marked at all (xterm 5 has no visual bell of its own).
function flashTerminalTab(tabId) {
  const chip = [...document.querySelectorAll('#termTabs .term-tab')].find((c) => c.dataset.tabId === tabId);
  if (!chip) return;
  chip.classList.remove('bell-flash');
  void chip.offsetWidth; // a bell during a flash starts it over
  chip.classList.add('bell-flash');
  clearTimeout(chip._bellFlashTimer);
  chip._bellFlashTimer = setTimeout(() => chip.classList.remove('bell-flash'), 400);
}
window.flashTerminalTab = flashTerminalTab;

/// The selection bar is the whole of what used to be the Deploy view's entry
/// point. It appears where the selection is, so no instruction to go and tick
/// boxes somewhere else is needed.
function updateSelectionHint() {
  const n = state.deploySelected.size;
  const bar = el('selectionBar');
  if (bar) bar.hidden = n === 0;
  const hint = el('selectionHint');
  if (hint) hint.textContent = n === 1 ? '1 key selected' : n + ' keys selected';
  const sub = el('viewSubtitle');
  if (sub && state.view === 'keys') {
    const total = state.keys.length;
    const deployed = state.keys.filter(keyIsDeployed).length;
    sub.textContent = n > 0
      ? n + ' of ' + total + ' selected'
      : (total === 0 ? '' : total + (total === 1 ? ' key' : ' keys') + ' · ' + deployed + ' deployed');
  }
  syncSelectAll();
  updateNavCounts();
}

/// The select-all box over the list (A5-34): it acts on the keys SHOWN - a
/// 30-key deploy was 30 clicks - and shows whether all, some or none of them
/// are selected.
function syncSelectAll(rows) {
  const box = el('selectAllKeys');
  if (!box) return;
  const shownKeys = rows || (state.keysLoadError ? [] : filteredKeys());
  const picked = shownKeys.filter((k) => state.deploySelected.has(k.id)).length;
  el('keyListHead').hidden = shownKeys.length === 0;
  box.checked = picked > 0 && picked === shownKeys.length;
  box.indeterminate = picked > 0 && picked < shownKeys.length;
  const filtered = shownKeys.length !== state.keys.length;
  el('selectAllLabel').textContent = filtered ? `Select all ${shownKeys.length} shown` : 'Select all';
}

function toggleSelectAllShown() {
  const shownKeys = filteredKeys();
  const all = shownKeys.length > 0 && shownKeys.every((k) => state.deploySelected.has(k.id));
  for (const k of shownKeys) {
    if (all) state.deploySelected.delete(k.id);
    else state.deploySelected.add(k.id);
  }
  renderKeyList();
  updateSelectionHint();
}

/// Everything that narrows the key list - the search, the type and the
/// category - back to "show all".
function clearKeyFilters() {
  el('searchInput').value = '';
  el('typeFilter').value = '';
  if (state.activeCategoryByScope.key !== 'all') {
    state.activeCategoryByScope.key = 'all';
    if (state.categoryScope === 'key') { renderCategoryTree(); updateBreadcrumb(); }
  }
  renderKeyList();
  updateSelectionHint();
}

/// The row a filter that matches nothing leaves in the list (A2-26).
function keyNoMatchRow() {
  const row = document.createElement('div');
  row.className = 'key-list-nomatch';
  row.setAttribute('role', 'status');
  const msg = document.createElement('span');
  const q = el('searchInput').value.trim();
  msg.textContent = q ? `No keys match "${q}".` : 'No keys match the current filter.';
  const clear = document.createElement('button');
  clear.type = 'button';
  clear.className = 'ghost-btn';
  clear.textContent = 'Clear filter';
  clear.addEventListener('click', () => { clearKeyFilters(); el('searchInput').focus(); });
  row.append(msg, clear);
  return row;
}

/// Open a key from outside the list (the palette). When the search or a
/// filter hides it they are cleared first: the detail pane never shows a key
/// the list does not.
function revealKey(id) {
  if (!filteredKeys().some((k) => k.id === id)) clearKeyFilters();
  return selectKey(id, { reveal: true });
}

function renderKeyList() {
  const list = el('keyList');
  // Every row is rebuilt. The row that had the focus - or its checkbox or
  // Connect button - gets it back at the end, or a keyboard user lands at the
  // top of the page after every selection (A1-26).
  const had = list.contains(document.activeElement) ? document.activeElement : null;
  const hadRow = had && had.closest('.key-row');
  const refocus = hadRow && {
    id: hadRow.dataset.id,
    part: had.classList.contains('deploy-check') ? '.deploy-check' : (had.classList.contains('row-btn') ? '.row-btn' : null),
  };
  const restoreFocus = () => {
    if (!refocus) return;
    const row = [...list.querySelectorAll('.key-row')].find((r) => r.dataset.id === refocus.id);
    const target = row && (refocus.part ? row.querySelector(refocus.part) : row);
    if (target) target.focus();
  };
  list.innerHTML = '';
  if (state.keysLoadError) {
    // Not "No keys yet": the keys could not be read (A5-21).
    el('emptyState').hidden = true;
    const chip = el('keyCount');
    if (chip) chip.hidden = true;
    syncSelectAll([]); // nothing to select
    renderLoadError(list, 'Could not load your keys', state.keysLoadError, loadKeys);
    return;
  }
  const rows = filteredKeys();
  const total = state.keys.length;
  pruneHiddenKeys(rows);
  if (!total) paintEmptyKeys();
  el('emptyState').hidden = total > 0;
  const countChip = el('keyCount');
  if (countChip) {
    if (total > 0) {
      countChip.hidden = false;
      countChip.textContent = total === 1 ? '1 key' : total + ' keys';
    } else {
      countChip.hidden = true;
    }
  }
  if (rows.length === 0) {
    // A search or filter that matches nothing says so, with a way back. The
    // list used to go blank - indistinguishable from a broken one (A2-26).
    if (total > 0) list.appendChild(keyNoMatchRow());
    return;
  }

  // When a category filter is active, render a single (un-grouped) flat list.
  if (activeKeyCategoryId() !== 'all') {
    const flat = document.createElement('div');
    flat.className = 'key-group';
    for (const k of rows) flat.appendChild(keyRowEl(k));
    list.appendChild(flat);
    restoreFocus();
    return;
  }

  for (const g of keyGroups(rows)) list.appendChild(keyGroupEl(g));
  restoreFocus();
}

/// What the filter hides is neither selected nor open (A5-34 / A5-27). The
/// checkbox selection kept keys that were off screen - "3 keys selected" over
/// one visible row, and Delete or Deploy acted on all three - and the detail
/// pane went on showing a key the list no longer did.
function pruneHiddenKeys(rows) {
  const visible = new Set(rows.map((k) => k.id));
  let pruned = false;
  for (const id of [...state.deploySelected]) {
    if (!visible.has(id)) { state.deploySelected.delete(id); pruned = true; }
  }
  if (state.selectedId && !visible.has(state.selectedId)) {
    state.selectedId = null;
    hideDetailPane();
  }
  if (pruned) updateSelectionHint();
  else syncSelectAll(rows);
}

/// The default (unfiltered) list's groups: one per root category, in tree
/// order, then Uncategorized. Split out of renderKeyList to keep that short.
function keyGroups(rows) {
  // Grouped: by category (or uncategorized if no cats).
  // First, build the group order: roots in sort_index order; for each, walk sub-tree.
  const groups = []; // { id: 'cat:<rootId>' | 'uncategorized', name, keys[] }
  const seen = new Set();
  /// state.keyCategories maps a key id to category *ids*, not to category
  /// objects. Resolving them is what makes the walk to the root ancestor work
  /// at all - reading .parent_id straight off a string yields undefined, which
  /// is how every categorized key used to end up in no group and so render
  /// nowhere in this view.
  const catsOf = (k) => (state.keyCategories[k.id] || []).map(catById).filter(Boolean);
  /// The root ancestor of a category (catRoot), as an id: a chain that a
  /// restored vault left circular has none (A2-45).
  const rootIdOf = (cat) => { const top = catRoot(cat); return top ? top.id : null; };
  const groupFor = (id, name) => {
    let g = groups.find(g => g.id === id);
    if (!g) { g = { id, name, keys: [] }; groups.push(g); }
    return g;
  };
  // Render groups in a stable order: roots in sort_index order; uncategorized
  // last. A category whose parent no longer exists is a root too, or the keys
  // filed under it would belong to no group and so render nowhere.
  const rootCats = state.categories
    .filter(c => c.scope === 'key' && (!c.parent_id || !catById(c.parent_id)))
    .sort((a, b) => a.sort_index - b.sort_index || a.name.localeCompare(b.name));
  /// `rows`, not state.keys: this walk used to read the full vault, so the
  /// search box and the type filter did nothing at all in the default grouped
  /// view - the only visible effect of a query was the all-or-nothing
  /// `rows.length === 0` bail above. With no filter active `rows` is the whole
  /// vault in the same order, so grouping and ordering are unchanged.
  for (const root of rootCats) {
    // A key appears once per root ancestor it has a category under - the
    // natural "EU DC1" vs "Asia DC1" grouping - and only once per root even
    // when several of its categories share one. The group is named for that
    // root, since naming it after one descendant would misdescribe what it
    // collects. Walking roots outer and keys inner is what keeps both the
    // group order and the order within each group stable.
    for (const k of rows) {
      if (!catsOf(k).some(c => rootIdOf(c) === root.id)) continue;
      const id = 'cat:' + root.id;
      if (seen.has(id + ':' + k.id)) continue;
      seen.add(id + ':' + k.id);
      groupFor(id, catPathString(root.id)).keys.push(k);
    }
  }
  // Every key that reached no root's group - no categories, deleted ones, or
  // only categories in a parent cycle (A2-45) - is Uncategorized, so no key
  // can be left out of the list.
  for (const k of rows) {
    if (keyIsUncategorized(k)) groupFor('uncategorized', 'Uncategorized').keys.push(k);
  }
  return groups;
}

/// One group of the default list: its header with the collapse toggle, then
/// its rows.
function keyGroupEl(g) {
  const grp = document.createElement('div');
  grp.className = 'key-group';
  grp.dataset.group = g.id;
  const head = document.createElement('div');
  head.className = 'key-group-head';
  const name = document.createElement('span');
  name.className = 'key-group-name';
  name.textContent = g.name;
  head.appendChild(name);
  const expandBtn = document.createElement('button');
  expandBtn.className = 'icon-btn';
  // The Set tracks COLLAPSED group ids (absent = expanded, the default).
  // The handler must write the toggle back into it: renderKeyList rebuilds
  // the whole list (search, select, category switch), and a choice kept
  // only on the old DOM node popped back open on the next render.
  const collapsed = state.groupExpanded.has(g.id);
  if (collapsed) {
    grp.classList.add('collapsed');
  }
  expandBtn.innerHTML = ico(collapsed ? 'plus' : 'minus');
  expandBtn.title = collapsed ? 'Expand group' : 'Collapse group';
  expandBtn.addEventListener('click', () => {
    const nowCollapsed = grp.classList.toggle('collapsed');
    if (nowCollapsed) state.groupExpanded.add(g.id);
    else state.groupExpanded.delete(g.id);
    expandBtn.innerHTML = ico(nowCollapsed ? 'plus' : 'minus');
    expandBtn.title = nowCollapsed ? 'Expand group' : 'Collapse group';
  });
  head.appendChild(expandBtn);
  grp.appendChild(head);
  for (const k of g.keys) grp.appendChild(keyRowEl(k));
  return grp;
}

function keyRowEl(k) {
  const row = document.createElement('div');
  row.className = 'key-row' + (k.id === state.selectedId ? ' selected' : '');
  row.dataset.id = k.id;
  // Keyboard-operable (A1-11): a tab stop that opens the key on Enter/Space,
  // like the click - a public-only key has no other control on its row.
  row.tabIndex = 0;
  row.setAttribute('role', 'button');
  row.setAttribute('aria-label', (k.name || '(unnamed)') + ' - ' + k.key_type);
  if (k.id === state.selectedId) row.setAttribute('aria-current', 'true');
  row.addEventListener('keydown', (ev) => {
    if (ev.target !== row || (ev.key !== 'Enter' && ev.key !== ' ')) return;
    ev.preventDefault();
    selectKey(k.id, { reveal: true });
  });

  const cb = document.createElement('input');
  cb.type = 'checkbox';
  cb.className = 'deploy-check';
  cb.checked = state.deploySelected.has(k.id);
  cb.title = 'Include in deploy';
  cb.addEventListener('click', (ev) => {
    ev.stopPropagation();
    if (cb.checked) state.deploySelected.add(k.id);
    else state.deploySelected.delete(k.id);
    updateSelectionHint();
  });
  row.appendChild(cb);
  row.appendChild(keyAvatar(k.key_type));

  const main = document.createElement('div');
  main.className = 'key-row-main';
  const name = document.createElement('div');
  name.className = 'key-row-name';
  // The name in its own element, so it can end in "..." on one line (A1-07):
  // as a bare text node it matched no ellipsis rule and wrapped mid-word.
  const title = document.createElement('span');
  title.className = 'key-row-title';
  title.textContent = k.name || '(unnamed)';
  title.title = k.name || '';
  name.appendChild(title);
  if (!k.has_private) {
    const pub = document.createElement('span');
    pub.className = 'badge pub';
    pub.textContent = 'public only';
    name.appendChild(pub);
  }
  const cats = state.keyCategories[k.id] || [];
  if (cats.length > 1) {
    // "in N categories" badge - only show if this key appears in more than one category.
    // We only know the count locally; "appears in more than one group" depends on group structure.
    // catRoot stops at a parent cycle a restored vault can hold; this walk
    // used to loop forever on one (A2-45).
    const distinctTop = new Set();
    for (const cid of cats) {
      const c = catById(cid);
      const top = c && catRoot(c);
      if (top) distinctTop.add(top.id);
    }
    if (distinctTop.size > 1) {
      const b = document.createElement('span');
      b.className = 'badge dim';
      b.title = 'Belongs to ' + cats.length + ' categories';
      b.textContent = 'in ' + cats.length;
      name.appendChild(b);
    }
  }
  /// The row used to lead with the full SHA-256 fingerprint: 50-odd
  /// undifferentiated base64 characters, in mono, on every row. Nobody scans a
  /// list by fingerprint - they scan by what the key is for. The fingerprint is
  /// one click away in the detail pane, which is where you compare it anyway.
  const sub = document.createElement('div');
  sub.className = 'key-row-sub';
  sub.textContent = k.comment || '';
  sub.title = k.comment || ''; // the line ends in "..." when it is long (A1-35)
  sub.hidden = !k.comment;
  main.appendChild(name);
  main.appendChild(sub);
  row.appendChild(main);

  const actions = document.createElement('div');
  actions.className = 'key-row-actions';
  if (keyIsDeployed(k)) {
    const dep = document.createElement('span');
    dep.className = 'chip ok';
    dep.title = 'A copy of this key is deployed on this machine';
    dep.innerHTML = `${ico('check-circle')}<span>Deployed</span>`;
    actions.appendChild(dep);
  }
  if (k.has_private) {
    // Connecting with a key was reachable only by right-clicking the row, which
    // nothing on screen suggested. Same menu, now with an affordance.
    const conn = document.createElement('button');
    conn.className = 'ghost-btn row-btn';
    conn.title = 'Use this key to connect...';
    conn.innerHTML = `${ico('plug-zap')}<span>Connect</span>`;
    conn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      // Measured BEFORE selectKey(), which rebuilds the list and this button
      // with it: measured after, the button was a detached node at (0, 0) and
      // the menu opened in the window's top-left corner.
      const r = conn.getBoundingClientRect();
      selectKey(k.id);
      openKeyConnectMenu(r.left, r.bottom + 4, k);
    });
    actions.appendChild(conn);
  }
  row.appendChild(actions);
  row.appendChild(typeBadge(k.key_type));
  row.addEventListener('click', () => selectKey(k.id, { reveal: true }));
  row.addEventListener('contextmenu', (ev) => {
    if (!k.has_private) return; // can't connect with a public-only key
    ev.preventDefault();
    selectKey(k.id);
    openKeyConnectMenu(ev.clientX, ev.clientY, k);
  });
  return row;
}

// Tiny right-click menu: "Use this key to connect...", "Add to PMXSpan...".
function openKeyConnectMenu(x, y, key) {
  // The status as last checked (the detail pane checks it); refreshed for
  // the next open.
  ensurePmxspanStatus();
  openMenu({ x, y }, [{
    label: 'Use this key to connect...', icon: 'plug-zap',
    onSelect: async () => {
      if (!state.unlocked) {
        toast('Unlock the vault to connect.', 'err');
        return;
      }
      // Pick one of the existing servers; the chosen server's saved username is
      // kept but its key is overridden with this one at connect time. The picker
      // loads the server list if the Connect view has never been opened, and
      // falls back to the new-server modal when there genuinely are none - the
      // emptiness check cannot happen out here, because state.servers is only
      // populated by switchView('connect').
      await openServerPickerForKey(key, x, y);
    },
  }, pmxMenuItem('Add to PMXSpan...', () => addKeyToPmxspan(key))], { label: 'Key' });
}
/// Close whatever menu is open. o.restoreFocus (Escape, a chosen item) puts
/// the focus back on what had it when the menu opened; a click elsewhere
/// leaves it where that click put it.
function closeKeyConnectMenu(o) {
  const menuState = activeMenu;
  activeMenu = null;
  if (menuState) {
    menuState.cleanup();
    if (menuState.anchor && menuState.anchor.hasAttribute('aria-expanded')) menuState.anchor.setAttribute('aria-expanded', 'false');
  }
  const m = document.getElementById('keyConnectMenu');
  if (m && m.parentNode) m.parentNode.removeChild(m);
  if (menuState) {
    const back = menuState.anchor || menuState.opener;
    if (o && o.restoreFocus) {
      if (back && document.contains(back)) back.focus();
      focusFilesIfLost(); // as after a dialog
    }
    if (typeof menuState.onClose === 'function') menuState.onClose();
  }
  // Host-picker flyouts are body-level elements rather than children of the
  // row that opened them, so removing the root menu alone would leave them
  // floating over the page.
  for (const sub of document.querySelectorAll('.ctx-submenu')) sub.remove();
  hostPickerCancelClose();
  if (hostPickerAwayHandler) {
    document.removeEventListener('mousedown', hostPickerAwayHandler);
    document.removeEventListener('keydown', hostPickerAwayHandler);
    hostPickerAwayHandler = null;
  }
}

/// opts.autoSelect false: when no key is open afterwards, leave it that way.
async function loadKeys(opts) {
  try {
    const res = await call('key_list');
    state.keys = (res.keys || []).map(k => ({ ...k, category_ids: k.category_ids || [] }));
    state.keysLoadError = null;
  } catch (e) {
    state.keys = [];
    state.keysLoadError = errText(e);
    toast(state.keysLoadError, 'err');
  }
  // Never rejects: a failure is reported in a toast (A2-20).
  await loadCategories();
  renderKeyList();
  updateSelectionHint();
  if (state.selectedId && state.keys.some(k => k.id === state.selectedId)) {
    await selectKey(state.selectedId);
    return;
  }
  // The open key is gone (deleted) or nothing was open. The first key SHOWN
  // opens only when the caller allows it: after a delete, another key's
  // Delete button used to appear right where the last one was (A5-34).
  state.selectedId = null;
  const first = !(opts && opts.autoSelect === false) && filteredKeys()[0];
  if (first) await selectKey(first.id);
  else hideDetailPane();
}

/// The answer that may fill the detail pane: only the latest selectKey's
/// (A2-29). Two requests in flight could finish out of order and leave the
/// pane showing one key while Delete, Export and Rename acted on another.
let selectKeySeq = 0;

/// opts.reveal: an explicit pick (a click, Enter, the palette) - bring the
/// pane on screen when it is below the list (A1-24).
async function selectKey(id, opts) {
  const seq = ++selectKeySeq;
  state.selectedId = id;
  renderKeyList();
  // A key the search or a filter hides is not opened (the list cleared it).
  if (state.selectedId !== id) return;
  const pane = el('detailPane');
  try {
    const k = await call('key_get', { id });
    if (seq !== selectKeySeq || state.selectedId !== id) return;
    pane.hidden = false;
    // A different key means a different set of secrets: never carry the Export
    // tab (or a typed passphrase) across from the key you were just looking at.
    showDetailTab('overview');
    el('detailName').textContent = k.name || '(unnamed)';
    const dType = el('detailType');
    dType.dataset.kind = String(k.key_type || '').split('-')[0];
    dType.textContent = k.key_type + (k.has_private ? '' : ' \u00b7 public only');
    const avatar = el('detailAvatar');
    if (avatar) {
      avatar.dataset.type = String(k.key_type || '').split('-')[0];
      avatar.innerHTML = ico('key-square');
    }
    const meta = el('detailMeta');
    meta.innerHTML = '';
    const add = (label, value, mono) => {
      if (value === undefined || value === null || value === '') return;
      const dt = document.createElement('dt');
      dt.textContent = label;
      const dd = document.createElement('dd');
      dd.textContent = String(value);
      if (mono) dd.classList.add('mono');
      meta.appendChild(dt);
      meta.appendChild(dd);
    };
    add('Comment', k.comment);
    add('Created', fmtTime(k.created_at), true);
    add('Deployed', k.deployed ? k.deploy_path : 'no', true);
    add('Bitwarden sync', k.bitwarden_sync ? 'yes' : 'no');
    add('Private key', k.has_private ? 'sealed · AES-256-GCM' : 'not stored');
    // Categories
    const catIds = k.category_ids || [];
    state.keyCategories[k.id] = catIds;
    renderCategoryChips(el('detailCategories'), catIds, {
      removable: true,
      onRemove: async (catId) => {
        const next = catIds.filter(x => x !== catId);
        try { showAuditWarning(await call('key_set_categories', { keyId: k.id, categoryIds: next })); await loadKeys(); }
        catch (e) { toast(errText(e), 'err'); }
      },
      onClickPath: (catId) => { setActiveCategory(catId); },
    });
    /// The "+" chip replaces a "Browse categories..." button that opened a modal
    /// over whatever you were doing. It is the same picker, reached from the
    /// chips it edits rather than from a button below them.
    const addChip = document.createElement('button');
    addChip.className = 'cat-chip add-chip';
    addChip.title = 'Add this key to a category';
    addChip.innerHTML = `${ico('plus')}<span>Add</span>`;
    addChip.addEventListener('click', () => openCategoryPicker({
      title: 'Assign categories',
      initial: catIds,
      onSave: async (ids) => {
        try {
          const r = await call('key_set_categories', { keyId: k.id, categoryIds: ids });
          await loadKeys();
          toast('Categories updated.', 'ok');
          showAuditWarning(r);
        }
        catch (e) { toast(errText(e), 'err'); }
      },
    }));
    el('detailCategories').appendChild(addChip);

    el('detailFingerprint').textContent = k.fingerprint_sha256 || '\u2014';
    el('detailAuthorized').value = k.public_key || '';
    el('detailConnectBtn').disabled = !k.has_private;
    paintPmxKeyButton();
    // A deployed key can be taken back off the disk from here (A7-22 / A5-43).
    el('detailUndeployBtn').hidden = !keyIsDeployed(k);
    renderExportFormats(k);
    if (opts && opts.reveal) revealDetailPane();
  } catch (e) {
    if (seq !== selectKeySeq) return;
    hideDetailPane();
    toast(errText(e), 'err');
  }
}

/// One rule for every action that asks "is this key deployed?". The list
/// carries `deployed`; key_get also carries the recorded path.
function keyIsDeployed(k) {
  return !!(k && (k.deployed || k.deploy_path));
}

/// Hiding the pane also returns it to Overview, which wipes any passphrase
/// typed for an Export that is no longer visible.
function hideDetailPane() {
  showDetailTab('overview');
  el('detailPane').hidden = true;
}

/// Bring the detail pane on screen if it is not (A1-24). Beside the list it
/// is sticky and always is; stacked under the list (a narrow window) it opened
/// below the fold, so choosing a key looked like it did nothing.
function revealDetailPane() {
  const pane = el('detailPane');
  const view = el('view-keys');
  if (pane.hidden || !view) return;
  const p = pane.getBoundingClientRect();
  const v = view.getBoundingClientRect();
  if (p.top >= v.top && p.top <= v.bottom - Math.min(160, v.height / 3)) return;
  pane.scrollIntoView({ block: 'start' });
}

async function deleteSelected() {
  if (!state.selectedId) return;
  // The key the user is asked about is the key that gets deleted, whatever
  // happens to the selection while the dialog is open.
  const id = state.selectedId;
  const k = state.keys.find(x => x.id === id);
  const name = k ? k.name : id;
  const deployed = keyIsDeployed(k);
  let removeFiles = false;
  if (settingOn(state.settings.confirmDelete)) {
    if (deployed) {
      // A deleted key's deployed private key used to stay in ~/.ssh with
      // nothing tracking it any more (A7-22 / A5-43): it goes too, unless the
      // box is unticked.
      const answer = await confirmWithOption('Delete key', 'Delete key "' + name + '" from the vault?', 'Delete',
        { label: 'Also remove its deployed copy: the key file in ~/.ssh, its .pub and its Host block.', checked: true });
      if (!answer.ok) return;
      removeFiles = answer.option;
    } else if (!(await confirmModal('Delete key', 'Delete key "' + name + '" from the vault?', 'Delete'))) {
      return;
    }
  }
  // After the question, while the change runs: one delete per click, and a
  // keyboard user is not left on body when the pane goes (A5-23).
  await withBusy(el('detailDeleteBtn'), null, async () => {
    try {
      if (removeFiles) {
        // First, while the vault still records where the copy is. If it cannot
        // be removed the key is kept: deleting it would orphan the file.
        try {
          await removeDeployedCopy(id);
        } catch (e) {
          toast('The deployed copy of "' + name + '" could not be removed, so the key was not deleted: ' + errText(e), 'err');
          await loadKeys();
          return;
        }
      }
      const r = await call('key_delete', { id });
      state.deploySelected.delete(id);
      state.selectedId = null;
      toast(deployed && !removeFiles ? 'Key deleted. Its deployed copy is still on disk.' : 'Key deleted.', 'ok');
      showAuditWarning(r);
      // Nothing else opens in its place (A5-34).
      await loadKeys({ autoSelect: false });
      updateSelectionHint();
    } catch (e) {
      toast(errText(e), 'err');
    }
  });
}

/// Take a key's deployed copy off the disk (A7-22 / A5-43): its private key
/// file in ~/.ssh, the .pub beside it and the Host blocks in SSHSpan's ssh
/// config that point at them. Says what went and every warning; rejects -
/// the key stays marked as deployed - when the key file cannot be deleted.
async function removeDeployedCopy(id) {
  const r = await call('key_remove_deployed', { id });
  const removed = arrayOrEmpty(r && r.removed);
  const hosts = arrayOrEmpty(r && r.removedHosts);
  const parts = [];
  if (removed.length) parts.push('Removed ' + removed.join(', '));
  if (hosts.length) parts.push((hosts.length === 1 ? 'Host block ' : 'Host blocks ') + hosts.join(', '));
  toast(parts.length ? parts.join('; ') + '.' : 'There was no deployed copy to remove.', 'ok');
  for (const w of arrayOrEmpty(r && r.warnings)) toast(w, 'warn');
  return r;
}

/// "Remove deployed copy" in the detail pane.
async function undeploySelected() {
  const id = state.selectedId;
  if (!id) return;
  const k = state.keys.find(x => x.id === id);
  const ok = await confirmModal('Remove deployed copy',
    'Delete the deployed copy of "' + (k ? k.name : id) + '" - its key file in ~/.ssh and the .pub beside it - and the Host block in SSHSpan\'s ssh config that points at it? The key stays in the vault.',
    'Remove');
  if (!ok) return;
  await withBusy(el('detailUndeployBtn'), 'Removing…', async () => {
    try {
      await removeDeployedCopy(id);
    } catch (e) {
      toast(errText(e), 'err');
    }
    // The Deployed chip and the detail pane follow the record either way.
    await loadKeys();
  });
}

/// Bulk delete from the selection bar. Separate from deleteSelected(), which
/// acts on the one key open in the detail pane; the checkbox selection and the
/// detail selection are different things and conflating them would delete keys
/// the user was only looking at.
async function deleteSelectedKeys() {
  const ids = [...state.deploySelected];
  if (!ids.length) return;
  const names = ids.map(id => {
    const k = state.keys.find(x => x.id === id);
    return k ? (k.name || '(unnamed)') : id;
  });
  const listed = names.slice(0, 8).join('\n  ');
  const more = names.length > 8 ? `\n  ...and ${names.length - 8} more` : '';
  const deployedIds = ids.filter((id) => keyIsDeployed(state.keys.find(x => x.id === id)));
  let removeFiles = false;
  if (settingOn(state.settings.confirmDelete)) {
    const question = `Delete ${ids.length} key(s) from the vault?\n\n  ${listed}${more}`;
    if (deployedIds.length) {
      // As for one key (A5-43): the deployed copies go too unless unticked.
      const answer = await confirmWithOption('Delete keys', question, 'Delete',
        { label: `Also remove the deployed copies of the ${deployedIds.length} deployed key(s): key files in ~/.ssh, their .pub files and Host blocks.`, checked: true });
      if (!answer.ok) return;
      removeFiles = answer.option;
    } else if (!(await confirmModal('Delete keys', question, 'Delete'))) {
      return;
    }
  }
  // The selection bar disappears with its selection; busy focus falls back to
  // search instead of body (A5-23), and repeated clicks cannot delete twice.
  await withBusy(el('selDeleteBtn'), null, () => deleteKeyBatch(ids, deployedIds, removeFiles));
}

/// The work behind a confirmed bulk delete, split from its question. A copy
/// that cannot be removed keeps its key; a copy intentionally kept is counted.
async function deleteKeyBatch(ids, deployedIds, removeFiles) {
  let failed = 0;
  let undeployed = 0;
  let leftOnDisk = 0;
  const kept = [];
  const warnings = [];
  for (const id of ids) {
    const wasDeployed = deployedIds.includes(id);
    if (removeFiles && wasDeployed) {
      // A copy that cannot be removed keeps its key, as for one key.
      try {
        const r = await call('key_remove_deployed', { id });
        undeployed += 1;
        warnings.push(...arrayOrEmpty(r && r.warnings));
      } catch (e) {
        failed += 1;
        kept.push(errText(e));
        continue;
      }
    }
    try {
      const r = await call('key_delete', { id });
      if (r && r.warning) warnings.push(String(r.warning));
      if (wasDeployed && !removeFiles) leftOnDisk += 1;
    } catch (e) { failed += 1; }
  }
  state.deploySelected.clear();
  if (ids.includes(state.selectedId)) {
    state.selectedId = null;
    hideDetailPane();
  }
  await loadKeys({ autoSelect: false });
  updateSelectionHint();
  if (undeployed) toast(`Removed the deployed copies of ${undeployed} key(s).`, 'ok');
  // Each text once: several keys can answer the same warning (one cause).
  if (warnings.length) toast([...new Set(warnings)].join('\n'), 'warn');
  if (kept.length) toast('Not deleted - the deployed copy could not be removed:\n' + kept.join('\n'), 'err');
  const stillOnDisk = leftOnDisk
    ? ` ${leftOnDisk} deployed ${leftOnDisk === 1 ? 'copy is' : 'copies are'} still on disk.`
    : '';
  toast(failed
    ? `${ids.length - failed} deleted, ${failed} failed.${stillOnDisk}`
    : `${ids.length} key(s) deleted.${stillOnDisk}`, failed ? 'err' : 'ok');
}

async function copyPublic() {
  if (!state.selectedId) return;
  try {
    const k = state.keys.find(x => x.id === state.selectedId);
    if (!k) return;
    const ok = await copyText(k.public_key || '');
    toast(ok ? 'Public key copied to clipboard.' : 'Clipboard unavailable.', ok ? 'ok' : 'err');
  } catch (e) {
    toast(errText(e), 'err');
  }
}

/// File-name extensions for the PUBLIC formats, which the renderer names
/// (Rust names the private ones). An SPKI key is a PEM file, not the OpenSSH
/// one-liner tools expect in a .pub (A2-42).
const EXPORT_EXT = {
  'public-pem': '.pem',
  'authorized_keys': '.authorized_keys'
};

// Formats whose output is PRIVATE key material. These are exported through
// `key_export_to_file` - the backend serializes straight into a user-chosen
// file so the decrypted key never crosses the IPC boundary into the WebView.
const PRIVATE_EXPORT_FORMATS = ['openssh-private', 'ppk', 'pkcs8', 'pkcs8-encrypted'];

// Formats that wrap the private key in a passphrase and need one: the
// passphrase is the format (A2-03 / A5-38).
const SEALED_EXPORT_FORMATS = ['pkcs8-encrypted'];

// Formats that take a passphrase if one is given and are unprotected without
// (A8-12). The backend always honoured it for these two; the field was never
// shown, so the documented protected OpenSSH / PuTTY export was unreachable.
const OPTIONAL_PASSPHRASE_FORMATS = ['openssh-private', 'ppk'];

/// What each format actually hands you, in the terms that matter when you are
/// about to write it to a file someone else might read.
const EXPORT_FORMATS = [
  { id: 'openssh-private', name: 'OpenSSH private key', sub: 'The usual id_ed25519 file. Unprotected unless you set a passphrase.', risk: 'secret' },
  { id: 'ppk', name: 'PuTTY private key (.ppk v3)', sub: 'For PuTTY, WinSCP and FileZilla on Windows. Unprotected unless you set a passphrase.', risk: 'secret' },
  { id: 'pkcs8-encrypted', name: 'PKCS#8 PEM, encrypted', sub: 'Wrapped with a passphrase you choose below.', risk: 'sealed' },
  { id: 'pkcs8', name: 'PKCS#8 PEM, unencrypted', sub: 'Plain private key in PEM form.', risk: 'secret' },
  { id: 'public-pem', name: 'Public key PEM (SPKI)', sub: 'No private material. Safe to hand out.', risk: 'public' },
  { id: 'authorized_keys', name: 'authorized_keys line', sub: 'One line to paste on the remote host.', risk: 'public' },
];

const RISK_LABEL = { secret: 'Secret', sealed: 'Sealed', public: 'Public' };

/// Renders the Export tab's format list and keeps the hidden <select> (which
/// exportSelected() reads) in step with it.
function renderExportFormats(k) {
  const list = el('exportFormatList');
  if (!list) return;
  const sel = el('detailExportFormat');
  const available = EXPORT_FORMATS.filter(f =>
    k.has_private || PRIVATE_EXPORT_FORMATS.indexOf(f.id) === -1);
  if (!available.some(f => f.id === sel.value)) sel.value = available[0] ? available[0].id : '';

  list.innerHTML = '';
  for (const f of available) {
    const row = document.createElement('button');
    row.type = 'button';
    row.className = 'format-row' + (sel.value === f.id ? ' selected' : '');
    row.setAttribute('role', 'radio');
    row.setAttribute('aria-checked', sel.value === f.id ? 'true' : 'false');
    row.dataset.format = f.id;
    row.innerHTML =
      `<span class="format-radio"></span>` +
      `<span class="format-text"><span class="format-name">${escapeHtml(f.name)}</span>` +
      `<span class="format-sub">${escapeHtml(f.sub)}</span></span>` +
      `<span class="risk-chip ${f.risk}">${RISK_LABEL[f.risk]}</span>`;
    row.addEventListener('click', () => { sel.value = f.id; renderExportFormats(k); });
    list.appendChild(row);
  }
  syncExportControls();
}

/// The passphrase field appears only when the chosen format uses one - and
/// says whether it must be filled in (encrypted PKCS#8) or may be left blank
/// (OpenSSH, PuTTY: A8-12). Every format is written to a file chosen in a save
/// dialog now, public ones too (A2-42), so the button reads the same for all.
function syncExportControls() {
  const format = el('detailExportFormat').value;
  const required = SEALED_EXPORT_FORMATS.indexOf(format) !== -1;
  const optional = OPTIONAL_PASSPHRASE_FORMATS.indexOf(format) !== -1;
  const pass = el('detailExportPass');
  pass.hidden = !required && !optional;
  el('exportPassLabel').hidden = pass.hidden;
  el('exportPassLabel').textContent = required
    ? 'Passphrase for the exported file'
    : 'Passphrase for the exported file (optional)';
  pass.placeholder = required ? 'Required for an encrypted export' : 'Leave blank for an unprotected file';
  if (pass.hidden) pass.value = '';
  const isPrivate = PRIVATE_EXPORT_FORMATS.indexOf(format) !== -1;
  el('exportHint').textContent = isPrivate
    ? 'Private material is serialised in the Rust process and written straight to the file you pick - it never crosses into this window.'
    : 'This format carries no private key material.';
}

/// What a private-key export did about a passphrase, for its toast: whether
/// the written OpenSSH / PuTTY file is protected depends on the field.
function exportProtectionNote(format, passphrase) {
  if (OPTIONAL_PASSPHRASE_FORMATS.indexOf(format) === -1) return '';
  return passphrase ? ' (passphrase-protected)' : ' (no passphrase)';
}

/// Overview / Export. Switching away from Export clears any typed passphrase:
/// leaving a secret in a field you cannot see is how it ends up in a screenshot.
function showDetailTab(tab) {
  for (const b of document.querySelectorAll('.detail-tab')) {
    const on = b.dataset.detailTab === tab;
    b.classList.toggle('active', on);
    b.setAttribute('aria-selected', on ? 'true' : 'false');
    b.tabIndex = on ? 0 : -1;
  }
  el('detailPanel-overview').hidden = tab !== 'overview';
  el('detailPanel-export').hidden = tab !== 'export';
  if (tab !== 'export') el('detailExportPass').value = '';
}

async function exportSelected() {
  if (!state.selectedId) return;
  const id = state.selectedId;
  const format = el('detailExportFormat').value;
  const passEl = el('detailExportPass');
  const passphrase = passEl.value;
  const k = state.keys.find(x => x.id === id);
  const spec = EXPORT_FORMATS.find((f) => f.id === format);
  const label = spec ? spec.name : format;
  // "PKCS#8 PEM, encrypted" with no passphrase used to write a PLAINTEXT key
  // and report "Exported pkcs8-encrypted" (A2-03 / A5-38). Asked for here,
  // before anything is decrypted or a dialog opens; the backend refuses it too.
  if (SEALED_EXPORT_FORMATS.indexOf(format) !== -1 && !passphrase) {
    toast('Enter a passphrase for the encrypted PKCS#8 export.', 'err');
    passEl.focus();
    return;
  }
  // One export per click (A2-18): the button stays busy until the save dialog
  // has been answered and the file written.
  await withBusy(el('detailExportBtn'), 'Exporting…', async () => {
    try {
      if (PRIVATE_EXPORT_FORMATS.indexOf(format) !== -1) {
        const r = await call('key_export_to_file', { id, format, passphrase: passphrase || undefined });
        if (!r || r.canceled) { toast('Export cancelled.', 'info'); return; }
        // The format that was written, in the words the list uses - not an
        // internal id that read as if a sealed file had been written (A5-38).
        toast('Exported ' + label + exportProtectionNote(format, passphrase) + ' to ' + r.path, 'ok');
        return;
      }
      // Public material goes through a save dialog and a Rust write like every
      // other file this app writes (A2-42). The blob download it used may
      // silently do nothing under WebKitGTK while the toast said "Exported".
      // Asked first, so a cancelled dialog exports (and audits) nothing.
      const ext = EXPORT_EXT[format] !== undefined ? EXPORT_EXT[format] : '.txt';
      const pick = await call('system_pick_save_path', {
        title: 'Export ' + label,
        defaultName: safeFileName(k ? k.name : id) + ext,
      });
      if (!pick || pick.canceled) { toast('Export cancelled.', 'info'); return; }
      const out = await call('key_export', { id, format });
      await call('system_write_text_file', { path: pick.path, contents: out.data });
      toast('Exported ' + label + ' to ' + pick.path, 'ok');
    } catch (e) {
      toast(errText(e), 'err');
    } finally {
      passEl.value = '';
    }
  });
}

// ─── command palette ───────────────────────────────────────────────────────
//
// Keys, servers and categories each had their own search box, and every action
// beyond the five nav items had no keyboard path at all. This is one entry
// point for all of it. It never invents data: servers are loaded on demand,
// exactly as the key->host picker does, because nothing but the Servers view
// used to fetch them.

let paletteItems = [];
let paletteActive = 0;

async function openPalette() {
  const modal = el('paletteModal');
  if (!modal.hidden) return;
  modal.hidden = false;
  await null; // what had the focus is noted first (modalDidOpen), and gets it back
  el('paletteInput').value = '';
  if (state.unlocked && state.servers.length === 0) {
    try { await loadServers(); } catch (e) { /* palette still works without them */ }
  }
  renderPalette('');
  el('paletteInput').focus();
}

function closePalette() {
  el('paletteModal').hidden = true;
  paletteItems = [];
  paletteActive = 0;
}

/// Everything the palette can reach, before filtering. Actions are listed with
/// the words someone would actually type ("lock", "deploy", "audit").
function paletteCandidates() {
  const out = [];
  for (const s of state.servers) {
    const live = [...state.sessions.values()].some(t => t.serverId === s.id && window.tabSessionLive(t.tabId));
    out.push({
      // Shown spelled out (see serverInText); the search terms stay as they are.
      group: 'Servers', icon: 'server', name: spellOut(s.name || '(unnamed)'),
      sub: `${serverInText(s.username || '?')}@${serverInText(s.host || '?')}:${s.port || 22}` + (live ? ' · session open' : ''),
      hint: live ? 'Switch to session' : 'Connect', live,
      terms: [s.name, s.host, s.username, s.keyName],
      run: () => {
        switchView('connect');
        selectServer(s.id);
        // A LIVE tab of this server, else a new session. Any tab used to do -
        // the oldest first - so the entry that said "Switch to session" could
        // land on a dead terminal, and "Connect" never connected (A3-35).
        const open = [...state.sessions.values()].find(t => t.serverId === s.id && window.tabSessionLive(t.tabId));
        if (open) activateSessionTab(open.tabId); else openSessionTab(s);
      },
      runAlt: () => { switchView('connect'); selectServer(s.id); openSessionTab(s); },
    });
  }
  for (const k of state.keys) {
    const cats = (state.keyCategories[k.id] || []).map(catPathString).filter(Boolean);
    out.push({
      group: 'Keys', icon: 'key-round', name: k.name || '(unnamed)',
      sub: [k.key_type, k.comment, cats.join(', ')].filter(Boolean).join(' · '),
      hint: 'Open key',
      terms: [k.name, k.comment, k.fingerprint_sha256],
      // revealKey: a filter that hides the key is cleared, or nothing opened.
      run: () => { switchView('keys'); revealKey(k.id); },
    });
  }
  for (const c of state.categories) {
    out.push({
      group: 'Categories', icon: 'folder', name: catPathString(c.id),
      sub: c.scope === 'host' ? 'host category' : 'key category',
      hint: 'Filter',
      terms: [c.name],
      run: async () => {
        const shown = switchView(c.scope === 'host' ? 'connect' : 'keys');
        setActiveCategory(c.id);
        // The list it filters; after the palette gave the focus back, which would close it.
        await shown;
        if (c.scope === 'host') setServerDrawer(true);
      },
    });
  }
  const n = state.deploySelected.size;
  out.push(
    { group: 'Actions', icon: 'plus', name: 'New key...', terms: ['new', 'generate', 'import'], run: openKeyModal },
    { group: 'Actions', icon: 'server', name: 'New server...', terms: ['new', 'server', 'host'], run: () => { switchView('connect'); openServerModal({}); } },
    { group: 'Actions', icon: 'plug-zap', name: 'Quick connect...', terms: ['quick', 'connect', 'ssh', 'host', 'adhoc'], run: () => { switchView('connect').then(() => openQuickConnect()); } },
    { group: 'Actions', icon: 'shield-check', name: n ? `Deploy ${n} selected key(s)...` : 'Deploy keys (select some first)',
      terms: ['deploy', 'ssh config'], run: () => { switchView('keys'); openDeploySheet(); } },
    { group: 'Actions', icon: 'lock', name: 'Lock the vault', terms: ['lock'], run: lockFromUser },
    { group: 'Actions', icon: 'key-round', name: 'Change master password...', terms: ['password', 'master password', 'vault'],
      run: () => requestVaultModal('change') },
    { group: 'Actions', icon: 'refresh-cw', name: 'Check for updates', terms: ['update', 'updates', 'version', 'release'],
      run: () => manualUpdateCheck() },
    PALETTE_QUIT,
  );
  // Every Settings section is a destination of its own (A5-17): the palette
  // used to reach only the first one and the audit log.
  for (const [section, title, icon, terms] of PALETTE_SETTINGS_SECTIONS) {
    out.push({ group: 'Actions', icon, name: 'Settings: ' + title, terms: ['settings', ...terms],
      run: () => { switchView('settings').then(() => showSettingsSection(section)); } });
  }
  return out;
}

/// Quit (R11), locked or not.
const PALETTE_QUIT = { group: 'Actions', icon: 'x', name: 'Quit SSHSpan', terms: ['quit', 'exit', 'close app'], run: () => quitApp() };

/// [section, title, icon, words someone would type for it].
const PALETTE_SETTINGS_SECTIONS = [
  ['general', 'General', 'settings', ['preferences', 'options', 'auto-lock', 'idle', 'interface scale', 'transfers', 'bandwidth', 'terminal']],
  ['vault', 'Vault & password', 'lock', ['vault', 'master password', 'lock']],
  ['hosts', 'Known hosts', 'shield-check', ['known hosts', 'host keys', 'fingerprints', 'pinned']],
  ['backup', 'Backup & restore', 'download', ['backup', 'restore']],
  ['sync', 'Bitwarden sync', 'cloud-cog', ['bitwarden', 'vaultwarden', 'sync']],
  ['assistant', 'AI assistant', 'message-square', ['assistant', 'ai', 'mcp', 'model']],
  ['integrations', 'Integrations', 'send', ['pmxspan', 'proxmox', 'integrations', 'links', 'sshspan://']],
  ['audit', 'Audit log', 'scroll-text', ['audit', 'log', 'history']],
];

/// The lower-case words of a string: spaces and - . _ / @ : , & all separate
/// words, so "prod web" finds prod-web and "eu1 web" finds web-00.eu1.
function paletteWords(s) {
  return String(s == null ? '' : s).toLowerCase().split(/[\s\-._/@:,&()]+/).filter(Boolean);
}

/// How well an item matches the query's words, 0 for no match. Every word
/// must match somewhere (A5-17): best in the name - its start (3), the start
/// of one of its words (2), anywhere in it (1) - else in the subtext or the
/// search terms (0.5). An action one of whose terms IS the query comes first.
function paletteScore(item, words, query) {
  const name = String(item.name || '').toLowerCase();
  const nameWords = paletteWords(item.name);
  const others = [item.sub, ...(item.terms || [])].filter(Boolean).map((t) => String(t).toLowerCase());
  let score = 0;
  for (const w of words) {
    const s = name.startsWith(w) ? 3
      : nameWords.some((x) => x.startsWith(w)) ? 2
        : name.includes(w) ? 1
          : others.some((o) => o.includes(w)) ? 0.5 : 0;
    if (!s) return 0;
    score += s;
  }
  const q = query.trim().toLowerCase();
  if (item.group === 'Actions' && (name === q || (item.terms || []).some((t) => String(t).toLowerCase() === q))) score += 100;
  return score;
}

function renderPalette(query) {
  const words = paletteWords(query);
  const all = state.unlocked ? paletteCandidates()
    : [{ group: 'Actions', icon: 'lock-open', name: 'Unlock the vault...', terms: ['unlock'], run: () => requestVaultModal(state.hasVault ? 'unlock' : 'create') },
      PALETTE_QUIT];
  if (!words.length) {
    paletteItems = all;
  } else {
    // Every word must match, best matches first (paletteScore); each group
    // stays together, the groups in the order of their best match (A5-17).
    const ranked = all.map((it, i) => ({ it, i, s: paletteScore(it, words, query) }))
      .filter((x) => x.s > 0)
      .sort((a, b) => b.s - a.s || a.i - b.i)
      .map((x) => x.it);
    const groups = [...new Set(ranked.map((it) => it.group))];
    paletteItems = groups.flatMap((g) => ranked.filter((it) => it.group === g));
  }
  if (paletteActive >= paletteItems.length) paletteActive = 0;

  const results = el('paletteResults');
  results.innerHTML = '';
  el('paletteCount').textContent = paletteItems.length
    ? paletteItems.length + (paletteItems.length === 1 ? ' result' : ' results') : '';
  // The combobox says whether its listbox has anything, and which row the
  // arrow keys have highlighted (focus stays in the input) (A1-36).
  const input = el('paletteInput');
  input.setAttribute('aria-expanded', paletteItems.length ? 'true' : 'false');
  input.removeAttribute('aria-activedescendant');
  if (!paletteItems.length) {
    const none = document.createElement('div');
    none.className = 'palette-empty';
    // Says what to do next (A5-17): every word has to match something.
    none.textContent = 'Nothing matches "' + query.trim() + '". Try fewer or shorter words - '
      + 'names, hosts, users, comments, categories and actions are all searched.';
    results.appendChild(none);
    return;
  }
  let lastGroup = null;
  paletteItems.forEach((it, i) => {
    if (it.group !== lastGroup) {
      lastGroup = it.group;
      const h = document.createElement('div');
      h.className = 'palette-group';
      h.textContent = it.group;
      results.appendChild(h);
    }
    const row = document.createElement('button');
    row.className = 'palette-row' + (i === paletteActive ? ' active' : '');
    row.id = 'palette-opt-' + i;
    row.setAttribute('role', 'option');
    row.setAttribute('aria-selected', i === paletteActive ? 'true' : 'false');
    row.innerHTML =
      (it.live ? '<span class="live-dot"></span>' : `<span class="palette-ico">${ico(it.icon)}</span>`) +
      // Both lines are ellipsised when long; the title shows the rest (A1-35).
      `<span class="palette-text"><span class="palette-name" title="${escapeHtml(it.name)}">${escapeHtml(it.name)}</span>` +
      (it.sub ? `<span class="palette-sub" title="${escapeHtml(it.sub)}">${escapeHtml(it.sub)}</span>` : '') + '</span>' +
      (it.hint ? `<span class="palette-hint">${escapeHtml(it.hint)}</span>` : '');
    row.addEventListener('click', () => runPaletteItem(i, false));
    row.addEventListener('mousemove', () => {
      if (paletteActive === i) return;
      paletteActive = i;
      renderPalette(el('paletteInput').value);
    });
    results.appendChild(row);
  });
  const active = results.querySelector('.palette-row.active');
  if (active) {
    active.scrollIntoView({ block: 'nearest' });
    input.setAttribute('aria-activedescendant', active.id);
  }
}

function runPaletteItem(i, alt) {
  const it = paletteItems[i];
  if (!it) return;
  closePalette();
  const fn = alt && it.runAlt ? it.runAlt : it.run;
  try { fn(); } catch (e) { toast(errText(e), 'err'); }
}

function movePaletteActive(delta) {
  if (!paletteItems.length) return;
  paletteActive = (paletteActive + delta + paletteItems.length) % paletteItems.length;
  renderPalette(el('paletteInput').value);
}

// ─── new key modal ─────────────────────────────────────────────────────────

function openKeyModal() {
  if (!state.unlocked) { toast('Unlock the vault first.', 'err'); return; }
  // Every opening starts on Generate with a fresh category choice (A2-37): the
  // chips of the previous key used to carry over and file the next one under
  // them unseen, and the dialog reopened on whichever tab was used last. The
  // fresh choice is the category the list is filtered by, so a new key lands
  // where the user is looking instead of vanishing behind the filter (A5-42).
  switchTab('generate');
  if (state._resetPendingKeyCategories) state._resetPendingKeyCategories(newKeyCategoryIds());
  showImportFormatMsg('');
  const modal = el('modalBackdrop');
  modal.hidden = false;
  // Capture the real opener before genName takes focus (A5-23). Waiting for
  // the MutationObserver captured genName instead, so Cancel returned to body.
  modalDidOpen(modal);
  el('genName').focus();
}

/// The category a new key starts in: the one the key list is filtered by, if
/// it is a real key category ("all" and "Uncategorized" are not).
function newKeyCategoryIds() {
  const id = state.activeCategoryByScope.key;
  return state.categories.some((c) => c.id === id && c.scope === 'key') ? [id] : [];
}

function closeKeyModal() {
  el('modalBackdrop').hidden = true;
  // A pasted private key and its passphrase must not outlive the dialog - not
  // after Cancel, Escape, a backdrop click or a vault lock. They used to be
  // cleared only after a SUCCESSFUL create/import, so backing out of an import
  // left the key sitting in the form for whoever opened it next.
  el('importPem').value = '';
  el('importPass').value = '';
  resetImportFileHint();
  showImportFormatMsg('');
}

function switchTab(tab) {
  for (const b of document.querySelectorAll('.tab')) {
    const on = b.dataset.tab === tab;
    b.classList.toggle('active', on);
    b.setAttribute('aria-selected', on ? 'true' : 'false');
    b.tabIndex = on ? 0 : -1;
  }
  el('tab-generate').hidden = tab !== 'generate';
  el('tab-import').hidden = tab !== 'import';
  el('modalPrimary').textContent = tab === 'generate' ? 'Create' : 'Import';
  el('modalTitle').textContent = tab === 'generate' ? 'New key' : 'Import key';
}

function onGenTypeChange() {
  const t = el('genType').value;
  el('genBitsRow').hidden = t !== 'rsa';
  // Large RSA keys are generated off the UI thread now, but still take time;
  // say so before the user waits on Create (A5-12(d)).
  el('genBitsHint').hidden = t !== 'rsa';
  el('genCurveRow').hidden = t !== 'ecdsa';
}

async function browseForImport() {
  try {
    const res = await call('system_select_file', { title: 'Import SSH key' });
    if (!res || res.canceled || !res.text) return;
    const pem = res.text.trim();
    if (!pem) { toast('That file is empty.', 'err'); return; }
    const nameInput = el('importName');
    if (!nameInput.value.trim()) {
      nameInput.value = (res.name || 'imported-key').replace(/\.[^.]+$/, '');
    }
    el('importPem').value = pem;
    el('importFileHint').textContent = 'Loaded ' + res.name + ' - press Import to add it.';
    // A file in a format the vault cannot import says so at once (R9).
    const unsupported = unsupportedImportMessage(pem);
    showImportFormatMsg(unsupported);
    if (unsupported) return;
    el('importPass').focus();
    toast('Loaded ' + res.name + '. Enter the passphrase if the key is encrypted, then Import.', 'info');
  } catch (e) {
    toast(errText(e), 'err');
  }
}

function resetImportFileHint() {
  const hint = el('importFileHint');
  if (hint) hint.textContent = 'or paste the key material below';
}

/// What key_import says about a key it cannot read, said here first (ruling
/// R9 / A7-03 / A5-39). The backend reads OpenSSH private keys and PuTTY .ppk
/// files only; for the formats people actually have - PKCS#1 / SEC1 / PKCS#8
/// PEM files, public keys - this returns the backend's own guidance, word for
/// word (keys::unsupported_import_message in src-tauri/src/crypto/keys.rs), so
/// the private key is never sent across just to be refused. null: a supported
/// format, or text it does not recognise, which the backend judges.
const IMPORT_SUPPORTED = 'SSHSpan imports OpenSSH private keys (-----BEGIN OPENSSH PRIVATE KEY-----) and PuTTY .ppk files only.';
const IMPORT_CONVERT = 'Convert a copy with: ssh-keygen -p -o -f <copy-of-the-key-file> (it rewrites that file in OpenSSH format and asks for a passphrase to keep or set), then import the result.';
const IMPORT_PUTTYGEN = ' Or load it in PuTTYgen and use "Save private key" to get a .ppk.';
/// [header, what it is, whether PuTTYgen can load it] - the order matters:
/// "BEGIN ENCRYPTED PRIVATE KEY" contains "PRIVATE KEY" too.
const IMPORT_PRIVATE_PEM = [
  ['-----BEGIN RSA PRIVATE KEY-----', 'a PKCS#1 RSA private key', true],
  ['-----BEGIN EC PRIVATE KEY-----', 'a SEC1 EC private key', true],
  ['-----BEGIN ENCRYPTED PRIVATE KEY-----', 'an encrypted PKCS#8 private key', false],
  ['-----BEGIN PRIVATE KEY-----', 'a PKCS#8 private key', false],
];

function unsupportedImportMessage(text) {
  const t = String(text || '').trim();
  if (t.startsWith('-----BEGIN OPENSSH PRIVATE KEY-----') || t.startsWith('PuTTY-User-Key-File-')) return null;
  for (const [header, what, puttygen] of IMPORT_PRIVATE_PEM) {
    if (t.includes(header)) {
      return `Unsupported key format: this is ${what} (${header}). ${IMPORT_SUPPORTED} ${IMPORT_CONVERT}${puttygen ? IMPORT_PUTTYGEN : ''}`;
    }
  }
  let what = null;
  if (t.includes('-----BEGIN PUBLIC KEY-----')) what = 'an SPKI public key (-----BEGIN PUBLIC KEY-----)';
  else if (t.includes('---- BEGIN SSH2 PUBLIC KEY ----')) what = 'an RFC 4716 public key (---- BEGIN SSH2 PUBLIC KEY ----)';
  else if (looksLikePublicKeyLine(t)) what = 'an OpenSSH public key line (authorized_keys / .pub)';
  return what
    ? `Unsupported key format: this is ${what}, which holds only the public half. A vault key needs the private key - import the matching OpenSSH private key or PuTTY .ppk file instead.`
    : null;
}

/// An authorized_keys / .pub line: an SSH algorithm name followed by base64
/// starting "AAAA", options in front allowed - the backend's test, mirrored.
function looksLikePublicKeyLine(text) {
  return text.split('\n').some((line) => {
    const words = line.trim().split(/\s+/);
    return words.some((w, i) => i + 1 < words.length
      && (w.startsWith('ssh-') || w.startsWith('ecdsa-sha2-') || w.startsWith('sk-'))
      && words[i + 1].startsWith('AAAA'));
  });
}

/// The import tab's format message: shown with `msg`, emptied and hidden
/// without one (a hidden description must not keep stale words either).
function showImportFormatMsg(msg) { showFieldMessage('importFormatMsg', msg); }

/// The backend's answer to a name another key already has (A2-46 / A5-25).
const DUPLICATE_KEY_NAME = /^A key named ".*" already exists\./;

/// The Generate tab's request (split from submitKeyModal).
async function createKeyFromForm() {
  const cats = (state._pendingGenerateCategories && state._pendingGenerateCategories()) || [];
  return call('key_create_with_categories', {
    keyType: el('genType').value === 'ecdsa'
      ? `ecdsa-${el('genCurve').value || 'p256'}`
      : el('genType').value,
    bits: Number(el('genBits').value),
    name: el('genName').value.trim() || undefined,
    comment: el('genComment').value.trim() || undefined,
    categoryIds: cats,
  });
}

/// The Import tab's request. Resolves null when the dialog shows the format
/// guidance instead; throws every other refusal for the caller to report.
async function importKeyFromForm() {
  const pem = el('importPem').value;
  if (!pem.trim()) throw new Error('Paste key material first.');
  // Only OpenSSH private keys and PuTTY .ppk files can be imported (R9).
  // Anything else recognisable is answered here, with the backend's own
  // guidance, before a private key is sent across just to be refused.
  const unsupported = unsupportedImportMessage(pem);
  if (unsupported) {
    showImportFormatMsg(unsupported);
    el('importPem').focus();
    return null;
  }
  // key_import doesn't take categoryIds in our IPC; create first, then assign.
  let res;
  try {
    res = await call('key_import', {
      pem,
      name: el('importName').value.trim() || undefined,
      passphrase: el('importPass').value || undefined,
    });
  } catch (e) {
    const msg = errText(e);
    // The format guidance belongs beside the key it is about, where it
    // stays readable; every other refusal is a toast like before.
    if (/^Unsupported key format/.test(msg)) {
      showImportFormatMsg(msg);
      el('importPem').focus();
      return null;
    }
    throw e;
  }
  const cats = (state._pendingImportCategories && state._pendingImportCategories()) || [];
  if (res && res.id && cats.length) {
    try { showAuditWarning(await call('key_set_categories', { keyId: res.id, categoryIds: cats })); }
    catch (e) { /* assignment failed but key was created; surface but don't fail the create */ toast('Key imported, but category assignment failed: ' + errText(e), 'err'); }
  }
  return res || {};
}

async function submitKeyModal() {
  const activeTab = document.querySelector('.tab.active').dataset.tab;
  const generating = activeTab === 'generate';
  // withBusy is the re-entrancy guard (A2-18): key generation can take seconds
  // (RSA-4096), and a second click - or Enter held down - used to store a
  // second identical key.
  await withBusy(el('modalPrimary'), generating ? 'Creating…' : 'Importing…', async () => {
    try {
      const res = generating ? await createKeyFromForm() : await importKeyFromForm();
      // null: the dialog itself says what to do instead (an import format).
      if (res === null) return;
      closeKeyModal();
      el('genName').value = ''; el('genComment').value = '';
      el('importName').value = '';
      await loadKeys();
      // A key the list's filter hides was reported as plainly "generated", and
      // looked lost (A5-42).
      const done = generating ? 'Key generated' : 'Key imported';
      const hidden = res && res.id && state.keys.some((k) => k.id === res.id) && !filteredKeys().some((k) => k.id === res.id);
      toast(hidden ? done + ' - it is hidden by the current filter. Clear the filter to see it.' : done + '.', 'ok');
      showAuditWarning(res);
    } catch (e) {
      const msg = errText(e);
      toast(msg, 'err');
      // A name another key has: the backend's words, and the caret on the name.
      if (DUPLICATE_KEY_NAME.test(msg)) {
        const nameField = el(generating ? 'genName' : 'importName');
        nameField.focus();
        nameField.select();
      }
    }
  });
  // withBusy put back the label it found; a tab switched meanwhile has its own.
  // Not from a second call that withBusy turned away while the first runs.
  if (!el('modalBackdrop').hidden && el('modalPrimary').getAttribute('aria-busy') !== 'true') {
    switchTab(document.querySelector('.tab.active').dataset.tab);
  }
}

// ─── deploy view ───────────────────────────────────────────────────────────

/// Open the deploy sheet over whatever you are looking at, with the current
/// selection already in it. Deploy used to be a top-level view you navigated
/// to AFTER ticking checkboxes in Keys, and its own copy said so.
async function openDeploySheet() {
  if (!state.unlocked) { toast('Unlock the vault first.', 'err'); return; }
  const ids = [...state.deploySelected];
  if (ids.length === 0) { toast('Select at least one key first.', 'err'); return; }
  const chips = el('deployKeyChips');
  chips.innerHTML = '';
  for (const id of ids) {
    const k = state.keys.find(x => x.id === id);
    const chip = document.createElement('span');
    chip.className = 'cat-chip';
    chip.textContent = k ? (k.name || '(unnamed)') : id;
    chips.appendChild(chip);
  }
  el('deployModalTitle').textContent = ids.length === 1 ? 'Deploy 1 key' : 'Deploy ' + ids.length + ' keys';
  el('deployConfigBtnLabel').textContent = ids.length === 1 ? 'Deploy 1 key' : 'Deploy ' + ids.length + ' keys';
  await fillPathHints();
  syncDeployRegisterToggle();
  el('deployModal').hidden = false;
  await previewConfig();
  el('cfgHost').focus();
}

function closeDeploySheet() {
  // A preview still waiting on the typing delay must not ask the backend
  // about a sheet that is gone; an answer on its way is dropped.
  cancelScheduledDeployPreview();
  deployPreviewSeq += 1;
  el('deployModal').hidden = true;
  const pass = el('keyPassphraseInput');
  if (pass) pass.value = '';
  showDeployFieldError('');
}

/// The sheet's host fields as key_deploy_preview / key_deploy take them, or
/// { error, field } for one the backend cannot be sent. The port must be a
/// whole number from 1 to 65535: anything else reached the command as a u16
/// argument-decoding error, shown raw (A2-39). Blank fields are left out; the
/// backend checks HostName, User and the alias itself, and its answer is
/// shown in the sheet before anything is written (A2-33).
function deployFields() {
  const port = el('cfgPort');
  const raw = port.value.trim();
  // A number field hands over "" for text it cannot read: badInput says so.
  if ((port.validity && port.validity.badInput) || (raw !== '' && (!/^\d+$/.test(raw) || +raw < 1 || +raw > 65535))) {
    return { error: 'Port must be between 1 and 65535.', field: 'cfgPort' };
  }
  const text = (id) => el(id).value.trim() || undefined;
  return {
    hostAlias: text('cfgHost'),
    hostname: text('cfgHostname'),
    user: text('cfgUser'),
    port: raw === '' ? undefined : Number(raw),
    strictHostKey: el('strictHostKeyToggle').checked,
  };
}

/// Why the sheet's fields cannot be deployed as they stand, under them.
function showDeployFieldError(msg) { showFieldMessage('deployFieldError', msg); }

/// "Also save these as servers" registers each deployed key FILE as a server's
/// key. SSHSpan's own client cannot open a passphrase-protected key file, so
/// with a deploy passphrase those servers could never connect (A7-32 / A5-26):
/// the option is off and says why while a passphrase is set.
function syncDeployRegisterToggle() {
  const toggle = el('deployRegisterToggle');
  const locked = el('keyPassphraseToggle').checked;
  if (locked) toggle.checked = false;
  setDisabledFor(toggle, 'passphrase', locked);
  el('deployRegisterHint').textContent = locked
    ? 'Not with a passphrase: SSHSpan\'s client cannot open a passphrase-protected key file. Connect with the vault key instead.'
    : 'They appear under Servers, ready to connect. Needs a Host alias and a User.';
}

/// `dir` and `name` joined with the separator `dir` itself uses - the one
/// platform path join (the deploy hints and the SFTP local pane): a path of
/// backslashes only is a Windows one (system_paths reports them so, and the
/// hint used to end in "/sshspan_<name>" - A8-26); one with any forward slash
/// takes a forward slash, which Windows reads too and which keeps a Unix name
/// holding a backslash ("/home/we\ird") a name, not a separator.
function joinPlatformPath(dir, name) {
  const d = String(dir || '');
  const sep = d.includes('\\') && !d.includes('/') ? '\\' : '/';
  return d.endsWith(sep) ? d + name : d + sep + name;
}

/// Only the latest preview may fill the sheet: the fields change faster than
/// the answers come back.
let deployPreviewSeq = 0;
let deployPreviewTimer = null;
const DEPLOY_PREVIEW_DELAY_MS = 150;

function cancelScheduledDeployPreview() {
  clearTimeout(deployPreviewTimer);
  deployPreviewTimer = null;
}

/// Keystrokes coalesce into one backend read. An answer still on its way
/// for older fields is invalidated at once, not when the delay expires. A
/// local field error (the port) is shown at once and asks the backend nothing.
/// Deploy and Copy config ask afresh themselves, so neither waits on the delay
/// or acts on text for older fields.
function scheduleDeployPreview() {
  cancelScheduledDeployPreview();
  deployPreviewSeq += 1;
  const fields = deployFields();
  if (fields.error) {
    previewConfig();
    return;
  }
  showDeployFieldError('');
  deployPreviewTimer = setTimeout(() => { deployPreviewTimer = null; previewConfig(); }, DEPLOY_PREVIEW_DELAY_MS);
}

/// What the deploy would write, as the backend plans it (ruling R3). The
/// sheet used to build its own guess - a Host / HostName / User / Port block
/// between "managed" markers - while key_deploy wrote something else (the key
/// name as the alias, none of those fields, no markers) into a file ssh never
/// read (A2-05 / A7-04 / A8-01 / A5-04). key_deploy_preview runs the same plan
/// the deploy does and returns its exact text, each key's real files, and why
/// any key would be refused (A2-46).
///
/// Resolves with the plan for the fields as they were when it was asked
/// (null: nothing to plan, or the backend refused the fields). The sheet is
/// only redrawn by the latest request.
async function previewConfig() {
  // Asked now: whatever was waiting on the typing delay is superseded.
  cancelScheduledDeployPreview();
  const seq = ++deployPreviewSeq;
  const ids = [...state.deploySelected];
  const fields = deployFields();
  showDeployFieldError(fields.error || '');
  if (!ids.length || fields.error) {
    state.deployPreview = null;
    renderDeployPreview(null, !ids.length);
    return null;
  }
  let res;
  try {
    res = await call('key_deploy_preview', {
      ids, hostAlias: fields.hostAlias, hostname: fields.hostname, user: fields.user,
      port: fields.port, strictHostKey: fields.strictHostKey,
    });
  } catch (e) {
    if (seq !== deployPreviewSeq) return null;
    // A field the backend will not write (alias pattern, quotes in HostName,
    // ...): its own words, under the fields, and nothing to deploy.
    state.deployPreview = null;
    showDeployFieldError(errText(e));
    renderDeployPreview(null, false);
    return null;
  }
  const plan = res || {};
  if (seq !== deployPreviewSeq) return plan;
  state.deployPreview = plan;
  renderDeployPreview(plan, false);
  return plan;
}

/// Fill the preview side of the sheet from a key_deploy_preview answer (null:
/// nothing to show). Everything dynamic goes in through textContent.
function renderDeployPreview(p, noSelection) {
  const keys = arrayOrEmpty(p && p.keys);
  const text = el('configPreview');
  text.value = p && typeof p.configText === 'string' ? p.configText : '';
  text.placeholder = noSelection ? '# Select at least one key'
    : !p ? '# Nothing to show until the fields above can be written'
      : '# None of the selected keys would be written';
  if (p && p.sshDir) el('deployDirHint').textContent = joinPlatformPath(p.sshDir, 'sshspan_<name>');
  if (p && p.configPath) el('sshConfigHint').textContent = p.configPath;
  el('deployIncludeLine').textContent = (p && p.includeLine) || '…';
  el('copyIncludeBtn').disabled = !(p && p.includeLine);
  const plan = el('deployPlan');
  plan.replaceChildren(...keys.map(deployPlanItem));
  plan.hidden = keys.length === 0;
  renderDeployNotes(p);
  const refused = keys.filter((k) => k.refusal).length;
  el('deploySelectionHint').textContent = refused
    ? `${refused} of ${keys.length} selected key(s) cannot be deployed - see why above.`
    : 'Nothing is written until you press Deploy.';
  // Nothing to deploy: fields the backend refuses, or every key refused.
  setDisabledFor(el('deployConfigBtn'), 'invalid', !noSelection && (!p || (keys.length > 0 && refused === keys.length)));
}

/// What the preview warns about, under the plan: the backend's `warnings`
/// (sentences that say what to do - a % in the managed config's path, a Host
/// line of the user's own config); and its `legacyHostLines`, each as
/// "<file>:<line> - <text>" with what it is - a line ssh cannot read (which
/// stops every ssh command), one an older SSHSpan wrote, or the user's own
/// entry. SSHSpan never edits that file. Text only, and as text from outside
/// (deployNote): a Host line is the user's own text and a warning quotes one,
/// so a direction override in it is spelled out - each of file, line and text
/// sits in a <bdi> of its own besides, so none can turn SSHSpan's verdict
/// after it around - and a line of 50,000 characters is not shown whole.
function renderDeployNotes(p) {
  const warnings = arrayOrEmpty(p && p.warnings);
  const lines = arrayOrEmpty(p && p.legacyHostLines).filter(Boolean);
  el('deployWarningList').replaceChildren(...warnings.map((w) => {
    const li = document.createElement('li');
    li.textContent = deployNote(w, DEPLOY_WARNING_MAX);
    return li;
  }));
  el('deployWarnings').hidden = !warnings.length;
  el('deployLegacyList').replaceChildren(...lines.map((l) => {
    const li = document.createElement('li');
    const at = document.createElement('code');
    at.append(bdiOf(deployNote(l.file, DEPLOY_LINE_MAX)), ':', bdiOf(deployNote(l.line, DEPLOY_LINE_MAX)), ' - ',
      bdiOf(deployNote(l.text, DEPLOY_LINE_MAX)));
    const what = document.createElement('span');
    what.className = 'deploy-legacy-what' + (l.unreadable ? ' breaks' : '');
    what.textContent = [l.unreadable ? DEPLOY_LINE_BREAKS : '', l.writtenBySshspan ? DEPLOY_LINE_OLDER : DEPLOY_LINE_OWN].filter(Boolean).join(' ');
    li.append(at, ' - ', what);
    return li;
  }));
  el('deployLegacy').hidden = !lines.length;
}

/// The longest a Host line's file or text is shown: the backend cuts a line
/// there too (and adds "…"), so its own cut is shown as it is.
const DEPLOY_LINE_MAX = 300;
/// The longest a warning is shown: the backend's run to some 600 characters
/// (a sentence, the file and a quoted line of up to 301), and none of them is
/// cut - only something no backend sentence is, like 50,000 characters.
const DEPLOY_WARNING_MAX = 800;

/// A note from the preview as shown: invisible and direction characters
/// spelled out (spellOut), at most `max` characters (capText).
function deployNote(text, max) {
  return capText(spellOut(text), max);
}

/// What a Host line of the user's own config is.
const DEPLOY_LINE_BREAKS = 'Breaks ssh: ssh cannot read this line, so every ssh command fails until it is fixed.';
const DEPLOY_LINE_OLDER = 'An older SSHSpan wrote it.';
const DEPLOY_LINE_OWN = 'Your own entry.';

/// The Deploy question repeats at most this many of the preview's warnings.
const DEPLOY_WARNINGS_ASKED = 6;

/// One key of the plan: where its files go and its Host alias - or, for a
/// key the deploy will refuse, the reason in the backend's words.
function deployPlanItem(k) {
  const li = document.createElement('li');
  li.className = 'deploy-plan-item' + (k.refusal ? ' refused' : '');
  const head = document.createElement('span');
  head.className = 'deploy-plan-name';
  head.textContent = (k.name || k.id) + (k.alias ? ' - Host ' + k.alias : '');
  li.appendChild(head);
  for (const f of [k.file, k.pubFile]) {
    if (!f) continue;
    const code = document.createElement('code');
    code.textContent = f;
    li.appendChild(code);
  }
  const notes = [];
  if (k.refusal) notes.push(k.refusal);
  else {
    // The backend refuses each of these; said here too should one ever come
    // without its refusal.
    if (k.ownedByOtherKey) notes.push('This file belongs to another key.');
    if (k.overwritesFile) notes.push('A file SSHSpan did not write for this key is already there.');
    if (k.aliasOwnedByOtherKey) notes.push('This Host alias already points at another key.');
  }
  for (const n of notes) {
    const why = document.createElement('span');
    why.className = 'deploy-plan-refusal';
    why.textContent = n;
    li.appendChild(why);
  }
  return li;
}

async function deployConfig() {
  // One deploy per click (A2-18): the button stays busy until it is done.
  await withBusy(el('deployConfigBtn'), 'Deploying…', runDeploy);
}

async function runDeploy() {
  const ids = [...state.deploySelected];
  if (ids.length === 0) { toast('Select at least one key first.', 'err'); return; }
  // Everything that can be checked here is checked BEFORE anything is
  // written (A2-33): the "save as servers" fields used to be checked only
  // after the keys were on disk and the sheet had closed.
  const fields = deployFields();
  if (fields.error) {
    showDeployFieldError(fields.error);
    el(fields.field).focus();
    return;
  }
  const passphraseEnabled = el('keyPassphraseToggle').checked;
  const passphrase = passphraseEnabled ? el('keyPassphraseInput').value : undefined;
  if (passphraseEnabled && !passphrase) {
    toast('Enter a passphrase for encrypted deployed keys.', 'err');
    el('keyPassphraseInput').focus();
    return;
  }
  const register = el('deployRegisterToggle').checked && !passphraseEnabled;
  if (register && (!fields.hostAlias || !fields.user)) {
    showDeployFieldError('Enter a Host alias and a User to save the keys as servers - or untick "Also save these as servers".');
    el(fields.hostAlias ? 'cfgUser' : 'cfgHost').focus();
    return;
  }
  // The plan as the backend sees it now, for the question below: the real
  // files (not "<deploy dir>/" with the wrong separator, A8-26) and the keys
  // it will refuse. A field it will not write stops here, with its reason.
  // Asked directly, never through the typing delay; the answer used is
  // the one for exactly these fields, even if a later keystroke superseded
  // what the sheet shows.
  const plan = await previewConfig();
  if (!plan) return;
  const planned = arrayOrEmpty(plan.keys);
  const writes = planned.filter((k) => !k.refusal);
  const refused = planned.filter((k) => k.refusal);
  if (planned.length && !writes.length) {
    toast('None of the selected keys can be deployed:\n' + refused.map((k) => k.refusal).join('\n'), 'err');
    return;
  }
  const sure = await confirmModal('Deploy keys', deployQuestion(writes, refused, plan, ids.length), 'Deploy', { danger: false });
  if (!sure) return;
  let res;
  try {
    res = await call('key_deploy', {
      ids, passphrase, strictHostKey: fields.strictHostKey,
      hostAlias: fields.hostAlias, hostname: fields.hostname, user: fields.user, port: fields.port,
    });
  } catch (e) {
    // Nothing was deployed; the reasons, one per key. The sheet stays open.
    toast(errText(e), 'err');
    return;
  }
  const deployed = arrayOrEmpty(res && res.keys);
  // Servers BEFORE the sheet closes, with every failure reported (A2-33):
  // they were saved after it had closed, and a failed save was swallowed.
  const notSaved = register ? await saveDeployedAsServers(deployed, fields) : [];
  closeDeploySheet();
  state.deploySelected.clear();
  await loadKeys();
  updateSelectionHint();
  toast(deployed.length === 1 ? 'Deployed 1 key.' : `Deployed ${deployed.length} keys.`, 'ok');
  // A partial deploy says what it did not do, and what went wrong around it.
  const errors = arrayOrEmpty(res && res.errors);
  if (errors.length) toast(errors.map((e) => e.error || e.name).join('\n'), 'err');
  const warnings = arrayOrEmpty(res && res.warnings);
  if (warnings.length) toast(warnings.join('\n'), 'warn');
  if (notSaved.length) toast('Not saved as servers:\n' + notSaved.join('\n'), 'err');
}

/// The question before a deploy: the files it writes, the file it updates,
/// the keys it will skip, and what the preview warns about (repeated here, so
/// a line that breaks ssh is read before the Deploy, not only in the sheet).
function deployQuestion(writes, refused, plan, selected) {
  const lines = [];
  if (writes.length) {
    lines.push(`Deploy ${writes.length} key(s)?`, '');
    for (const k of writes.slice(0, 8)) lines.push('  ' + k.file);
    if (writes.length > 8) lines.push(`  ...and ${writes.length - 8} more`);
  } else {
    lines.push(`Deploy ${selected} key(s)?`);
  }
  if (plan.configPath) lines.push('', 'Host blocks go in ' + plan.configPath + '.');
  if (refused.length) lines.push('', 'Not deployed: ' + refused.map((k) => '"' + (k.name || k.id) + '"').join(', ') + ' (see the sheet).');
  const warnings = arrayOrEmpty(plan.warnings);
  if (warnings.length) {
    lines.push('', 'Before you deploy:');
    for (const w of warnings.slice(0, DEPLOY_WARNINGS_ASKED)) lines.push('- ' + deployNote(w, DEPLOY_WARNING_MAX));
    if (warnings.length > DEPLOY_WARNINGS_ASKED) lines.push(`- ...and ${warnings.length - DEPLOY_WARNINGS_ASKED} more (see the sheet).`);
  }
  return lines.join('\n');
}

/// "Also save these as servers": one saved server per deployed key file, with
/// the sheet's fields. Returns "<server>: <reason>" for each that could not be
/// saved. A server saved with a warning about its key file (A5-26) is said in
/// one warning toast after the count, each line "<server>: <warning>".
async function saveDeployedAsServers(deployed, fields) {
  const failed = [];
  const warned = [];
  let saved = 0;
  for (const k of deployed) {
    // The Host alias the deploy wrote for this key - the one ssh knows it by.
    const name = k.alias || (deployed.length > 1 ? `${fields.hostAlias} - ${k.name}` : fields.hostAlias);
    try {
      const r = await call('server_save', {
        id: null,
        name,
        host: fields.hostname || fields.hostAlias,
        port: fields.port || 22,
        username: fields.user,
        authMethod: 'publickey',
        keyId: null,
        pemPath: k.file,
        savedPassword: null,
        categoryId: null,
        color: null,
      });
      saved += 1;
      const warning = warningSpelled(r);
      if (warning) warned.push(name + ': ' + warning);
    } catch (e) {
      failed.push(name + ': ' + errText(e));
    }
  }
  if (saved) {
    await loadServers();
    toast(`${saved} server(s) saved under Servers.`, 'ok');
  }
  if (warned.length) toast(warned.join('\n'), 'warn');
  return failed;
}

// Import a Host block from the user's own ~/.ssh/config into the server form,
// prefilled (R4). The backend reads that file read-only: literal Host names
// only, Include followed one level, Match blocks and wildcard patterns
// skipped. It used to read SSHSpan's private managed file instead, which never
// holds the hosts a user already has (A2-43 / A5-05).
async function importFromSshConfig(anchorEl) {
  // An inventory of hosts, accounts and key paths: the backend refuses it
  // while the vault is locked, and the button says so (R4).
  if (!lockGateOpen('sshconfig')) return;
  try {
    const res = await call('ssh_config_list_hosts', { source: 'user' });
    const hosts = res.hosts || [];
    const file = res.path || '~/.ssh/config';
    if (hosts.length === 0) { toast('No Host blocks found in ' + file + '.', 'info'); return; }
    // Shown spelled out, as once saved (see serverInText); the form gets them
    // as they are.
    const items = hosts.map((h) => ({
      label: spellOut(h.host), sub: `(${serverInText(h.user || '?')}@${serverInText(h.hostname || h.host)}:${h.port || 22})`, icon: 'server',
      onSelect: () => {
        openServerModal({
          prefill: {
            name: h.host,
            host: h.hostname || h.host,
            port: h.port || 22,
            username: h.user || '',
            pemPath: h.identity_file || '',
          },
        });
        // SSHSpan's SSH client does not implement jump hosts or agent
        // forwarding: `proxy_jump` / `forward_agent` are parsed out of the
        // user's config and preserved on write, but nothing consults them when
        // connecting. Importing such a host and staying silent would leave the
        // user believing they are connecting through a bastion when the
        // connection goes direct - so name the directives that will be ignored.
        const ignored = [];
        if (h.proxy_jump) ignored.push('ProxyJump');
        if (h.forward_agent) ignored.push('ForwardAgent');
        if (h.extra && Object.keys(h.extra).some(k => k.toLowerCase() === 'proxycommand')) {
          ignored.push('ProxyCommand');
        }
        if (ignored.length) {
          toast(`${ignored.join(' and ')} from your SSH config ${ignored.length > 1 ? 'are' : 'is'} not supported - this connection goes direct.`, 'info');
        }
      },
    }));
    // Which file these came from, as the menu's first, inert line.
    items.unshift({ label: 'From ' + file, icon: 'file-text', disabled: true, onSelect: () => {} }, 'sep');
    openMenu(anchorEl, items, { label: 'Hosts in ' + file });
  } catch (e) { toast(errText(e), 'err'); }
}

// ─── import the sessions saved in PuTTY (Windows) ─────────────────────────
//
// PuTTY keeps its saved sessions in the Windows registry. The backend reads
// them (putty_list_sessions) and this dialog lists every SSH one, ticked
// unless a saved server already matches it; one button saves the ticked ones
// through server_save, one at a time - the one save path every server takes,
// with its checks and warnings. Everything in the listing - names, hosts,
// user names, key paths, skip reasons - comes from the registry, which any
// program can write: it is shown spelled out (spellOut), each value in a
// <bdi> of its own, and set as text only; it is saved as it is. So a name or
// host with a character that does not show starts unticked, and a user name
// with one is not put in its field - the field holds what is saved, and what
// cannot be seen there is not saved unseen. Closing the dialog or a vault
// lock stops an import before its next save, and once the vault is locked
// nothing from the listing is said: counts at most.

/// What a PuTTY setting SSHSpan does not use means for the imported server
/// (the listing's `notes`).
const PUTTY_NOTES = {
  proxy: 'PuTTY connects through a proxy or jump host - SSHSpan connects directly.',
  portForwarding: 'Port forwarding is not imported.',
  agentForwarding: 'Agent forwarding is not supported.',
  x11Forwarding: 'X11 forwarding is not supported.',
};

/// The dialog's state: a record per row; the import that is running, if any
/// ({ rows, stop } - `stop` says why it stops: 'closed', or 'locked' when a
/// vault lock closed the dialog); whether a listing is being read; what the
/// alert line is about ('names' while it asks for user names, 'failed'); and
/// the Import button's label, held here because the busy helper takes it out
/// of the button while an import runs and puts the same node back after.
const puttyDialog = { rows: [], run: null, listing: false, said: '', label: null };

/// Shown on Windows only - where PuTTY keeps its sessions and the backend
/// reads them - once app_info has said so; hidden while it has not answered,
/// and when it fails.
function updatePuttyButton() {
  const btn = el('serverPuttyBtn');
  if (btn) btn.hidden = !(state.appInfo && state.appInfo.platform === 'windows');
}

/// The sessions PuTTY has that are not listed, counted.
function puttySkippedText(count) {
  return count === 1 ? '1 other session is not an SSH session or could not be read.'
    : `${count} other sessions are not SSH sessions or could not be read.`;
}

/// Whether `text` holds a character spellOut spells out - one that does not
/// show as itself: a direction mark, a zero-width character, a control, a
/// space other than the plain one.
function hasSpelledChars(text) {
  const s = String(text == null ? '' : text);
  return spellOut(s) !== s;
}

/// The PuTTY button: PuTTY's SSH sessions in the import dialog, or a toast
/// when there is none to import.
async function openPuttyImport() {
  // An inventory of hosts, accounts and key paths: the backend refuses it
  // while the vault is locked, and the button says so.
  if (!lockGateOpen('putty')) return;
  // An import still saving: a new listing would show its sessions as not yet
  // in SSHSpan, and a second Import would save them twice.
  if (puttyDialog.run) {
    toast('The PuTTY import is still finishing.', 'info');
    return;
  }
  // A second click while the registry is being read does not read it again.
  if (puttyDialog.listing) return;
  puttyDialog.listing = true;
  let res;
  try {
    res = await call('putty_list_sessions');
  } catch (e) {
    toast(errText(e), 'err');
    return;
  } finally {
    puttyDialog.listing = false;
  }
  // Locked while it was read: the listing is not shown.
  if (!state.unlocked) return;
  const sessions = arrayOrEmpty(res && res.sessions).filter((s) => s && typeof s === 'object');
  const skipped = arrayOrEmpty(res && res.skipped);
  if (!sessions.length) {
    const none = 'No SSH sessions are saved in PuTTY.';
    toast(skipped.length ? none + ' ' + puttySkippedText(skipped.length) : none, 'info');
    return;
  }
  fillPuttyDialog(sessions, skipped, !!(res && res.truncated));
  el('puttyImportModal').hidden = false;
  // Once the dialog stack has seen which control opened the dialog (the
  // focus goes back there when it closes): the fill field when there are
  // user names to type, else the first session's checkbox.
  setTimeout(() => {
    if (el('puttyImportModal').hidden) return;
    const first = puttyDialog.rows[0];
    if (!el('puttyFill').hidden) el('puttyFillInput').focus();
    else if (first) first.box.focus();
  }, 0);
}

/// The dialog for a listing: how many sessions, the ones not listed with
/// their reasons (collapsed), a note when the listing was cut off, the fill
/// control when a session comes without a user name, and a row per session.
function fillPuttyDialog(sessions, skipped, truncated) {
  el('puttyImportSummary').textContent = plural(sessions.length, 'SSH session') + ' in PuTTY';
  const others = el('puttyImportSkipped');
  others.open = false;
  others.hidden = !skipped.length;
  el('puttyImportSkippedSummary').textContent = skipped.length ? puttySkippedText(skipped.length) : '';
  el('puttyImportSkippedList').replaceChildren(...skipped.map((s) => {
    const li = document.createElement('li');
    li.append(bdiOf(spellOut(s && s.name)), ': ', bdiOf(spellOut(s && s.reason)));
    return li;
  }));
  el('puttyImportTruncated').hidden = !truncated;
  puttyDialog.rows = sessions.map(puttyRow);
  el('puttyImportList').replaceChildren(...puttyDialog.rows.map((r) => r.li));
  el('puttyFill').hidden = !puttyDialog.rows.some((r) => !r.user.value);
  el('puttyFillInput').value = '';
  sayPutty('', '');
  updatePuttyFooter();
}

/// One session's row: a checkbox labelled with its name; a user name field,
/// prefilled from PuTTY; where it connects and how it signs in; what the row
/// has to say - characters that do not show, what PuTTY does that SSHSpan
/// will not; "Already in SSHSpan" when a saved server matches it; and a line
/// for what went wrong with it.
function puttyRow(session, index) {
  const name = spellOut(session.name);
  const nameHides = hasSpelledChars(session.name);
  const hostHides = hasSpelledChars(session.host);
  const userHides = hasSpelledChars(session.username);
  const box = document.createElement('input');
  box.type = 'checkbox';
  // Ticked to be imported as it reads - not when what it reads hides something.
  box.checked = !session.alreadySaved && !nameHides && !hostHides;
  box.addEventListener('change', updatePuttyFooter);
  const title = bdiOf(name);
  title.className = 'server-name';
  title.title = name; // cut with "..." when long
  const pick = document.createElement('label');
  pick.className = 'putty-pick';
  pick.append(box, title);

  // The user name itself, never spelled-out text: the field holds what is
  // saved. One with a character that does not show is not put there.
  const user = document.createElement('input');
  user.type = 'text';
  user.value = session.username && !userHides ? String(session.username) : '';
  user.placeholder = 'username';
  user.spellcheck = false;
  user.autocomplete = 'off';
  user.setAttribute('aria-label', 'Username for ' + name);
  const address = document.createElement('span');
  address.append('@', bdiOf(spellOut(session.host)), ':' + session.port);
  const target = document.createElement('div');
  target.className = 'putty-target server-row-sub';
  target.append(user, address);

  const how = document.createElement('div');
  how.className = 'putty-how server-row-auth';
  if (session.keyFile) how.append('key ', bdiOf(spellOut(session.keyFile)));
  else how.append('password');

  const said = [];
  const describedBy = [];
  if (nameHides) said.push(puttyNoteItem(['Its name has characters that do not show.']));
  if (hostHides) said.push(puttyNoteItem(['Its host has characters that do not show.']));
  if (userHides) {
    const item = puttyNoteItem(['PuTTY\'s username for it has characters that do not show: ', bdiOf(spellOut(session.username))]);
    item.id = 'puttyRowUser' + index;
    describedBy.push(item.id);
    said.push(item);
  }
  for (const n of arrayOrEmpty(session.notes)) {
    // A note this version does not know is shown as it came, spelled out.
    said.push(puttyNoteItem([Object.prototype.hasOwnProperty.call(PUTTY_NOTES, n) ? PUTTY_NOTES[n] : bdiOf(spellOut(n))]));
  }

  const note = document.createElement('p');
  note.className = 'field-error';
  note.id = 'puttyRowNote' + index;
  note.hidden = true;
  describedBy.push(note.id);
  user.setAttribute('aria-describedby', describedBy.join(' '));

  const li = document.createElement('li');
  li.className = 'putty-row';
  li.append(pick, target, how);
  if (said.length) {
    const list = document.createElement('ul');
    list.className = 'putty-notes';
    list.id = 'puttyRowNotes' + index;
    list.append(...said);
    li.append(list);
    // The checkbox hears what the row says, so a reason to start unticked
    // is heard by whoever tabs through the checkboxes, not only seen.
    box.setAttribute('aria-describedby', list.id);
  }
  li.append(note);
  const row = { session, li, box, user, how, note, index };
  if (session.alreadySaved) markPuttyRowSaved(row);
  user.addEventListener('input', () => { if (user.hasAttribute('aria-invalid')) setPuttyRowNote(row, []); });
  return row;
}

function puttyNoteItem(parts) {
  const item = document.createElement('li');
  item.append(...parts);
  return item;
}

/// Mark a row as in SSHSpan - from the listing, or saved by an import that
/// failed for another row - and say so to its checkbox first: it is the
/// reason the row is unticked.
function markPuttyRowSaved(row) {
  if (row.how.querySelector('.putty-saved')) return;
  const mark = document.createElement('span');
  mark.className = 'badge dim putty-saved';
  mark.id = 'puttyRowSaved' + row.index;
  mark.textContent = 'Already in SSHSpan';
  row.how.append(mark);
  const described = row.box.getAttribute('aria-describedby');
  row.box.setAttribute('aria-describedby', described ? mark.id + ' ' + described : mark.id);
}

/// What went wrong with a row - no user name, or why its save failed - under
/// it, as the user name field's description: `parts` are text and <bdi>
/// nodes (none clears it).
function setPuttyRowNote(row, parts, userMissing) {
  row.note.replaceChildren(...parts);
  row.note.hidden = !parts.length;
  if (userMissing) row.user.setAttribute('aria-invalid', 'true');
  else row.user.removeAttribute('aria-invalid');
}

/// The dialog's alert line, and what it is about (`kind`), so that Fill can
/// take back a request for user names it has answered.
function sayPutty(text, kind) {
  puttyDialog.said = text ? kind : '';
  showFieldMessage('puttyImportMsg', text);
}

/// The footer follows the ticks: how many, and an Import button that says
/// how many servers it saves, disabled while none is ticked.
function updatePuttyFooter() {
  const ticked = puttyDialog.rows.filter((r) => r.box.checked).length;
  el('puttyImportCount').textContent = ticked + ' selected';
  (puttyDialog.label || el('puttyImportBtnLabel')).textContent = 'Import ' + plural(ticked, 'server');
  setDisabledFor(el('puttyImportBtn'), 'none-ticked', ticked === 0);
}

/// Fill: the user name in the fill field goes into every empty username
/// field, ticked or not; a field that has one keeps it. The rows it fills no
/// longer ask for one.
function fillPuttyUsernames() {
  const value = el('puttyFillInput').value.trim();
  if (!value) {
    el('puttyFillInput').focus();
    return;
  }
  for (const r of puttyDialog.rows) {
    if (r.user.value.trim()) continue;
    r.user.value = value;
    setPuttyRowNote(r, []);
  }
  if (puttyDialog.said === 'names' && !puttyDialog.rows.some((r) => r.box.checked && !r.user.value.trim())) sayPutty('', '');
}

/// Import: every ticked session is saved as a server, in the order listed.
/// Each needs a user name - PuTTY asks "login as:" when it has none - so the
/// ticked rows without one are all marked at once, and nothing is saved.
async function importPuttySessions() {
  const ticked = puttyDialog.rows.filter((r) => r.box.checked);
  if (!ticked.length || puttyDialog.run) return;
  for (const r of puttyDialog.rows) setPuttyRowNote(r, []);
  sayPutty('', '');
  const nameless = ticked.filter((r) => !r.user.value.trim());
  if (nameless.length) {
    for (const r of nameless) setPuttyRowNote(r, ['Type a username for ', bdiOf(spellOut(r.session.name)), '.'], true);
    sayPutty(el('puttyFill').hidden ? 'Type a username for each marked session.'
      : 'Type a username for each marked session, or use Fill above the list.', 'names');
    nameless[0].user.focus();
    return;
  }
  // Taken now: an import saves what the rows said when Import was clicked.
  const picks = ticked.map((row) => ({ row, username: row.user.value.trim() }));
  // One import at a time: a double click must not save every server twice.
  await withBusy(el('puttyImportBtn'), 'Importing…', () => savePuttyPicks(picks));
}

/// Save the picked rows one at a time with server_save - while the rows are
/// fixed, and only while the dialog is open and the vault unlocked: each save
/// waits for the one before it, and none is begun after either changes. Then
/// say what happened.
async function savePuttyPicks(picks) {
  const run = { rows: puttyDialog.rows, stop: null };
  puttyDialog.run = run;
  setPuttyRowsBusy(run.rows, true);
  const done = [];
  const failed = [];
  const warned = [];
  try {
    for (const pick of picks) {
      if (puttyStop(run)) break;
      const s = pick.row.session;
      try {
        const r = await call('server_save', {
          id: null,
          name: s.name,
          host: s.host,
          port: s.port,
          username: pick.username,
          authMethod: s.authMethod,
          keyId: null,
          pemPath: s.keyFile || null,
          savedPassword: null,
          categoryId: null,
          color: null,
        });
        done.push(pick.row);
        const warning = warningSpelled(r);
        if (warning) warned.push(spellOut(s.name) + ': ' + warning);
      } catch (e) {
        failed.push({ row: pick.row, error: errSpelled(e) });
      }
    }
    if (done.length) await loadServers();
  } finally {
    puttyDialog.run = null;
    setPuttyRowsBusy(run.rows, false);
  }
  reportPuttyImport(puttyStop(run), picks.length, done, failed, warned);
}

/// Why an import stops before its next save: 'locked' (the vault is locked,
/// or a lock closed the dialog), 'closed' (the dialog was closed), or ''.
function puttyStop(run) {
  if (run.stop === 'locked' || !state.unlocked) return 'locked';
  if (run.stop || el('puttyImportModal').hidden) return 'closed';
  return '';
}

/// The rows and the fill control while an import runs: fixed, since what it
/// saves was taken when Import was clicked.
function setPuttyRowsBusy(rows, on) {
  for (const r of rows) {
    setDisabledFor(r.box, 'importing', on);
    setDisabledFor(r.user, 'importing', on);
  }
  setDisabledFor(el('puttyFillInput'), 'importing', on);
  setDisabledFor(el('puttyFillBtn'), 'importing', on);
}

/// What an import says when it ends; the saved ones are counted the way
/// saveDeployedAsServers counts them. Stopped by a lock: counts only - no
/// name, host or key path from the listing on a locked screen. Stopped by
/// closing the dialog: what failed, by name, and how many were not imported.
/// Otherwise the open dialog shows what is left to do.
function reportPuttyImport(stop, total, done, failed, warned) {
  if (done.length) toast(`${done.length} server(s) saved under Servers.`, 'ok');
  const missed = total - done.length;
  if (stop === 'locked') {
    const n = warned.length;
    if (n) {
      toast(n === 1 ? '1 saved server has a warning about its key file - save it again under Servers to see it.'
        : `${n} saved servers have warnings about their key files - save them again under Servers to see them.`, 'warn');
    }
    if (missed) toast(`The vault was locked, so ${plural(missed, 'session')} from PuTTY ${missed === 1 ? 'was' : 'were'} not imported.`, 'info');
    return;
  }
  if (warned.length) toast(warned.join('\n'), 'warn');
  if (stop === 'closed') {
    if (failed.length) {
      toast('Not saved as servers:\n' + failed.map((f) => spellOut(f.row.session.name) + ': ' + f.error).join('\n'), 'err');
    }
    if (missed > failed.length) {
      toast(`The PuTTY import stopped when its dialog was closed: ${plural(missed, 'session')} ${missed === 1 ? 'was' : 'were'} not imported.`, 'info');
    }
    return;
  }
  showPuttyResult(done, failed);
}

/// After an import with the dialog still open. Everything saved: the dialog
/// closes. Otherwise it stays with what is left to do - the saved rows
/// unticked and marked as in SSHSpan, as a new listing would show them, each
/// failed row marked with its error, and how many failed.
function showPuttyResult(done, failed) {
  if (!failed.length) {
    closePuttyImport();
    return;
  }
  for (const row of done) {
    row.box.checked = false;
    markPuttyRowSaved(row);
  }
  for (const f of failed) setPuttyRowNote(f.row, [f.error]);
  sayPutty(plural(failed.length, 'server') + ' could not be saved.', 'failed');
  updatePuttyFooter();
}

/// Close the dialog and empty it: the listing is an inventory of hosts,
/// accounts and key paths, and none of it stays behind in a closed dialog.
/// Escape, Cancel, the X, a click outside and a vault lock close it here, and
/// an import still running stops before its next save; the dialog stack gives
/// the focus back to the PuTTY button.
function closePuttyImport() {
  if (puttyDialog.run && !puttyDialog.run.stop) puttyDialog.run.stop = 'closed';
  puttyDialog.rows = [];
  el('puttyImportModal').hidden = true;
  el('puttyImportSummary').textContent = '';
  el('puttyImportSkippedSummary').textContent = '';
  el('puttyImportSkippedList').replaceChildren();
  el('puttyImportList').replaceChildren();
  el('puttyFillInput').value = '';
  sayPutty('', '');
}

/// A vault lock (closeDialogsForLock, before it closes the dialogs): an
/// import still running stops before its next save and says counts only -
/// whether its dialog is still open or was closed before the lock. Lock now
/// gets here while the vault still reads as unlocked, so the import cannot
/// tell by state.unlocked alone.
function stopPuttyImportForLock() {
  if (puttyDialog.run) puttyDialog.run.stop = 'locked';
}

async function copyConfig() {
  // Fields typed within the preview delay are not shown yet: ask now rather
  // than copy the text of older fields.
  if (deployPreviewTimer) await previewConfig();
  const text = el('configPreview').value;
  // The preview is always live: the old message sent the user to a Preview
  // button that no longer exists (A2-34 / A8-26). Say what is missing.
  if (!text) {
    toast(!state.deploySelected.size ? 'Nothing to copy - select at least one key first.'
      : 'Nothing to copy - none of the selected keys can be deployed as the sheet stands.', 'err');
    return;
  }
  const ok = await copyText(text);
  toast(ok ? 'Config copied.' : 'Clipboard unavailable.', ok ? 'ok' : 'err');
}

/// Copy the line that makes ssh read SSHSpan's config file (A5-05): deployed
/// Host blocks did nothing until ~/.ssh/config included that file, and
/// nothing said so.
async function copyIncludeLine() {
  const line = state.deployPreview && state.deployPreview.includeLine;
  if (!line) return;
  const ok = await copyText(line);
  toast(ok ? 'Include line copied - put it at the top of ~/.ssh/config.' : 'Clipboard unavailable.', ok ? 'ok' : 'err');
}

// ─── bitwarden sync settings ───────────────────────────────────────────────

const BW_FIELDS = [
  { key: 'server_url',      label: 'Server URL',          type: 'url',      placeholder: 'https://vault.example.com', required: true },
  { key: 'email',           label: 'Email',               type: 'email',    placeholder: 'you@example.com',           required: true },
  { key: 'master_password', label: 'Master password',     type: 'password', placeholder: 'Your Bitwarden master password', required: false },
  { key: 'folder_name',          label: 'Keys folder',    type: 'text', placeholder: 'SSHSpan_Keys',     required: false },
  { key: 'servers_folder_name', label: 'Servers folder', type: 'text', placeholder: 'SSHSpan_Servers', required: false },
];

function setBwStatus(text, cls) {
  const s = el('bwStatus');
  s.classList.remove('ok', 'err', 'info', 'syncing', 'warn');
  if (cls) s.classList.add(cls);
  s.textContent = text;
}

/// The server, account and stored-password flag as saved, so the form can say
/// what a blank password field means (A5-35) - and that it means nothing once
/// the server or account is changed: the backend uses a stored password for
/// the saved server and account only, and refuses to save another endpoint
/// without a new one.
let bwSaved = { server_url: '', email: '', hasMasterPassword: false };

const bwUrlKey = (u) => String(u || '').trim().replace(/\/+$/, '').toLowerCase();

function bwEndpointChanged() {
  const url = el('bw_server_url') ? el('bw_server_url').value : '';
  const email = el('bw_email') ? el('bw_email').value : '';
  return bwUrlKey(url) !== bwUrlKey(bwSaved.server_url)
    || String(email).trim().toLowerCase() !== String(bwSaved.email || '').trim().toLowerCase();
}

function paintBwPasswordHint() {
  const input = el('bw_master_password');
  const hint = el('bwPasswordHint');
  if (!input || !hint) return;
  let text = '';
  if (bwSaved.hasMasterPassword && !bwEndpointChanged()) {
    text = 'A password is stored - leave blank to keep it.';
    input.placeholder = 'Stored - leave blank to keep it';
  } else if (bwSaved.hasMasterPassword) {
    text = 'A password is needed: the server or account changed, and the stored one is only used for the saved server and account.';
    input.placeholder = 'Needed for the new server or account';
  } else {
    input.placeholder = 'Your Bitwarden master password';
  }
  hint.textContent = text;
  hint.hidden = !text;
}

/// A sync's failed items under the status line (A2-08): what each is about -
/// a key's name, a server, a folder, a Bitwarden item id, whichever the
/// backend names - and its reason, as text from outside: each spelled out
/// (spellOut) and in a <bdi> of its own, so an item's title - in the name or
/// quoted in the reason - cannot turn the advice after it around.
const BW_ERRORS_SHOWN = 50;

function renderBwErrors(errors) {
  const list = el('bwErrors');
  if (!list) return;
  const all = arrayOrEmpty(errors);
  const rows = all.slice(0, BW_ERRORS_SHOWN).map((e) => {
    const li = document.createElement('li');
    const about = e ? (e.name || e.server || e.folder || e.cipher_id) : '';
    if (about) li.append(bdiOf(spellOut(about)), ': ');
    li.append(bdiOf(spellOut((e && e.error) || 'failed')));
    return li;
  });
  if (all.length > BW_ERRORS_SHOWN) {
    const more = document.createElement('li');
    more.textContent = '... and ' + (all.length - BW_ERRORS_SHOWN) + ' more.';
    rows.push(more);
  }
  list.replaceChildren(...rows);
  list.hidden = !rows.length;
}

/// The latest form load only; the form is built aside and swapped in whole
/// (A2-29): it used to be cleared before the await and filled after it, so
/// two loads at once built every field twice.
let bwConfigSeq = 0;

async function loadBitwardenConfig() {
  const grid = el('bwGrid');
  const seq = ++bwConfigSeq;

  let config = {};
  try {
    config = await call('bitwarden_get_config');
  } catch {
    // first launch - no config yet
  }
  if (seq !== bwConfigSeq) return;
  config = config || {};
  bwSaved = { server_url: config.server_url || '', email: config.email || '', hasMasterPassword: config.hasMasterPassword === true };

  const fields = document.createDocumentFragment();
  for (const f of BW_FIELDS) {
    const label = document.createElement('label');
    const span = document.createElement('span');
    span.textContent = f.label;
    const inp = document.createElement('input');
    inp.type = f.type;
    inp.id = 'bw_' + f.key;
    inp.placeholder = f.placeholder;
    // A URL, an address, folder names and a password: no spellcheck, no
    // autofill offering some other site's saved login (A1-34).
    inp.spellcheck = false;
    inp.setAttribute('autocomplete', 'off');
    if (config[f.key]) inp.value = config[f.key];
    label.appendChild(span);
    label.appendChild(inp);
    if (f.key === 'master_password') {
      inp.value = ''; // never pre-filled: the stored one stays in Rust
      const hint = document.createElement('span');
      hint.className = 'field-hint';
      hint.id = 'bwPasswordHint';
      hint.hidden = true;
      inp.setAttribute('aria-describedby', hint.id);
      label.appendChild(hint);
    }
    fields.appendChild(label);
  }
  grid.replaceChildren(fields);
  wireRevealToggles(grid); // the master password's eye button (A5-35)
  for (const id of ['bw_server_url', 'bw_email']) el(id).addEventListener('input', paintBwPasswordHint);
  paintBwPasswordHint();
  paintBwDestination(config);
  renderBwErrors([]);

  // Sync status: the last run as it ended (A2-08). One that stopped
  // part-way, or had failed items, used to read "Last synced ..." like a
  // clean one.
  const last = config.last_result && typeof config.last_result === 'object' ? config.last_result : null;
  const lastErrors = arrayOrEmpty(last && last.errors);
  if (last && last.ok === false) {
    setBwStatus('Last sync stopped: ' + (last.aborted ? spellOut(last.aborted) : 'it did not finish.'), 'err');
  } else if (lastErrors.length) {
    renderBwErrors(lastErrors);
    setBwStatus((config.last_sync ? 'Last synced: ' + fmtTime(config.last_sync) + ' - ' : '')
      + plural(lastErrors.length, 'error') + ', see the list below.', 'warn');
  } else if (config.last_sync) {
    setBwStatus('Last synced: ' + fmtTime(config.last_sync), 'info');
  } else {
    setBwStatus('Not configured yet.');
  }
}

/// What a save or "Allow syncing..." says when the answer is "not allowed"
/// without a reason of the backend's (each of its warning texts names one).
const BW_NOT_ALLOWED = 'Bitwarden sync stays off until you allow it. Use "Allow syncing..." in Settings > Bitwarden.';

/// A server URL's host - with its port when it is not the default - for a
/// sentence of ours: spelled out and cut (the caller isolates it). Text that
/// is no URL is shown as it is, spelled out.
function bwHostOf(url) {
  let host = String(url == null ? '' : url);
  try { host = new URL(host).host || host; } catch (_) { /* not a URL */ }
  return capText(spellOut(host), BW_TEXT_MAX);
}

/// The destination the sync uploads keys and passwords to, while it is not
/// allowed: a stored server and account (`bitwarden_get_config` says
/// `confirmed` - only `true` counts) that the backend's native question has
/// not been answered "Allow" for. The note says so - the host spelled out and
/// in a <bdi> of its own - and "Allow syncing..." asks again. Sync stays
/// enabled: the backend refuses it and says why. Nothing saved: no note.
function paintBwDestination(config) {
  const note = el('bwUnconfirmed');
  const allow = el('bwAllowBtn');
  if (!note || !allow) return;
  const stored = !!(config && config.server_url && config.email);
  const unconfirmed = stored && config.confirmed !== true;
  note.replaceChildren(...(unconfirmed
    ? ['Not confirmed - SSHSpan will not sync with ', bdiOf(bwHostOf(config.server_url)), ' until you allow it.'] : []));
  note.hidden = !unconfirmed;
  allow.hidden = !unconfirmed;
}

/// "Allow syncing...": the backend asks its native question again for the
/// stored destination (bitwarden_allow_sync). Busy until it is answered (one
/// question at a time); then the settings are read again, and a "no" is said
/// in the backend's words. Allowed, the button goes with the note: when it had
/// the focus, the focus goes on to the next step (bwFocusAfterAllow) - it fell
/// to the page.
async function bwAllowSync() {
  const button = el('bwAllowBtn');
  // Asked before withBusy disables it (which blurs it).
  const hadFocus = document.activeElement === button;
  return withBusy(button, 'Asking\u{2026}', async () => {
    const host = bwHostOf(bwSaved.server_url);
    setBwStatus(`Waiting for your answer: SSHSpan asks in its own dialog whether it may upload your keys and passwords to \u{2068}${host}\u{2069}.`, 'info');
    let r;
    try {
      r = await call('bitwarden_allow_sync');
    } catch (e) {
      const msg = errSpelled(e);
      setBwStatus(msg, 'err');
      toast(msg, 'err');
      return;
    }
    await loadBitwardenConfig();
    if (r && r.confirmed === true) {
      if (hadFocus) bwFocusAfterAllow(button);
      toast(`Bitwarden sync is allowed - SSHSpan may upload your keys and passwords to \u{2068}${host}\u{2069}.`, 'ok');
      return;
    }
    const why = warningSpelled(r) || BW_NOT_ALLOWED;
    setBwStatus(why, 'warn');
    toast(why, 'warn');
  });
}

/// Where the focus goes when "Allow syncing..." had it and has gone (the
/// destination is allowed): on to Sync now - the next step - or, when that
/// cannot take it (hidden, disabled), to Save or Test connection. Not when the
/// user has moved on to a control that is still there; a field the reload
/// built anew is no such place.
function bwFocusAfterAllow(button) {
  const current = document.activeElement;
  if (current && current !== document.body && current !== button && focusTargetAvailable(current)) return;
  const next = ['bwSyncNowBtn', 'bwSaveBtn', 'bwTestBtn'].map(el).find(focusTargetAvailable);
  if (next) next.focus({ preventScroll: true });
}

async function saveBitwardenConfig() {
  if (!state.unlocked) { toast('Unlock the vault first.', 'err'); return; }
  // One save at a time (A2-18): a double click saved twice.
  return withBusy(el('bwSaveBtn'), 'Saving…', async () => {
    const payload = {
      serverUrl: el('bw_server_url').value.trim(),
      email: el('bw_email').value.trim(),
      masterPassword: el('bw_master_password').value || undefined,
      folderName: el('bw_folder_name').value.trim() || undefined,
      serversFolderName: el('bw_servers_folder_name') ? (el('bw_servers_folder_name').value.trim() || undefined) : undefined,
    };
    if (!payload.serverUrl) { toast('Server URL is required.', 'err'); el('bw_server_url').focus(); return; }
    if (!payload.email) { toast('Email is required.', 'err'); el('bw_email').focus(); return; }
    try {
      // A new server or account is asked about in a native dialog before
      // this answers (it can stay open as long as the user likes).
      const r = await call('bitwarden_save_config', payload);
      el('bw_master_password').value = ''; // clear after save
      if (r && r.confirmed === true) {
        toast('Bitwarden settings saved.', 'ok');
        const audit = warningSpelled(r);
        if (audit) toast(audit, 'warn');
      } else {
        // Stored, but the sync may not upload there: "saved" alone would read
        // as done. The backend's reason (after its audit warning, if any).
        toast(warningSpelled(r) || BW_NOT_ALLOWED, 'warn');
      }
      await loadBitwardenConfig();
    } catch (e) {
      // The backend's own words, e.g. a new server or account without a new
      // password - spelled out.
      toast(errSpelled(e), 'err');
    }
  });
}

/// Test what the form shows, not what was saved last (A2-52): "Test" before
/// "Save" used to test the old settings - or nothing - and say "Connection
/// OK." A blank field is left out, so the saved value is used; the backend
/// unseals the stored password only for the saved server and account. The
/// result names the server and the account it reached.
async function bwTest() {
  return withBusy(el('bwTestBtn'), 'Testing…', async () => {
    const field = (id) => (el(id) ? el(id).value.trim() : '');
    const serverUrl = field('bw_server_url');
    const email = field('bw_email');
    const masterPassword = el('bw_master_password') ? el('bw_master_password').value : '';
    setBwStatus('Testing the connection…', 'syncing');
    try {
      const r = await call('bitwarden_test_connection', {
        serverUrl: serverUrl || undefined,
        email: email || undefined,
        masterPassword: masterPassword || undefined,
      });
      const items = r && Number.isFinite(r.sshItemCount) ? ', ' + plural(r.sshItemCount, 'SSH key item') : '';
      const text = `Connection OK - ${spellOut((r && r.account) || email)} on ${spellOut((r && r.server) || serverUrl)}${items}.`;
      setBwStatus(text, 'ok');
      toast(text, 'ok');
    } catch (e) {
      const msg = errSpelled(e);
      setBwStatus(msg, 'err');
      toast(msg, 'err');
    }
  });
}

/// The changes a sync left for the user to approve, in words - key and server
/// overwrites and new items alike (A2-47: servers used to be applied unasked).
function bwPendingRemoteChanges(s) {
  const parts = [];
  if (s.skippedOverwrites) parts.push(plural(s.skippedOverwrites, 'key') + ' replaced by a newer Bitwarden copy');
  if (s.skippedNew) parts.push(plural(s.skippedNew, 'new key') + ' from Bitwarden');
  if (s.skippedServerOverwrites) parts.push(plural(s.skippedServerOverwrites, 'server') + ' replaced by a newer Bitwarden copy');
  if (s.skippedServerNew) parts.push(plural(s.skippedServerNew, 'new server') + ' from Bitwarden');
  return parts.join(', ');
}

/// Most characters a value from a Bitwarden item takes in the approval list.
const BW_TEXT_MAX = 80;

/// Text from a Bitwarden item, as the approval list shows it: control, format
/// and text-direction characters dropped (U+061C, U+200B-200F, U+202A-202E,
/// U+2060-2069 and U+FEFF among them - a name holding U+2069 and U+202E closed
/// the isolate it sat in and turned the rest of its line around), every run
/// of whitespace one space (a name padded with spaces posed as a line of its
/// own), the ends trimmed, and at most BW_TEXT_MAX characters, the last an
/// ellipsis when it was cut. Anyone who can edit the vault item writes this
/// text; the backend cleans it too, and this does not count on that.
function bwCleanText(text) {
  const s = String(text == null ? '' : text)
    .replace(/[\u0000-\u0008\u000E-\u001F\u007F-\u009F\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, '')
    .replace(/\s+/g, ' ')
    .trim();
  const chars = Array.from(s);
  return chars.length > BW_TEXT_MAX ? chars.slice(0, BW_TEXT_MAX - 1).join('').trimEnd() + '…' : s;
}

/// A name from a Bitwarden item as shown: cleaned (bwCleanText). One that
/// shows nothing after that - U+2800 three times, only spaces, only marks -
/// reads "(blank name)" with its characters spelled out, so it cannot pose as
/// nothing at all.
function bwName(text) {
  const clean = bwCleanText(text);
  if (!showsNothing(clean)) return clean;
  const spelled = capText(Array.from(String(text == null ? '' : text), spellChar).join(''), BW_TEXT_MAX);
  return spelled ? '(blank name) ' + spelled : '(blank name)';
}

/// A Bitwarden name inside a sentence of plain text (the sync's status
/// line): as bwName shows it (no isolate, override or mark of its own is
/// left), then kept to itself between FIRST STRONG ISOLATE and POP
/// DIRECTIONAL ISOLATE.
function bwInText(text) {
  return '\u2068' + bwName(text) + '\u2069';
}

/// "host:port", an IPv6 host in brackets ("[::1]:22"); null without a host.
function bwAddress(host, port) {
  if (!host) return null;
  const h = String(host);
  const shown = h.includes(':') && !h.startsWith('[') ? '[' + h + ']' : h;
  return port != null ? shown + ':' + port : shown;
}

/// The settings a server pull would change, in words (the sync result names
/// them name, host, port, user, password, authMethod, linkedKey, category -
/// in that order; an unknown name is shown as it comes, cleaned).
function bwChangeName(name) {
  const words = {
    name: 'name', host: 'host', port: 'port', user: 'user name', password: 'saved password',
    authMethod: 'sign-in method', linkedKey: 'linked key', category: 'host category',
  };
  return words[name] || bwCleanText(name);
}

/// The changes a sync left for approval, as a list under the question: the
/// servers it would overwrite - the address each has here, the one it would
/// get and which of its settings would change - and the new ones; the keys
/// it would replace - with the fingerprint each would get - and the new ones.
/// From the sync result's optional pendingServers / pendingKeys; null without
/// them (an older backend: the question gives the counts alone). One entry
/// per change, each value in a <bdi> of its own, all of it text - never
/// markup. A cut list says how many more there are; the backend refuses to
/// apply one (approvalRefused), so it is asked about only by an older backend,
/// which applied the rest unseen - then the note says so.
function bwPendingList(s) {
  const servers = arrayOrEmpty(s.pendingServers);
  const keys = arrayOrEmpty(s.pendingKeys);
  if (!servers.length && !keys.length) return null;
  const box = document.createElement('div');
  box.className = 'bw-pending';
  const value = (text) => bdiOf(bwCleanText(text));
  const name = (text) => bdiOf(bwName(text));
  const fromItem = (p) => (p.incomingName && bwCleanText(p.incomingName) !== bwCleanText(p.name)
    ? [' (from the Bitwarden item ', name(p.incomingName), ')'] : []);
  const group = (title, entries, total, describe) => {
    if (!entries.length) return;
    const head = document.createElement('p');
    head.className = 'bw-pending-head';
    head.textContent = title;
    const list = document.createElement('ul');
    for (const p of entries) {
      const li = document.createElement('li');
      li.append(...describe(p || {}));
      list.appendChild(li);
    }
    if (s.pendingTruncated && total > entries.length) {
      const li = document.createElement('li');
      li.textContent = `and ${total - entries.length} more`;
      list.appendChild(li);
    }
    box.append(head, list);
  };
  group('Servers', servers, (s.skippedServerOverwrites || 0) + (s.skippedServerNew || 0), (p) => {
    const incoming = p.host ? value(bwAddress(p.host, p.port)) : 'no address in Bitwarden';
    if (p.kind !== 'overwrite') return ['new: ', name(p.name), ', ', incoming];
    const changes = arrayOrEmpty(p.changes).map(bwChangeName).filter(Boolean);
    return [name(p.name), ': ', p.localHost ? value(bwAddress(p.localHost, p.localPort)) : 'no address', ' → ', incoming,
      ...fromItem(p), ...(changes.length ? [` - changes: ${changes.join(', ')}`] : [])];
  });
  group('Keys', keys, (s.skippedOverwrites || 0) + (s.skippedNew || 0), (p) => {
    const incoming = p.fingerprint ? value(p.fingerprint) : 'fingerprint unknown';
    if (p.kind !== 'overwrite') return ['new: ', name(p.name), ', ', incoming];
    return [name(p.name), ': ', p.localFingerprint ? value(p.localFingerprint) : 'fingerprint unknown', ' → ', incoming, ...fromItem(p)];
  });
  if (s.pendingTruncated) {
    const note = document.createElement('p');
    note.className = 'bw-pending-note';
    note.textContent = 'Not every change is listed. Apply also applies the changes not listed here.';
    box.appendChild(note);
  }
  return box;
}

/// What a sync did, keys and servers apart (A7-24: only the key counters were
/// read, so a run that only moved servers said "Nothing to sync."), with the
/// linked items gone from Bitwarden and what was renamed or left unapplied.
/// `linked` and `conflicts` count keys and servers together (bitwarden/
/// sync.rs adds to both from either pass), so they are said apart from the
/// two groups - under "Keys:" they claimed servers' links and conflicts as
/// keys'.
function bwSyncSummary(s) {
  const counted = (pairs) => pairs.filter(([n]) => n > 0).map(([n, label]) => n + ' ' + label);
  const keys = counted([
    [s.pushed, 'pushed'], [s.updatedRemote, 'updated in Bitwarden'], [s.pulled, 'pulled'],
    [s.updatedLocal, 'updated here'], [s.recreatedRemote, 're-created in Bitwarden'],
  ]);
  const servers = counted([
    [s.serversPushed, 'pushed'], [s.serversUpdatedRemote, 'updated in Bitwarden'], [s.serversPulled, 'pulled'],
    [s.serversUpdatedLocal, 'updated here'], [s.serversRecreatedRemote, 're-created in Bitwarden'],
  ]);
  const parts = [];
  if (keys.length) parts.push('Keys: ' + keys.join(', ') + '.');
  if (servers.length) parts.push('Servers: ' + servers.join(', ') + '.');
  if (s.linked > 0) parts.push('Matched to existing Bitwarden items: ' + s.linked + '.');
  if (s.conflicts > 0) parts.push('Conflicts (changed on both sides - the copy here replaced the one in Bitwarden): ' + s.conflicts + '.');
  if (s.remoteDeleted) parts.push(plural(s.remoteDeleted, 'linked item') + ' gone from Bitwarden (kept here).');
  // Item names, in a line of plain text: cleaned and kept to themselves, so
  // an override in one cannot turn the rest of the line around.
  const renamed = arrayOrEmpty(s.renamed);
  if (renamed.length) parts.push('Renamed: ' + renamed.map((r) => `${bwInText(r.name)} stored as ${bwInText(r.storedAs)}`).join(', ') + '.');
  const pending = bwPendingRemoteChanges(s);
  if (pending) parts.push('Not applied: ' + pending + '.');
  return parts.join(' ');
}

/// Show a sync's result as it is (A2-08 / A7-24): a run that stopped part-way
/// (ok false, with `aborted`) or had failed items is never "Sync complete.".
/// opts.keptChanging: every Apply met another list (bwSyncNow gave up).
function showBwSyncResult(s, opts) {
  const errors = arrayOrEmpty(s.errors);
  const summary = bwSyncSummary(s);
  renderBwErrors(errors);
  if (s.ok === false) {
    const reason = s.aborted ? spellOut(s.aborted) : 'The sync stopped before it finished.';
    setBwStatus('Sync stopped: ' + reason + (summary ? ' Done before it stopped: ' + summary : ''), 'err');
    toast('Bitwarden sync stopped: ' + reason, 'err');
    return;
  }
  // More changes from Bitwarden than can be shown for approval: the backend
  // applied none of them and says why (approvalRefused) - as it says it.
  if (s.approvalRefused) {
    bwSayNothingApplied(summary, spellOut(s.approvalRefused), errors);
    return;
  }
  // The list changed again at every Apply (approvalStale each time): nothing
  // from Bitwarden was applied. It read "Sync complete.".
  if (opts && opts.keptChanging) {
    bwSayNothingApplied(summary, BW_KEPT_CHANGING, errors);
    return;
  }
  if (errors.length) {
    const n = plural(errors.length, 'error');
    setBwStatus((summary ? summary + ' ' : '') + n + ' - see the list below.', 'warn');
    toast('Bitwarden sync finished with ' + n + ' - see Settings > Bitwarden sync.', 'warn');
    return;
  }
  setBwStatus(summary || 'Nothing to sync.', 'ok');
  toast('Sync complete.', 'ok');
}

/// A run that applied nothing from Bitwarden, and why: in the status line
/// after what the run did do (and its errors), and in a toast.
function bwSayNothingApplied(summary, why, errors) {
  setBwStatus((summary ? summary + ' ' : '') + why
    + (errors.length ? ' ' + plural(errors.length, 'error') + ' - see the list below.' : ''), 'warn');
  toast(why, 'warn');
}

/// How often one Sync asks again when the list keeps changing between the
/// question and the Apply.
const BW_APPROVAL_ROUNDS = 3;

/// What it says when the list changed at each of those Applies.
const BW_KEPT_CHANGING = 'The changes in Bitwarden changed each time you applied them, so nothing from Bitwarden was applied - sync again to review them.';

/// The approval question for the changes a sync left: what would change, by
/// name, as a list under the question (text only - bwPendingList). The list
/// leaves with the question, the dialog being shared, and is not added when
/// another question holds the dialog (confirmModal refuses this one then).
/// `again`: the list changed since the last question, and nothing was applied.
async function bwAskApproval(s, pending, again) {
  const list = bwPendingList(s);
  if (list && !(confirmPending && !el('confirmModal').hidden)) el('confirmMessage').after(list);
  try {
    return await confirmModal(again ? 'Apply the changed list' : 'Apply remote changes',
      (again ? 'The changes in Bitwarden changed while you were deciding, so nothing was applied. ' : '')
        + 'Bitwarden has changes that need your approval: ' + pending + '. Apply them now?', 'Apply');
  } finally {
    if (list) list.remove();
  }
}

async function bwSyncNow() {
  return withBusy(el('bwSyncNowBtn'), 'Syncing…', async () => {
    setBwStatus('Syncing…', 'syncing');
    renderBwErrors([]);
    try {
      // camelCase: Tauri v2 converts a command's snake_case parameter to
      // camelCase by default, so `allow_remote_overwrite` never matched
      // `allowRemoteOverwrite`, deserialized to None, and unwrap_or(false)
      // applied. The "Apply them now?" approval was silently discarded and the
      // UI still reported "Sync complete."
      let s = await call('bitwarden_sync', { allowRemoteOverwrite: false });
      // Changes from Bitwarden wait for the user's approval, and an approval
      // is for the list it was asked about: Apply sends back that list's
      // approvalToken, and the backend applies nothing when its own fetch
      // finds another list by then (approvalStale) - the new list comes back
      // with its own token and is asked about again. A list too long to show
      // cannot be approved (approvalRefused): never asked, said instead.
      let round = 0;
      for (; round < BW_APPROVAL_ROUNDS && s && s.ok !== false && !s.approvalRefused; round++) {
        const pending = bwPendingRemoteChanges(s);
        if (!pending) break;
        const apply = await bwAskApproval(s, pending, round > 0);
        // The vault can lock while the dialog is open; a lock answers it "no",
        // and this keeps a late approval from reaching a vault that is sealed.
        if (!apply || !state.unlocked) break;
        const approval = { allowRemoteOverwrite: true };
        if (s.approvalToken) approval.approvalToken = String(s.approvalToken);
        s = await call('bitwarden_sync', approval);
        if (!s || !s.approvalStale) break;
      }
      // Only an Apply answered with another list every time runs every round
      // (a "no", or any other answer, leaves the loop early).
      showBwSyncResult(s || {}, { keptChanging: round === BW_APPROVAL_ROUNDS });
      await loadKeys();
      if (state.view === 'connect' || state.servers.length) await loadServers();
    } catch (e) {
      const msg = errSpelled(e);
      setBwStatus(msg, 'err');
      toast(msg, 'err');
    }
  });
}

// ─── settings view ─────────────────────────────────────────────────────────

// Fill the three path hints from the backend. They were hard-coded and all
// three named a location the app does not actually use.
async function fillPathHints() {
  const p = await systemPaths();
  const set = (id, val) => { const n = el(id); if (n) n.textContent = val; };
  set('dataDirHint', p.database);
  set('sshConfigHint', p.sshConfig);
  // With the separator of the path it extends (A8-26).
  set('deployDirHint', joinPlatformPath(p.deployDir, 'sshspan_<name>'));
}

/// Settings is one page with a section rail, not five destinations. Audit used
/// to be a top-level nav item beside your keys; it is a log you consult, so it
/// lives here with the other things you open once a month.
function showSettingsSection(section) {
  for (const b of document.querySelectorAll('.settings-nav-item')) {
    b.classList.toggle('active', b.dataset.section === section);
  }
  for (const s of document.querySelectorAll('.settings-section')) {
    s.hidden = s.dataset.section !== section;
  }
  // PMXSpan is looked for when this section is opened, never at startup.
  if (section === 'integrations') loadIntegrations(true);
}
window.showSettingsSection = showSettingsSection;
window.switchView = switchView;

/// Parallel transfers in effect, read the way the transfer queue reads it
/// (sftp/queue.rs parallel_limit: trimmed, a whole number clamped to 1..4,
/// anything else 4). settings_get always returns the setting now; the old
/// `|| 2` showed a default the queue never used (A8-14).
const SFTP_PARALLEL_DEFAULT = 4;

function sftpParallelSetting() {
  const raw = state.settings ? state.settings.sftpParallel : undefined;
  const text = raw === undefined || raw === null ? '' : String(raw).trim();
  if (!/^\+?\d+$/.test(text)) return SFTP_PARALLEL_DEFAULT;
  return Math.min(4, Math.max(1, parseInt(text, 10)));
}

async function loadSettings() {
  fillPathHints();
  const grid = el('settingsRows');
  let loaded;
  try {
    loaded = await call('settings_get');
  } catch (e) {
    // Say so where the rows would be, with a Retry (A5-21). This used to
    // leave a blank page AND replace state.settings with {}, quietly putting
    // every setting back to its default for the rest of the session.
    const msg = errText(e);
    renderLoadError(grid, 'Could not load settings', msg, loadSettings);
    toast(msg, 'err');
    return;
  }
  state.settings = loaded;
  // The stored minutes may differ from what the timer was armed with. Arming
  // measures from the last real input, so this cannot extend the idle time.
  armAutoLockTimer();
  grid.innerHTML = '';

  /// One row shape for every setting: what it is on the left, what it costs you
  /// underneath, the control on the right. A bare checkbox gets the same toggle
  /// the rest of the app uses - Settings rendered raw browser checkboxes while
  /// the deploy options one screen away used styled toggles, so the same control
  /// had two appearances depending on where you found it.
  ///
  /// opts.lockGated marks the settings the backend refuses to change
  /// while the vault is locked (A6-08): the control is disabled then and the
  /// row says why, until the vault is unlocked (applyLockGates).
  ///
  /// The row is a <div>; its caption is a <label for> bound to the row's own
  /// field (opts.labelFor, else the control when it is a form field), so a
  /// click on the caption focuses - or, for a toggle, flips - that field and
  /// nothing else. The whole row used to be one <label>, and a click anywhere
  /// in it was forwarded to the first labelable thing inside: the bandwidth
  /// row's hidden "Unlimited" box (one pill click toggled it twice, a caption
  /// click set a limit) or the "Check now" button (A1-05 / A2-16). A row whose
  /// control is a button or plain text gets a caption that labels nothing.
  let fieldSeq = 0;
  const mkRow = (labelText, control, description, opts) => {
    const row = document.createElement('div');
    row.className = 'settings-row';
    const text = document.createElement('span');
    text.className = 'settings-row-text';
    const field = (opts && opts.labelFor) || (control.matches('input, select, textarea') ? control : null);
    const title = document.createElement(field ? 'label' : 'span');
    title.className = 'settings-row-title';
    title.textContent = labelText;
    if (field) {
      if (!field.id) field.id = 'settingsField' + (++fieldSeq);
      title.htmlFor = field.id;
    }
    text.appendChild(title);
    if (description) {
      const sub = document.createElement('span');
      sub.className = 'settings-row-sub';
      sub.textContent = description;
      if (field) {
        sub.id = field.id + 'Desc';
        field.setAttribute('aria-describedby', sub.id);
      }
      text.appendChild(sub);
    }
    if (opts && opts.lockGated) {
      const why = document.createElement('span');
      why.className = 'settings-row-locked';
      why.dataset.lockHint = '';
      why.textContent = LOCK_GATE_HINTS.settings;
      why.hidden = state.unlocked;
      text.appendChild(why);
      lockGate(control, 'settings');
    }
    row.appendChild(text);
    const ctl = document.createElement('span');
    ctl.className = 'settings-row-control';
    if (control.tagName === 'INPUT' && control.type === 'checkbox') {
      control.classList.add('toggle-input');
      // The switch is a <label> around just this box: a click on it flips the
      // box once (it no longer rides on a row-wide label).
      const sw = document.createElement('label');
      sw.className = 'settings-toggle';
      const box = document.createElement('span');
      box.className = 'toggle-box';
      sw.append(control, box);
      ctl.appendChild(sw);
    } else {
      ctl.appendChild(control);
    }
    row.appendChild(ctl);
    grid.appendChild(row);
  };

  /// Save one setting for a control that has already changed on screen. When
  /// the backend refuses it - a value outside that key's domain, a locked
  /// vault for the security settings, a write error - `revert` puts the
  /// control back to the value still in effect (state.settings changes only
  /// after a save that went through) and the backend's own message is shown.
  /// The rows used to stay flipped on a failure, so the screen and the setting
  /// in effect disagreed (A5-32).
  const save = async (key, value, revert) => {
    try {
      await call('settings_set', { key, value });
    } catch (e) {
      revert();
      toast(errText(e), 'err');
      return false;
    }
    state.settings[key] = value;
    return true;
  };

  /// A toggle for one setting. `isOn` reads the stored value the way that
  /// setting's consumer does; `on`/`off` are the exact spellings the key
  /// accepts (settings_set validates them per key). `onSaved` runs once a
  /// change is saved.
  const toggleFor = (key, isOn, on, off, onSaved) => {
    const box = document.createElement('input');
    box.type = 'checkbox';
    const shown = () => { box.checked = isOn(state.settings[key]); };
    shown();
    box.addEventListener('change', async () => {
      if (!(await save(key, box.checked ? on : off, shown))) return;
      if (onSaved) onSaved();
      toast('Saved.', 'ok');
    });
    return box;
  };

  /// A select for one setting; `fallback` is what an unset value - or one no
  /// option matches - shows.
  const selectFor = (key, optionsHtml, fallback, savedMessage) => {
    const sel = document.createElement('select');
    sel.innerHTML = optionsHtml;
    const shown = () => {
      sel.value = state.settings[key] || fallback;
      if (!sel.value) sel.value = fallback;
    };
    shown();
    sel.addEventListener('change', async () => {
      if (await save(key, sel.value, shown)) toast(savedMessage, 'ok');
    });
    return sel;
  };

  const autoLock = document.createElement('input');
  autoLock.type = 'number';
  autoLock.min = '0';
  autoLock.max = String(AUTO_LOCK_MAX_MINUTES);
  // What is shown is what is applied: absent means the default, and an explicit
  // 0 stays 0 (the old `|| 15` showed 15 for a stored number 0).
  autoLock.value = String(autoLockMinutes());
  autoLock.addEventListener('change', async () => {
    // Whole minutes only. Anything else used to be saved as typed - the backend
    // then fell back to 15 while the renderer used parseInt's reading of it.
    const typed = String(autoLock.value).trim();
    if (!/^\d+$/.test(typed)) {
      autoLock.value = String(autoLockMinutes());
      toast('Auto-lock needs a whole number of minutes (0 turns it off).', 'err');
      return;
    }
    const mins = Math.min(AUTO_LOCK_MAX_MINUTES, parseInt(typed, 10));
    autoLock.value = String(mins);
    const saved = await save('autoLockMinutes', String(mins), () => { autoLock.value = String(autoLockMinutes()); });
    if (!saved) return;
    armAutoLockTimer();
    toast('Auto-lock updated.', 'ok');
  });
  mkRow('Lock the vault when idle', autoLock,
    'Minutes without keyboard or mouse input before the vault locks. Locking closes open SSH sessions. Typing in a terminal counts as activity; output from a server does not. 0 turns auto-lock off.',
    { lockGated: true });

  const goOnLocked = toggleFor('sftpRunWhileLocked', (v) => v !== 'false', 'true', 'false');
  mkRow('Keep transferring files when the vault locks', goOnLocked,
    'Files in the queue go on, and their connection closes after the last one. When this is off, a lock pauses them.',
    { lockGated: true });

  // Interface scale. The stylesheet is written in px throughout, so a root
  // font-size would only resize text and leave every control the same size.
  // The webview's own zoom scales the whole layout the way Ctrl+= does in a
  // browser, and survives as a stored setting.
  const uiScale = document.createElement('select');
  for (const pct of [90, 100, 110, 125, 150, 175, 200]) {
    const o = document.createElement('option');
    o.value = String(pct);
    o.textContent = pct + '%';
    uiScale.appendChild(o);
  }
  uiScale.value = String(currentUiScale());
  uiScale.addEventListener('change', async () => {
    const pct = clampUiScale(uiScale.value);
    uiScale.value = String(pct);
    applyUiScale(pct);
    const saved = await save('uiScale', String(pct), () => {
      // Back to the scale in effect, in the list and in the window.
      uiScale.value = String(currentUiScale());
      applyUiScale(currentUiScale());
    });
    if (saved) toast('Interface scale set to ' + pct + '%.', 'ok');
  });
  mkRow('Interface scale', uiScale,
    'Scales the whole window, not just text - the layout is sized in pixels.');

  // state.settings mirrors every saved value (save() above): the delete guards
  // read this one, and collect_settings returns strings, so a stale undefined
  // there meant the guard could not see this session's change.
  const confirmDelete = toggleFor('confirmDelete', settingOn, 'true', 'false');
  mkRow('Confirm before deleting a key', confirmDelete,
    'Deletion is permanent. The audit log keeps a record either way.', { lockGated: true });

  const confirmPaste = toggleFor('confirmMultiLinePaste', (v) => v !== '0', '1', '0');
  mkRow('Confirm multi-line pastes into the terminal', confirmPaste,
    'A pasted newline runs the line. This catches a copied block before it executes.', { lockGated: true });

  const autoUpdate = toggleFor('autoUpdateCheck', settingOn, 'true', 'false');
  mkRow('Check GitHub for new releases', autoUpdate,
    'Fetches a version number only. Nothing about your vault leaves this machine.', { lockGated: true });

  const checkNow = document.createElement('button');
  checkNow.className = 'ghost-btn';
  checkNow.innerHTML = `${ico('refresh-cw')}<span>Check now</span>`;
  checkNow.addEventListener('click', () => manualUpdateCheck(checkNow));
  // The version from app_info (R12): there was none anywhere, only a stale
  // development build marker.
  const version = state.appInfo && state.appInfo.version ? `This is SSHSpan ${state.appInfo.version}. ` : '';
  mkRow('Check for an update now', checkNow,
    version + 'Compares it against the latest GitHub release.');

  const sftpParallel = document.createElement('input');
  sftpParallel.type = 'number';
  sftpParallel.min = '1';
  sftpParallel.max = '4';
  sftpParallel.value = String(sftpParallelSetting());
  sftpParallel.addEventListener('change', async () => {
    const typed = String(sftpParallel.value).trim();
    if (!/^\d+$/.test(typed)) {
      sftpParallel.value = String(sftpParallelSetting());
      toast('Parallel transfers needs a whole number from 1 to 4.', 'err');
      return;
    }
    const v = Math.max(1, Math.min(4, parseInt(typed, 10)));
    sftpParallel.value = String(v);
    const saved = await save('sftpParallel', String(v), () => { sftpParallel.value = String(sftpParallelSetting()); });
    if (saved) toast('Parallel transfers updated.', 'ok');
  });
  mkRow('Parallel file transfers', sftpParallel,
    'More streams help on fast links and hurt on congested ones. 1 to 4.');

  // The file browser's Hidden button is the same setting (sftp.js).
  const sftpHidden = toggleFor('sftpShowHidden', (v) => v !== '0', '1', '0', () => {
    if (typeof window.sftpApplyHidden === 'function') window.sftpApplyHidden();
  });
  mkRow('Show hidden files in the file browser', sftpHidden,
    'Names that begin with a dot, in both lists of every tab. The Hidden button in the file browser changes this too.');

  // sftpMaxBps and sftpVerifyTransfers are in settings_get's (Rust) key
  // allowlist, so the persisted value comes back through `state.settings` like
  // every other row above. They used to be read through an optional
  // `sftpSettingCacheGet/Set` pair on `window` that nothing ever defined: the
  // calls silently fell through to the default, so a saved bandwidth limit or
  // verify toggle re-rendered as "Unlimited"/"off" on every launch while the
  // backend kept enforcing the real value.

  // Bandwidth throttle (Task 3): stored as whole bytes/sec (sftpMaxBps), but
  // shown as a magnitude + KB/s-or-MB/s unit with an explicit Unlimited
  // toggle - nobody thinks in raw bytes/sec.
  const bpsWrap = document.createElement('fieldset'); // the lock disables all of it
  bpsWrap.className = 'settings-combo';
  const bpsUnlimited = document.createElement('input');
  bpsUnlimited.type = 'checkbox';
  bpsUnlimited.id = 'settingsBpsUnlimited';
  const bpsNum = document.createElement('input');
  bpsNum.type = 'number';
  bpsNum.min = '1';
  bpsNum.max = '1000000';
  const bpsUnit = document.createElement('select');
  bpsUnit.innerHTML = '<option value="1024">KB/s</option><option value="1048576">MB/s</option>';
  bpsUnit.setAttribute('aria-label', 'Bandwidth limit unit');
  // The pill is the box's own <label>: its activation flips the box exactly
  // once. It used to be a span with a click handler that flipped the box AND
  // sat inside the row's <label>, which flipped it back (A2-16).
  const bpsUnlimitedTag = document.createElement('label');
  bpsUnlimitedTag.className = 'settings-combo-tag';
  bpsUnlimitedTag.htmlFor = bpsUnlimited.id;
  bpsUnlimitedTag.textContent = 'Unlimited';
  /// The three controls for the stored limit: at first render, and to put
  /// them back when a save is refused.
  const showThrottle = () => {
    const bpsStored = parseInt(state.settings.sftpMaxBps || '0', 10) || 0;
    bpsUnlimited.checked = bpsStored === 0;
    if (bpsStored > 0 && bpsStored % 1048576 === 0) {
      bpsUnit.value = '1048576';
      bpsNum.value = bpsStored / 1048576;
    } else {
      bpsUnit.value = '1024';
      bpsNum.value = bpsStored > 0 ? Math.max(1, Math.round(bpsStored / 1024)) : 512;
    }
    bpsNum.disabled = bpsUnlimited.checked;
    bpsUnit.disabled = bpsUnlimited.checked;
    bpsUnlimitedTag.classList.toggle('active', bpsUnlimited.checked);
  };
  showThrottle();
  const applyThrottle = async () => {
    bpsNum.disabled = bpsUnlimited.checked;
    bpsUnit.disabled = bpsUnlimited.checked;
    bpsUnlimitedTag.classList.toggle('active', bpsUnlimited.checked);
    const mag = Math.max(1, Math.min(1000000, parseInt(bpsNum.value, 10) || 1));
    bpsNum.value = mag;
    const bytesPerSec = bpsUnlimited.checked ? 0 : mag * parseInt(bpsUnit.value, 10);
    if (!(await save('sftpMaxBps', String(bytesPerSec), showThrottle))) return;
    try {
      // Also push it live - settings_set alone only takes effect on the
      // NEXT transfer (restore_pending re-reads it at startup); workers
      // already running re-check rate_bps every chunk, so this applies the
      // change to them immediately instead of making the user wait.
      await call('sftp_queue_set_rate_limit', { bytesPerSec });
    } catch (e) {
      // Saved, so the next transfer uses it; only the running ones did not
      // get it. The control stays: it shows the stored limit.
      toast(errText(e), 'err');
      return;
    }
    toast(bytesPerSec === 0
      ? 'Bandwidth limit removed.'
      : `Bandwidth limit set to ${mag} ${bpsUnit.value === '1048576' ? 'MB/s' : 'KB/s'}.`, 'ok');
  };
  bpsUnlimited.addEventListener('change', applyThrottle);
  bpsNum.addEventListener('change', applyThrottle);
  bpsUnit.addEventListener('change', applyThrottle);
  bpsWrap.appendChild(bpsUnlimited);
  bpsWrap.appendChild(bpsUnlimitedTag);
  bpsWrap.appendChild(bpsNum);
  bpsWrap.appendChild(bpsUnit);
  // The caption names the number field (a click on it focuses the number,
  // and does nothing while Unlimited has the field disabled).
  mkRow('Bandwidth limit', bpsWrap,
    'Shared across every transfer, not per file.', { labelFor: bpsNum, lockGated: true });

  // Verify toggle (Task 4): off by default - the label states the actual
  // cost up front rather than burying it in a tooltip, since re-reading
  // both sides to hash them roughly doubles the traffic a transfer uses.
  const sftpVerify = toggleFor('sftpVerifyTransfers', (v) => v === 'true', 'true', 'false');
  mkRow('Verify transfers with SHA-256', sftpVerify,
    'Re-reads both sides to compare hashes - roughly doubles the traffic a transfer uses.');

  // For a file that exists. The backend reads it when files are queued.
  const conflictOptions = '<option value="ask">Ask every time</option>' +
    '<option value="overwrite">Overwrite</option>' +
    '<option value="newer">Overwrite if newer</option>' +
    '<option value="sizeDiffers">Overwrite if size differs</option>' +
    '<option value="newerOrSize">Overwrite if newer or size differs</option>' +
    '<option value="skip">Skip</option>' +
    '<option value="rename">Rename (auto)</option>';
  const mkConflictRow = (labelText, key, description) => {
    const sel = document.createElement('select');
    sel.innerHTML = conflictOptions;
    const shown = () => {
      sel.value = (state.settings && state.settings[key]) || 'ask';
      // A stored value that is no longer offered ("resume") reads as "ask".
      if (sel.selectedIndex < 0) sel.value = 'ask';
    };
    shown();
    sel.addEventListener('change', async () => {
      const value = sel.value;
      if (!(await save(key, value, shown))) return;
      toast('Saved.', 'ok');
    });
    mkRow(labelText, sel, description);
  };
  mkConflictRow('When an upload would overwrite a file', 'sftpConflictUpload',
    'Also used by "Send to" and for the files inside a folder. "Ask every time" asks when SSHSpan gets to the file. Overwrite and the "if" choices still ask about a link, and the "if" choices when a date or size is not known. Rename keeps both files.');
  mkConflictRow('When a download would overwrite a file', 'sftpConflictDownload',
    'Also used for the files inside a folder. The choices work as for uploads.');

  const termScrollback = document.createElement('input');
  termScrollback.type = 'number';
  termScrollback.min = '1000';
  termScrollback.max = '50000';
  termScrollback.step = '1000';
  termScrollback.value = state.settings.terminalScrollback || 5000;
  termScrollback.addEventListener('change', async () => {
    const v = Math.max(1000, Math.min(50000, parseInt(termScrollback.value, 10) || 5000));
    termScrollback.value = v;
    const saved = await save('terminalScrollback', String(v), () => {
      termScrollback.value = state.settings.terminalScrollback || 5000;
    });
    if (!saved) return;
    if (typeof window.terminalApplySettings === 'function') window.terminalApplySettings();
    toast('Terminal scrollback updated.', 'ok');
  });
  mkRow('Terminal scrollback', termScrollback,
    'Lines of history kept per session. More costs memory in every open tab.');

  const termBell = selectFor('terminalBell',
    '<option value="visual">Visual</option><option value="sound">Sound</option><option value="silent">Silent</option>',
    'visual', 'Terminal bell updated.');
  mkRow('Terminal bell', termBell,
    'What happens when a remote program rings the bell. Visual flashes the tab.');

  const termBackspace = selectFor('terminalBackspace',
    '<option value="default">Delete (0x7f)</option><option value="backspace">Backspace (0x08)</option>',
    'default', 'Backspace compatibility updated; it applies to new terminals.');
  // A host whose erase character is ^H echoes DEL as "^?" - the symptom that
  // calls for 0x08 (the copy named ^H, the opposite case).
  mkRow('Backspace key sends', termBackspace,
    'Change this only if Backspace prints ^? on a particular host. Applies to new terminals.');

  const termHomeEnd = selectFor('terminalHomeEnd',
    '<option value="default">xterm/Home+End standard</option><option value="rxvt">rxvt/Home+End compatibility</option>',
    'default', 'Home/End compatibility updated; it applies to new terminals.');
  mkRow('Home and End key mode', termHomeEnd,
    'Switch to rxvt if those keys misbehave on an older host. Applies to new terminals.');

  const termAppCursor = selectFor('terminalAppCursorKeys',
    '<option value="default">Allow application cursor keys</option><option value="disabled">Disable application cursor keys</option>',
    'default', 'Cursor-key compatibility updated; it applies to new terminals.');
  mkRow('Application cursor keys', termAppCursor,
    'Disable if arrow keys emit escape sequences inside an editor. Applies to new terminals.');

  const termAppKeypad = selectFor('terminalAppKeypad',
    '<option value="default">Allow application keypad</option><option value="disabled">Disable application keypad</option>',
    'default', 'Keypad compatibility updated; it applies to new terminals.');
  mkRow('Application keypad', termAppKeypad,
    'Disable if the numeric keypad types the wrong characters. Applies to new terminals.');

  // Keepalives moved to the SSH protocol layer (russh keepalive@openssh.com
  // every 30 s); the old per-second data-channel ping sent NUL bytes the
  // remote shell saw as Ctrl-@. Shown as read-only info, no setting.
  const keepaliveInfo = document.createElement('span');
  keepaliveInfo.className = 'hint';
  keepaliveInfo.textContent = 'Automatic - protocol-level, every 30 s';
  mkRow('SSH keepalive', keepaliveInfo,
    'Protocol-level, so it never sends bytes your remote shell can see.');
  // The pinned hosts are not read here: switchView('settings') and the
  // restore read them, and doing it here too made every Settings visit read
  // them twice (A2-29).
}

// ─── vault backup / restore (Settings panel) ───────────────────────────────
//
// Both run in Rust, behind native dialogs (A6-03 / A2-48, ruling R5). The
// sealed vault used to come back to this window as JSON for the page to save,
// and a restore read the whole file into it - the exposure vault_export had
// been de-registered to prevent. The page now only asks, shows that it is
// working, and reports what happened.

/// "2 keys, 1 categories, ..." for the counts a backup or a restore returns.
function backupCountsText(c) {
  const n = (v) => Number(v) || 0;
  c = c || {};
  return `${n(c.keys)} keys, ${n(c.categories)} categories, ${n(c.servers)} servers, ` +
    `${n(c.knownHosts)} known hosts, SFTP bookmarks for ${n(c.sftpBookmarks)} server(s)`;
}

async function backupCreate() {
  if (!state.unlocked) { toast('Unlock the vault first.', 'err'); return; }
  await withBusy(el('backupExportBtn'), 'Saving backup…', async () => {
    try {
      const r = await call('vault_backup_export_to_file');
      if (!r || r.canceled) return; // the save dialog was dismissed
      const summary = backupCountsText(r.counts);
      el('backupStatus').textContent = `Backup saved to ${r.path}: ${summary}.`;
      toast(`Backup saved to ${r.path} - ${summary}.`, 'ok');
    } catch (e) {
      const msg = errText(e);
      toast(msg === VAULT_LOCKED_MIDWAY ? 'The vault was locked before the backup was written, so no file was saved.' : msg, 'err');
    }
  });
}

async function backupRestore() {
  if (!state.unlocked) { toast('Unlock the vault first.', 'err'); return; }
  // Asked first: Rust opens the file dialog and reads the file itself, so
  // there is no later point at which this page could still say no.
  const go = await confirmModal('Restore backup',
    'Restoring adds or overwrites keys, categories, servers, known hosts, settings, MCP servers and SFTP bookmarks with the ones in the backup you choose next. Continue?',
    'Choose backup...');
  // A lock while the question was open answers it no; this also covers a lock
  // that landed right after the answer.
  if (!go || !state.unlocked) return;
  await runRestore();
}

/// One restore call. No arguments lets Rust open the file dialog; `path` and
/// `backupPassword` are the retry for a backup sealed under a different master
/// password, which Rust accepts only for the path it offered back - once,
/// within a few minutes. Both calls pass object literals, so check-ipc-args.js
/// checks their keys against the Rust signature (a variable hid them).
async function runRestore(path, backupPassword) {
  await withBusy(el('backupImportBtn'), 'Restoring…', async () => {
    let r;
    try {
      r = path === undefined
        ? await call('vault_backup_restore_from_file', {})
        : await call('vault_backup_restore_from_file', { path, backupPassword });
    } catch (e) {
      const msg = errText(e);
      // A wrong password uses up the retry Rust granted for that file, so the
      // only way on is to pick the file again. A lock during the restore
      // aborts it before anything is written. Every other message - a busy
      // re-encryption included - is shown as the backend wrote it.
      if (/^Backup password is incorrect/.test(msg)) {
        toast('Backup password is incorrect. Start the restore again to choose the file and try another password.', 'err');
      } else if (msg === VAULT_LOCKED_MIDWAY) {
        toast('The vault was locked during the restore, so nothing was restored.', 'err');
      } else {
        toast(msg, 'err');
      }
      return;
    }
    if (!r || r.canceled) return; // the file dialog was dismissed
    if (r.needsPassword) { askBackupPassword(r.path); return; }
    await finishRestore(r);
  });
}

/// A secret prompt: masked, handed over exactly as typed (edge whitespace is
/// part of a password) and emptied however it closes. A lock closes it
/// without running the callback.
function askBackupPassword(path) {
  promptModal('Backup password',
    'This backup was sealed with a different master password. Enter the one that was current when it was taken:',
    '', (pw) => { if (pw) runRestore(path, pw); }, { secret: true });
}

async function finishRestore(r) {
  const c = r.counts || {};
  el('backupStatus').textContent =
    `Restored: ${backupCountsText(c)}, ${Number(c.settings) || 0} settings, ${Number(c.mcpServers) || 0} MCP servers.`;
  const conflicts = c.knownHostsConflicts || 0;
  const imported = c.knownHostsImported || 0;
  const skipped = r.resealFailures || 0;
  if (skipped > 0) {
    toast(`Backup restored, but ${skipped} entrie(s) could not be decrypted with the backup password and were SKIPPED (keys not imported, saved passwords cleared). Re-sync or re-add them manually.`, 'err');
  } else if (conflicts > 0) {
    toast(`Backup restored, but ${conflicts} host-key pin(s) were NOT overwritten (conflicting keys kept). Check Known Hosts.`, 'err');
  } else {
    toast('Backup restored.', 'ok');
  }
  if (imported > 0) {
    // Planted-trust defence: pins that arrived with the backup are marked
    // unconfirmed; the user re-confirms the fingerprint on first connection.
    toast(`${imported} host-key pin(s) came from the backup and are marked unconfirmed - you will be asked to confirm each fingerprint on its first connection.`, 'info');
  }
  if (c.settingsDropped > 0) {
    toast(`${c.settingsDropped} setting(s) in the backup were not recognised or not valid here and were left out.`, 'info');
  }
  await reloadAfterRestore();
}

/// After a restore everything read from the vault is stale - keys, servers,
/// and the settings the restore wrote: auto-lock, delete confirmation, update
/// check, interface scale, terminal options. Only keys and servers used to be
/// reloaded, so the app went on behaving per the old settings and the next
/// toggle wrote a stale value back (A2-30).
async function reloadAfterRestore() {
  // Neither rejects: a failure shows in its own list (A5-21).
  await loadKeys();
  await loadServers();
  let stored;
  try {
    stored = await call('settings_get');
  } catch (e) {
    toast('Restored, but the settings could not be read back: ' + errText(e), 'err');
    return;
  }
  applyStoredSettings(stored);
  if (state.view === 'settings') {
    await loadSettings();
    await loadKnownHosts(); // the restore brought pinned host keys too
  }
}

/// Put stored settings into effect: the SFTP dual-pane default, the interface
/// scale, the idle timer (measured from the last real input, so this never
/// extends it), the open terminals and the file lists. Boot and a restore both
/// do this, here, so the two cannot drift apart.
function applyStoredSettings(stored) {
  state.settings = stored || {};
  state.sftpDualPane = state.settings.sftpDualPane !== '0'; // both panes unless switched off
  applyUiScale(currentUiScale());
  armAutoLockTimer();
  if (typeof window.terminalApplySettings === 'function') window.terminalApplySettings();
  if (typeof window.sftpApplyHidden === 'function') window.sftpApplyHidden();
  if (typeof window.sftpApplyLayout === 'function') window.sftpApplyLayout();
}

// ─── known hosts (Settings panel) ──────────────────────────────────────────

/// Only the latest load may fill the table (A2-29). The table was cleared
/// before the await and filled after it, so two loads at once - Settings used
/// to start two - listed every host twice, and an older answer arriving late
/// replaced a newer one.
let knownHostsSeq = 0;

async function loadKnownHosts() {
  const body = el('knownHostsBody');
  const empty = el('knownHostsEmpty');
  if (!body) return;
  const seq = ++knownHostsSeq;
  const chip = el('knownHostsCount');
  let hosts;
  try {
    const res = await call('known_hosts_list');
    hosts = res.hosts || [];
  } catch (e) {
    if (seq !== knownHostsSeq) return;
    // A failure is not "No hosts pinned yet" - that is what it used to show,
    // with no word of the error. Said in the table, with a Retry, and toasted.
    const msg = errText(e);
    empty.hidden = true;
    if (chip) chip.hidden = true;
    const tr = document.createElement('tr');
    tr.className = 'load-error-row';
    const td = document.createElement('td');
    td.colSpan = 4;
    const text = document.createElement('span');
    text.textContent = 'Could not load the pinned host keys: ' + msg;
    const again = document.createElement('button');
    again.type = 'button';
    again.className = 'ghost-btn';
    again.innerHTML = `${ico('refresh-cw')}<span>Retry</span>`;
    again.addEventListener('click', () => withBusy(again, 'Retrying…', () => loadKnownHosts()));
    td.append(text, again);
    tr.appendChild(td);
    body.replaceChildren(tr);
    toast(msg, 'err');
    return;
  }
  if (seq !== knownHostsSeq) return;
  empty.hidden = hosts.length > 0;
  if (chip) {
    chip.hidden = hosts.length === 0;
    chip.textContent = hosts.length === 1 ? '1 pinned' : hosts.length + ' pinned';
  }
  // Built aside and swapped in whole, so the table is never half-filled.
  const rows = document.createDocumentFragment();
  for (const h of hosts) {
    const tr = document.createElement('tr');
    const tdHost = document.createElement('td');
    tdHost.textContent = spellOut(h.host); // spelled out, as a server's host is (see serverInText)
    const tdFp = document.createElement('td');
    const code = document.createElement('code');
    code.className = 'mono';
    code.textContent = h.fingerprintSha256 || '-';
    tdFp.appendChild(code);
    const tdSeen = document.createElement('td');
    tdSeen.textContent = fmtTime(h.firstSeen);
    const tdAct = document.createElement('td');
    const forget = document.createElement('button');
    forget.className = 'ghost-btn';
    forget.innerHTML = `${ico('trash-2')}<span>Forget</span>`;
    // known_hosts_forget is refused while the vault is locked (A6-08).
    lockGate(forget, 'hosts');
    forget.addEventListener('click', async () => {
      if (!lockGateOpen('hosts')) return;
      const forgetIt = await confirmModal('Forget host key',
        `Forget the pinned key for "${serverInText(h.host)}"?\n\nThe next connection will re-accept whatever key the server presents.`,
        'Forget');
      if (!forgetIt) return;
      try {
        await call('known_hosts_forget', { host: h.host });
        await loadKnownHosts();
        toast('Host forgotten.', 'ok');
      } catch (e) { toast(errText(e), 'err'); }
    });
    tdAct.appendChild(forget);
    tr.appendChild(tdHost); tr.appendChild(tdFp); tr.appendChild(tdSeen); tr.appendChild(tdAct);
    rows.appendChild(tr);
  }
  body.replaceChildren(rows);
}

// ─── audit view ────────────────────────────────────────────────────────────

/// The audit table: a page of AUDIT_PAGE rows at first, AUDIT_PAGE more per
/// "Load older" (audit_list takes a limit only, so a bigger limit is the next
/// page), up to the retention cap. The event-type and text filters work on
/// the rows loaded so far, without asking the backend again (A5-16).
const AUDIT_PAGE = 200;
const AUDIT_RETENTION = 10000;
let auditLimit = AUDIT_PAGE;
let auditRows = [];
let auditTotal = 0;

/// `fromStart` goes back to the first page (opening Settings, after a clear).
async function loadAudit(fromStart) {
  if (fromStart === true) auditLimit = AUDIT_PAGE;
  let res;
  try {
    res = await call('audit_list', { limit: auditLimit });
  } catch (e) {
    // Say so in the table, with a Retry; it used to be an empty table and a
    // toast that faded.
    const msg = errText(e);
    auditRows = [];
    const tr = document.createElement('tr');
    tr.className = 'audit-error';
    const td = document.createElement('td');
    td.colSpan = 3;
    const text = document.createElement('span');
    text.setAttribute('role', 'alert');
    text.textContent = 'Could not load the audit log: ' + msg;
    const again = document.createElement('button');
    again.type = 'button';
    again.className = 'ghost-btn';
    again.innerHTML = `${ico('refresh-cw')}<span>Retry</span>`;
    again.addEventListener('click', () => withBusy(again, 'Retrying…', () => loadAudit()));
    td.append(text, again);
    tr.appendChild(td);
    el('auditBody').replaceChildren(tr);
    el('auditMoreBtn').hidden = true;
    toast(msg, 'err');
    return;
  }
  auditRows = res.rows || [];
  // The table is capped in the backend (AUDIT_RETENTION_ROWS) and this call
  // asks for one page at a time, so say how many exist rather than letting the
  // visible page imply it is everything.
  auditTotal = typeof res.total === 'number' ? res.total : auditRows.length;
  const countChip = el('auditCount');
  if (countChip) {
    countChip.hidden = auditTotal === 0;
    countChip.textContent = auditTotal > auditRows.length
      ? `newest ${auditRows.length} of ${auditTotal}`
      : `${auditTotal} ${auditTotal === 1 ? 'entry' : 'entries'}`;
  }
  const capHint = el('auditCapHint');
  if (capHint) {
    capHint.textContent = auditTotal >= AUDIT_RETENTION
      ? 'The log keeps the newest 10,000 entries; older ones are discarded automatically.'
      : '';
  }
  // The event types of the rows loaded, keeping the one chosen if it is
  // still among them.
  const sel = el('auditEventFilter');
  const chosen = sel.value;
  const events = [...new Set(auditRows.map((r) => r.event).filter(Boolean))].sort();
  sel.replaceChildren(new Option('All events', ''), ...events.map((ev) => new Option(ev, ev)));
  sel.value = events.includes(chosen) ? chosen : '';
  el('auditMoreBtn').hidden = auditRows.length >= auditTotal || auditLimit >= AUDIT_RETENTION;
  renderAuditRows();
}

/// The loaded rows that pass both filters.
function renderAuditRows() {
  const body = el('auditBody');
  const event = el('auditEventFilter').value;
  const words = el('auditTextFilter').value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const rows = auditRows.filter((r) => {
    if (event && r.event !== event) return false;
    if (!words.length) return true;
    const hay = [fmtTime(r.ts), r.event, r.keyId, r.detail].filter((v) => v != null).join(' ').toLowerCase();
    return words.every((w) => hay.includes(w));
  });
  const filtering = !!event || words.length > 0;
  el('auditFilterHint').textContent = filtering
    ? `${rows.length} of the ${auditRows.length} loaded ${auditRows.length === 1 ? 'entry matches' : 'entries match'}`
    : '';
  const out = [];
  for (const r of rows) {
    const tr = document.createElement('tr');
    [fmtTime(r.ts), r.event, r.detail].forEach((v, i) => {
      const td = document.createElement('td');
      // The detail quotes names from outside - a server's name, host and
      // user name (see serverInText), a file name - so it is spelled out.
      td.textContent = v === undefined || v === null ? '' : i === 2 ? spellOut(v) : String(v);
      if (i === 0) td.className = 'ts';
      if (i === 1) td.className = 'ev';
      tr.appendChild(td);
    });
    out.push(tr);
  }
  if (!out.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 3;
    td.textContent = filtering
      ? (auditRows.length < auditTotal ? 'No loaded entry matches - load older entries to search further back.' : 'No entry matches.')
      : 'No audit events yet.';
    tr.appendChild(td);
    out.push(tr);
  }
  body.replaceChildren(...out);
}

/// RFC 4180 field escaping: wrap in quotes and double any embedded quote.
/// The detail column carries arbitrary strings (file paths, host names,
/// sanitized key names), so a comma or quote in one must not shift columns.
/// A cell that starts with = + - @, a TAB or a CR also gets a leading single
/// quote (OWASP's CSV-injection advice): Excel and LibreOffice evaluate such a
/// cell as a formula when the file is opened, and a key or server name like
/// `=HYPERLINK(...)` reaches this export verbatim (A2-32).
function csvField(value) {
  let s = value === undefined || value === null ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
}

/// Export the audit log as CSV through a native save dialog. Pulls the full
/// retained set (not the 200-row page the table shows), so the export is
/// complete even when the view is truncated. One export at a time (A2-18):
/// the button is busy until its save dialog is answered and the file written -
/// a second click used to read the log again and open a second dialog.
async function auditExport() {
  return withBusy(el('auditExportBtn'), 'Exporting\u2026', async () => {
    try {
      const res = await call('audit_list', { limit: 10000 });
      const rows = res.rows || [];
      if (!rows.length) { toast('Nothing to export yet.', 'info'); return; }
      const header = ['time', 'event', 'key_id', 'detail'].join(',');
      const lines = rows.map(r => [fmtTime(r.ts), r.event, r.keyId, r.detail].map(csvField).join(','));
      // Leading BOM so Excel opens UTF-8 correctly; the CSV is otherwise plain.
      const csv = '\ufeff' + header + '\r\n' + lines.join('\r\n') + '\r\n';
      const pick = await call('system_pick_save_path', {
        title: 'Export audit log',
        defaultName: `sshspan-audit-${new Date().toISOString().slice(0, 10)}.csv`,
      });
      if (pick.canceled) return;
      await call('system_write_text_file', { path: pick.path, contents: csv });
      toast(`Exported ${rows.length} entrie(s).`, 'ok');
    } catch (e) { toast(errText(e), 'err'); }
  });
}

/// Clear the audit log after a confirmation. The backend records the clear
/// itself, so the log is never left with no trace that it was emptied.
async function auditClear() {
  // audit_clear is refused while the vault is locked (A6-08); the button is
  // disabled then too.
  if (!lockGateOpen('audit')) return;
  try {
    const res = await call('audit_list', { limit: 1 });
    const total = typeof res.total === 'number' ? res.total : 0;
    if (total === 0) { toast('The audit log is already empty.', 'info'); return; }
    const confirmed = await confirmModal(
      'Clear audit log',
      `Delete all ${total} recorded event(s)? This cannot be undone, and the log is your only local record of key and vault activity.`,
      'Clear log',
    );
    if (!confirmed) return;
    const out = await call('audit_clear');
    await loadAudit(true);
    toast(`Cleared ${out.removed} entrie(s).`, 'ok');
  } catch (e) { toast(errText(e), 'err'); }
}


// ─── navigation ────────────────────────────────────────────────────────────

const VIEW_TITLES = { keys: 'Keys', connect: 'Servers', settings: 'Settings' };
const VIEW_SUBS = {
  keys: '',
  connect: '',
  settings: 'Vault, transfers, sync and the audit trail',
};

async function switchView(view) {
  setCatDrawer(false);
  remaskSecrets(document); // a password shown in Settings is not left shown (A5-35)
  const cameFrom = state.view;
  state.view = view;
  applyFilesFrame();
  state.categoryScope = currentCategoryScope();
  // Terminal-maximized is a state of the Connect surface, not of the app:
  // under term-max every .view is overflow:hidden (the terminal must not
  // scroll), so leaving Connect while maximized left Settings/Keys clipped
  // at the viewport with no way to scroll - content below the fold was
  // simply unreachable.
  if (view !== 'connect' && el('app').classList.contains('term-max')) {
    toggleTermMax();
  }
  rebuildCategoryIndex();
  state.orphans = state.categoryScope === 'host' ? state.servers.some(s => !s.categoryId) : uncategorizedKeyCount() > 0;
  renderCategoryTree();
  // The breadcrumb lives in the shared top bar: redraw it for this view's
  // scope, or the Keys filter lingered in Settings and on Servers (A2-17).
  updateBreadcrumb();
  for (const b of document.querySelectorAll('.nav-item')) {
    b.classList.toggle('active', b.dataset.view === view);
  }
  for (const v of Object.keys(VIEW_TITLES)) {
    el('view-' + v).hidden = v !== view;
  }
  el('viewTitle').textContent = VIEW_TITLES[view];
  el('viewSubtitle').textContent = VIEW_SUBS[view] || '';
  if (view === 'settings') {
    await loadSettings();
    await loadBitwardenConfig();
    await loadKnownHosts();
    await loadAudit(true);
  }
  if (view === 'keys') {
    state.categoryScope = 'key'; rebuildCategoryIndex(); renderCategoryTree();
    renderKeyList();
    updateSelectionHint();
  }
  if (view === 'connect') {
    state.categoryScope = 'host'; rebuildCategoryIndex(); renderCategoryTree();
    applyNavLockState();
    if (state.unlocked) {
      await loadServers();
      if (state.view !== 'connect') return;
      // The status line belongs to the active tab (A2-25 / A3-27): it used to
      // be replaced by "Ready. (build ...)" on every visit, mid-connect too.
      showActiveTabStatus();
      // Back from another view, the keyboard goes back to the session: it was
      // left on <body> and the next keystrokes went nowhere (A3-27).
      if (cameFrom !== 'connect' && state.sessions.has(state.activeTabId)) activateSessionSurface(state.activeTabId);
    } else {
      clearConnectView();
    }
  }
}

// ─── wiring ────────────────────────────────────────────────────────────────

/// The letter of a chord, in lower case: what the key types, or the key itself
/// where the layout types no Latin letter there (Ctrl+R on a Cyrillic one).
function chordLetter(ev) {
  return (/^[a-z]$/i.test(ev.key) ? ev.key : ev.code.replace(/^Key/, '')).toLowerCase();
}

/// The keys for the tabs, wherever the focus is: Ctrl+Tab and Ctrl+Shift+Tab go to the next and
/// the previous one, Ctrl+Shift+PageDown and Ctrl+Shift+PageUp move the active one. On a Mac it is
/// Ctrl too: Cmd+Tab is the system's. { go } or { move }, by how many places, or null. The code of
/// Tab too, because WebKitGTK calls the key "Unidentified" with Ctrl and Shift.
function tabKey(ev) {
  if (!ev.ctrlKey || ev.altKey || ev.metaKey) return null;
  if (ev.key === 'Tab' || ev.code === 'Tab') return { go: ev.shiftKey ? -1 : 1 };
  const move = ev.shiftKey && { PageUp: -1, PageDown: 1 }[ev.key];
  return move ? { move } : null;
}

/// A key the webview acts on itself: reload (F5, Ctrl+R, the refresh key some
/// keyboards have), find (Ctrl+F, F3, Ctrl+G), print (Ctrl+P), open (Ctrl+O),
/// downloads (Ctrl+J), caret browsing (F7) and back and forward (Alt+Left,
/// Alt+Right), with the Shift, Ctrl and Cmd forms of each. Alt with Ctrl is
/// AltGr, which types characters, and on a Mac Alt with an arrow key moves by
/// a word in a text field.
function isWebviewKey(ev) {
  if (['F3', 'F5', 'F7', 'BrowserRefresh'].includes(ev.key)) return true;
  const ctrl = ev.ctrlKey || ev.metaKey;
  if (ev.altKey) return !ctrl && ['ArrowLeft', 'ArrowRight'].includes(ev.key) && !/^Mac/.test(navigator.platform);
  return ctrl && (ev.shiftKey ? /^[gpr]$/ : /^[fgjopr]$/).test(chordLetter(ev));
}

function wire() {
  // The webview's own context menu (Back / Refresh / Save as / Print) is
  // browser chrome leaking into a desktop app - suppress it everywhere. Text
  // fields keep the native editing menu (cut/copy/paste), since the forms
  // have no other affordance for it. App context menus are unaffected:
  // preventDefault() here does not stop propagation, so their handlers still
  // run, and they call preventDefault() for their own area anyway. Capture
  // phase so an inner stopPropagation cannot let the native menu through.
  window.addEventListener('contextmenu', (ev) => {
    const t = ev.target;
    const editable = t instanceof HTMLElement
      && (t.isContentEditable || t instanceof HTMLTextAreaElement
          || (t instanceof HTMLInputElement
              && !/^(checkbox|radio|button|submit|reset|range|color|file|hidden)$/i.test(t.type)));
    if (!editable) ev.preventDefault();
  }, true);
  // The webview's own keys are browser chrome too, and a reload drops every
  // open tab. Capture phase for the same reason: no view, dialog or handler
  // lets one through. preventDefault() stops the webview only, so a focused
  // terminal still sends the key to the shell and F5 still lists the folders
  // of the file browser again (sftp.js).
  window.addEventListener('keydown', (ev) => { if (isWebviewKey(ev)) ev.preventDefault(); }, true);

  // How each dialog is dismissed, so Escape (topmost layer only) and a vault
  // lock can settle it without knowing what it holds. The dialogs that exist
  // only while a question is open (confirm, YOLO, the SFTP prompts) register
  // themselves when they open.
  registerModalCloser(el('vaultModal'), dismissVaultModal);
  registerModalCloser(el('modalBackdrop'), closeKeyModal);
  registerModalCloser(el('serverModal'), closeServerModal);
  registerModalCloser(el('deployModal'), closeDeploySheet);
  registerModalCloser(el('paletteModal'), closePalette);
  registerModalCloser(el('pickerModal'), closeCategoryPicker);
  registerModalCloser(el('promptModal'), closePrompt);
  registerModalCloser(el('connectPwModal'), () => closeConnectPwModal(null));
  registerModalCloser(el('puttyImportModal'), closePuttyImport);

  // nav
  for (const b of document.querySelectorAll('.nav-item')) {
    b.addEventListener('click', () => (b.dataset.view === 'connect' ? toggleServers() : switchView(b.dataset.view)));
  }
  el('terminalBody').addEventListener('contextmenu', (ev) => {
    if (!state.activeTabId) return;
    ev.preventDefault();
    openTerminalContextMenu(ev.clientX, ev.clientY, state.activeTabId);
  });

  // topbar + vault control
  el('paletteBtn').addEventListener('click', () => openPalette());
  el('vaultStatus').addEventListener('click', (ev) => openVaultMenu(ev.currentTarget));

  // vault modal
  el('vaultPrimary').addEventListener('click', submitVaultModal);
  el('vaultCancelBtn').addEventListener('click', dismissVaultModal);
  for (const id of ['vaultPassword', 'vaultPasswordConfirm', 'vaultPasswordCurrent']) {
    el(id).addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') submitVaultModal();
    });
  }

  // keys view
  el('newKeyBtn').addEventListener('click', openKeyModal);
  const emptyNew = el('emptyNewBtn');
  if (emptyNew) {
    emptyNew.addEventListener('click', openKeyModal);
    lockGate(emptyNew, 'keys');
  }
  // The locked card's own way on: the dialog that unlocks - or creates - it.
  el('emptyUnlockBtn').addEventListener('click', () => requestVaultModal(state.hasVault ? 'unlock' : 'create'));
  el('searchInput').addEventListener('input', renderKeyList);
  el('typeFilter').addEventListener('change', renderKeyList);
  el('catAddRootBtn').addEventListener('click', () => addCategoryPrompt(null));
  lockGate(el('catAddRootBtn'), 'categories');
  // The category drawer (narrow window): its toggles, and a category chosen in
  // it closes it - the list it filters is what the user wants to see next.
  for (const b of document.querySelectorAll('.cat-drawer-btn')) {
    b.addEventListener('click', () => setCatDrawer(!catDrawerOpen()));
  }
  el('catTree').addEventListener('click', (ev) => {
    if (!catDrawerOpen() || !ev.target.closest('.cat-node') || ev.target.closest('.cat-chevron, .cat-actions-btn')) return;
    setCatDrawer(false, { focusButton: true });
  });
  el('catTree').addEventListener('keydown', (ev) => {
    if (!catDrawerOpen() || (ev.key !== 'Enter' && ev.key !== ' ')) return;
    if (ev.target.classList && ev.target.classList.contains('cat-node')) setCatDrawer(false, { focusButton: true });
  });
  // Focus leaving the drawer closes it: whatever took the focus would
  // otherwise sit under it (WCAG 2.4.11). Not focus moving into a menu or a
  // dialog the drawer opened, onto its own toggle, or out of the window (no
  // relatedTarget).
  el('catPanel').addEventListener('focusout', (ev) => {
    const to = ev.relatedTarget;
    if (!catDrawerOpen() || !to || el('catPanel').contains(to)) return;
    if (to.closest && to.closest('.cat-drawer-btn, .ctx-menu, .modal-backdrop')) return;
    setCatDrawer(false);
  });

  // selection actions (what used to be the Deploy view's entry point)
  el('selDeployBtn').addEventListener('click', openDeploySheet);
  el('selDeleteBtn').addEventListener('click', deleteSelectedKeys);
  el('selClearBtn').innerHTML = ico('x');
  el('selClearBtn').addEventListener('click', () => {
    state.deploySelected.clear();
    renderKeyList();
    updateSelectionHint();
  });
  el('selCategoryBtn').addEventListener('click', () => {
    const ids = [...state.deploySelected];
    if (!ids.length) return;
    openCategoryPicker({
      title: 'Add ' + ids.length + ' key(s) to categories',
      initial: [],
      onSave: async (catIds) => {
        if (!catIds.length) return;
        // Each key's audit warning, once per text (several keys, one cause).
        const warned = new Set();
        try {
          for (const keyId of ids) {
            const merged = [...new Set([...(state.keyCategories[keyId] || []), ...catIds])];
            const r = await call('key_set_categories', { keyId, categoryIds: merged });
            if (r && r.warning) warned.add(String(r.warning));
          }
          await loadKeys();
          toast('Categories updated.', 'ok');
        } catch (e) { toast(errText(e), 'err'); }
        for (const w of warned) toast(w, 'warn');
      },
    });
  });

  // detail pane tabs + export
  for (const b of document.querySelectorAll('.detail-tab')) {
    b.addEventListener('click', () => showDetailTab(b.dataset.detailTab));
  }
  // Tab groups and radio groups are one tab stop each; arrows move within
  // them (A1-36). Shell/Files/Split only moves the focus: opening Files
  // starts the SFTP subsystem, so Enter/Space decide.
  wireRovingGroup(document.querySelector('.detail-tabs'), '.detail-tab');
  wireRovingGroup(document.querySelector('#modalBackdrop .tabs'), '.tab');
  wireRovingGroup(document.querySelector('#serverModal .auth-method-row'), '.seg-btn');
  wireRovingGroup(el('termModeSeg'), '.seg-btn', true);
  el('detailCopyFprBtn').innerHTML = ico('copy');
  el('detailCopyFprBtn').addEventListener('click', async () => {
    const ok = await copyText(el('detailFingerprint').textContent || '');
    toast(ok ? 'Fingerprint copied.' : 'Clipboard unavailable.', ok ? 'ok' : 'err');
  });
  el('detailConnectBtn').addEventListener('click', (ev) => {
    const k = state.keys.find(x => x.id === state.selectedId);
    if (!k) return;
    const r = ev.currentTarget.getBoundingClientRect();
    openKeyConnectMenu(r.left, r.bottom + 4, k);
  });

  // deploy sheet
  el('deployModal').addEventListener('click', (ev) => {
    if (ev.target === el('deployModal')) closeDeploySheet();
  });
  for (const b of el('deployModal').querySelectorAll('[data-close]')) {
    b.addEventListener('click', closeDeploySheet);
  }
  // Live preview: the old one stayed empty until you pressed a Preview button,
  // so the first answer to "what will this write?" was nothing. It is the
  // backend's own plan now (R3), asked again as the fields change.
  for (const id of ['cfgHost', 'cfgHostname', 'cfgUser', 'cfgPort']) {
    el(id).addEventListener('input', scheduleDeployPreview);
  }
  el('strictHostKeyToggle').addEventListener('change', previewConfig);
  el('keyPassphraseToggle').addEventListener('change', syncDeployRegisterToggle);
  el('copyIncludeBtn').addEventListener('click', copyIncludeLine);

  // command palette
  el('paletteModal').addEventListener('click', (ev) => {
    if (ev.target === el('paletteModal')) closePalette();
  });
  el('paletteInput').addEventListener('input', (ev) => { paletteActive = 0; renderPalette(ev.target.value); });
  el('paletteInput').addEventListener('keydown', (ev) => {
    if (ev.key === 'ArrowDown') { ev.preventDefault(); movePaletteActive(1); }
    else if (ev.key === 'ArrowUp') { ev.preventDefault(); movePaletteActive(-1); }
    else if (ev.key === 'Enter') { ev.preventDefault(); runPaletteItem(paletteActive, ev.ctrlKey || ev.metaKey); }
  });

  // settings section rail
  for (const b of document.querySelectorAll('.settings-nav-item')) {
    b.addEventListener('click', () => showSettingsSection(b.dataset.section));
  }

  el('detailRenameBtn').addEventListener('click', () => {
    if (!state.selectedId) return;
    const k = state.keys.find(x => x.id === state.selectedId);
    if (!k) return;
    // Deploy names the key file after it, and uses it as the Host alias when
    // the sheet's own alias field is left blank (R3) - not always, as this said.
    promptModal('Rename key', 'New name (no spaces - a deploy names the key file after it, and uses it as the Host alias when none is given):', k.name, async (name) => {
      const next = (name || '').trim();
      if (!next || next === k.name) return;
      try {
        const r = await call('key_rename', { id: k.id, name: next });
        await loadKeys();
        selectKey(k.id);
        toast('Key renamed.', 'ok');
        showAuditWarning(r);
      } catch (e) { toast(errText(e), 'err'); }
    });
  });
  el('detailCopyPublicBtn').addEventListener('click', copyPublic);
  el('detailDeleteBtn').addEventListener('click', deleteSelected);
  el('detailUndeployBtn').addEventListener('click', undeploySelected);
  el('detailExportBtn').addEventListener('click', exportSelected);
  el('selectAllKeys').addEventListener('change', toggleSelectAllShown);

  // new-key modal: category field
  const wireNewKeyCategories = (chipEl, btnEl, getCurrent, setCurrent) => {
    // The chip's x removes it from the choice AND from the screen; it used to
    // update only the choice, so a removed chip stayed on show.
    const render = () => renderCategoryChips(chipEl, getCurrent(), { removable: true, onRemove: (id) => { setCurrent(getCurrent().filter(x => x !== id)); render(); } });
    btnEl.addEventListener('click', () => openCategoryPicker({
      title: 'Assign categories',
      scope: 'key',
      initial: getCurrent(),
      onSave: (ids) => { setCurrent(ids); render(); },
    }));
    render();
    return render;
  };
  const genPicker = el('genBrowseCategoriesBtn');
  const impPicker = el('importBrowseCategoriesBtn');
  if (genPicker && impPicker) {
    const store = { generate: [], import: [] };
    const renderGen = wireNewKeyCategories(el('genCategories'), genPicker, () => store.generate, (v) => { store.generate = v; });
    const renderImp = wireNewKeyCategories(el('importCategories'), impPicker, () => store.import, (v) => { store.import = v; });
    // expose for submitKeyModal
    state._pendingGenerateCategories = () => store.generate;
    state._pendingImportCategories = () => store.import;
    // openKeyModal starts both tabs from the same choice (A2-37 / A5-42).
    state._resetPendingKeyCategories = (ids) => {
      store.generate = [...ids];
      store.import = [...ids];
      renderGen();
      renderImp();
    };
  }

  // key modal
  el('modalBackdrop').addEventListener('click', (ev) => {
    if (ev.target === el('modalBackdrop')) closeKeyModal();
  });
  for (const b of document.querySelectorAll('#modalBackdrop [data-close]')) {
    b.addEventListener('click', closeKeyModal);
  }
  for (const b of document.querySelectorAll('.tab')) {
    b.addEventListener('click', () => switchTab(b.dataset.tab));
  }
  el('modalPrimary').addEventListener('click', submitKeyModal);
  // Enter in a single-line field creates/imports, like the server form and
  // every other dialog here (A5-15). Not in the pasted key (a textarea, where
  // Enter is a new line), a checkbox or a select.
  el('modalBackdrop').addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' || e.isComposing) return;
    const t = e.target;
    if (!(t instanceof HTMLInputElement) || t.type === 'checkbox') return;
    e.preventDefault();
    submitKeyModal();
  });
  el('genType').addEventListener('change', onGenTypeChange);
  el('importBrowseBtn').addEventListener('click', browseForImport);
  // The format message follows the pasted text: it shows as soon as a key in
  // a format the vault cannot import is pasted, and goes when it is replaced.
  el('importPem').addEventListener('input', () => showImportFormatMsg(unsupportedImportMessage(el('importPem').value)));

  // deploy sheet actions (Preview is gone - the preview is always live now)
  el('deployConfigBtn').addEventListener('click', deployConfig);
  el('copyConfigBtn').addEventListener('click', copyConfig);

  // vault actions, now in Settings rather than the corner of every view
  el('lockBtn').addEventListener('click', lockFromUser);
  lockGate(el('lockBtn'), 'lock');
  // Changing the password needs an unlocked vault; otherwise the useful dialog
  // is the one that unlocks (or creates) it.
  el('changePasswordBtn').addEventListener('click', () =>
    requestVaultModal(state.unlocked ? 'change' : (state.hasVault ? 'unlock' : 'create')));

  // bitwarden sync (settings view)
  el('bwSaveBtn').addEventListener('click', () => {
    if (!state.unlocked) { toast('Unlock the vault first.', 'err'); return; }
    saveBitwardenConfig();
  });
  el('bwTestBtn').addEventListener('click', () => {
    if (!state.unlocked) { toast('Unlock the vault first.', 'err'); return; }
    bwTest();
  });
  el('bwSyncNowBtn').addEventListener('click', () => {
    if (!state.unlocked) { toast('Unlock the vault first.', 'err'); return; }
    bwSyncNow();
  });
  // All three read or write the vault: disabled while it is locked, saying
  // why, like the neighbours (A6-08) - they used to answer a click with an
  // error toast.
  for (const id of ['bwSaveBtn', 'bwTestBtn', 'bwSyncNowBtn']) lockGate(el(id), 'bitwarden');
  // Asks the backend's native question again for a destination not allowed.
  el('bwAllowBtn').addEventListener('click', bwAllowSync);
  lockGate(el('bwAllowBtn'), 'bitwardenAllow');

  // backup & restore (Settings)
  el('backupExportBtn').addEventListener('click', backupCreate);
  el('backupImportBtn').addEventListener('click', backupRestore);
  lockGate(el('backupExportBtn'), 'backup');
  lockGate(el('backupImportBtn'), 'backup');

  // audit log (Settings)
  el('auditExportBtn').addEventListener('click', auditExport);
  el('auditClearBtn').addEventListener('click', auditClear);
  lockGate(el('auditClearBtn'), 'audit');
  el('auditEventFilter').addEventListener('change', renderAuditRows);
  el('auditTextFilter').addEventListener('input', renderAuditRows);
  el('auditMoreBtn').addEventListener('click', (ev) => withBusy(ev.currentTarget, 'Loading…', () => {
    auditLimit = Math.min(AUDIT_RETENTION, auditLimit + AUDIT_PAGE);
    return loadAudit();
  }));

  // picker modal
  el('pickerCloseBtn').addEventListener('click', closeCategoryPicker);
  el('pickerCancelBtn').addEventListener('click', closeCategoryPicker);
  el('pickerSaveBtn').addEventListener('click', () => {
    const cb = state.pickerCallback;
    const ids = [...state.pickerSelected];
    closeCategoryPicker();
    if (cb) cb(ids);
  });
  el('pickerSearch').addEventListener('input', (e) => {
    state.pickerActive = -1;
    renderPickerTree(e.target.value);
  });
  el('pickerSearch').addEventListener('keydown', (e) => {
    const rows = [...el('pickerTree').querySelectorAll('.picker-row[role="option"]')];
    // Escape is not handled here: the central modal handler closes the picker
    // (and only the picker, even when it sits on top of the host/key form).
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (!rows.length) return;
      const delta = e.key === 'ArrowDown' ? 1 : -1;
      // From the search box (nothing highlighted yet, -1) Up goes to the last
      // row and Down to the first; the modulo alone made Up land on the
      // second-to-last (A2-36).
      state.pickerActive = state.pickerActive < 0
        ? (delta < 0 ? rows.length - 1 : 0)
        : (state.pickerActive + delta + rows.length) % rows.length;
      renderPickerTree(el('pickerSearch').value);
      el('pickerTree').querySelector(`[data-index="${state.pickerActive}"]`)?.scrollIntoView({ block: 'nearest' });
      return;
    }
    if ((e.key === 'Enter' || e.key === ' ') && state.pickerActive >= 0 && rows[state.pickerActive]) {
      e.preventDefault();
      pickerToggle(rows[state.pickerActive].dataset.id);
    }
  });
  el('pickerModal').addEventListener('click', (e) => {
    if (e.target === el('pickerModal')) closeCategoryPicker();
  });

  // prompt modal
  el('promptCancelBtn').addEventListener('click', closePrompt);
  el('promptOkBtn').addEventListener('click', () => {
    // A secret (the backup password) is handed over exactly as typed.
    const raw = el('promptInput').value;
    const exact = state.promptExact;
    const v = exact ? (raw === exact.shown ? exact.initial : raw) : state.promptSecret ? raw : raw.trim();
    const cb = state.promptCallback;
    closePrompt();
    if (cb) cb(v);
  });
  el('promptInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); el('promptOkBtn').click(); }
  });
  el('promptModal').addEventListener('click', (e) => {
    if (e.target === el('promptModal')) closePrompt();
  });

  // keyboard: Ctrl/Cmd shortcuts. Escape on a DIALOG is the central modal
  // handler's job (capture phase, topmost layer only, wherever focus is);
  // what is left here is the terminal-maximize toggle, and only when nothing
  // is open on top of it.
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') {
      if (modalStack.length || ev.isComposing) return;
      if (catDrawerOpen()) { setCatDrawer(false, { focusButton: true }); return; }
      if (serverDrawerOpen()) { setServerDrawer(false, { restoreFocus: true }); return; }
      if (el('app').classList.contains('term-max')) toggleTermMax();
      return;
    }
    // With a dialog open, the chords below would act on the page behind it:
    // Ctrl+N flipped the create-vault dialog to Unlock and wiped the typed
    // password, Ctrl+2 switched views under it, Ctrl+K stacked a palette over
    // it. Only Ctrl+L stays live (locking closes every dialog anyway).
    const dialogOpen = modalStack.length > 0;
    const onTabs = tabKey(ev);
    if (onTabs) {
      // Not where no tab is on the screen, nor while something is dragged from the one in front.
      if (dialogOpen || pointerDrag || state.view !== 'connect') return;
      ev.preventDefault();
      if (!ev.repeat) (onTabs.go ? stepSessionTab : shiftSessionTab)(onTabs.go || onTabs.move);
      return;
    }
    // Ctrl+Shift+1/2/3 switch the session surface (Shell/Files/Split) - the
    // mode buttons' tooltips advertise these. Must be handled BEFORE the
    // Ctrl+Shift-rejecting branch below, and only when a session surface is
    // actually active. Matched on the PHYSICAL key (ev.code): with Shift held,
    // ev.key is the shifted character - ! @ # on a US keyboard, other
    // symbols elsewhere - so comparing it with digits never fired (A8-18).
    const surfaceMode = { Digit1: 'ssh', Digit2: 'sftp', Digit3: 'split' }[ev.code];
    if ((ev.ctrlKey || ev.metaKey) && ev.shiftKey && !ev.altKey && surfaceMode) {
      if (dialogOpen) return;
      const view = el('view-connect');
      if (view && !view.hidden && state.activeTabId) {
        const mode = surfaceMode;
        if (typeof window.setSessionMode === 'function') {
          window.setSessionMode(mode);
          ev.preventDefault();
        }
      }
      return;
    }
    // Ctrl+Shift+M maximizes the terminal and restores it (A5-44). The hint
    // used to say Escape, which a focused terminal sends to the shell instead;
    // terminal.js lets this chord through, so it works wherever the focus is.
    if ((ev.ctrlKey || ev.metaKey) && ev.shiftKey && !ev.altKey && ev.code === 'KeyM') {
      if (dialogOpen) return;
      if (state.view === 'connect' || el('app').classList.contains('term-max')) {
        ev.preventDefault();
        toggleTermMax();
      }
      return;
    }
    // Ctrl+Shift+N: Quick connect (INTEGRATION-SPEC section 6).
    if ((ev.ctrlKey || ev.metaKey) && ev.shiftKey && !ev.altKey && ev.code === 'KeyN') {
      if (dialogOpen) return;
      ev.preventDefault();
      if (!state.unlocked) { lockGateOpen('quick'); return; }
      switchView('connect').then(() => openQuickConnect());
      return;
    }
    if (!(ev.ctrlKey || ev.metaKey) || ev.altKey || ev.shiftKey) return;
    const k = ev.key.toLowerCase();
    // Only a real press counts: a second Ctrl+L or Ctrl+Q is the yes of its
    // question (confirmLiveWork), and a key held for half a second repeats,
    // so holding it answered its own question - locking or quitting, live
    // sessions and all, unasked.
    if ((k === 'l' || k === 'q') && ev.repeat) { ev.preventDefault(); return; }
    if (k === 'l') { ev.preventDefault(); lockFromUser(); return; }
    // Quit (R11). Like Ctrl+L it works with a dialog open; in a focused
    // terminal Ctrl+Q stays the shell's (XON) and never gets here.
    if (k === 'q') { ev.preventDefault(); quitApp(); return; }
    if (dialogOpen) return;
    if (k === '1') { switchView('keys'); ev.preventDefault(); }
    else if (k === '2') { toggleServers(); ev.preventDefault(); }
    else if (k === '3') { switchView('settings'); ev.preventDefault(); }
    else if (k === ',') { switchView('settings'); ev.preventDefault(); }
    else if (k === 'k') { ev.preventDefault(); openPalette(); }
    else if (k === 'n') {
      ev.preventDefault();
      if (state.unlocked) openKeyModal();
      else {
        // A first run has no vault to unlock: ask for the dialog that exists.
        requestVaultModal(state.hasVault ? 'unlock' : 'create');
        toast(state.hasVault ? 'Unlock the vault first.' : 'Create a vault first.', 'info');
      }
    }
  });

  // The tray's Lock: the backend has locked the vault already when this
  // arrives, so the page only follows - no question (the window may be
  // hidden, where no one would see one) and no vault_lock of its own, which
  // locked the locked vault again.
  listen('vault-lock-requested', async () => {
    try { await refreshVaultStatus(); } catch (e) { /* the next status poll catches up */ }
  });

  // The first X-close of a run hides the window to the tray (R11 / A5-24).
  // The notice stays until dismissed: the window is hidden when it arrives,
  // so a timed toast would be gone before anyone came back to read it.
  listen('window-hidden-to-tray', () => {
    if (trayNoticeShown) return;
    trayNoticeShown = true;
    toast('SSHSpan keeps running in the tray - Quit from the tray or Ctrl+Q', 'info', { sticky: true });
  });

  // Transfers, for the lock and quit questions (A5-09).
  listen('sftp-queue', onQueueEvent);

  // An sshspan:// link reached the backend (validated there): take it.
  listen('handoff-received', () => { pullHandoff(); });

  // The backend idle watchdog locked the vault without us (nothing arrived
  // for autoLockMinutes). The renderer would otherwise find out at the next
  // 10 s poll, leaving keys and sessions on screen for up to that long.
  listen('vault-locked-by-watchdog', async () => {
    const wasUnlocked = state.unlocked;
    try { await refreshVaultStatus(); } catch (e) { return; }
    if (wasUnlocked && !state.unlocked) toast('Vault auto-locked after inactivity.', 'info');
  });

  // The tab strip has no scroll bar in Files and Split: the wheel moves it
  // sideways.
  el('termTabs').addEventListener('wheel', (ev) => { if (!ev.deltaX) el('termTabs').scrollLeft += ev.deltaY; }, { passive: true });
  new ResizeObserver(showActiveTab).observe(el('termTabs'));

  // The "+" tab-strip chip: show the server list so the user can pick (or
  // add) the host for a new session. It previously had no handler at all -
  // hover styles and a title promising an action, doing nothing.
  // On the Servers view it did nothing visible; the list is where a server is
  // picked, so the keyboard goes there (the terminal's own layout first, when
  // maximized hides the list).
  const termAddBtn = el('termTabAdd');
  if (termAddBtn) termAddBtn.addEventListener('click', async () => {
    if (el('app').classList.contains('term-max')) toggleTermMax();
    await switchView('connect');
    setServerDrawer(true);
    if (!modalStack.length) el('serverSearch').focus();
  });

  // ─── Connect view wiring ────────────────────────────────────────────────
  el('serverNewBtn').addEventListener('click', () => openServerModal({}));
  el('serverQuickBtn').addEventListener('click', () => openQuickConnect());
  lockGate(el('serverQuickBtn'), 'quick');
  registerModalCloser(el('quickModal'), closeQuickConnect);
  for (const b of el('quickModal').querySelectorAll('[data-close]')) b.addEventListener('click', closeQuickConnect);
  el('quickModal').addEventListener('click', (ev) => { if (ev.target === el('quickModal')) closeQuickConnect(); });
  for (const b of document.querySelectorAll('#qcAuthSeg .seg-btn')) b.addEventListener('click', () => setQuickAuth(b.dataset.qauth));
  wireRovingGroup(el('qcAuthSeg'), '.seg-btn', true);
  el('qcSave').addEventListener('change', syncQuickSave);
  el('qcConnectBtn').addEventListener('click', submitQuickConnect);
  el('qcOpenSavedBtn').addEventListener('click', quickOpenSaved);
  el('quickModal').addEventListener('keydown', (ev) => {
    if (ev.key !== 'Enter' || ev.isComposing || ev.target.tagName === 'BUTTON' || ev.target.tagName === 'SELECT') return;
    ev.preventDefault();
    submitQuickConnect();
  });
  el('qcBrowsePemBtn').addEventListener('click', async () => {
    // A path only: the file is not read here.
    try {
      const r = await call('system_pick_file_path', { title: 'Select .pem file' });
      if (r && !r.canceled) el('qcPemPath').value = r.path;
    } catch (e) { toast(errText(e), 'err'); }
  });
  el('qcBrowseCategoryBtn').addEventListener('click', () => {
    openCategoryPicker({
      title: 'Server category', scope: 'host', single: true,
      initial: quickDialog.category ? [quickDialog.category] : [],
      onSave: (ids) => { quickDialog.category = ids[0] || null; renderQuickCategory(); },
    });
  });
  registerModalCloser(el('pmxImportModal'), closePmxImport);
  for (const b of el('pmxImportModal').querySelectorAll('[data-close]')) b.addEventListener('click', closePmxImport);
  el('pmxImportModal').addEventListener('click', (ev) => { if (ev.target === el('pmxImportModal')) closePmxImport(); });
  el('pmxImportBtn').addEventListener('click', importPmxRows);
  el('detailPmxBtn').addEventListener('click', () => {
    const k = state.keys.find((x) => x.id === state.selectedId);
    if (k) addKeyToPmxspan(k);
  });
  el('pmxRefreshBtn').addEventListener('click', () => loadIntegrations(true));
  el('pmxPickBtn').addEventListener('click', async () => {
    if (!lockGateOpen('settings')) return;
    try {
      const r = await call('pmxspan_pick_path');
      if (r && !r.canceled) toast('PMXSpan path set.', 'ok');
    } catch (e) { toast(errSpelled(e), 'err'); }
    loadIntegrations(true);
  });
  lockGate(el('pmxPickBtn'), 'settings');
  el('pmxClearBtn').addEventListener('click', async () => {
    if (!lockGateOpen('settings')) return;
    try { await call('pmxspan_clear_path'); } catch (e) { toast(errText(e), 'err'); }
    loadIntegrations(true);
  });
  el('deepLinkToggle').addEventListener('change', async (ev) => {
    const on = ev.target.checked;
    try {
      const r = await call('deep_link_set_registered', { on });
      const warning = warningSpelled(r);
      if (warning) toast(warning, 'warn');
      else toast(on ? 'sshspan:// links are registered on this computer.' : 'sshspan:// links are no longer registered.', 'ok');
    } catch (e) { toast(errText(e), 'err'); ev.target.checked = !on; }
  });
  el('serverImportBtn').addEventListener('click', (ev) => importFromSshConfig(ev.currentTarget));
  lockGate(el('serverImportBtn'), 'sshconfig');
  el('serverPuttyBtn').addEventListener('click', () => openPuttyImport());
  lockGate(el('serverPuttyBtn'), 'putty');
  puttyDialog.label = el('puttyImportBtnLabel');
  el('puttyImportBtn').addEventListener('click', () => importPuttySessions());
  el('puttyFillBtn').addEventListener('click', fillPuttyUsernames);
  el('puttyFillInput').addEventListener('keydown', (ev) => {
    if (ev.key !== 'Enter' || ev.isComposing) return;
    ev.preventDefault();
    fillPuttyUsernames();
  });
  for (const b of el('puttyImportModal').querySelectorAll('[data-close]')) {
    b.addEventListener('click', closePuttyImport);
  }
  el('puttyImportModal').addEventListener('click', (ev) => {
    if (ev.target === el('puttyImportModal')) closePuttyImport();
  });
  el('serverSearch').addEventListener('input', renderServerList);
  el('serverSearch').addEventListener('keydown', (ev) => {
    if (ev.key !== 'Escape' || !ev.target.value) return;
    ev.preventDefault();
    ev.stopPropagation();
    ev.target.value = '';
    renderServerList();
  });
  el('termDisconnectBtn').addEventListener('click', disconnectActiveTab);
  const termMaxBtn = el('termMaxBtn');
  if (termMaxBtn) termMaxBtn.addEventListener('click', toggleTermMax);
  // The header's buttons act on what it shows (A2-44 / A3-10): Reconnect
  // reconnects the active tab - it connected the list selection, in a new
  // tab, which could be another host than the one the header named. With no
  // tab the same button is Connect, for the selected server.
  el('termReconnectBtn').addEventListener('click', () => {
    if (state.sessions.has(state.activeTabId)) { reconnectActiveTab(); return; }
    const srv = currentSelectedServer();
    if (srv) openSessionTab(srv);
  });
  el('termTestBtn').addEventListener('click', () => testSelectedServer(headServer()));
  el('termCancelBtn').addEventListener('click', cancelActiveConnect);
  const assistantToggleBtn = el('assistantToggleBtn');
  if (assistantToggleBtn) assistantToggleBtn.addEventListener('click', () => {
    if (typeof window.assistantToggle === 'function') window.assistantToggle();
    else toast('The assistant is still loading - try again in a moment.', 'err');
  });
  const modeSeg = el('termModeSeg');
  if (modeSeg) {
    for (const b of modeSeg.querySelectorAll('.seg-btn')) {
      b.addEventListener('click', () => {
        if (typeof window.setSessionMode === 'function') window.setSessionMode(b.dataset.mode);
        else toast('The file browser is still loading - try again in a moment.', 'err');
      });
    }
  }
  el('keyPassphraseToggle')?.addEventListener('change', (ev) => {
    const input = el('keyPassphraseInput');
    if (input) input.hidden = !ev.target.checked;
  });
  for (const b of document.querySelectorAll('#serverModal [data-close]')) {
    b.addEventListener('click', closeServerModal);
  }
  el('serverModal').addEventListener('click', (e) => {
    if (e.target === el('serverModal')) closeServerModal();
  });
  // Scoped to the server modal: '.seg-btn' alone also matches the Shell /
  // Files / Split view switch, and those buttons carry data-mode, not
  // data-auth - so every click on them called setConnectAuthMethod(undefined),
  // which lit up all three and corrupted the modal's auth state.
  for (const b of document.querySelectorAll('#serverModal .seg-btn')) {
    b.addEventListener('click', () => setConnectAuthMethod(b.dataset.auth));
  }
  el('srvBrowsePemBtn').addEventListener('click', async () => {
    // A path only: the file is not read. system_select_file read the private
    // key and shipped its text into this window just to fill in a path
    // (A6-04 / A2-19).
    try {
      const r = await call('system_pick_file_path', { title: 'Select .pem file' });
      if (r && !r.canceled) { el('srvPemPath').value = r.path; el('srvPemPath').title = r.path; }
    } catch (e) { toast(errText(e), 'err'); }
  });
  // A long path is cut off in the field; its tooltip has all of it (A1-21).
  el('srvPemPath').addEventListener('input', () => { el('srvPemPath').title = el('srvPemPath').value; });
  // "Remove saved password" is a toggle: pressed, Save removes it (A5-03).
  el('srvClearPwBtn').addEventListener('click', () => {
    state._clearSavedPw = !state._clearSavedPw;
    paintSavedPasswordRow();
  });
  // The fields a saved password is bound to: the row says at once when it is
  // needed again, and a typed password answers the question.
  for (const id of ['srvHost', 'srvPort', 'srvUser']) el(id).addEventListener('input', paintSavedPasswordRow);
  el('srvPassword').addEventListener('input', () => showFieldMessage('srvPwMsg', ''));
  // A port refused on Save is checked again as it is corrected (A5-30).
  el('srvPort').addEventListener('input', () => {
    if (el('srvPort').getAttribute('aria-invalid') !== 'true') return;
    if (!serverPortFrom(el('srvPort').value).error) {
      showFieldMessage('srvPortMsg', '');
      el('srvPort').removeAttribute('aria-invalid');
    }
  });
  el('srvSaveBtn').addEventListener('click', submitServerModal);
  // Enter submits from any single-line field in the host form, the way a real
  // <form> would - this dialog is filled in dozens of times and previously
  // required reaching for the mouse. Textareas and the segmented auth buttons
  // are excluded so Enter keeps its normal meaning there.
  el('serverModal').addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' || e.isComposing) return;
    const t = e.target;
    if (!(t instanceof HTMLInputElement) || t.type === 'checkbox') return;
    e.preventDefault();
    submitServerModal();
  });
  el('srvBrowseCategoryBtn').addEventListener('click', () => {
    openCategoryPicker({
      title: 'Server category',
      scope: 'host',
      initial: state._pendingServerCategory ? [state._pendingServerCategory] : [],
      single: true,
      onSave: (ids) => {
        state._pendingServerCategory = ids[0] || null;
        renderServerCategoryChips();
      },
    });
  });

  // Connect password modal
  el('connectPwOkBtn').addEventListener('click', () => {
    closeConnectPwModal(el('connectPwInput').value || '');
  });
  el('connectPwCancelBtn').addEventListener('click', () => closeConnectPwModal(null));
  el('connectPwInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); el('connectPwOkBtn').click(); }
  });
  el('connectPwModal').addEventListener('click', (e) => {
    if (e.target === el('connectPwModal')) closeConnectPwModal(null);
  });
}

/// The tray notice is shown once per run (the backend sends its event once,
/// and this does not trust that alone).
let trayNoticeShown = false;

/// The number of the last sftp-queue event that was used, by job id, and of the
/// newest one with the whole list.
const queueEventSeqs = new Map();
let queueListSeq = 0;

/// The jobs of an sftp-queue event, without those a newer event has told of. An
/// older one can arrive last (QueueEvent in sftp/queue.rs), and its state would
/// then stay. Drop the jobs that are gone after it (queueJobGone).
function queueEventJobs(ev) {
  const { seq = 0, all, jobs } = (ev && ev.payload) || {};
  if (all) queueListSeq = Math.max(queueListSeq, seq);
  return arrayOrEmpty(jobs).filter((j) => {
    if (!j || seq < queueEventSeqs.get(j.id)) return false;
    queueEventSeqs.set(j.id, seq);
    return true;
  });
}

/// Whether a job was cleared: the newest whole list is without it.
function queueJobGone(id) {
  return queueEventSeqs.get(id) < queueListSeq;
}

/// Transfer states as the queue reports them, by job id (sftp-queue events
/// carry every job or some), for the lock and quit questions. sftp.js
/// keeps its own copy for its panel, which exists only once a file browser
/// was opened. 'waits': paused until its lost connection is back. 'asking': it waits for the
/// user's answer.
const transferStates = new Map();

function onQueueEvent(ev) {
  for (const j of queueEventJobs(ev)) {
    if (j.id !== undefined) transferStates.set(j.id, j.waits ? 'waits' : j.state);
  }
  for (const id of transferStates.keys()) if (queueJobGone(id)) transferStates.delete(id);
  if (transfersMissed && state.unlocked && ev.payload.all) sayTransfersAfterLock();
}

/// How many transfers are in one of these states.
const transfersIn = (...states) => [...transferStates.values()].filter((s) => states.includes(s)).length;

/// Whether transfers go on when the vault locks: a setting, on unless it was switched off.
const transfersGoOnLocked = () => state.settings?.sftpRunWhileLocked !== 'false';

/// How many transfers a lock would pause.
const pausedByLock = () => (transfersGoOnLocked() ? 0 : transfersIn('active', 'queued', 'waits', 'asking'));

/// "3 file transfers go on", or '' when none would run behind a lock.
function goOnText() {
  const n = transfersGoOnLocked() ? transfersIn('active', 'queued') : 0;
  return n ? plural(n, 'file transfer') + (n === 1 ? ' goes on' : ' go on') : '';
}

/// What a quit or an update would end, or a lock (`locking`), in words - "closes 2 live
/// SSH sessions and pauses 1 transfer" - or '' when nothing is running.
function liveWorkText(locking) {
  let sessions = 0;
  for (const tabId of state.sessions.keys()) {
    if (window.tabSessionLive && window.tabSessionLive(tabId)) sessions += 1;
  }
  const transfers = locking ? pausedByLock()
    : state.unlocked ? transfersIn('active', 'queued', 'waits', 'asking') : state.filesLeft + state.filesWaiting + state.filesAsking;
  const parts = [];
  if (sessions) parts.push('closes ' + plural(sessions, 'live SSH session'));
  if (transfers) parts.push('pauses ' + plural(transfers, 'transfer'));
  return parts.join(' and ');
}

/// The lock or quit question while it is open: { kind, settle } - settle is
/// confirmModal's answer function for that very question.
let liveWorkQuestion = null;

/// A question about ending live work - kind 'lock' or 'quit'. The same chord
/// again while its question is open is the answer yes: Ctrl+L
/// twice locks, Ctrl+Q twice quits; that second call resolves null and leaves
/// the work to the first. Otherwise one question at a time (confirmModal): a
/// confirmation still open is answered "no" first - the lock or quit is what
/// the user asked for now. The lock question has Lock focused (locking is the
/// safe answer); the quit question keeps Cancel focused.
function confirmLiveWork(kind, title, message, okLabel) {
  const open = !!confirmPending && !el('confirmModal').hidden;
  if (open && liveWorkQuestion && liveWorkQuestion.kind === kind && liveWorkQuestion.settle === confirmPending) {
    confirmPending(true);
    return Promise.resolve(null);
  }
  if (open) confirmPending(false);
  const asked = confirmModal(title, message, okLabel, kind === 'lock' ? { focusOk: true } : undefined);
  const question = { kind, settle: confirmPending };
  liveWorkQuestion = question;
  return asked.then((answer) => {
    if (liveWorkQuestion === question) liveWorkQuestion = null;
    return answer;
  });
}

/// A lock the user asked for in this window - the vault menu, Ctrl+L, the
/// palette, Settings. When it would end sessions, or pause transfers, it asks
/// first, naming them (A5-09, R2): Ctrl+L outside a terminal took them all
/// without a word. The tray's lock and the idle timer do not ask (the window
/// may be hidden; the idle lock warns a minute ahead).
function lockFromUser() {
  return lockNow({ ask: true });
}

/// Quit SSHSpan (R11): app_quit is the tray's Quit - the vault lock teardown,
/// then exit. Closing the window only hides it to the tray. With live work it
/// asks first, like a lock.
async function quitApp() {
  const work = liveWorkText();
  if (work) {
    const ok = await confirmLiveWork('quit', 'Quit SSHSpan?', 'Quitting ' + work + '.\n\nPress Ctrl+Q again to quit.', 'Quit');
    if (!ok) return; // no, or null: a second Ctrl+Q answered the first question
  }
  try {
    await call('app_quit');
  } catch (e) {
    toast(errText(e), 'err');
  }
}

/// Lock now. opts.ask: a lock from the user in this window (lockFromUser).
/// A vault that is locked already - by the tray, the watchdog, the idle
/// timer - is left as it is, without a word: Ctrl+L there used to lock it
/// again and say "Vault locked.".
async function lockNow(opts) {
  if (!state.unlocked) return;
  if (opts && opts.ask) {
    const work = liveWorkText(true);
    if (work) {
      const files = goOnText();
      const ok = await confirmLiveWork('lock', 'Lock the vault?', 'Locking ' + work + '.' + (files && ` ${files}.`) + '\n\nPress Ctrl+L again to lock.', 'Lock');
      if (!ok) return; // no, or null: a second Ctrl+L answered the first question
    }
    // Locked meanwhile (the tray, the watchdog): nothing left to do.
    if (!state.unlocked) return;
  }
  // Settle every open dialog BEFORE the round trip. Between the lock request
  // and the status refresh a pending "Confirm" could otherwise still be
  // clicked, and its action would run against a vault that is already locking.
  closeDialogsForLock();
  try {
    // { ok, alreadyLocked }: alreadyLocked - the tray was first - changes
    // nothing here; the vault is locked either way.
    await call('vault_lock');
    await refreshVaultStatus();
    toast('Vault locked.', 'ok');
  } catch (e) { toast(errText(e), 'err'); }
}

/// Everything that has to happen to the UI when the vault locks, however it
/// got locked (this window, the tray, the auto-lock timer, the backend
/// watchdog): settle and close every dialog, blank every secret field, stop
/// the idle timer.
function onVaultLocked() {
  transfersMissed = true;
  closeDialogsForLock();
  window.sftpQuestionForget?.();
  cancelAutoLockTimer();
}

/// The vault was locked, and the whole list of transfers has not come since. The queue
/// sends no event then, because its events carry paths: only how many files are left, wait
/// for a lost connection or ask the user comes, with vault_status.
let transfersMissed = false;

/// Until the next unlock. What a command of the file browser says behind the lock can have a
/// path in it, and it is not lost either: it is looked at then (sftpCall).
const unlockWaits = [];
const nextUnlock = () => new Promise((go) => unlockWaits.push(go));

/// These numbers in the unlock dialog.
function paintVaultFiles() {
  const line = el('vaultFiles');
  line.textContent = state.unlocked ? '' : [
    state.filesLeft && `Still transferring ${plural(state.filesLeft, 'file')}.`,
    state.filesWaiting && `Connection lost: ${plural(state.filesWaiting, 'file')} not transferred yet.`,
    state.filesAsking && `${filesAskText(state.filesAsking)}.`,
  ].filter(Boolean).join(' ');
  line.hidden = !line.textContent;
}

/// The first list after the unlock: say what cannot be seen, because the lock has closed
/// the tabs, and the list of transfers is in them.
function sayTransfersAfterLock() {
  transfersMissed = false;
  const [going, waiting] = [transfersIn('active', 'queued'), transfersIn('waits')];
  if (going) toast(`Still transferring ${plural(going, 'file')}. Open the files of any server for the list.`, 'info');
  if (waiting) toast(`Connection lost: ${plural(waiting, 'file')} not transferred yet. Connect to the server again to go on.`, 'warn', { sticky: true });
}

/// Close every open dialog through its own closer - its lock closer, where it
/// registered one - so a pending confirmation, connect-password prompt or
/// YOLO opt-in is answered "no" rather than left waiting for a click that
/// could now act on a sealed vault; topmost first. Then wipe the places a
/// secret can sit. The vault dialog itself is closed without being marked
/// dismissed: the unlock gate that follows must show.
function closeDialogsForLock() {
  // An open menu goes too: a category's Rename / Delete or a key's Connect,
  // over a tree and a list the lock empties. So does a drag, whose label can
  // be the name of a file.
  closeKeyConnectMenu();
  if (pointerDrag) pointerDrag.stop();
  // An import from PuTTY still saving stops too, its dialog open or already
  // closed: the loop below reaches open dialogs only.
  stopPuttyImportForLock();
  stopPmxImportForLock();
  const rank = (n) => modalStack.findIndex((m) => m.node === n);
  const open = [...document.querySelectorAll('.modal-backdrop')]
    .filter((n) => !n.hidden && n !== el('vaultModal'))
    .sort((a, b) => rank(b) - rank(a));
  for (const node of open) {
    const close = modalLockClosers.get(node) || modalClosers.get(node);
    try {
      if (close) close();
    } catch (e) {
      // The dialog is hidden below regardless, so the lock is not held up - but
      // whatever it was holding may not have been settled, so say so.
      console.warn('[sshspan] a dialog closer threw during the vault lock:', e);
    }
    node.hidden = true;
  }
  hideVaultModal();
  // A master-password change still running belongs to the vault that is
  // locking now: its dialog is gone, so its busy state must not carry over
  // to the unlock gate that follows (a disabled Cancel, "Re-encrypting…").
  releaseVaultSubmit();
  clearSensitiveInputs();
}

/// Every field that can hold a typed or pasted secret, whichever dialog or
/// settings row it belongs to: all password inputs (including the ones built
/// at runtime, like the Bitwarden master password), the pasted private key,
/// the deploy preview and the prompt field.
function clearSensitiveInputs() {
  // data-secret: a password field shown with its eye button is type=text
  // right now, and must be wiped (and masked again) all the same.
  for (const input of document.querySelectorAll('input[type="password"], input[data-secret]')) input.value = '';
  remaskSecrets(document);
  for (const id of ['importPem', 'configPreview', 'promptInput']) {
    const n = el(id);
    if (n) n.value = '';
  }
  resetImportFileHint();
}

// ─── show / hide for password fields ──────────────────────────────────────
//
// Every password field has an eye button that shows what was typed (A5-35):
// a master password with no recovery was otherwise chosen blind. Nothing about
// it is kept - a field is masked again when its dialog closes, the view
// changes or the vault locks - and data-secret marks it as a secret field
// whichever type it has at that moment.

function revealButtonFor(input) {
  const wrap = input && input.parentElement;
  return wrap && wrap.classList.contains('secret-field') ? wrap.querySelector('.reveal-btn') : null;
}

function paintRevealButton(btn, shown) {
  btn.setAttribute('aria-pressed', shown ? 'true' : 'false');
  btn.setAttribute('aria-label', shown ? 'Hide password' : 'Show password');
  btn.title = shown ? 'Hide' : 'Show';
  btn.innerHTML = ico(shown ? 'eye-off' : 'eye');
}

function setRevealed(input, shown) {
  input.type = shown ? 'text' : 'password';
  const btn = revealButtonFor(input);
  if (btn) paintRevealButton(btn, shown);
}

/// Put the eye button beside `input` (wrapping both in .secret-field). Once.
function addRevealToggle(input) {
  if (!input || !input.id || revealButtonFor(input)) return revealButtonFor(input);
  const wrap = document.createElement('span');
  wrap.className = 'secret-field';
  input.parentNode.insertBefore(wrap, input);
  wrap.appendChild(input);
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'reveal-btn';
  btn.setAttribute('aria-controls', input.id);
  btn.addEventListener('click', () => setRevealed(input, input.type === 'password'));
  wrap.appendChild(btn);
  paintRevealButton(btn, false);
  nameFieldFromCaption(input, wrap);
  return btn;
}

/// A field inside a wrapping <label> is named by that label's whole content -
/// which, with the eye button inside it too, ended in "Show password" (or
/// "Hide password"). Name the field from its caption alone - the label's
/// content before the field, wrapped in a span for the purpose - with
/// aria-labelledby. The label still focuses the field when clicked.
function nameFieldFromCaption(input, wrap) {
  const label = wrap.parentElement && wrap.parentElement.closest('label');
  if (!label || input.hasAttribute('aria-labelledby') || input.hasAttribute('aria-label')) return;
  const caption = [];
  for (const n of [...label.childNodes]) {
    if (n === wrap || (n.nodeType === Node.ELEMENT_NODE && n.contains(wrap))) break;
    caption.push(n);
  }
  if (!caption.some((n) => n.textContent.trim())) return;
  const span = document.createElement('span');
  span.className = 'field-caption';
  span.id = input.id + 'Caption';
  label.insertBefore(span, caption[0]);
  span.append(...caption);
  input.setAttribute('aria-labelledby', span.id);
}

/// Every password field under `root` gets its eye button.
function wireRevealToggles(root) {
  for (const input of root.querySelectorAll('input[type="password"]')) {
    input.dataset.secret = '1';
    addRevealToggle(input);
  }
}

/// Mask every shown secret field under `root` again.
function remaskSecrets(root) {
  for (const input of root.querySelectorAll('input[data-secret]')) {
    if (input.type !== 'password') setRevealed(input, false);
  }
}

// ─── Auto-lock (idle timer, honors the autoLockMinutes setting) ────────────

// The backend watchdog reads autoLockMinutes exactly the way autoLockMinutes()
// below does: absent, blank or not a plain whole number (a negative, "+5",
// "1.5") means 15, an explicit "0" means off, anything above
// AUTO_LOCK_MAX_MINUTES means that maximum, surrounding whitespace ignored.
// settings_get reports "15" when nothing is stored, and settings_set accepts
// only digits from 0 to 1440, so an out-of-range value can only be a legacy one
// (an older build, a hand-edited database) - and it reads the same on both
// sides. (A restore drops a value settings_set would refuse.)
const AUTO_LOCK_DEFAULT_MINUTES = 15;
// The Settings field's own maximum (a day). It also keeps the timeout well
// under setTimeout's 2^31 ms limit, past which a timer fires immediately.
const AUTO_LOCK_MAX_MINUTES = 1440;

let autoLockTimer = null;
let autoLockDeadline = 0;
let autoLockTicker = null;
// When the HUMAN last did something: a key, a click, the wheel, a touch.
// Remote output, polls and timers never move it.
let lastUserActivityAt = Date.now();

/// Effective auto-lock timeout in minutes; 0 means off. An explicit 0 is the
/// only way to switch it off. settings_get reports the default ("15") when
/// nothing is stored; absent here (settings not loaded) - like anything that
/// is not a whole non-negative number - also means the default, exactly as the
/// backend watchdog reads it (see AUTO_LOCK_DEFAULT_MINUTES). Absent used to
/// mean "off" here, so a new install advertised a lock it never performed.
function autoLockMinutes() {
  const raw = state.settings ? state.settings.autoLockMinutes : undefined;
  if (raw === undefined || raw === null) return AUTO_LOCK_DEFAULT_MINUTES;
  const text = String(raw).trim();
  if (!/^\d+$/.test(text)) return AUTO_LOCK_DEFAULT_MINUTES;
  return Math.min(AUTO_LOCK_MAX_MINUTES, parseInt(text, 10));
}

/// Stop the idle timer. Safe to call at any time, any number of times.
function cancelAutoLockTimer() {
  if (autoLockTimer) { clearTimeout(autoLockTimer); autoLockTimer = null; }
  autoLockDeadline = 0;
  renderVaultCountdown();
}

/// Arm exactly one timer for the current settings. The deadline is measured
/// from the last REAL input, never from "now": calling this from a status
/// poll, a settings reload or a state transition cannot give the user extra
/// idle time. (resetAutoLockTimer did measure from now, and the 10 s vault
/// poll called it, so the deadline kept running away and the vault never
/// auto-locked.)
function armAutoLockTimer() {
  if (autoLockTimer) { clearTimeout(autoLockTimer); autoLockTimer = null; }
  const mins = autoLockMinutes();
  if (!state.unlocked || mins <= 0) { autoLockDeadline = 0; renderVaultCountdown(); return; }
  autoLockDeadline = lastUserActivityAt + mins * 60 * 1000;
  renderVaultCountdown();
  autoLockTimer = setTimeout(onAutoLockTimer, Math.max(0, autoLockDeadline - Date.now()));
}

function onAutoLockTimer() {
  autoLockTimer = null;
  if (!state.unlocked || !autoLockDeadline) return;
  // Input since this timer was armed moved the deadline: sleep until the new one.
  const left = autoLockDeadline - Date.now();
  if (left > 0) { autoLockTimer = setTimeout(onAutoLockTimer, left); return; }
  toast('Vault auto-locked after inactivity.', 'info');
  lockNow();
}

/// The human did something. Restarts the idle clock and tells the backend
/// watchdog. Remote output must never call this: a busy server is not a user.
function noteUserActivity() {
  lastUserActivityAt = Date.now();
  const mins = autoLockMinutes();
  if (autoLockDeadline && mins > 0) autoLockDeadline = lastUserActivityAt + mins * 60 * 1000;
  dismissAutoLockWarning();
  queueActivityHeartbeat();
}
window.noteUserActivity = noteUserActivity;

/// A minute before an idle lock the user is told (A5-09, R2): the lock ends
/// every SSH session, and it used to come without a word. The warning also says
/// whether the transfers go on or pause. Any input takes it away and moves the
/// deadline; while it is up, moving the mouse counts too, as it says. With an
/// auto-lock of two minutes or less it comes half-way instead, so it is never up
/// from the start. It gives the time really left when it appears (a shorter
/// auto-lock set meanwhile can leave less than the usual minute - it said "60 s"
/// whatever), it is pinned so newer toasts cannot push it off the screen, and it
/// comes back if anything removed it.
const AUTO_LOCK_WARN_MS = 60 * 1000;
let autoLockWarning = null;

function autoLockWarnLead(mins) {
  return Math.min(AUTO_LOCK_WARN_MS, (mins * 60 * 1000) / 2);
}

/// Show or take away the warning for where the deadline stands now. Run from
/// the countdown's one-second ticker and whenever the timer is armed or
/// cancelled.
function paintAutoLockWarning() {
  const mins = autoLockMinutes();
  const left = autoLockDeadline ? autoLockDeadline - Date.now() : 0;
  const due = state.unlocked && autoLockDeadline > 0 && mins > 0 && left > 0 && left <= autoLockWarnLead(mins);
  if (!due) { dismissAutoLockWarning(); return; }
  if (autoLockWarning && autoLockWarning.isConnected && !autoLockWarning._done) return;
  const secs = Math.ceil(left / 1000);
  const pausing = pausedByLock();
  const files = goOnText() || (pausing ? `this pauses ${plural(pausing, 'file transfer')}` : '');
  autoLockWarning = toast(`Locking in ${secs} s - ${files ? files + '. M' : 'm'}ove the mouse or press a key to stay unlocked`, 'warn', { sticky: true, pinned: true });
  // Once only, however often the warning is raised (the same listener again
  // is not added twice).
  window.addEventListener('mousemove', onWarningMouseMove, { capture: true, passive: true });
}

function dismissAutoLockWarning() {
  if (!autoLockWarning) return;
  const shown = autoLockWarning;
  autoLockWarning = null;
  window.removeEventListener('mousemove', onWarningMouseMove, { capture: true });
  if (shown.dismiss) shown.dismiss();
}

function onWarningMouseMove(ev) {
  if (ev.isTrusted === false) return;
  noteUserActivity();
}

const HUMAN_INPUT_EVENTS = ['keydown', 'mousedown', 'pointerdown', 'wheel', 'touchstart'];

/// Window-level listener for real input. Registered in the capture phase on
/// the window, so it runs before anything that can stop the event: xterm
/// cancels every key it handles, which hid terminal typing from the old
/// document-level bubble listeners (a user typing in a shell would have been
/// locked out, sessions and all, the moment the timer worked). Only trusted
/// events count, so a script or remote content cannot hold the vault open.
function onHumanInput(ev) {
  if (ev.isTrusted === false) return;
  noteUserActivity();
}

/// The countdown under the vault label. Auto-lock has always been a setting
/// with no feedback: you could not tell whether it was on, or how long you
/// had, until the vault locked under you mid-task.
function renderVaultCountdown() {
  const sub = el('vaultSub');
  if (!sub) return;
  if (!state.unlocked) {
    const { filesLeft: left } = state; // see transfersMissed
    const wait = state.filesWaiting + state.filesAsking;
    sub.textContent = left ? `${plural(left, 'file')} left` : wait ? `${plural(wait, 'file')} ${wait === 1 ? 'waits' : 'wait'}` : '';
    sub.hidden = !sub.textContent;
  }
  else if (!autoLockDeadline) { sub.hidden = false; sub.innerHTML = '<span class="vault-sub-word">auto-lock </span>off'; }
  else {
    const left = Math.max(0, autoLockDeadline - Date.now());
    const m = Math.floor(left / 60000);
    const s = Math.floor((left % 60000) / 1000);
    sub.hidden = false;
    sub.innerHTML = '<span class="vault-sub-word">locks in </span>' + m + ':' + String(s).padStart(2, '0');
  }
  paintVaultChipName();
  paintAutoLockWarning();
}

/// The vault control's name and tooltip carry the state and the countdown, so
/// they are still there when the narrow layout shows the icon alone (A1-19).
function paintVaultChipName() {
  const chip = el('vaultStatus');
  const label = el('vaultLabel');
  const sub = el('vaultSub');
  if (!chip || !label) return;
  const name = 'Vault: ' + label.textContent.toLowerCase()
    + (sub && !sub.hidden && sub.textContent ? ' - ' + sub.textContent : '');
  chip.setAttribute('aria-label', name);
  chip.title = name + '. Click for lock and password actions.';
}

if (!autoLockTicker) autoLockTicker = setInterval(renderVaultCountdown, 1000);

// Backend idle watchdog input. The Rust side locks the vault when no
// heartbeat has arrived for autoLockMinutes, which covers a hung or crashed
// webview where the timer above can never fire. It used to be fed on a fixed
// 30 s timer, so a renderer that was alive but whose user had walked away
// kept the watchdog quiet forever. It is now sent only when a human did
// something: at most once per HEARTBEAT_MIN_GAP_MS, with a trailing send so
// the last input of a burst is still reported.
const HEARTBEAT_MIN_GAP_MS = 5000;
let heartbeatLastSent = 0;
let heartbeatTimer = null;
let heartbeatPending = false;

function sendActivityHeartbeat() {
  heartbeatTimer = null;
  if (!heartbeatPending) return;
  heartbeatPending = false;
  heartbeatLastSent = Date.now();
  call('heartbeat').catch(() => {});
}

function queueActivityHeartbeat() {
  heartbeatPending = true;
  if (heartbeatTimer) return;
  const wait = Math.min(HEARTBEAT_MIN_GAP_MS, heartbeatLastSent + HEARTBEAT_MIN_GAP_MS - Date.now());
  if (wait <= 0) sendActivityHeartbeat();
  else heartbeatTimer = setTimeout(sendActivityHeartbeat, wait);
}

// ─── Update check (GitHub releases; manual + auto per setting) ─────────────

/// "Check now" (Settings, `button`) or the palette. An update is offered in
/// the app's own dialog - the version, that SSHSpan closes to install it, and
/// the sessions and transfers that ends (A5-22) - and downloaded only after
/// OK, with the button busy and a notice up until the app closes (there is no
/// progress to show: R10). A newer release with no installer for this
/// platform is said to exist (A2-41) - it used to read "latest version".
///
/// One run at a time, whatever starts it: the palette, "Check
/// now", or a "Check now" Settings drew again while a run was on - the busy
/// button only guarded itself. The run is check, question and download; a
/// second request meanwhile is told what is going on and starts nothing.
let updateRunPhase = null;
const UPDATE_RUNNING = {
  checking: 'Already checking for an update.',
  asking: 'The update question is already open.',
  downloading: 'The update is already downloading - SSHSpan closes to install it.',
};

async function manualUpdateCheck(button) {
  if (updateRunPhase) {
    toast(UPDATE_RUNNING[updateRunPhase], 'info');
    return;
  }
  updateRunPhase = 'checking';
  try {
    await runUpdateCheck(button instanceof HTMLElement ? button : null);
  } finally {
    updateRunPhase = null;
  }
}

async function runUpdateCheck(btn) {
  let r;
  try {
    r = await withBusy(btn, 'Checking…', () => call('update_check'));
  } catch (e) {
    toast(errText(e), 'err');
    return;
  }
  if (!r) return; // the button was busy with something else
  if (!r.available) {
    if (r.newerVersion) toast(`Version ${r.newerVersion} exists but has no installer for this platform.`, 'info');
    else toast(`You are on the latest version (${r.current}).`, 'ok');
    return;
  }
  const work = liveWorkText();
  updateRunPhase = 'asking';
  const install = await confirmModal(`Update to ${r.version}?`,
    `SSHSpan ${r.current} → ${r.version}.` +
    (r.notes ? '\n\n' + r.notes.slice(0, 800) : '') +
    '\n\nSSHSpan will close to install the update.' + (work ? ' That ' + work + '.' : ''),
    'Download and install', { danger: false });
  if (!install) return;
  updateRunPhase = 'downloading';
  await withBusy(btn, 'Downloading…', async () => {
    const notice = toast(`Downloading SSHSpan ${r.version} - SSHSpan will close to install it.`, 'info', { sticky: true });
    try {
      await call('update_download_and_run', { url: r.assetUrl, version: r.version, expectedSha256: r.assetDigest });
      // The backend exits the app right after it starts the installer.
    } catch (e) {
      if (notice && notice.dismiss) notice.dismiss();
      // The backend's own reason, e.g. a declined UAC prompt.
      toast(errText(e), 'err');
    }
  });
}

async function autoUpdateCheckOnBoot() {
  if (!settingOn(state.settings.autoUpdateCheck)) return;
  try {
    const r = await call('update_check');
    if (r.available) {
      toast(`Update available: ${r.version} - Settings → "Check now" to install.`, 'info');
    }
  } catch (e) { /* offline or rate-limited: silently ignore on boot */ }
}

// ─── Connect: saved servers + SSH sessions ─────────────────────────────────

// Password prompt for connect - uses a custom modal instead of native prompt()
// which silently fails in Tauri's WebView. `purpose` 'test' (Test connection)
// labels the button Test; anything else is a connect, labelled Connect.
function askConnectPassword(server, callback, purpose) {
  const modal = document.getElementById('connectPwModal');
  if (!modal) return callback(null); // fallback
  // One prompt at a time: a second request used to overwrite the first one's
  // callback, leaving that connect waiting for an answer that could never come.
  if (state._connectPwCallback) closeConnectPwModal(null);
  modal.hidden = false;
  const label = document.getElementById('connectPwLabel');
  if (label) label.replaceChildren('Password for ', bdiOf(spellOut(server.username)), '@', bdiOf(spellOut(server.host)), ':');
  const ok = document.getElementById('connectPwOkBtn');
  if (ok) ok.textContent = purpose === 'test' ? 'Test' : 'Connect';
  const inp = document.getElementById('connectPwInput');
  if (inp) { inp.value = ''; setTimeout(() => inp.focus(), 0); }
  state._connectPwCallback = callback;
}
function closeConnectPwModal(value) {
  const modal = document.getElementById('connectPwModal');
  if (modal) modal.hidden = true;
  // The password goes to the caller and nowhere else: empty the field however
  // the dialog was closed (OK reads it before getting here).
  const inp = document.getElementById('connectPwInput');
  if (inp) inp.value = '';
  const cb = state._connectPwCallback;
  state._connectPwCallback = null;
  if (cb) cb(value);
}

async function loadServers() {
  if (!state.unlocked) { clearConnectView(); return; }
  try {
    const res = await call('server_list');
    state.servers = res.servers || [];
    state.serversLoadError = null;
  } catch (e) {
    state.servers = [];
    state.serversLoadError = errText(e);
    toast(state.serversLoadError, 'err');
  }
  renderServerList();
  if (state.view === 'connect') { state.orphans = state.servers.some(s => !s.categoryId); renderCategoryTree(); }
  // Servers from PMXSpan have a "Manage in PMXSpan" item: its state is
  // looked up now (only then), for the menus.
  if (state.servers.some((s) => s.origin)) ensurePmxspanStatus();
}

function currentSelectedServer() {
  return state.servers.find(s => s.id === state.connectSelectedId) || null;
}

function hostsInCategoryRecursive(catId) {
  // Cycle-safe like the key walk (A2-45): a parent cycle made this loop forever.
  const cats = categoryAndDescendants(catId, 'host');
  return state.servers.filter(s => cats.has(s.categoryId));
}

/// The category the SERVER list is filtered by, whichever tree the sidebar
/// shows (as activeKeyCategoryId for keys): a server list rebuilt from another
/// view - a Bitwarden sync reloads it from Settings - was filtered by the
/// sidebar's key category, and now that a hidden server is deselected that
/// would cost the selection.
function activeHostCategoryId() { return state.activeCategoryByScope.host || 'all'; }

/// Everything that narrows the server list - the search and the host
/// category - back to "show all" (A2-26, as clearKeyFilters).
function clearServerFilters() {
  el('serverSearch').value = '';
  if (state.activeCategoryByScope.host !== 'all') {
    state.activeCategoryByScope.host = 'all';
    if (state.categoryScope === 'host') { renderCategoryTree(); updateBreadcrumb(); }
  }
  renderServerList();
}

/// The row a filter that matches nothing leaves in the server list (A2-26,
/// as keyNoMatchRow): the list used to go blank.
function serverNoMatchRow(query) {
  const row = document.createElement('div');
  row.className = 'server-list-nomatch';
  row.setAttribute('role', 'status');
  const msg = document.createElement('span');
  msg.textContent = query ? `No servers match "${query}".` : 'No servers match the current filter.';
  const clear = document.createElement('button');
  clear.type = 'button';
  clear.className = 'ghost-btn';
  clear.textContent = 'Clear filter';
  clear.addEventListener('click', () => { clearServerFilters(); el('serverSearch').focus(); });
  row.append(msg, clear);
  return row;
}

/// The server list the UI renders: the active host category narrows the pool
/// first, then the search box (as filteredKeys for keys).
function filteredServers() {
  const filter = (el('serverSearch').value || '').toLowerCase().trim();
  const activeCat = activeHostCategoryId();
  let categoryPool = state.servers;
  if (activeCat === 'uncategorized') categoryPool = state.servers.filter(s => !s.categoryId);
  else if (activeCat !== 'all') categoryPool = hostsInCategoryRecursive(activeCat);
  return !filter ? categoryPool : categoryPool.filter(s => {
    return [s.name, s.host, s.username, s.keyName].filter(Boolean)
      .some(v => v.toLowerCase().includes(filter));
  });
}

function renderServerList() {
  const list = el('serverList');
  const empty = el('serverEmpty');
  const filtered = filteredServers();
  list.innerHTML = '';
  if (state.serversLoadError) {
    // Not "No saved servers yet": the servers could not be read (A5-21).
    empty.hidden = true;
    list.hidden = false;
    renderLoadError(list, 'Could not load your servers', state.serversLoadError, loadServers);
    return;
  }
  if (state.servers.length === 0) {
    empty.hidden = false;
    list.hidden = true;
    return;
  }
  empty.hidden = true;
  list.hidden = false;
  // What the filter hides is not selected (A2-26, as pruneHiddenKeys): the
  // header went on showing - and its Connect and Test acting on - a server
  // the list no longer did.
  if (state.connectSelectedId && !filtered.some((s) => s.id === state.connectSelectedId)) {
    state.connectSelectedId = null;
    updateTerminalHead();
  }
  if (filtered.length === 0) {
    list.appendChild(serverNoMatchRow((el('serverSearch').value || '').trim()));
    return;
  }
  for (const s of filtered) {
    const row = document.createElement('div');
    row.className = 'server-row' + (s.id === state.connectSelectedId ? ' selected' : '');
    row.dataset.id = s.id;
    row.tabIndex = 0;
    const head = document.createElement('div');
    head.className = 'server-row-head';
    /// Whether a session is open was only visible in the tab strip; the list
    /// you pick from said nothing, so you would reconnect to a host you were
    /// already on. The dot is the same state the tab chip shows.
    const openTab = [...state.sessions.values()].find(t => t.serverId === s.id && window.tabSessionLive(t.tabId));
    const isLive = !!openTab;
    const dot = document.createElement('span');
    dot.className = 'server-dot' + (isLive ? ' live' : '');
    dot.title = isLive ? 'Session open' : 'Not connected';
    head.appendChild(dot);
    const name = document.createElement('span');
    name.className = 'server-name';
    // The name, user name and host spelled out (see serverInText): a row
    // cannot read as another server's.
    name.textContent = spellOut(s.name || '(unnamed)');
    name.title = name.textContent; // ellipsised when long (A1-35)
    head.appendChild(name);
    if (s.keyMissing) {
      const m = document.createElement('span');
      m.className = 'badge warn';
      m.textContent = 'key missing';
      head.appendChild(m);
    }
    // Came from PMXSpan (INTEGRATION-SPEC 2.3): a small badge, where it lives
    // in the tooltip.
    if (s.origin && s.origin.kind === 'pmxspan') {
      const b = document.createElement('span');
      b.className = 'badge dim pmx-badge';
      b.textContent = 'PMXSpan';
      b.title = 'Managed in PMXSpan: ' + pmxOriginText(s.origin);
      head.appendChild(b);
    }
    row.appendChild(head);

    const sub = document.createElement('div');
    sub.className = 'server-row-sub';
    sub.append(bdiOf(spellOut(s.username || '?')), '@', bdiOf(spellOut(s.host || '?')), ':' + (s.port || 22));
    row.appendChild(sub);

    const auth = document.createElement('div');
    auth.className = 'server-row-auth';
    const authIcon = s.authMethod === 'password' ? 'key-round'
                    : s.authMethod === 'keyboard-interactive' ? 'message-square'
                    : 'key-round';
    const authLabel = s.authMethod === 'password' ? 'Password'
                     : s.authMethod === 'keyboard-interactive' ? 'Keyboard-interactive'
                     : (s.keyName ? `${s.keyName} (${s.keyType || '?'})` : 'Key');
    auth.innerHTML = `${ico(authIcon)}<span>${escapeHtml(authLabel)}</span>`;
    row.appendChild(auth);

    /// Connecting used to be a double-click and nothing else, with nothing on
    /// screen saying so. The button is the affordance; double-click and Enter
    /// still work for anyone who already knew. With it, "..." opens the menu
    /// (Connect, Edit, Delete) that only a right-click reached (A5-28). Both
    /// sit over the row's right end, shown on hover and focus, so the name
    /// keeps the row's width instead of what an invisible button left of it
    /// (A1-20).
    const actions = document.createElement('div');
    actions.className = 'server-row-actions';
    const go = document.createElement('button');
    go.type = 'button';
    go.className = 'server-go' + (isLive ? ' ghost-btn' : ' primary-btn');
    go.title = isLive ? 'Switch to the open session' : 'Connect to this server';
    go.innerHTML = `${ico(isLive ? 'terminal' : 'plug-zap')}<span>${isLive ? 'Open' : 'Connect'}</span>`;
    go.addEventListener('click', (ev) => {
      ev.stopPropagation();
      if (ev.detail > 1) return; // the second click of a double click: one session
      selectServer(s.id);
      if (isLive) activateSessionTab(openTab.tabId);
      else openSessionTab(s);
    });
    const more = document.createElement('button');
    more.type = 'button';
    more.className = 'icon-btn server-row-more';
    more.innerHTML = ico('ellipsis');
    more.title = 'Connect, edit or delete';
    more.setAttribute('aria-label', 'Actions for ' + spellOut(s.name || s.host || 'this server'));
    more.setAttribute('aria-haspopup', 'menu');
    more.setAttribute('aria-expanded', 'false');
    // Not a row click as well: that re-renders the list, and the menu would
    // be anchored to a button no longer on the page.
    more.addEventListener('click', (ev) => { ev.stopPropagation(); openServerMenu(more, s); });
    actions.append(go, more);
    row.appendChild(actions);

    row.addEventListener('click', () => selectServer(s.id));
    row.addEventListener('dblclick', (ev) => { if (!ev.target.closest('button')) openSessionTab(s); });
    row.addEventListener('keydown', (ev) => {
      // Enter on the row itself: its buttons do their own job only (an Enter
      // on "..." would have opened the menu AND connected).
      if (ev.key !== 'Enter' || ev.target !== row) return;
      ev.preventDefault();
      selectServer(s.id);
      if (isLive) activateSessionTab(openTab.tabId);
      else openSessionTab(s);
    });
    row.addEventListener('contextmenu', (ev) => {
      ev.preventDefault();
      openServerContextMenu(ev.clientX, ev.clientY, s);
    });
    list.appendChild(row);
  }
}

function selectServer(id) {
  state.connectSelectedId = id;
  renderServerList();
  updateTerminalHead();
}

/// One server's menu: the row's right-click and its "..." button (A5-28).
/// Test connection tests that row's server, whatever the header shows.
function serverMenuItems(srv) {
  const pmx = srv.origin && srv.origin.kind === 'pmxspan'
    ? [pmxMenuItem('Manage in PMXSpan', () => manageInPmxspan(srv))] : [];
  return [
    { label: 'Connect', icon: 'plug-zap', onSelect: () => openSessionTab(srv) },
    { label: 'Open files', icon: 'folder-tree', onSelect: () => openServerFiles(srv) },
    ...pmx,
    { label: 'Test connection', icon: 'server-cog', onSelect: () => testSelectedServer(srv) },
    { label: 'Edit', icon: 'pencil', onSelect: () => openServerModal({ id: srv.id }) },
    { label: 'Delete', icon: 'trash-2', onSelect: async () => {
      if (!(await confirmModal('Delete server', `Delete server "${serverInText(srv.name)}"?`, 'Delete'))) return;
      try {
        await call('server_delete', { id: srv.id });
        if (state.connectSelectedId === srv.id) selectServer(null);
        await loadServers();
        toast('Server deleted.', 'ok');
      } catch (e) { toast(errText(e), 'err'); }
    } },
  ];
}

function openServerContextMenu(x, y, srv) {
  if (srv.origin) ensurePmxspanStatus();
  openMenu({ x, y }, serverMenuItems(srv), { label: 'Server' });
}

/// The row's "..." button: the same menu, anchored under it.
function openServerMenu(anchor, srv) {
  if (srv.origin) ensurePmxspanStatus();
  openMenu(anchor, serverMenuItems(srv), { label: 'Server ' + spellOut(srv.name || srv.host || ''), alignRight: true });
}

/// "<cluster> / <vmid or node>" of a PMXSpan origin, spelled out.
function pmxOriginText(o) {
  return spellOut(o.clusterName || o.clusterId || '') + ' / ' + spellOut(o.vmid != null ? String(o.vmid) : (o.node || ''));
}

// ─── Server modal ───────────────────────────────────────────────────────────

function openServerModal({ id, keyId, prefill } = {}) {
  el('serverModal').hidden = false;
  el('serverModalTitle').textContent = id ? 'Edit server' : 'New server';
  // Populate key dropdown from cached state.keys
  const sel = el('srvKeyId');
  sel.innerHTML = '<option value="">- select a key -</option>';
  for (const k of state.keys) {
    if (!k.has_private) continue;
    const opt = document.createElement('option');
    opt.value = k.id;
    opt.textContent = `${k.name} (${k.key_type.toUpperCase()})`;
    sel.appendChild(opt);
  }
  if (keyId) sel.value = keyId;

  let srv = null;
  if (id) {
    srv = state.servers.find(s => s.id === id) || null;
    if (!srv) { toast('Server not found.', 'err'); closeServerModal(); return; }
  }
  el('srvName').value    = srv ? srv.name : (prefill?.name || '');
  el('srvHost').value    = srv ? srv.host : (prefill?.host || '');
  el('srvPort').value    = srv ? (srv.port || 22) : (prefill?.port || 22);
  el('srvUser').value    = srv ? srv.username : (prefill?.username || '');
  el('srvKeyId').value   = srv ? (srv.keyId || keyId || '') : (keyId || '');
  el('srvPemPath').value = srv ? (srv.pemPath || '') : (prefill?.pemPath || '');
  el('srvPemPath').title = el('srvPemPath').value;
  el('srvPassword').value = '';
  el('srvSavePw').checked = false;
  setConnectAuthMethod(srv ? srv.authMethod : (prefill?.authMethod || 'publickey'));
  // Where it lives in PMXSpan, for a server that came from it (spec 2.3).
  const originLine = el('srvOriginLine');
  originLine.hidden = !(srv && srv.origin);
  originLine.textContent = srv && srv.origin ? 'Managed in PMXSpan: ' + pmxOriginText(srv.origin) : '';
  // A plain open is never a "Save this server..." of a Quick connect tab.
  state._rebindEphemeral = null;
  state._serverOriginToken = null;
  // A password saved for this server stays unless it is replaced or removed
  // on purpose (A2-04 / A5-03): the form used to send savedPassword: null on
  // every edit - a rename too - and the backend erased it.
  state._editingSavedPw = !!(srv && srv.hasSavedPassword);
  state._clearSavedPw = false;
  // The account a saved password belongs to, as saved.
  state._editingAccount = srv ? {
    host: String(srv.host || '').trim(), port: Number(srv.port) || 22,
    username: String(srv.username || '').trim(), authMethod: srv.authMethod,
  } : null;
  showFieldMessage('srvPwMsg', '');
  paintSavedPasswordRow();
  showFieldMessage('srvPortMsg', '');
  el('srvPort').removeAttribute('aria-invalid');
  // Category (single-select; schema is one category_id per server). A new
  // server starts in the host category the list is filtered by (A5-42).
  state._pendingServerCategory = srv ? (srv.categoryId || null) : newServerCategoryId();
  renderServerCategoryChips();
  state._editingServerId = id || null;
  setTimeout(() => el('srvName').focus(), 0);
}

/// The category a new server starts in: the one the server list is filtered
/// by, if it is a real host category ("all" and "Uncategorized" are not) - as
/// newKeyCategoryIds for a new key. A server saved without it was created in
/// none and could not be found in the filtered list (A5-42).
function newServerCategoryId() {
  const id = activeHostCategoryId();
  return state.categories.some((c) => c.id === id && c.scope === 'host') ? id : null;
}

function renderServerCategoryChips() {
  const ids = state._pendingServerCategory ? [state._pendingServerCategory] : [];
  renderCategoryChips(el('srvCategory'), ids, {
    removable: true,
    onRemove: () => { state._pendingServerCategory = null; renderServerCategoryChips(); },
  });
}

function closeServerModal() {
  el('serverModal').hidden = true;
  state._rebindEphemeral = null;
  state._serverOriginToken = null;
  state._editingServerId = null;
  state._pendingServerCategory = null;
  state._editingSavedPw = false;
  state._clearSavedPw = false;
  state._editingAccount = null;
  // A typed server password does not stay behind in a hidden field.
  el('srvPassword').value = '';
  showFieldMessage('srvPwMsg', '');
}

/// The password row says what Save will do with a saved password (A5-03): a
/// server that has one gets "A password is saved - leave blank to keep it"
/// and a Remove toggle, and a typed password replaces it; the "Save password"
/// switch is for servers that have none. A saved password belongs to its
/// server and account: once the host, the port, the user name or the sign-in
/// method differs from the saved ones, the row says the password is needed
/// again - the moment the field changes - and Save asks for it
/// (serverNeedsPasswordAgain; the backend refuses such a save as well).
function paintSavedPasswordRow() {
  const saved = !!state._editingSavedPw;
  const clearing = saved && !!state._clearSavedPw;
  const again = serverNeedsPasswordAgain();
  // The hint is the field's accessible description (aria-describedby), and a
  // hidden element still describes: it is empty whenever it is hidden, or a
  // new server's field was announced as having a saved password.
  const hint = el('srvPwSavedHint');
  hint.hidden = !saved;
  hint.textContent = !saved ? '' : clearing ? 'The saved password is removed when you save.'
    : again ? SERVER_PASSWORD_AGAIN : 'A password is saved - leave blank to keep it.';
  const remove = el('srvClearPwBtn');
  remove.hidden = !saved;
  remove.setAttribute('aria-pressed', clearing ? 'true' : 'false');
  el('srvSavePwChip').hidden = saved;
  const pw = el('srvPassword');
  pw.disabled = clearing;
  if (clearing) pw.value = '';
  pw.placeholder = !saved ? 'Leave blank to type it when you connect'
    : again ? 'The password for the changed server or account' : 'Type a new password to replace it';
  if (!again || clearing) showFieldMessage('srvPwMsg', '');
}

/// What the password row says once the saved password no longer fits.
const SERVER_PASSWORD_AGAIN = 'A changed server needs its password again - type it below, or remove the saved password.';
/// The backend's own refusal of such a save (server_save), used for the
/// same check here so the two read alike.
const SERVER_PASSWORD_REFUSAL = 'Enter the password for the new server or account.';

/// An edited server with a saved password, kept (not removed), signing in
/// with a password, whose host, port, user name or sign-in method differs
/// from the saved one (password <-> keyboard-interactive included): the saved
/// password is not sent to the changed one, so it is needed again. A port that
/// cannot be read counts as changed.
function serverNeedsPasswordAgain() {
  const was = state._editingAccount;
  if (!was || !state._editingSavedPw || state._clearSavedPw) return false;
  const method = state.connectAuthMethod;
  if (method === 'publickey') return false; // key login sends no password
  const port = serverPortFrom(el('srvPort').value).port;
  return el('srvHost').value.trim() !== was.host || port !== was.port
    || el('srvUser').value.trim() !== was.username || method !== was.authMethod;
}

/// The port as typed (A2-39 / A5-30): a whole number from 1 to 65535, blank
/// meaning 22. `parseInt(...) || 22` turned 0 into 22 and 1.5 into 1, and sent
/// 70000 on to a raw "invalid args `port`" error.
function serverPortFrom(text) {
  const t = String(text == null ? '' : text).trim();
  if (!t) return { port: 22 };
  const n = /^\d+$/.test(t) ? parseInt(t, 10) : NaN;
  if (!(n >= 1 && n <= 65535)) return { error: 'Port must be a whole number from 1 to 65535.' };
  return { port: n };
}

function setConnectAuthMethod(method) {
  state.connectAuthMethod = method;
  // Only the modal's Key / Password / Keyboard-interactive buttons - the terminal's
  // Shell / Files / Split switch shares the .seg-btn class.
  for (const b of document.querySelectorAll('#serverModal .seg-btn')) {
    const on = b.dataset.auth === method;
    b.classList.toggle('active', on);
    b.setAttribute('aria-checked', on ? 'true' : 'false');
    b.tabIndex = on ? 0 : -1;
  }
  el('srvKeyRow').hidden = method !== 'publickey';
  el('srvPwRow').hidden = method === 'publickey';
  paintSavedPasswordRow(); // another sign-in method can need the password again
}

async function submitServerModal() {
  const name = el('srvName').value.trim();
  const host = el('srvHost').value.trim();
  const username = el('srvUser').value.trim();
  const method = state.connectAuthMethod;
  if (!name) return toast('Name is required.', 'err');
  if (!host) return toast('Host is required.', 'err');
  // Checked here and said next to the field (A5-30), never sent on to fail.
  const portField = el('srvPort');
  const parsed = serverPortFrom(portField.value);
  if (parsed.error) {
    showFieldMessage('srvPortMsg', parsed.error);
    portField.setAttribute('aria-invalid', 'true');
    portField.focus();
    return;
  }
  showFieldMessage('srvPortMsg', '');
  portField.removeAttribute('aria-invalid');
  if (!username) return toast('Username is required.', 'err');
  if (method === 'publickey' && !el('srvKeyId').value && !el('srvPemPath').value.trim()) {
    return toast('Choose a key or a .pem file.', 'err');
  }
  const hadSaved = !!state._editingSavedPw;
  const clearSaved = hadSaved && !!state._clearSavedPw;
  const typed = el('srvPassword').value;
  // The saved password does not go to a changed server or account: asked
  // for here, at its field, before anything is sent.
  if (!typed && serverNeedsPasswordAgain()) {
    showFieldMessage('srvPwMsg', SERVER_PASSWORD_REFUSAL);
    el('srvPassword').focus();
    return;
  }
  // savedPassword is a password to store - a server with one saved replaces it
  // with what is typed; one with none stores it only with "Save password" on -
  // and null otherwise, which KEEPS a stored one (A2-04). Removing it is
  // clearSavedPassword. Key login needs none: the backend drops it.
  const savedPassword = method === 'publickey' || clearSaved ? null
    : (typed && (hadSaved || el('srvSavePw').checked) ? typed : null);
  // One save at a time (A2-18): a double click - or Enter held down - saved
  // a new server twice.
  await withBusy(el('srvSaveBtn'), 'Saving…', async () => {
    try {
      const r = await call('server_save', {
        id: state._editingServerId,
        name, host, port: parsed.port, username,
        authMethod: method,
        keyId: method === 'publickey' ? (el('srvKeyId').value || null) : null,
        pemPath: method === 'publickey' ? (el('srvPemPath').value.trim() || null) : null,
        savedPassword,
        clearSavedPassword: clearSaved,
        categoryId: state._pendingServerCategory,
        color: null,
        originToken: state._editingServerId ? null : (state._serverOriginToken || null),
      });
      const rebind = state._rebindEphemeral;
      closeServerModal();
      await loadServers();
      if (r && r.id) selectServer(r.id);
      // "Save this server..." of a Quick connect tab: the tab is the saved
      // server's now.
      if (rebind && r && r.id) {
        const saved = state.servers.find((s) => s.id === r.id);
        if (saved) rebindEphemeral(rebind, saved);
      }
      // A server the list's filter hides was reported as plainly "saved", and
      // looked lost (A5-42) - said as for a new key.
      const hidden = !!(r && r.id) && state.servers.some((s) => s.id === r.id) && !filteredServers().some((s) => s.id === r.id);
      const removed = hadSaved && method === 'publickey' ? ' - its saved password was removed (key login uses none)'
        : clearSaved ? ' - its saved password was removed' : '';
      toast(!hidden ? `Server saved${removed}.`
        : removed ? `Server saved${removed}. It is hidden by the current filter. Clear the filter to see it.`
          : 'Server saved - it is hidden by the current filter. Clear the filter to see it.', 'ok');
      // What its key file needs (A5-26) follows as a warning of its own, so
      // neither message hides the other - as a save with an audit warning.
      const warning = warningSpelled(r);
      if (warning) toast(warning, 'warn');
    } catch (e) { toast(errText(e), 'err'); }
  });
}

// ─── cascading host picker (key -> category -> ... -> host) ────────────────
//
// Opened by right-clicking a key, so it has to leave the user where they are.
// The flat version switched to Connect before drawing anything, purely because
// it anchored itself to that view's "New" button - an element with no layout
// box while its view is hidden, so without the switch the menu landed at 0,0.
// It now anchors at the cursor and lets openSessionTab() do the switching,
// once a host has actually been chosen.
//
// The menu mirrors the host category tree rather than listing every server in
// the vault flat, so a deep tree reads as category > subcategory > host.

let hostPickerCloseTimer = null;
let hostPickerAwayHandler = null;

function hostPickerCancelClose() {
  if (hostPickerCloseTimer !== null) {
    clearTimeout(hostPickerCloseTimer);
    hostPickerCloseTimer = null;
  }
}

/// Drop every flyout at `depth` or deeper. Depth 1 is the first flyout; the
/// root menu is depth 0 and is never removed here, so closing one branch to
/// open another does not close the menu itself.
function hostPickerCloseFrom(depth) {
  for (const sub of document.querySelectorAll('.ctx-submenu')) {
    if (Number(sub.dataset.depth) >= depth) sub.remove();
  }
}

/// Moving from a category row towards its flyout usually clips a sibling row
/// on the way. Closing the instant that happens would put the flyout out of
/// reach, so give the pointer a moment to land inside it first.
function hostPickerScheduleClose(depth) {
  hostPickerCancelClose();
  hostPickerCloseTimer = setTimeout(() => {
    hostPickerCloseTimer = null;
    hostPickerCloseFrom(depth);
  }, 180);
}

/// Keep a menu fully on screen: at the requested point where there is room,
/// pushed back inside the viewport where there is not.
function positionCtxMenuAt(menu, x, y) {
  const pad = 6;
  const r = menu.getBoundingClientRect();
  menu.style.left = Math.max(pad, Math.min(x, window.innerWidth - r.width - pad)) + 'px';
  menu.style.top = Math.max(pad, Math.min(y, window.innerHeight - r.height - pad)) + 'px';
}

/// A flyout sits against the right edge of the row that owns it, overlapping
/// by a couple of pixels so the pointer never crosses a gap, and flips to the
/// left when the right would run off screen.
function positionCtxFlyout(menu, anchorEl) {
  const pad = 6;
  const a = anchorEl.getBoundingClientRect();
  const r = menu.getBoundingClientRect();
  let left = a.right - 2;
  if (left + r.width > window.innerWidth - pad) left = a.left - r.width + 2;
  menu.style.left = Math.max(pad, Math.min(left, window.innerWidth - r.width - pad)) + 'px';
  menu.style.top = Math.max(pad, Math.min(a.top - 4, window.innerHeight - r.height - pad)) + 'px';
}

/// The servers "Use this key to connect" can use: key-login ones (A2-35 /
/// A5-41). The backend applies a key override to publickey servers only, so a
/// password server offered here answered "connect with this key" with a
/// password prompt.
function keyLoginServers() {
  return state.servers.filter((s) => (s.authMethod || 'publickey') === 'publickey');
}

/// The host category tree, pruned to branches that actually contain a server.
/// Anything the walk does not reach - a server with no category, one pointing
/// at a deleted or key-scope category, one orphaned by a reparent cycle - is
/// returned in `loose` and shown at the top level, so no host is unreachable
/// through the picker no matter what the category table looks like.
function hostPickerTree() {
  const pool = keyLoginServers();
  const byCat = new Map();
  for (const s of pool) {
    if (!s.categoryId) continue;
    if (!byCat.has(s.categoryId)) byCat.set(s.categoryId, []);
    byCat.get(s.categoryId).push(s);
  }
  const byLabel = (a, b) => (a.name || a.host || '').localeCompare(b.name || b.host || '');
  const seen = new Set(); // a cycle in a restored vault must not hang the UI
  const build = (cat) => {
    if (seen.has(cat.id)) return null;
    seen.add(cat.id);
    const hosts = (byCat.get(cat.id) || []).slice().sort(byLabel);
    const children = [];
    for (const child of childrenOfScoped(cat.id, 'host')) {
      const node = build(child);
      if (node && node.total > 0) children.push(node);
    }
    return { cat, hosts, children, total: hosts.length + children.reduce((n, c) => n + c.total, 0) };
  };
  const roots = [];
  for (const cat of childrenOfScoped(null, 'host')) {
    const node = build(cat);
    if (node && node.total > 0) roots.push(node);
  }
  const placed = new Set();
  (function walk(nodes) {
    for (const n of nodes) {
      for (const h of n.hosts) placed.add(h.id);
      walk(n.children);
    }
  })(roots);
  return { roots, loose: pool.filter(s => !placed.has(s.id)).sort(byLabel) };
}

/// Render one level of the picker into `menu`: a row per category that opens
/// the next level, then a row per host that connects with `key` overriding
/// whatever key that server has saved - the point of this entry point.
function buildHostPickerLevel(menu, depth, nodes, hosts, key) {
  for (const node of nodes) {
    const b = document.createElement('button');
    b.className = 'ctx-item has-sub';
    b.innerHTML = `${ico('folder')}<span>${escapeHtml(node.cat.name)}</span>`
      + `<small class="ctx-count">${node.total}</small>${ico('chevron-right')}`;
    const openSub = () => {
      hostPickerCancelClose();
      const open = document.querySelector('.ctx-submenu[data-depth="' + (depth + 1) + '"]');
      if (open && open.dataset.owner === node.cat.id) return; // already showing
      hostPickerCloseFrom(depth + 1);
      const sub = document.createElement('div');
      sub.className = 'ctx-menu ctx-submenu';
      sub.dataset.depth = String(depth + 1);
      sub.dataset.owner = node.cat.id;
      buildHostPickerLevel(sub, depth + 1, node.children, node.hosts, key);
      sub.addEventListener('mouseenter', hostPickerCancelClose);
      document.body.appendChild(sub);
      positionCtxFlyout(sub, b);
    };
    b.addEventListener('mouseenter', openSub);
    b.addEventListener('click', openSub);
    menu.appendChild(b);
  }
  if (nodes.length && hosts.length) {
    const sep = document.createElement('div');
    sep.className = 'ctx-sep';
    menu.appendChild(sep);
  }
  for (const s of hosts) {
    const b = document.createElement('button');
    b.className = 'ctx-item';
    b.innerHTML = ico('server');
    const account = document.createElement('small');
    account.append('(', bdiOf(spellOut(s.username)), '@', bdiOf(spellOut(s.host)), ')');
    const text = document.createElement('span');
    text.append(bdiOf(spellOut(s.name || s.host)), ' ', account);
    b.appendChild(text);
    b.addEventListener('mouseenter', () => hostPickerScheduleClose(depth + 1));
    b.addEventListener('click', () => {
      closeKeyConnectMenu();
      // Set the selection directly rather than through selectServer(): the
      // server list is still rendering under the Keys view's category scope
      // here, and switchView('connect') inside openSessionTab re-renders it
      // against the host scope a moment later anyway.
      state.connectSelectedId = s.id;
      openSessionTab(s, { overrideKeyId: key.id });
    });
    menu.appendChild(b);
  }
}

// Pick an existing saved server and connect immediately using the chosen key.
async function openServerPickerForKey(key, x, y) {
  closeKeyConnectMenu();
  // Nothing but the Connect view loads the server list, so a user who has not
  // opened it yet this session would otherwise be told they have no servers.
  if (!state.servers.length) await loadServers();
  if (!state.servers.length) {
    openServerModal({ keyId: key.id });
    return;
  }
  const { roots, loose } = hostPickerTree();
  // What had the focus, to go back to when Escape closes the picker.
  const returnTo = document.activeElement;
  const menu = document.createElement('div');
  menu.className = 'ctx-menu';
  menu.id = 'keyConnectMenu';
  menu.setAttribute('role', 'group');
  menu.setAttribute('aria-label', 'Servers to connect to with ' + (key.name || 'this key'));
  buildHostPickerLevel(menu, 0, roots, loose, key);
  const sep = document.createElement('div');
  sep.className = 'ctx-sep';
  menu.appendChild(sep);
  // Say why a server the user knows is not here (A5-41) - as text that
  // describes the picker (aria-describedby). It was a disabled button, which
  // the keyboard skips and assistive tech reads as an unusable control.
  if (keyLoginServers().length < state.servers.length) {
    const note = document.createElement('p');
    note.className = 'ctx-note';
    note.id = 'hostPickerNote';
    note.textContent = 'Password and keyboard-interactive servers are not listed - they do not log in with a key.';
    menu.appendChild(note);
    menu.setAttribute('aria-describedby', note.id);
  }
  const newBtn = document.createElement('button');
  newBtn.className = 'ctx-item';
  newBtn.innerHTML = `${ico('plus')}<span>New server with this key...</span>`;
  newBtn.addEventListener('mouseenter', () => hostPickerScheduleClose(1));
  newBtn.addEventListener('click', () => {
    closeKeyConnectMenu();
    openServerModal({ keyId: key.id });
  });
  menu.appendChild(newBtn);
  document.body.appendChild(menu);
  positionCtxMenuAt(menu, x, y);
  // The keyboard starts in the picker (it opens at the end of the page, where
  // Tab would reach it last), and its description is read on the way in.
  const first = menu.querySelector('button.ctx-item');
  if (first) first.focus();
  // One handler for the whole chain: a click inside any menu in it - opening a
  // flyout, say - must not dismiss the menu, which the old per-menu {once:true}
  // listener got wrong (it was spent by the first click, inside or out).
  const away = (ev) => {
    if (ev.type === 'keydown') {
      if (ev.key === 'Escape') {
        closeKeyConnectMenu();
        if (returnTo && returnTo !== document.body && document.contains(returnTo)) returnTo.focus();
      }
      return;
    }
    if (ev.target.closest && ev.target.closest('.ctx-menu')) return;
    closeKeyConnectMenu();
  };
  hostPickerAwayHandler = away;
  setTimeout(() => {
    if (hostPickerAwayHandler !== away) return; // superseded before we armed
    document.addEventListener('mousedown', away);
    document.addEventListener('keydown', away);
  }, 0);
}

// ─── Connect / disconnect / test ───────────────────────────────────────────

/// The server the terminal header is about: the active tab's, else the list
/// selection. Its buttons act on what it shows (A3-10).
function headServer() {
  const tab = state.sessions.get(state.activeTabId);
  if (tab) return serverById(tab.serverId);
  return currentSelectedServer();
}

/// A connection test is under way - from the header's Test or a server row's
/// "Test connection" - its password prompt included.
let serverTestRunning = false;

async function testSelectedServer(srv) {
  if (!srv) return;
  // One test at a time (A2-18), known before any password is asked for: the
  // header button's busy state was the only guard, and a row's test that met
  // it after its prompt dropped the typed password without a word.
  if (serverTestRunning) {
    toast('A connection test is already running.', 'info');
    return;
  }
  serverTestRunning = true;
  try {
    await runServerTest(srv);
  } finally {
    serverTestRunning = false;
  }
}

async function runServerTest(srv) {
  // A password or keyboard-interactive server with nothing saved needs the
  // password for a test too (A2-11 / A5-20): the test used to fail with "No
  // password available for this session." for exactly those servers.
  let promptPassword;
  if (srv.authMethod !== 'publickey' && !srv.hasSavedPassword) {
    const pw = await new Promise((resolve) => askConnectPassword(srv, resolve, 'test'));
    if (pw === null || pw === undefined) return;
    promptPassword = pw;
  }
  // The result is a toast: the status line belongs to the session on screen
  // (A2-25). The header's Test shows that a test runs, whichever started it.
  await withBusy(el('termTestBtn'), 'Testing…', async () => {
    try {
      // Host-key consent is backend-owned: if the host is unpinned or its
      // pinned key changed, a native dialog (with the fingerprints) is raised
      // by the Rust handler during the handshake. The renderer deliberately
      // passes no consent flag.
      const result = await call('server_test', { serverId: srv.id, promptPassword });
      if (result && result.ok === false) throw new Error(result.error || 'Connection test failed.');
      const ms = result && result.latencyMs != null ? ` (${result.latencyMs} ms)` : '';
      toast(`Connection to ${serverInText(srv.name || srv.host)} succeeded${ms}.`, 'ok');
    } catch (e) {
      // The backend's own words, spelled out: they can quote the host.
      toast(errSpelled(e), 'err');
    }
  });
}

function newTabId() {
  return 'tab-' + Date.now().toString(36) + Math.floor(Math.random() * 1e4);
}

/// The status line's text, whoever owns it.
function setStripText(text) {
  const strip = el('termStrip');
  if (strip) strip.textContent = text;
}

/// A tab's status line (A2-25 / A3-27): kept on the tab and shown while it is
/// the active one. A view switch, a test or another tab's progress used to
/// overwrite the single line, so it could say "Ready." mid-connect or
/// describe another host.
function setTabStatus(tabId, text) {
  const tab = state.sessions.get(tabId);
  if (tab) tab.status = text;
  if (tabId === state.activeTabId) setStripText(text);
}

/// The active tab's status, or the idle text when there is no tab.
function showActiveTabStatus() {
  const tab = state.sessions.get(state.activeTabId);
  setStripText(tab ? (tab.status || '') : (state.unlocked ? 'Ready.' : 'Unlock the vault to connect.'));
}

/// What a tab keeps of how it was opened, for Reconnect and New session
/// (A2-44): the key or user override - never a password.
function connectOptsFrom(opts) {
  const o = {};
  if (opts && opts.overrideKeyId) o.overrideKeyId = opts.overrideKeyId;
  if (opts && opts.overrideUsername) o.overrideUsername = opts.overrideUsername;
  return o;
}

/// Open files, of a server's menu: in its open session if there is one, as the
/// button of its row does, or in the one that connects, else in a new one. Of several
/// the one in front stays there: another can be in another folder.
function openServerFiles(srv) {
  const tabs = [...state.sessions.values()].filter((t) => t.serverId === srv.id && (t.connecting || window.tabSessionLive(t.tabId)));
  const open = tabs.find((t) => t.tabId === state.activeTabId) || tabs.find((t) => t.mode !== 'ssh') || tabs[0];
  if (!open) { openSessionTab(srv, { files: true }); return; }
  if (open.connecting && open.mode === 'ssh') open.mode = 'sftp'; // connectTab opens them
  activateSessionTab(open.tabId);
  if (open.mode === 'ssh') window.setSessionMode('sftp');
}

/// Open a NEW session tab for a server (always a new tab - never replaces).
/// `opts.files`: on its files. They are on screen while it connects.
async function openSessionTab(srv, opts = {}) {
  if (typeof window.terminalConnectInTab !== 'function') {
    toast('terminal.js is missing - Connect cannot run.', 'err');
    return;
  }
  switchView('connect');
  const tabId = newTabId();
  // The local side of its files begins where that of the tab in front is.
  const localFrom = window.sftpLocalStart?.(state.sessions.get(state.activeTabId));
  const tab = {
    tabId,
    sessionId: null,
    serverId: srv.id,
    serverName: srv.name || srv.host,
    host: srv.host,
    port: srv.port || 22,
    mode: opts.files ? 'sftp' : 'ssh',
    sftpReady: false,
    ended: false,
    connecting: false,
    connectOpts: connectOptsFrom(opts),
    status: '',
    localFrom,
  };
  state.sessions.set(tabId, tab);
  window.createTabTerminal(tabId);
  activateSessionSurface(tabId);
  await connectTab(tab, srv, { fresh: true, oncePassword: opts.oncePassword || null });
}

/// Connect a tab - a new one, or a reconnect of the same tab: the password
/// prompt when one is needed, then the connect. While it runs the tab and
/// the header say "Connecting..." and offer Cancel (A5-10). After every wait
/// the tab must still be there and this still its latest attempt: a tab
/// closed or a connect cancelled meanwhile is left alone, and terminal.js
/// disconnects a session that arrives for it (A2-12). `beforeConnect` runs
/// once the password is in hand, right before the connect: a restart ends the
/// running session there, so Cancel at the prompt leaves it running.
async function connectTab(tab, srv, { fresh, beforeConnect, oncePassword, skipProposedHostKeys } = {}) {
  const seq = tab.connectSeq = (tab.connectSeq || 0) + 1;
  const ours = () => state.sessions.get(tab.tabId) === tab && tab.connectSeq === seq;
  const target = `${serverInText(srv.host)}:${srv.port || 22}`;
  // A password typed in Quick connect's dialog for a server it just saved:
  // this first connect only (never kept on the tab).
  let promptPassword = oncePassword || null;
  if (!promptPassword && srv.authMethod !== 'publickey' && !srv.hasSavedPassword) {
    setTabStatus(tab.tabId, `Password needed for ${serverInText(srv.username)}@${target}`);
    promptPassword = await new Promise((resolve) => askConnectPassword(srv, resolve, 'connect'));
    if (!ours()) return;
    if (promptPassword === null || promptPassword === undefined) {
      if (fresh) {
        closeSessionTab(tab.tabId, { skipConfirm: true });
        if (!state.activeTabId) setStripText('Cancelled.');
      } else if (window.tabSessionLive(tab.tabId)) {
        // A restart given up at the prompt: the session it would have
        // replaced is still there, and still the tab's.
        const kept = `Restart cancelled - still connected to ${target}.`;
        setTabStatus(tab.tabId, kept);
        if (tab.mode !== 'ssh') toast(kept, 'info'); // Files and Split have no status line
      } else {
        setTabStatus(tab.tabId, 'Reconnect cancelled.');
      }
      return;
    }
  }
  if (beforeConnect) beforeConnect();
  tab.connecting = true;
  tab.offReason = '';
  Object.assign(tab, { host: srv.host, port: srv.port || 22 }); // the server can have been edited
  tab.ended = tab.leaving = false;
  setTabStatus(tab.tabId, `Connecting to ${target}…`);
  window.sftpLog?.(tab.tabId, `Connecting to ${target}...`);
  renderTermTabs();
  updateTerminalHead();
  try {
    const sessionId = await window.terminalConnectInTab(tab.tabId, srv, { ...tab.connectOpts, promptPassword, skipProposedHostKeys: !!skipProposedHostKeys });
    if (!ours()) return;
    tab.connecting = false;
    tab.sessionId = sessionId;
    setTabStatus(tab.tabId, `Connected to ${target}`);
    window.sftpLog?.(tab.tabId, `Connected to ${target}`, 'ok');
    // Files or Split, asked for or left by the last session, open on this one.
    if (tab.mode !== 'ssh') window.setSessionMode(tab.mode, tab);
  } catch (e) {
    if (!ours()) return;
    tab.connecting = false;
    tab.ended = true;
    // The backend's words, spelled out (they can quote the host): a
    // host-key mismatch, a declined key, a timeout - "Failed: " in front of
    // them added nothing.
    const msg = tab.offReason = errSpelled(e); // the line of Files and Split shows it (sftpPaintConnection)
    setTabStatus(tab.tabId, msg);
    window.sftpLog?.(tab.tabId, `Could not connect to ${target}: ${msg}`, 'error');
    toast(msg, 'err');
    // PMXSpan reported other host keys: the usual first-use check is offered
    // as a separate, explicit step.
    if (msg.startsWith(PMXSPAN_KEY_MISMATCH) && !skipProposedHostKeys) offerUsualHostKeyCheck(tab, srv, msg);
  }
  renderTermTabs();
  updateTerminalHead();
  focusFilesIfLost(); // Reconnect is there again after a failure
  window.renderQueuePanel(); // paused transfers of this server can go on now
}

/// Cancel, in the header while the active tab connects (A5-10): the tab is
/// done now. The backend cannot abort a handshake; the session, if it still
/// opens, is disconnected when it arrives.
function cancelActiveConnect() {
  const tab = state.sessions.get(state.activeTabId);
  if (!tab || !tab.connecting) return;
  const hadFocus = document.activeElement === el('termCancelBtn');
  tab.connectSeq = (tab.connectSeq || 0) + 1;
  if (typeof window.terminalCancelConnect === 'function') window.terminalCancelConnect(tab.tabId);
  tab.connecting = false;
  tab.ended = true;
  setTabStatus(tab.tabId, 'Connection cancelled.');
  window.sftpLog?.(tab.tabId, 'Connecting was cancelled');
  renderTermTabs();
  updateTerminalHead();
  // The button pressed is gone; the focus goes to the one that took its place.
  if (tab.mode !== 'ssh') focusFilesIfLost();
  else if (hadFocus) el('termReconnectBtn').focus();
}

/// The session terminal.js holds open for a tab - the one a disconnect must
/// end. tab.sessionId is app.js's copy, set when a connect completes and
/// cleared when the session ends; whatever ends a session asks terminal.js,
/// so a copy that ever lags behind (a cancelled restart) cannot
/// leave a live shell nobody can close.
function liveSessionId(tabId) {
  const rec = typeof window.tabRecord === 'function' ? window.tabRecord(tabId) : null;
  return (rec && rec.sessionId) || null;
}

/// Disconnect the active tab's live session (tab stays with [connection closed]).
/// It asks first in Files and Split, whose toolbar has the button: the shell of
/// the tab ends too, and Files does not show it. In Shell it asks while transfers
/// or files open for editing would be cut off.
async function disconnectActiveTab() {
  const tab = state.sessions.get(state.activeTabId);
  const sessionId = tab ? liveSessionId(tab.tabId) : null;
  if (!sessionId) return;
  const lost = [tab.mode !== 'ssh' && window.tabRecord(tab.tabId).hasShell && 'The shell of this tab ends too', window.sftpCutOff && window.sftpCutOff(tab)].filter(Boolean);
  if (lost.length && !(await confirmModal('Disconnect', `Disconnect from ${serverInText(tab.serverName)}? ${lost.join('. ')}.`, 'Disconnect'))) return;
  tab.leaving = true;
  try { await call('terminal_disconnect', { sessionId }); } catch (e) { tab.leaving = false; }
  // The close-detection poll fires onSessionClosed, which finalizes tab state.
}

/// Toggle the terminal between the normal Connect layout and a full-app
/// "maximized" mode: sidebar/topbar/server-list hidden, terminal fills the
/// window, and a thin taskbar strip (status + restore button) remains. In the
/// Files frame only the rail is left to hide.
function toggleTermMax() {
  const app = el('app');
  const btn = el('termMaxBtn');
  if (!app || !btn) return;
  // What had the focus: the refit-and-focus below runs later and must not
  // take the keyboard from wherever the user has moved by then.
  const origin = document.activeElement;
  setServerDrawer(false, { restoreFocus: true });
  const max = app.classList.toggle('term-max');
  focusFilesIfLost(); // the assistant is hidden, or the button that was clicked
  btn.innerHTML = ico(max ? 'minimize-2' : 'maximize-2');
  // The way back that works (A5-44): the hint said Escape, which a focused
  // terminal sends to the shell. Ctrl+Shift+M reaches the app from there.
  btn.title = max ? 'Restore the normal layout (Ctrl+Shift+M)' : 'Expand the terminal to the whole window (Ctrl+Shift+M)';
  // A toggle button: its name stays "Maximize terminal" and aria-pressed says
  // whether it is on. Changing the name as well said it twice, two ways.
  btn.setAttribute('aria-pressed', max ? 'true' : 'false');
  if (max) setStripText('Terminal maximized - Ctrl+Shift+M or the restore button brings the normal layout back.');
  else showActiveTabStatus();
  // Let the layout settle, then refit + push the new PTY size. Focus after
  // maximize is wanted (the terminal is the whole view), but not taken from the
  // files, which Split shows above it: what is typed for them would go to the
  // shell. fitActiveTerminal alone does not focus, so a window resize never
  // steals keystrokes from a modal or input.
  const refit = origin.closest('#sftpBody') ? window.fitActiveTerminal : window.fitActiveTerminalAndFocus;
  for (const ms of [80, 250]) setTimeout(() => refit?.(origin), ms);
}

/// Reconnect the active tab: a new session in the SAME tab, opened the way
/// the tab was (its key override - A2-44), keeping its scrollback (A3-36). A
/// live session ends for it, so that asks first (A3-13); nothing starts while
/// the tab still connects (A3-14).
async function reconnectActiveTab() {
  const tab = state.sessions.get(state.activeTabId);
  if (!tab || tab.connecting) return;
  const srv = serverById(tab.serverId);
  if (!srv) { toast('Server no longer exists.', 'err'); return; }
  let beforeConnect;
  if (window.tabSessionLive(tab.tabId)) {
    const lost = window.sftpCutOff?.(tab);
    const ok = await confirmModal('Restart session?',
      `Restart the session to ${serverInText(tab.serverName)}?${window.tabRecord(tab.tabId).hasShell ? ' Its shell ends - anything running in it stops - and a new one starts in this tab.' : ''}${lost ? ` ${lost}.` : ''}`,
      'Restart session');
    if (!ok) return;
    // Asked, not frozen: the tab can have closed, ended or started connecting.
    if (state.sessions.get(tab.tabId) !== tab || tab.connecting) return;
    // What the end of a session does - SFTP closed, the remote side's state
    // dropped, the assistant back at Read - before the new session: a restart
    // left the tab's SFTP pointing at the dead session, so every file action
    // failed (A3-13). But only once the password is in hand (connectTab runs
    // this right before the connect): ended before the prompt, a restart
    // cancelled there left the session open with the tab calling it gone, and
    // Disconnect sent no id.
    beforeConnect = () => {
      tab.leaving = true;
      if (window.tabSessionLive(tab.tabId) && typeof window.onSessionClosed === 'function') window.onSessionClosed(tab.tabId);
    };
  }
  await connectTab(tab, srv, { beforeConnect });
}

/// Activate the complete SSH/SFTP surface for one connection tab.
function activateSessionSurface(tabId) {
  const tab = state.sessions.get(tabId);
  if (!tab) return;
  window.__activeSessionSurface = tabId;
  tab.bell = false;
  state.activeTabId = tabId;
  setServerDrawer(false);
  applyFilesFrame(); // before a surface is shown: Split measures the room it has
  if (typeof window.assistantOnTabSwitch === 'function') window.assistantOnTabSwitch(tabId);
  if (tab.mode === 'split') {
    if (typeof window.showSplitForTab !== 'function') return;
    window.showSplitForTab(tabId);
  } else if (tab.mode === 'sftp') {
    if (typeof window.showSftpForTab !== 'function') return;
    window.showSftpForTab(tabId);
  } else {
    if (typeof window.showSshForTab === 'function') window.showSshForTab(tabId);
    else if (typeof window.showTabTerminal === 'function') window.showTabTerminal(tabId);
    else return;
  }
  updateTerminalHead();
  renderTermTabs(); // after the head, whose width leaves the strip its own
  // The status line follows the tab shown (A3-27).
  setStripText(tab.status || '');
  focusFilesIfLost();
}

/// Whether the terminal of a tab takes what is typed.
const tabHasShell = (tabId) => window.tabSessionLive(tabId) && !!window.tabRecord(tabId)?.hasShell;

/// Files shows no terminal to take the keyboard, and that of Split is dead without
/// a session or its shell: when what had it cannot have it any more, the files get it.
/// With `chosen` they get it anyway: the user has just chosen Split.
/// Not from under a dialog or the drawer with the servers, which would close.
function focusFilesIfLost(chosen) {
  const tab = state.sessions.get(state.activeTabId);
  if (!tab || modalStack.length || serverDrawerOpen()) return;
  if (tab.mode === 'ssh' || (tab.mode === 'split' && tabHasShell(tab.tabId))) return;
  const had = document.activeElement;
  if (chosen || !had || had === document.body || had.disabled || had.closest('[inert]') || !had.getClientRects().length) window.sftpFocusList(tab.tabId);
}

/// Close a tab: disconnect if live, dispose terminal, forget the session.
async function closeSessionTab(tabId, { skipConfirm = false } = {}) {
  const tab = state.sessions.get(tabId);
  if (!tab) return;
  let live = window.tabSessionLive(tabId);
  // Only a live shell is worth asking about. With nothing to ask (or skipConfirm)
  // nothing is awaited, so the whole close still runs synchronously, as before.
  if (live && !skipConfirm) {
    const lost = window.sftpCutOff?.(tab);
    const ok = await confirmModal('Close session', `Close the session to ${serverInText(tab.serverName)}?${lost ? ` ${lost}.` : ''}`, 'Close session');
    if (!ok) return;
    // The dialog is modal, not frozen: the session can end, or the vault lock
    // and tear every tab down, while it is open. Act on what is true now.
    if (state.sessions.get(tabId) !== tab) return;
    live = window.tabSessionLive(tabId);
  }
  // Of a dead tab too: its files that wait for the connection are paused then.
  const sessionId = live ? liveSessionId(tabId) : tab.lastSessionId;
  if (sessionId) call('terminal_disconnect', { sessionId, serverId: tab.serverId }).catch(() => {});
  if (tab.sftpReady) call('sftp_close', { sessionId: tab.sessionId || '' }).catch(() => {});
  window.destroyTabTerminal(tabId);
  const panel = document.getElementById('sftpPanel-' + tabId);
  if (panel) panel.remove();
  state.sessions.delete(tabId);
  forgetEphemeralIfUnused(tab.serverId);
  // Its assistant conversation, pending approval and access level go too,
  // and any question about a file edited over its session (sftp.js).
  window.assistantClearTab?.(tabId);
  window.sftpPruneEditConflicts?.();
  if (state.activeTabId === tabId) {
    const nextId = state.sessions.keys().next().value || null;
    if (nextId) activateSessionSurface(nextId);
    else {
      state.activeTabId = null;
      window.clearSplit?.();
      const sbody = document.getElementById('sftpBody');
      if (sbody) {
        sbody.classList.remove('visible');
        for (const child of sbody.children) child.style.display = 'none';
      }
      const body = document.getElementById('terminalBody');
      if (body) body.style.display = 'flex';
      renderTermTabs();
      updateTerminalHead();
    }
  } else {
    renderTermTabs();
    updateTerminalHead();
    window.renderQueuePanel(); // paused transfers of this server cannot go on now
  }
}

/// Activate a tab (click on its chip).
function activateSessionTab(tabId) {
  activateSessionSurface(tabId);
}

/// Go to the next tab (1) or the previous one (-1), and round at the end. The keyboard goes along,
/// to the shell or the files, and does not stay on the tab that was in front.
function stepSessionTab(by) {
  const ids = [...state.sessions.keys()];
  const to = ids[(ids.indexOf(state.activeTabId) + by + ids.length) % ids.length];
  if (!to || to === state.activeTabId) return;
  if (el('termTabs').contains(document.activeElement)) document.activeElement.blur();
  activateSessionTab(to);
}

/// Give a tab the place `to` among the others. The order is that of `state.sessions`, and is about
/// nothing but the strip.
function placeSessionTab(tabId, to) {
  const all = [...state.sessions];
  const [tab] = all.splice(all.findIndex(([id]) => id === tabId), 1);
  all.splice(to, 0, tab);
  state.sessions.clear();
  for (const [id, t] of all) state.sessions.set(id, t);
  renderTermTabs();
}

/// Move the active tab one place, by the keyboard.
function shiftSessionTab(by) {
  const ids = [...state.sessions.keys()];
  const at = ids.indexOf(state.activeTabId);
  if (at < 0 || !ids[at + by]) return;
  placeSessionTab(state.activeTabId, at + by);
  showActiveTab();
}

/// How near to an end of the strip a drag scrolls it, and how far at each beat, in px.
const TAB_EDGE_PX = 24;
const TAB_SCROLL_PX = 40;

/// A press on a tab may become a drag along the strip. A line shows where the tab goes.
function dragSessionTab(ev, tabId) {
  const strip = el('termTabs');
  const had = document.activeElement; // the press gives the focus to the tab
  const others = () => [...strip.querySelectorAll('.term-tab')].filter((c) => c.dataset.tabId !== tabId);
  const placeAt = (x) => others().filter((c) => { const r = c.getBoundingClientRect(); return (r.left + r.right) / 2 < x; }).length;
  const isNear = (y) => { const r = strip.getBoundingClientRect(); return y > r.top - r.height && y < r.bottom + r.height; };
  const unmark = () => { for (const c of others()) c.classList.remove('drop-before', 'drop-after'); };
  beginPointerDrag(ev, {
    label: spellOut(state.sessions.get(tabId).serverName),
    over: (x, y, beat) => {
      unmark();
      if (!isNear(y)) return false;
      const r = strip.getBoundingClientRect();
      if (beat) strip.scrollLeft += x < r.left + TAB_EDGE_PX ? -TAB_SCROLL_PX : x > r.right - TAB_EDGE_PX ? TAB_SCROLL_PX : 0;
      const at = placeAt(x);
      if (others()[at]) others()[at].classList.add('drop-before');
      else others().at(-1)?.classList.add('drop-after');
      return true;
    },
    drop: (x, y) => {
      if (!isNear(y) || !state.sessions.has(tabId)) return; // closed meanwhile, by a lock
      const to = placeAt(x);
      if (to !== [...state.sessions.keys()].indexOf(tabId)) { placeSessionTab(tabId, to); return; }
      // In its own place: a click with a hand that moved. The keyboard goes along, as with a click.
      document.activeElement.blur();
      activateSessionTab(tabId);
    },
    cleanup: () => {
      unmark();
      if (strip.contains(document.activeElement)) had.focus(); // what is typed next goes where it went before
    },
  });
}

/// Scroll the strip of tabs to the active one.
function showActiveTab() {
  el('termTabs').querySelector('.term-tab.active')?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
}

/// Tab strip: chips for each session + the persistent "+" button.
function renderTermTabs() {
  const strip = el('termTabs');
  if (!strip) return;
  // The chips are rebuilt; a focused chip (or its close button) gets the focus
  // back on its replacement (A1-26).
  const had = strip.contains(document.activeElement) ? document.activeElement.closest('.term-tab') : null;
  const refocus = had && { id: had.dataset.tabId, close: document.activeElement.classList.contains('term-tab-close') };
  const at = strip.scrollLeft;
  strip.querySelectorAll('.term-tab').forEach(n => n.remove());
  const addBtn = el('termTabAdd');
  for (const [tabId, tab] of state.sessions) {
    const chip = document.createElement('div');
    chip.className = 'term-tab' + (tabId === state.activeTabId ? ' active' : '') + (tab.ended ? ' ended' : '')
      + (tab.connecting ? ' connecting' : '') + (tab.bell ? ' bell' : '');
    chip.dataset.tabId = tabId;
    // Keyboard-operable (A1-11): a tab stop, Enter/Space switch to it.
    chip.tabIndex = 0;
    chip.setAttribute('role', 'button');
    if (tabId === state.activeTabId) chip.setAttribute('aria-current', 'true');
    chip.addEventListener('keydown', (ev) => {
      if (ev.target !== chip || (ev.key !== 'Enter' && ev.key !== ' ')) return;
      ev.preventDefault();
      activateSessionTab(tabId);
    });
    const dot = document.createElement('span');
    dot.className = 'term-tab-dot' + (window.tabSessionLive(tabId) ? ' live' : '');
    const name = document.createElement('span');
    name.className = 'term-tab-name';
    name.textContent = spellOut(tab.serverName);
    name.title = `${serverInText(tab.serverName)} (${serverInText(tab.host)}:${tab.port})
Next tab: Ctrl+Tab. Close: middle click. Move: drag, or Ctrl+Shift+PageUp and PageDown.`;
    const close = document.createElement('button');
    close.type = 'button';
    close.className = 'term-tab-close';
    close.textContent = '×';
    close.title = 'Close session';
    close.setAttribute('aria-label', 'Close the session to ' + spellOut(tab.serverName));
    close.addEventListener('click', (ev) => { ev.stopPropagation(); closeSessionTab(tabId); });
    chip.appendChild(dot);
    chip.appendChild(name);
    chip.appendChild(close);
    // An older WebKit has a click for the middle button too.
    chip.addEventListener('click', (ev) => { if (!ev.button) activateSessionTab(tabId); });
    // The middle button, pressed and let go on the same tab. Windows would scroll the strip.
    chip.addEventListener('mousedown', (ev) => {
      strip._middle = ev.button === 1 && tabId;
      if (strip._middle) ev.preventDefault();
    });
    chip.addEventListener('mouseup', (ev) => { if (ev.button === 1 && strip._middle === tabId) closeSessionTab(tabId); });
    chip.addEventListener('pointerdown', (ev) => {
      if (!ev.button && ev.pointerType !== 'touch' && ev.target !== close) dragSessionTab(ev, tabId); // a finger scrolls the strip
    });
    chip.addEventListener('contextmenu', (ev) => {
      ev.preventDefault();
      activateSessionTab(tabId);
      openTerminalContextMenu(ev.clientX, ev.clientY, tabId);
    });
    strip.insertBefore(chip, addBtn);
  }
  // The active tab comes into view when it became the active one or the frame
  // changed, and when the strip gets another width (wire); else the strip stays
  // where the user scrolled it.
  strip.scrollLeft = at;
  const shows = state.activeTabId + ' ' + el('app').classList.contains('files-mode');
  if (strip._shows !== shows) showActiveTab();
  strip._shows = shows;
  if (refocus) {
    const chip = [...strip.querySelectorAll('.term-tab')].find((c) => c.dataset.tabId === refocus.id);
    if (chip) (refocus.close ? chip.querySelector('.term-tab-close') : chip).focus();
  }
  // The server list carries the same live/idle state on its rows, so it has to
  // be redrawn whenever the set of sessions changes.
  if (state.view === 'connect' && el('serverList')) renderServerList();
  updateNavCounts();
}

/// Head title + buttons follow the active tab, or the selected server - and
/// act on what they show (A3-10): with a tab, Reconnect is that tab's and
/// Test tests its server; with none, the same button is Connect for the
/// selected server. While a tab connects it offers Cancel (A5-10).
function updateTerminalHead() {
  const tab = state.sessions.get(state.activeTabId);
  const srv = currentSelectedServer();
  el('termTestBtn').hidden = !headServer();
  el('termCancelBtn').hidden = !(tab && tab.connecting);
  // "Cancel" alone does not say what it cancels.
  if (tab && tab.connecting) el('termCancelBtn').setAttribute('aria-label', 'Cancel connecting to ' + spellOut(tab.serverName));
  if (tab) {
    el('termTitle').textContent = spellOut(tab.serverName);
    el('termBadge').replaceChildren(bdiOf(spellOut(tab.host)), ':' + tab.port);
    el('termBadge').title = `${serverInText(tab.host)}:${tab.port}`; // whole, where the badge is cut
    el('termBadge').hidden = false;
    const live = window.tabSessionLive(tab.tabId);
    el('termDisconnectBtn').hidden = !live;
    el('termReconnectBtn').hidden = live || !!tab.connecting;
    setReconnectLabel('Reconnect');
    setModeSeg(hasSurfaces(tab), tab.mode);
    window.sftpPaintConnection?.(tab.tabId);
  } else if (srv) {
    el('termTitle').textContent = spellOut(srv.name);
    el('termBadge').replaceChildren(bdiOf(spellOut(srv.host)), ':' + srv.port);
    el('termBadge').title = `${serverInText(srv.host)}:${srv.port}`;
    el('termBadge').hidden = false;
    el('termDisconnectBtn').hidden = true;
    el('termReconnectBtn').hidden = false;
    setReconnectLabel('Connect');
    setModeSeg(false);
  } else {
    el('termTitle').textContent = 'No connection';
    el('termBadge').hidden = true;
    el('termDisconnectBtn').hidden = true;
    el('termReconnectBtn').hidden = true;
    setModeSeg(false);
  }
  el('termBadge').classList.toggle('dim', !tab || !window.tabSessionLive(tab.tabId)); // else green: connected
  applyFilesFrame();
  updateNavCounts();
}

/// "Reconnect" beside a tab, "Connect" with no tab (A2-44).
function setReconnectLabel(text) {
  const b = el('termReconnectBtn');
  if (b.dataset.label === text) return;
  b.dataset.label = text;
  b.title = text === 'Connect' ? 'Connect to the selected server' : 'Reconnect this tab';
  b.innerHTML = `${ico(text === 'Connect' ? 'plug-zap' : 'refresh-cw')}<span class="btn-label">${text}</span>`;
}

/// Whether a tab has surfaces to choose from: a session, or a file browser that it
/// left. So no surface without a session is a dead end.
function hasSurfaces(tab) {
  return window.tabSessionLive(tab.tabId) || !!tab._remoteList;
}

/// The surface control shows which of the three you are LOOKING AT. The button
/// it replaced was labelled with the mode you would switch to, so it read
/// "SFTP" while you were in the shell - unreadable in either direction.
function setModeSeg(visible, mode) {
  const seg = el('termModeSeg');
  if (!seg) return;
  seg.hidden = !visible;
  if (!visible) return;
  for (const b of seg.querySelectorAll('.seg-btn')) {
    const on = b.dataset.mode === (mode || 'ssh');
    b.classList.toggle('active', on);
    b.setAttribute('aria-selected', on ? 'true' : 'false');
    b.tabIndex = on ? 0 : -1;
  }
}

/// Called by terminal.js, once, when a session goes on without its shell: the account has none, or
/// the shell ended while files were on their way. A tab in Shell goes to its files, but not after
/// something was typed: more can come, and in the files a letter chooses a row and Enter sends it.
function onShellGone(tabId) {
  const tab = state.sessions.get(tabId);
  if (!tab) return;
  const text = 'No shell: the connection stays open for files until you disconnect';
  setTabStatus(tabId, text);
  window.sftpLog?.(tabId, text);
  window.assistantSessionEnded?.(tabId);
  if (tab.mode !== 'ssh' || window.tabRecord(tabId).typed) return;
  toast(`${serverInText(tab.serverName)}: ${text}.`, 'info');
  window.setSessionMode('sftp', tab);
}
window.onShellGone = onShellGone;

/// Called by terminal.js when a tab's SSH session ends (server side or drop).
function onSessionClosed(tabId) {
  const tab = state.sessions.get(tabId);
  if (!tab) return;
  tab.ended = true;
  if (tab.sftpReady) {
    call('sftp_close', { sessionId: tab.sessionId || '' }).catch(() => {});
    tab.sftpReady = false;
  }
  // The tab keeps its surface: in Files and Split the local side goes on working,
  // and a line with Reconnect takes the place of the server (sftpPaintConnection).
  tab.lastSessionId = tab.sessionId; // its transfers can still fail (sftpTabThatHad), or wait (closeSessionTab)
  tab.endedSeq = tab.connectSeq; // until the next attempt (sftpFocusList)
  tab.sessionId = null;
  // Why: the user ended it (tab.leaving), the shell did, or the connection broke. A
  // shell that a signal ended has no status. The backend's last line tells it from a
  // lost connection, unless that never came.
  const { exitStatus: exit, endedBy } = window.tabRecord?.(tabId) || {};
  tab.dropped = !tab.leaving && endedBy === 'lost';
  tab.offReason = tab.leaving ? '' : exit != null ? `the shell ended with status ${exit}`
    : { lost: 'the connection was lost', closed: 'the session ended' }[endedBy] || 'the session ended, or the connection was lost';
  const why = tab.offReason && ': ' + tab.offReason;
  setTabStatus(tabId, `Disconnected${why}`);
  window.sftpLog?.(tabId, `Disconnected from ${serverInText(tab.host)}:${tab.port}${why}`, why && exit == null ? 'error' : '');
  if (tab.dropped) window.sftpSayDropped?.(tab);
  renderTermTabs();
  updateTerminalHead();
  focusFilesIfLost();
}
window.onSessionClosed = onSessionClosed;
window.activateSessionSurface = activateSessionSurface;

// ─── Quick connect (INTEGRATION-SPEC section 6) ────────────────────────────
//
// A host without saving it first. Unticked, the backend registers an
// EPHEMERAL server (quick_connect_open): in its memory only, never in the
// database, gone when the vault locks; this page keeps a copy in
// state.ephemeral so the tab's Reconnect, Restart, New session, Files and
// Split resolve it like any saved server (serverById), and forgets it when
// the last tab using it closes. A password typed here goes to that backend
// record and nowhere else. Ticked, the server is saved through server_save
// - the server dialog's own save, every check and warning included - and
// then connected. The tick is remembered (setting quickConnectSave).
//
// The same dialog is where an sshspan://connect link from PMXSpan lands,
// prefilled from the values the backend validated (handoff_take_pending).
// Nothing connects until the user clicks; a saved server that already is
// that host is offered first ("Open saved server ...").

/// The dialog's state: the auth method shown, the category picked for a
/// save, and the link it was opened for ({ token, link, match }) or null.
const quickDialog = { auth: 'publickey', category: null, offer: null };

/// A server by id: a saved one, else one of Quick connect's unsaved ones.
function serverById(id) {
  return state.servers.find((s) => s.id === id) || state.ephemeral.get(id) || null;
}
window.serverById = serverById;

/// Whether a server id is one of Quick connect's unsaved servers.
function isEphemeralId(id) {
  return typeof id === 'string' && id.startsWith('quick-');
}

function setQuickAuth(method) {
  quickDialog.auth = method;
  for (const b of document.querySelectorAll('#qcAuthSeg .seg-btn')) {
    const on = b.dataset.qauth === method;
    b.classList.toggle('active', on);
    b.setAttribute('aria-checked', on ? 'true' : 'false');
    b.tabIndex = on ? 0 : -1;
  }
  el('qcKeyRow').hidden = method !== 'publickey';
  el('qcPwRow').hidden = method === 'publickey';
}

function renderQuickCategory() {
  const ids = quickDialog.category ? [quickDialog.category] : [];
  renderCategoryChips(el('qcCategory'), ids, {
    removable: true,
    onRemove: () => { quickDialog.category = null; renderQuickCategory(); },
  });
}

/// The save fields follow the tick; the button says what it does.
function syncQuickSave() {
  const save = el('qcSave').checked;
  el('qcSaveFields').hidden = !save;
  el('qcConnectLabel').textContent = save ? 'Save & connect' : 'Connect';
}

/// Open the dialog - empty, or for a link (`offer`: what
/// handoff_take_pending returned for it).
function openQuickConnect(offer) {
  if (!lockGateOpen('quick')) return;
  const link = offer && offer.link;
  quickDialog.offer = offer || null;
  quickDialog.category = null;
  const sel = el('qcKeyId');
  sel.innerHTML = '<option value="">- select a key -</option>';
  for (const k of state.keys) {
    if (!k.has_private) continue;
    const opt = document.createElement('option');
    opt.value = k.id;
    opt.textContent = `${k.name} (${String(k.key_type || '').toUpperCase()})`;
    sel.appendChild(opt);
  }
  el('qcHost').value = link ? String(link.host) : '';
  el('qcPort').value = link ? String(link.port) : '22';
  el('qcUser').value = link ? String(link.user) : '';
  el('qcPemPath').value = '';
  el('qcPassword').value = '';
  el('qcName').value = link ? String(link.name || link.host) : '';
  showFieldMessage('qcPortMsg', '');
  setQuickAuth('publickey');
  // The last choice, unticked the first time (spec 2.1 / 6).
  el('qcSave').checked = !!(state.settings && state.settings.quickConnectSave === '1');
  syncQuickSave();
  renderQuickCategory();
  paintQuickLink(offer);
  el('quickModalTitle').textContent = link ? 'Connect to a host from ' + (link.fromPmxspan ? 'PMXSpan' : 'a link') : 'Quick connect';
  el('quickModal').hidden = false;
  setTimeout(() => {
    if (el('quickModal').hidden) return;
    if (!el('qcOpenSavedBtn').hidden) el('qcOpenSavedBtn').focus();
    else if (link) el('qcUser').focus();
    else el('qcHost').focus();
  }, 0);
}

/// What a link adds to the dialog: where it came from, the host keys
/// PMXSpan reported (fingerprints only), and a saved server that already is
/// this host - then "Open saved server <name>" is the primary button.
function paintQuickLink(offer) {
  const info = el('qcLinkInfo');
  const link = offer && offer.link;
  info.replaceChildren();
  info.hidden = !link;
  if (link) {
    const from = document.createElement('p');
    const origin = link.origin;
    if (link.fromPmxspan && origin) {
      from.append('From PMXSpan: ', bdiOf(spellOut(origin.clusterName || origin.clusterId)), ' / ',
        bdiOf(spellOut(origin.vmid != null ? String(origin.vmid) : (origin.node || ''))));
    } else {
      from.append('From ', bdiOf(spellOut(link.source || 'another app')), '.');
    }
    info.append(from);
    const keys = arrayOrEmpty(link.hostKeys);
    const k = document.createElement('p');
    k.className = 'hint';
    if (keys.length) {
      k.append(`${plural(keys.length, 'host key')} reported - checked against the key the server presents before anything is pinned: `);
      keys.forEach((hk, i) => {
        if (i) k.append(', ');
        const code = document.createElement('code');
        code.className = 'mono';
        code.textContent = String(hk.fingerprint || '');
        k.append(code);
      });
    } else {
      k.textContent = 'No host key reported - the usual first-use check applies.';
    }
    info.append(k);
  }
  const match = offer && offer.match;
  const line = el('qcMatch');
  const open = el('qcOpenSavedBtn');
  line.hidden = !match;
  open.hidden = !match;
  el('qcConnectBtn').className = match ? 'ghost-btn' : 'primary-btn';
  if (match) {
    line.replaceChildren('This host is already saved as ', bdiOf(spellOut(match.name)), '.');
    el('qcOpenSavedLabel').textContent = 'Open saved server ' + spellOut(match.name);
  }
}

function closeQuickConnect() {
  el('quickModal').hidden = true;
  // A typed password does not stay behind in a hidden field.
  el('qcPassword').value = '';
  quickDialog.offer = null;
}

/// "Open saved server <name>": the saved server, connected as itself.
async function quickOpenSaved() {
  const match = quickDialog.offer && quickDialog.offer.match;
  if (!match) return;
  closeQuickConnect();
  await loadServers();
  const srv = state.servers.find((s) => s.id === match.id);
  if (!srv) { toast('That saved server no longer exists.', 'err'); return; }
  selectServer(srv.id);
  openSessionTab(srv);
}

/// Connect (or Save & connect).
async function submitQuickConnect() {
  const host = el('qcHost').value.trim();
  const username = el('qcUser').value.trim();
  const method = quickDialog.auth;
  if (!host) { toast('Host is required.', 'err'); el('qcHost').focus(); return; }
  const parsed = serverPortFrom(el('qcPort').value);
  if (parsed.error) {
    showFieldMessage('qcPortMsg', parsed.error);
    el('qcPort').focus();
    return;
  }
  showFieldMessage('qcPortMsg', '');
  if (!username) { toast('Username is required.', 'err'); el('qcUser').focus(); return; }
  const keyId = method === 'publickey' ? (el('qcKeyId').value || null) : null;
  const pemPath = method === 'publickey' ? (el('qcPemPath').value.trim() || null) : null;
  if (method === 'publickey' && !keyId && !pemPath) { toast('Choose a key or a .pem file.', 'err'); return; }
  const save = el('qcSave').checked;
  const name = el('qcName').value.trim();
  if (save && !name) { toast('Name is required to save the server.', 'err'); el('qcName').focus(); return; }
  const password = method === 'publickey' ? '' : el('qcPassword').value;
  const token = quickDialog.offer ? quickDialog.offer.token : null;
  // The tick, as left (spec: remember the last choice).
  const tick = save ? '1' : '0';
  if (!state.settings || state.settings.quickConnectSave !== tick) {
    call('settings_set', { key: 'quickConnectSave', value: tick })
      .then(() => { state.settings = Object.assign({}, state.settings, { quickConnectSave: tick }); })
      .catch(() => {});
  }
  await withBusy(el('qcConnectBtn'), save ? 'Saving…' : 'Connecting…', async () => {
    try {
      if (save) {
        // The server dialog's own save: every check and warning applies. A
        // typed password is used for this connection only, not saved.
        const r = await call('server_save', {
          id: null, name, host, port: parsed.port, username,
          authMethod: method, keyId, pemPath,
          savedPassword: null, clearSavedPassword: false,
          categoryId: quickDialog.category, color: null,
          originToken: token,
        });
        closeQuickConnect();
        await loadServers();
        const srv = state.servers.find((s) => s.id === r.id);
        toast('Server saved.', 'ok');
        const warning = warningSpelled(r);
        if (warning) toast(warning, 'warn');
        if (srv) { selectServer(srv.id); openSessionTab(srv, { oncePassword: password || null }); }
        return;
      }
      const r = await call('quick_connect_open', {
        host, port: parsed.port, username, authMethod: method, keyId, pemPath,
        password: password || null, handoffToken: token,
      });
      closeQuickConnect();
      const srv = Object.assign({}, r.server, { handoffToken: token });
      state.ephemeral.set(srv.id, srv);
      const warning = warningSpelled(r);
      if (warning) toast(warning, 'warn');
      openSessionTab(srv);
    } catch (e) { toast(errText(e), 'err'); }
  });
}

/// Forget an unsaved server once no tab uses it (the backend zeroizes its
/// password as it goes).
function forgetEphemeralIfUnused(id) {
  if (!isEphemeralId(id) || !state.ephemeral.has(id)) return;
  if ([...state.sessions.values()].some((t) => t.serverId === id)) return;
  state.ephemeral.delete(id);
  call('quick_connect_forget', { id }).catch(() => {});
}

/// "Save this server..." from an unsaved tab: the server dialog, prefilled;
/// once saved, every tab of the unsaved server is bound to the saved one.
function saveEphemeralServer(id) {
  const srv = state.ephemeral.get(id);
  if (!srv) return;
  openServerModal({
    keyId: srv.keyId || undefined,
    prefill: {
      name: srv.name, host: srv.host, port: srv.port, username: srv.username,
      pemPath: srv.pemPath, authMethod: srv.authMethod,
    },
  });
  state._rebindEphemeral = id;
  state._serverOriginToken = srv.handoffToken || null;
}

/// A saved server took the place of unsaved `oldId`: its tabs now open,
/// reconnect and save as `saved`.
function rebindEphemeral(oldId, saved) {
  for (const tab of state.sessions.values()) {
    if (tab.serverId !== oldId) continue;
    tab.serverId = saved.id;
    tab.serverName = saved.name || saved.host;
  }
  state.ephemeral.delete(oldId);
  call('quick_connect_forget', { id: oldId }).catch(() => {});
  renderTermTabs();
  updateTerminalHead();
}

/// terminal.js: the host key matched one PMXSpan reported and was pinned.
window.onHostKeyVerifiedByPmxspan = () => toast('Host key verified against PMXSpan.', 'ok');

/// The start of the backend's refusal when a host presents a key PMXSpan did
/// not report (ssh_client PROPOSAL_MISMATCH_PREFIX).
const PMXSPAN_KEY_MISMATCH = 'PMXSpan reported a different host key';

/// After that refusal: the normal first-use check as an explicit second
/// step - a reconnect with PMXSpan's keys set aside, which leads to the
/// native host-key question (never to trust by itself).
async function offerUsualHostKeyCheck(tab, srv, message) {
  const ok = await confirmModal('Host key differs from PMXSpan', message, 'Check this key');
  if (!ok || state.sessions.get(tab.tabId) !== tab || tab.connecting) return;
  await connectTab(tab, srv, { skipProposedHostKeys: true });
}

// ─── sshspan:// links (INTEGRATION-SPEC 2.1 / 2.2) ────────────────────────
//
// The backend validates every link and hands out only typed values
// (handoff_take_pending). A link that arrives while the vault is locked
// waits there - in memory, ten minutes at most - and is taken after the
// unlock. Nothing here acts on a link without the user.

let handoffPulling = false;

/// Take the link waiting in the backend, if any, and show its dialog.
async function pullHandoff() {
  if (handoffPulling) return;
  handoffPulling = true;
  try {
    const r = await call('handoff_take_pending');
    if (!r || r.kind === 'none') return;
    if (r.kind === 'error') { toast(spellOut(String(r.message || 'The link was refused.')), 'err'); return; }
    if (r.kind === 'waiting') {
      toast('A link from PMXSpan is waiting - unlock the vault to continue.', 'info');
      return;
    }
    if (!state.unlocked) return;
    if (r.kind === 'connect') {
      await switchView('connect');
      openQuickConnect(r);
    } else if (r.kind === 'import') {
      await switchView('connect');
      openPmxImport(r);
    }
  } catch (e) {
    toast(errText(e), 'err');
  } finally {
    handoffPulling = false;
  }
}

// ─── Import from PMXSpan (sshspan://import) ────────────────────────────────
//
// Modelled on the PuTTY import: a row per host, ticked unless SSHSpan already
// has it (matched by PMXSpan origin, else host:port + user) or it cannot be
// imported (the reason is shown); each row's target category is editable
// and created on import. Import saves the ticked rows one at a time through
// server_save - with the row's token, so the backend stores its PMXSpan
// origin and keeps its host keys as proposals - and stops when the dialog
// closes or the vault locks.

const pmxImport = { rows: [], run: null, cluster: null };

/// What a row's host-key status says.
function pmxHostKeyText(hk) {
  const s = hk && hk.status;
  if (s === 'new') return 'host key: new - verified at the first connect';
  if (s === 'unchanged') return 'host key: unchanged';
  if (s === 'rotated') return `host key: rotated: ${hk.old} -> ${hk.new} - you are asked at the next connect`;
  if (s === 'conflict') return `host key: differs from the pinned ${hk.old} - a different key at the connect shows a warning before it can replace the pin`;
  return 'host key: none reported - the usual first-use check applies';
}

function openPmxImport(listing) {
  if (!lockGateOpen('pmximport')) return;
  if (pmxImport.run) { toast('The PMXSpan import is still finishing.', 'info'); return; }
  const rows = arrayOrEmpty(listing && listing.rows).filter((r) => r && typeof r === 'object');
  if (!rows.length) { toast('The bundle from PMXSpan holds no hosts.', 'info'); return; }
  pmxImport.cluster = listing.cluster || null;
  const cluster = listing.cluster ? (listing.cluster.name || listing.cluster.id) : '';
  el('pmxImportSummary').textContent = `${plural(rows.length, 'host')} from PMXSpan` + (cluster ? ' (' + spellOut(cluster) + ')' : '');
  const auth = el('pmxImportAuth');
  auth.innerHTML = '';
  const pw = document.createElement('option');
  pw.value = '';
  pw.textContent = 'Password (asked when you connect)';
  auth.appendChild(pw);
  for (const k of state.keys) {
    if (!k.has_private) continue;
    const opt = document.createElement('option');
    opt.value = k.id;
    opt.textContent = `Vault key ${k.name} (${String(k.key_type || '').toUpperCase()})`;
    auth.appendChild(opt);
  }
  pmxImport.rows = rows.map(pmxImportRow);
  el('pmxImportList').replaceChildren(...pmxImport.rows.map((r) => r.li));
  showFieldMessage('pmxImportMsg', '');
  updatePmxFooter();
  el('pmxImportModal').hidden = false;
  setTimeout(() => {
    const first = pmxImport.rows.find((r) => !r.box.disabled);
    if (!el('pmxImportModal').hidden && first) first.box.focus();
  }, 0);
}

function pmxImportRow(row, index) {
  const box = document.createElement('input');
  box.type = 'checkbox';
  const blocked = !!row.problem;
  box.checked = !blocked && !row.alreadySaved && !hasSpelledChars(row.name);
  box.disabled = blocked;
  box.addEventListener('change', updatePmxFooter);
  const title = bdiOf(spellOut(row.name));
  title.className = 'server-name';
  const pick = document.createElement('label');
  pick.className = 'putty-pick';
  pick.append(box, title);
  const target = document.createElement('div');
  target.className = 'putty-target server-row-sub';
  target.append(bdiOf(spellOut(row.user)), '@', bdiOf(spellOut(row.host)), ':' + row.port);
  const guest = row.kind === 'node' ? ' · node ' + spellOut(row.node || '') : ` · ${row.kind} ${row.vmid}`;
  target.append(guest);
  const li = document.createElement('li');
  li.className = 'putty-row';
  li.append(pick, target);
  const category = document.createElement('input');
  category.type = 'text';
  category.spellcheck = false;
  category.autocomplete = 'off';
  category.value = arrayOrEmpty(row.category).join(' / ');
  category.placeholder = 'Category (none)';
  category.setAttribute('aria-label', 'Category for ' + spellOut(row.name));
  const how = document.createElement('div');
  how.className = 'putty-how server-row-auth';
  const note = document.createElement('p');
  note.className = 'field-error';
  note.hidden = true;
  if (blocked) {
    how.append('Cannot be imported: ', bdiOf(spellOut(row.problem)));
  } else {
    const catLabel = document.createElement('label');
    catLabel.className = 'pmx-category';
    catLabel.append('Category ', category);
    li.append(catLabel);
    how.append(pmxHostKeyText(row.hostKey));
    if (row.alreadySaved) {
      const mark = document.createElement('span');
      mark.className = 'badge dim putty-saved';
      mark.textContent = 'Already in SSHSpan';
      mark.title = 'Saved as ' + spellOut(row.alreadySaved.name);
      how.append(' ', mark);
    }
  }
  li.append(how, note);
  return { row, li, box, category, note, index };
}

function updatePmxFooter() {
  const ticked = pmxImport.rows.filter((r) => r.box.checked && !r.box.disabled).length;
  el('pmxImportCount').textContent = ticked + ' selected';
  el('pmxImportBtnLabel').textContent = 'Import ' + plural(ticked, 'server');
  setDisabledFor(el('pmxImportBtn'), 'none-ticked', ticked === 0);
}

function pmxStop(run) {
  if (run.stop === 'locked' || !state.unlocked) return 'locked';
  if (run.stop || el('pmxImportModal').hidden) return 'closed';
  return '';
}

async function importPmxRows() {
  const ticked = pmxImport.rows.filter((r) => r.box.checked && !r.box.disabled);
  if (!ticked.length || pmxImport.run) return;
  const keyId = el('pmxImportAuth').value || null;
  const picks = ticked.map((r) => ({ r, category: r.category.value.trim() }));
  await withBusy(el('pmxImportBtn'), 'Importing…', async () => {
    const run = { stop: null };
    pmxImport.run = run;
    const done = [];
    const failed = [];
    try {
      for (const p of picks) {
        if (pmxStop(run)) break;
        const row = p.r.row;
        try {
          let categoryId = null;
          if (p.category) {
            const c = await call('category_ensure_host_path', { path: p.category.split('/').map((s) => s.trim()).filter(Boolean).join('/') });
            categoryId = (c && c.id) || null;
          }
          await call('server_save', {
            id: null, name: row.name, host: row.host, port: row.port, username: row.user,
            authMethod: keyId ? 'publickey' : 'password', keyId, pemPath: null,
            savedPassword: null, clearSavedPassword: false, categoryId, color: null,
            originToken: row.token,
          });
          done.push(p.r);
        } catch (e) {
          failed.push({ r: p.r, error: errSpelled(e) });
        }
      }
      if (done.length) { await loadCategories(); await loadServers(); }
    } finally {
      pmxImport.run = null;
    }
    const stop = pmxStop(run);
    if (done.length) toast(`${done.length} server(s) saved from PMXSpan. Their host keys are checked at the first connect.`, 'ok');
    const missed = picks.length - done.length - failed.length;
    if (stop === 'locked') {
      if (missed) toast(`The vault was locked, so ${plural(missed, 'host')} from PMXSpan ${missed === 1 ? 'was' : 'were'} not imported.`, 'info');
      return;
    }
    if (stop === 'closed') {
      if (failed.length) toast('Not saved:\n' + failed.map((f) => spellOut(f.r.row.name) + ': ' + f.error).join('\n'), 'err');
      if (missed) toast(`The PMXSpan import stopped when its dialog was closed: ${plural(missed, 'host')} not imported.`, 'info');
      return;
    }
    if (!failed.length) { closePmxImport(); return; }
    for (const r of done) { r.box.checked = false; r.box.disabled = true; }
    for (const f of failed) { f.r.note.textContent = f.error; f.r.note.hidden = false; }
    showFieldMessage('pmxImportMsg', plural(failed.length, 'server') + ' could not be saved.');
    updatePmxFooter();
  });
}

/// Close and empty the dialog (an inventory of hosts stays nowhere); an
/// import still running stops before its next save.
function closePmxImport() {
  if (pmxImport.run && !pmxImport.run.stop) pmxImport.run.stop = 'closed';
  pmxImport.rows = [];
  el('pmxImportList').replaceChildren();
  el('pmxImportModal').hidden = true;
}

function stopPmxImportForLock() {
  if (pmxImport.run) pmxImport.run.stop = 'locked';
}

// ─── PMXSpan actions and Settings > Integrations (INTEGRATION-SPEC 1, 3) ───
//
// The backend finds PMXSpan, builds every pmxspan:// URL and starts it; this
// page only asks "open this server / offer this key". When PMXSpan cannot be
// reached the actions stay in their menus, disabled, with the spec's hint.

/// The last pmxspan_status answer and when it came.
const pmxspanStatus = { value: null, at: 0 };

/// pmxspan_status, at most every 15 s (it looks at the disk).
async function ensurePmxspanStatus(force) {
  if (!force && pmxspanStatus.value && Date.now() - pmxspanStatus.at < 15000) return pmxspanStatus.value;
  try {
    pmxspanStatus.value = await call('pmxspan_status');
    pmxspanStatus.at = Date.now();
  } catch (e) {
    pmxspanStatus.value = null;
  }
  return pmxspanStatus.value;
}

const PMXSPAN_NOT_FOUND = 'PMXSpan was not found on this computer. Install it or set its path in Settings.';

/// A menu item for a PMXSpan action: disabled with the hint when PMXSpan
/// cannot be reached.
function pmxMenuItem(label, run) {
  const s = pmxspanStatus.value;
  const available = !!(s && s.available);
  return {
    label, icon: 'send', disabled: !available,
    sub: available ? undefined : ((s && s.hint) || PMXSPAN_NOT_FOUND),
    onSelect: run,
  };
}

async function manageInPmxspan(srv) {
  try { await call('pmxspan_manage_server', { serverId: srv.id }); } catch (e) { toast(errSpelled(e), 'err'); }
}

async function addKeyToPmxspan(key) {
  try { await call('pmxspan_add_key', { keyId: key.id }); } catch (e) { toast(errSpelled(e), 'err'); }
}

/// The detail pane's "Add to PMXSpan..." follows the status.
async function paintPmxKeyButton() {
  const b = el('detailPmxBtn');
  if (!b) return;
  const s = await ensurePmxspanStatus();
  const available = !!(s && s.available);
  setDisabledFor(b, 'pmxspan', !available);
  b.title = available ? 'Offer this key\'s public half to PMXSpan' : ((s && s.hint) || PMXSPAN_NOT_FOUND);
}

/// The Integrations section.
async function loadIntegrations(force) {
  const s = await ensurePmxspanStatus(force !== false);
  const status = el('pmxStatus');
  if (!s) { status.textContent = 'Could not check for PMXSpan.'; return; }
  if (s.route === 'user') status.textContent = 'Found at ' + spellOut(s.path) + ' (the path set here).';
  else if (s.route === 'detected') status.textContent = 'Found at ' + spellOut(s.path) + (s.approved ? ' (approved).' : ' - you are asked to confirm it the first time it is started.');
  else if (s.route === 'scheme') status.textContent = 'Found: this computer opens pmxspan:// links.';
  else status.textContent = 'Not found. ' + PMXSPAN_NOT_FOUND;
  el('pmxDetected').textContent = s.detectedPath ? spellOut(s.detectedPath) : '-';
  el('pmxUserPath').textContent = s.userPath ? spellOut(s.userPath) : '-';
  showFieldMessage('pmxUserPathMsg', s.userPathProblem ? 'The path set here no longer works: ' + spellOut(s.userPathProblem) : '');
  setDisabledFor(el('pmxClearBtn'), 'nothing', !s.userPath);
  el('deepLinkToggle').checked = s.registerLinks !== false;
}

// ─── on-disk paths, HTML escaping ─────────────────────────────────────────

// Real on-disk locations, fetched once. Three UI strings used to hard-code
// these and all three were wrong; deriving them from the backend is what stops
// them drifting again. Falls back to honest placeholders rather than to a
// plausible-looking guess.
let _systemPaths = null;
async function systemPaths() {
  if (_systemPaths) return _systemPaths;
  try {
    _systemPaths = await call('system_paths');
  } catch (e) {
    _systemPaths = { database: '(unknown)', sshConfig: '(unknown)', deployDir: '(unknown)' };
  }
  return _systemPaths;
}

// The escaper for markup built from strings (menus, palette rows). It escapes
// for both text and attribute context. The apostrophe is included even though
// every interpolated attribute in this codebase currently uses double quotes:
// that is a property nothing enforces, and the first single-quoted attribute
// added later would silently become an injection point. Cheap here, invisible
// to catch there.
function escapeHtml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// ─── boot ──────────────────────────────────────────────────────────────────

/// The real version, from the backend's CARGO_PKG_VERSION (R12): the sidebar
/// and the status line showed a development build marker three releases old
/// instead (A2-24 / A8-26). The brand keeps its "Key manager" subtitle;
/// Settings shows the version too.
async function loadAppInfo() {
  try {
    state.appInfo = await call('app_info');
  } catch (e) {
    state.appInfo = null;
  }
  const version = state.appInfo && state.appInfo.version;
  const brandSub = document.querySelector('.brand-sub');
  if (brandSub) brandSub.textContent = version ? 'Key manager · v' + version : 'Key manager';
  if (version) document.title = 'SSHSpan ' + version;
  updatePuttyButton();
}

(async function main() {
  // Persistent boot-error log - readable via CDP even after the toast fades.
  window.__bootErrors = window.__bootErrors || [];
  window.addEventListener('error', (ev) => {
    // No fault: an observer changed a size that is observed too, and the webview tells it so
    // with the next picture. A narrower file list does that when its scroll bar goes.
    if (/^ResizeObserver loop/.test(ev.message)) return;
    const msg = 'JS error: ' + (ev.message || 'unknown');
    window.__bootErrors.push(msg + (ev.filename ? ' @ ' + ev.filename + ':' + ev.lineno : ''));
    toast(msg, 'err');
  });
  window.addEventListener('unhandledrejection', (ev) => {
    const r = ev.reason;
    window.__bootErrors.push('unhandled rejection: ' + errText(r));
  });

  injectIcons();
  // Show/hide on every password field (A5-35); the prompt's only shows while
  // it asks for a password.
  wireRevealToggles(document);
  const promptReveal = addRevealToggle(el('promptInput'));
  if (promptReveal) promptReveal.hidden = true;
  // Before wire(): the observer must be watching every .modal-backdrop before
  // anything can open one.
  initModalFocusManagement();
  try {
    wire();
  } catch (e) {
    window.__bootErrors.push('wire() threw: ' + (e.stack || errText(e)));
    toast('UI init failed: ' + errText(e), 'err');
    throw e;
  }
  onGenTypeChange();
  switchTab('generate');
  updateSelectionHint();
  loadBrandIcon();
  loadAppInfo();

  // Load the terminal stack explicitly, in order, with loud per-file errors.
  // A statically-failed <script src> fires no window.onerror - it fails
  // silently, which cost us days of "blank terminal" debugging.
  const loadScript = (src) => new Promise((resolve) => {
    const s = document.createElement('script');
    s.src = src;
    s.onload = () => resolve({ src, ok: true });
    s.onerror = () => resolve({ src, ok: false });
    document.head.appendChild(s);
  });
  const results = [];
  for (const src of ['vendor/xterm.js', 'vendor/addon-fit.js', 'vendor/addon-web-links.js', 'terminal.js', 'sftp-list.js', 'sftp.js', 'assistant.js', 'mcp.js']) {
    const r = await loadScript(src);
    results.push(r);
    if (!r.ok) toast('Failed to load ' + src + ' - Connect will not work.', 'err');
  }

  if (!window.__SSHPAN_TERMINAL_JS__) {
    toast('terminal.js loaded but did not initialize - Connect view will not work.', 'err');
  } else if (!window.Terminal) {
    toast('xterm.js did not expose window.Terminal - terminal rendering unavailable.', 'err');
  }

  // One failing call in here (vault_status itself, or a load behind an
  // unlocked vault) used to reject out of main() before anything below was
  // wired: no stored settings, no idle-activity listeners, no 10 s status
  // poll - an app that never noticed a lock (A2-20). It is reported instead;
  // the poll below tries again.
  try {
    await refreshVaultStatus();
  } catch (e) {
    const msg = errText(e);
    window.__bootErrors.push('first vault refresh failed: ' + msg);
    toast(msg, 'err');
  }

  // Auto-lock idle clock: real input resets it (see onHumanInput); expiry
  // calls lockNow().
  for (const ev of HUMAN_INPUT_EVENTS) {
    window.addEventListener(ev, onHumanInput, { capture: true, passive: true });
  }
  // The persisted settings, in effect from boot (loadSettings only runs when
  // the Settings view is opened); this also arms the idle timer for the
  // stored minutes.
  let stored = {};
  try { stored = await call('settings_get'); } catch (e) { /* defaults */ }
  applyStoredSettings(stored);

  // Optional update check (only when the setting is ticked; never auto-installs).
  autoUpdateCheckOnBoot();

  // A link the app was started with (or that came before the page listened).
  pullHandoff();

  // Catch auto-locks without user interaction.
  setInterval(() => {
    refreshVaultStatus(true).catch(() => {});
  }, 10000);
})().catch((e) => {
  toast(errText(e), 'err');
});
