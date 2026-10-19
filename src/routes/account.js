import { getDb } from '../db.js';
import { html } from '../lib/html.js';
import { HttpError, redirect, send } from '../lib/http.js';
import { audit, webActor } from '../lib/audit.js';
import { decryptSecret, encryptSecret, hashPassword, newRecoveryCodes, newTotpSecret, sha256, verifyPassword, verifyTotp } from '../lib/crypto.js';
import { revokeUserSessions, setFlash, startSession } from '../lib/session.js';
import * as v from '../lib/validate.js';
import * as tokens from '../services/tokens.js';
import { csrfField, formatDate, page, pageHead, postButton, timeAgo } from '../views/layout.js';

function passwordForm(req, { forced = false } = {}) {
  return html`<form method="post" action="/account/password" class="card form">
    ${csrfField(req)}
    <h2>${forced ? 'Choose your own password' : 'Change password'}</h2>
    <input type="text" name="username" value="${req.session.user.username}" autocomplete="username" hidden>
    <label>Current password <input type="password" name="current" required maxlength="256" autocomplete="current-password"></label>
    <label>New password <input type="password" name="password" required minlength="12" maxlength="256" autocomplete="new-password">
      <small>At least 12 characters. A few random words work well.</small></label>
    <label>Repeat new password <input type="password" name="confirm" required minlength="12" maxlength="256" autocomplete="new-password"></label>
    <div class="actions"><button class="button primary" type="submit">Update password</button></div>
  </form>`;
}

function requirePassword(user, password) {
  const row = getDb().prepare('SELECT password_hash FROM users WHERE id = ?').get(user.id);
  if (!verifyPassword(String(password || '').slice(0, 256), row.password_hash)) throw new v.ValidationError('Your current password was wrong.');
}

function groupSecret(secret) {
  return secret.match(/.{1,4}/g).join(' ');
}

function apiTokensSection(req) {
  const rows = tokens.list(webActor(req));
  return html`<section class="card" id="api">
    <div class="card-head"><h2>API tokens</h2><a class="more" href="/api-reference">API reference →</a></div>
    <p class="hint">For scripts and your billing system. A token can do anything your account can, except manage tokens, 2FA, passwords or sessions. Lock it to your billing server's IP if you can.</p>
    ${rows.length ? html`<div class="table-wrap"><table>
      <thead><tr><th>Name</th><th>Token</th><th>Allowed IPs</th><th>Expires</th><th>Last used</th><th><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>
        ${rows.map((t) => {
          const ips = JSON.parse(t.allowed_ips);
          return html`<tr>
            <td class="strong">${t.name}</td>
            <td class="mono">${t.prefix}…</td>
            <td class="mono clip">${ips.length ? ips.join(', ') : html`<span class="muted">any</span>`}</td>
            <td class="mono nowrap">${t.expires_at ? formatDate(t.expires_at) : 'never'}</td>
            <td class="mono nowrap">${t.last_used_at ? html`${timeAgo(t.last_used_at)} <span class="muted">${t.last_used_ip}</span>` : 'never'}</td>
            <td class="right">${postButton(req, `/account/tokens/${t.id}/revoke`, 'Revoke', { cls: 'danger', confirm: `Revoke "${t.name}"? Anything using it stops working immediately.` })}</td>
          </tr>`;
        })}
      </tbody>
    </table></div>` : ''}
    <form method="post" action="/account/tokens" class="form token-form">
      ${csrfField(req)}
      <div class="grid-fields">
        <label>Name <input name="name" required maxlength="60" placeholder="billing"></label>
        <label class="span-2">Allowed IPs <input name="allowed_ips" maxlength="900" class="mono" placeholder="203.0.113.5, 2001:db8::/48">
          <small>Empty means any address.</small></label>
        <label>Expires after (days) <input name="expires_in_days" inputmode="numeric" maxlength="4" class="mono" placeholder="never"></label>
        <label class="span-2">Your password <input type="password" name="password" required maxlength="256" autocomplete="current-password"></label>
      </div>
      <div class="actions"><button class="button primary" type="submit">Create token</button></div>
    </form>
  </section>`;
}

export default function accountRoutes(router) {
  router.get('/account', ({ req, res, flash }) => {
    const user = req.session.user;
    const db = getDb();
    const me = db.prepare('SELECT totp_enabled, totp_secret, recovery_codes FROM users WHERE id = ?').get(user.id);
    const sessions = db.prepare(`SELECT rowid, id_hash, created_at, last_seen, ip, user_agent FROM sessions
                                 WHERE user_id = ? AND stage = 'full' ORDER BY last_seen DESC`).all(user.id);
    const pendingSecret = !me.totp_enabled && me.totp_secret ? decryptSecret(me.totp_secret) : null;
    const otpauth = pendingSecret
      ? `otpauth://totp/webnoobs:${encodeURIComponent(user.username)}?secret=${pendingSecret}&issuer=webnoobs&algorithm=SHA1&digits=6&period=30`
      : null;

    let twoFactor;
    if (me.totp_enabled) {
      twoFactor = html`<p><em class="pill lime">on</em> You'll be asked for a code from your authenticator app at every sign-in. ${JSON.parse(me.recovery_codes).length} recovery codes left.</p>
        <form method="post" action="/account/2fa/disable" class="form">
          ${csrfField(req)}
          <div class="grid-fields">
            <label>Current password <input type="password" name="password" required maxlength="256" autocomplete="current-password"></label>
            <label>Code from your app <input name="code" required inputmode="numeric" maxlength="6" autocomplete="one-time-code" class="mono"></label>
          </div>
          <div class="actions"><button class="button danger" type="submit">Turn off 2FA</button></div>
        </form>`;
    } else if (pendingSecret) {
      twoFactor = html`<ol class="steps">
          <li>Open an authenticator app (1Password, Aegis, Google Authenticator…) and add an account with this key:
            <p><code class="secret big" id="totp-secret">${groupSecret(pendingSecret)}</code> <button class="button small secondary" type="button" data-copy="totp-secret">Copy</button></p>
            <p class="hint">On a phone you can <a href="${otpauth}">open it in your app directly</a>. Time-based, 6 digits, 30 seconds.</p>
          </li>
          <li>Type the 6-digit code it shows to finish.</li>
        </ol>
        <form method="post" action="/account/2fa/confirm" class="form">
          ${csrfField(req)}
          <label>Code <input name="code" required inputmode="numeric" maxlength="6" autocomplete="one-time-code" class="mono code-input" autofocus></label>
          <div class="actions">
            <button class="button primary" type="submit">Turn on 2FA</button>
          </div>
        </form>
        ${postButton(req, '/account/2fa/cancel', 'Cancel setup')}`;
    } else {
      twoFactor = html`<p><em class="pill red">off</em> Anyone with your password can sign in as you. Turning on 2FA takes a minute.</p>
        ${postButton(req, '/account/2fa/start', 'Set up 2FA', { cls: 'primary' })}`;
    }

    const body = html`
      ${pageHead('Account', { intro: html`Signed in as <span class="mono lime">${user.username}</span> · ${user.email}` })}
      <div class="split even">
        ${passwordForm(req)}
        <section class="card" id="2fa">
          <h2>Two-factor sign-in</h2>
          ${twoFactor}
        </section>
      </div>
      <section class="card">
        <div class="card-head"><h2>Where you're signed in</h2>
          ${sessions.length > 1 ? postButton(req, '/account/sessions/revoke-others', 'Sign out everywhere else', { cls: 'danger' }) : ''}
        </div>
        <div class="table-wrap"><table>
          <thead><tr><th>Device</th><th>IP</th><th>Signed in</th><th>Last active</th><th><span class="sr-only">Actions</span></th></tr></thead>
          <tbody>
            ${sessions.map((s) => html`<tr>
              <td class="clip wide">${s.user_agent || 'Unknown browser'}</td>
              <td class="mono">${s.ip}</td>
              <td class="mono nowrap">${timeAgo(s.created_at)}</td>
              <td class="mono nowrap">${timeAgo(s.last_seen)}</td>
              <td class="right">${s.id_hash === req.session.idHash ? html`<em class="pill lime">this device</em>` : postButton(req, `/account/sessions/${s.rowid}/revoke`, 'Sign out', { cls: 'danger' })}</td>
            </tr>`)}
          </tbody>
        </table></div>
      </section>
      ${apiTokensSection(req)}`;
    send(res, 200, page(req, { title: 'Account', active: 'account', body, flash }));
  });

  router.post('/account/tokens', ({ req, res, form }) => {
    // Re-check the password: a token outlives the session that created it.
    requirePassword(req.session.user, form.password);
    const { row, token } = tokens.create(webActor(req), form);
    const body = html`
      ${pageHead('API token created', { kicker: html`<a href="/account#api">Account</a> / API tokens`, intro: 'Copy it now. Only a hash is stored, so this is the only time you will see it. It has the same permissions as your account.' })}
      <section class="card secret-card">
        <dl class="facts">
          <dt>Name</dt><dd>${row.name}</dd>
          <dt>Token</dt><dd><code class="secret" id="api-token">${token}</code> <button class="button small secondary" type="button" data-copy="api-token">Copy</button></dd>
          <dt>Use it as</dt><dd class="mono">Authorization: Bearer ${row.prefix}…</dd>
        </dl>
        <div class="actions"><a class="button primary" href="/account#api">I saved it</a></div>
      </section>`;
    send(res, 200, page(req, { title: 'API token created', active: 'account', body }));
  });

  router.post('/account/tokens/:tokenId/revoke', ({ req, res, params }) => {
    const row = tokens.revoke(webActor(req), params.tokenId);
    setFlash(req.session, 'ok', `Token "${row.name}" was revoked. Anything using it stops working now.`);
    redirect(res, '/account#api');
  });

  // Shown instead of every other page while must_change_password is set.
  router.get('/account/password', ({ req, res, flash }) => {
    const body = html`
      ${pageHead('New password, please.', { intro: 'You signed in with a temporary password. Pick your own before going any further.' })}
      <div class="narrow-form">${passwordForm(req, { forced: true })}</div>`;
    send(res, 200, page(req, { title: 'Change password', active: 'account', body, flash }));
  }, { allowPasswordChange: true });

  router.post('/account/password', ({ req, res, form }) => {
    const user = req.session.user;
    requirePassword(user, form.current);
    const password = v.password(form.password, { username: user.username });
    if (password !== form.confirm) throw new v.ValidationError('The new passwords don’t match.');
    if (password === form.current) throw new v.ValidationError('Pick a password that is different from the current one.');
    getDb().prepare('UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?').run(hashPassword(password), user.id);
    // Every other device is signed out, and this one gets a fresh session id.
    revokeUserSessions(user.id);
    const fresh = startSession(req, res, user.id, 'full');
    audit(webActor(req), 'account.password_changed');
    setFlash(fresh, 'ok', 'Password updated. Every other device was signed out.');
    redirect(res, '/');
  }, { allowPasswordChange: true });

  router.post('/account/2fa/start', ({ req, res }) => {
    const user = req.session.user;
    const row = getDb().prepare('SELECT totp_enabled FROM users WHERE id = ?').get(user.id);
    if (row.totp_enabled) return redirect(res, '/account#2fa');
    getDb().prepare('UPDATE users SET totp_secret = ? WHERE id = ?').run(encryptSecret(newTotpSecret()), user.id);
    redirect(res, '/account#2fa');
  });

  router.post('/account/2fa/cancel', ({ req, res }) => {
    getDb().prepare('UPDATE users SET totp_secret = NULL WHERE id = ? AND totp_enabled = 0').run(req.session.user.id);
    redirect(res, '/account#2fa');
  });

  router.post('/account/2fa/confirm', ({ req, res, form }) => {
    const user = req.session.user;
    const db = getDb();
    const row = db.prepare('SELECT totp_secret, totp_enabled FROM users WHERE id = ?').get(user.id);
    if (row.totp_enabled || !row.totp_secret) return redirect(res, '/account#2fa');
    const counter = verifyTotp(decryptSecret(row.totp_secret), String(form.code || '').trim());
    if (counter === null) throw new v.ValidationError('That code didn’t match. Check the time on your phone and try the newest code.');

    const codes = newRecoveryCodes();
    db.prepare('UPDATE users SET totp_enabled = 1, totp_last_counter = ?, recovery_codes = ? WHERE id = ?')
      .run(counter, JSON.stringify(codes.map(sha256)), user.id);
    revokeUserSessions(user.id, { exceptIdHash: req.session.idHash });
    audit(webActor(req), 'account.2fa_enabled');

    const body = html`
      ${pageHead('2FA is on.', { intro: 'Save these recovery codes somewhere safe, like a password manager. Each one works once if you lose your phone. They will not be shown again.' })}
      <section class="card secret-card">
        <ul class="codes mono" id="recovery-codes">${codes.map((c) => html`<li>${c}</li>`)}</ul>
        <div class="actions">
          <button class="button secondary" type="button" data-copy="recovery-codes">Copy all</button>
          <a class="button primary" href="/account">I saved them</a>
        </div>
      </section>`;
    send(res, 200, page(req, { title: '2FA enabled', active: 'account', body }));
  });

  router.post('/account/2fa/disable', ({ req, res, form }) => {
    const user = req.session.user;
    const db = getDb();
    requirePassword(user, form.password);
    const row = db.prepare('SELECT totp_secret, totp_last_counter FROM users WHERE id = ?').get(user.id);
    if (!row.totp_secret || verifyTotp(decryptSecret(row.totp_secret), String(form.code || '').trim(), row.totp_last_counter) === null) {
      throw new v.ValidationError('That code didn’t match.');
    }
    db.prepare(`UPDATE users SET totp_enabled = 0, totp_secret = NULL, totp_last_counter = 0, recovery_codes = '[]' WHERE id = ?`).run(user.id);
    audit(webActor(req), 'account.2fa_disabled');
    setFlash(req.session, 'ok', 'Two-factor sign-in is off.');
    redirect(res, '/account#2fa');
  });

  router.post('/account/sessions/:rowId/revoke', ({ req, res, params }) => {
    const result = getDb().prepare('DELETE FROM sessions WHERE rowid = ? AND user_id = ? AND id_hash != ?')
      .run(params.rowId, req.session.user.id, req.session.idHash);
    if (!result.changes) throw new HttpError(404, 'Not found.');
    audit(webActor(req), 'account.session_revoked');
    setFlash(req.session, 'ok', 'That device is signed out.');
    redirect(res, '/account');
  });

  router.post('/account/sessions/revoke-others', ({ req, res }) => {
    revokeUserSessions(req.session.user.id, { exceptIdHash: req.session.idHash });
    audit(webActor(req), 'account.sessions_revoked');
    setFlash(req.session, 'ok', 'Signed out everywhere else.');
    redirect(res, '/account');
  });
}
