import { config } from '../config.js';
import { getDb, now } from '../db.js';
import { html } from '../lib/html.js';
import { HttpError, RateLimiter, clientIp, redirect, send } from '../lib/http.js';
import { burnPasswordCheck, decryptSecret, sha256, verifyPassword, verifyTotp } from '../lib/crypto.js';
import { endSession, startSession } from '../lib/session.js';
import { audit, webActor } from '../lib/audit.js';
import { bare } from '../views/layout.js';
import { receipt } from '../views/receipt.js';

const ipLimiter = new RateLimiter({ limit: config.login.perIpPer15Min, windowMs: 15 * 60 * 1000 });
const mfaLimiter = new RateLimiter({ limit: 5, windowMs: 5 * 60 * 1000 });

const GENERIC_FAILURE = 'Wrong username or password, or too many attempts. Try again in a few minutes.';

function loginPage({ error = '', username = '' } = {}) {
  return bare({
    title: 'Sign in',
    body: html`<section class="wrap hero">
      <div>
        <h1>Your server. Your rules.</h1>
        <p class="intro">Websites, mail, databases and files in one panel that runs on your own box. Sign in to manage it.</p>
        <form method="post" action="/login" class="card form login-form" autocomplete="on">
          ${error ? html`<p class="form-error" role="alert">${error}</p>` : ''}
          <label>Username
            <input name="username" autocomplete="username" required maxlength="32" autocapitalize="none" spellcheck="false" value="${username}" autofocus>
          </label>
          <label>Password
            <input name="password" type="password" autocomplete="current-password" required maxlength="256">
          </label>
          <button class="button primary" type="submit">Sign in</button>
        </form>
        <p class="status">Five wrong tries lock the account for 15 minutes.</p>
      </div>
      ${receipt({
        title: 'webnoobs',
        meta: 'Order #0001 · Control panel',
        label: 'A receipt from webnoobs where every line item costs nothing. The first letters of the slogan spell PLESK.',
        lines: [['Web hosting', '0.00'], ['Mail & databases', '0.00'], ['File manager', '0.00'], ['Per-domain license', '0.00'], ['Surprise price increase', '0.00']],
        total: ['Total', '€ 0.00'],
        thanks: 'Nothing due.',
      })}
    </section>`,
  });
}

function mfaPage({ error = '' } = {}, req) {
  return bare({
    title: 'Two-factor check',
    body: html`<section class="wrap narrow">
      <p class="kicker mono">step 2 of 2</p>
      <h1>One more code.</h1>
      <p class="intro">Enter the 6-digit code from your authenticator app, or one of your recovery codes.</p>
      <form method="post" action="/login/2fa" class="card form">
        <input type="hidden" name="_csrf" value="${req.session.csrf}">
        ${error ? html`<p class="form-error" role="alert">${error}</p>` : ''}
        <label>Code
          <input name="code" inputmode="numeric" autocomplete="one-time-code" required maxlength="11" autofocus class="mono code-input">
        </label>
        <div class="actions">
          <button class="button primary" type="submit">Verify</button>
        </div>
      </form>
      <form method="post" action="/logout" class="inline">
        <input type="hidden" name="_csrf" value="${req.session.csrf}">
        <button class="linklike" type="submit">Cancel and sign out</button>
      </form>
    </section>`,
  });
}

export default function authRoutes(router) {
  router.get('/login', ({ req, res }) => {
    if (req.session?.stage === 'full') return redirect(res, '/');
    send(res, 200, loginPage());
  }, { public: true });

  router.post('/login', ({ req, res, form }) => {
    const db = getDb();
    const username = String(form.username || '').trim().toLowerCase().slice(0, 32);
    const password = String(form.password || '').slice(0, 256);
    const fail = () => send(res, 401, loginPage({ error: GENERIC_FAILURE, username }));

    if (!ipLimiter.take(clientIp(req))) {
      audit(webActor(req, null), 'login.rate_limited', username);
      return fail();
    }

    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
    if (!user) {
      burnPasswordCheck(password);
      audit(webActor(req, null), 'login.failed', username);
      return fail();
    }

    const t = now();
    if (user.locked_until > t) {
      burnPasswordCheck(password);
      audit(webActor(req, null), 'login.locked', username);
      return fail();
    }

    if (!verifyPassword(password, user.password_hash) || user.disabled) {
      const failures = user.failed_logins + 1;
      const lock = failures >= config.login.maxFailures;
      db.prepare('UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?')
        .run(lock ? 0 : failures, lock ? t + config.login.lockMs : 0, user.id);
      audit(webActor(req, null), lock ? 'login.lockout' : 'login.failed', username);
      return fail();
    }

    db.prepare('UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?').run(user.id);

    if (user.totp_enabled) {
      startSession(req, res, user.id, 'mfa');
      return redirect(res, '/login/2fa');
    }

    db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(t, user.id);
    startSession(req, res, user.id, 'full');
    audit(webActor(req, { id: user.id, username: user.username }), 'login.success');
    redirect(res, '/');
  }, { public: true });

  router.get('/login/2fa', ({ req, res }) => {
    send(res, 200, mfaPage({}, req));
  }, { stage: 'mfa' });

  router.post('/login/2fa', ({ req, res, form }) => {
    const db = getDb();
    const session = req.session;
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(session.user.id);
    const code = String(form.code || '').replace(/\s/g, '').toLowerCase();

    if (!mfaLimiter.take(session.idHash) || !mfaLimiter.take(`ip:${clientIp(req)}`)) {
      endSession(req, res, session);
      audit(webActor(req, session.user), 'login.2fa_rate_limited');
      throw new HttpError(429, 'Too many wrong codes. Sign in again.');
    }

    let ok = false;
    const counter = verifyTotp(decryptSecret(user.totp_secret), code, user.totp_last_counter);
    if (counter !== null) {
      db.prepare('UPDATE users SET totp_last_counter = ? WHERE id = ?').run(counter, user.id);
      ok = true;
    } else if (/^[0-9a-f]{5}-[0-9a-f]{5}$/.test(code)) {
      const codes = JSON.parse(user.recovery_codes);
      const idx = codes.indexOf(sha256(code));
      if (idx !== -1) {
        codes.splice(idx, 1);
        db.prepare('UPDATE users SET recovery_codes = ? WHERE id = ?').run(JSON.stringify(codes), user.id);
        audit(webActor(req, session.user), 'login.recovery_code_used', `${codes.length} left`);
        ok = true;
      }
    }

    if (!ok) {
      audit(webActor(req, session.user), 'login.2fa_failed');
      return send(res, 401, mfaPage({ error: 'That code didn’t match. Codes change every 30 seconds.' }, req));
    }

    db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(now(), user.id);
    startSession(req, res, user.id, 'full');
    audit(webActor(req, session.user), 'login.success', '2fa');
    redirect(res, '/');
  }, { stage: 'mfa' });

  router.post('/logout', ({ req, res }) => {
    audit(webActor(req), 'logout');
    endSession(req, res, req.session);
    redirect(res, '/login');
  }, { stage: 'any' });
}
