import { config } from '../config.js';
import { html } from '../lib/html.js';
import { send } from '../lib/http.js';
import { routes } from '../api/index.js';
import { page, pageHead } from '../views/layout.js';

// Generated from the API's own route table, so it can't drift from what is served.
export default function apiReferenceRoutes(router) {
  router.get('/api-reference', ({ req, res, flash }) => {
    const user = req.session.user;
    const visible = routes.filter((r) => user.isAdmin || !r.admin);
    const base = config.origin || 'https://panel.example.com';
    const body = html`
      ${pageHead('API reference', {
        kicker: html`<a href="/account#api">Account</a> / API`,
        intro: html`JSON over HTTPS. Authenticate with <span class="mono">Authorization: Bearer wn_…</span> from a token on your Account page. Send <span class="mono">Idempotency-Key</span> on POSTs so retries never create things twice.`,
      })}
      <section class="card">
        <h2>Example</h2>
        <pre class="code mono">curl ${base}/api/v1/domains \\
  -H "Authorization: Bearer $WEBNOOBS_TOKEN" \\
  -H "Content-Type: application/json" \\
  -H "Idempotency-Key: order-1042-domain" \\
  -d '{"name": "example.com", "owner_id": 7}'</pre>
        <p class="hint">Success: <span class="mono">{"data": …}</span>. Errors: <span class="mono">{"error": {"status", "code", "message"}}</span> with codes like <span class="mono">validation_failed</span>, <span class="mono">not_found</span>, <span class="mono">conflict</span>, <span class="mono">rate_limited</span>. Limit: 300 requests/min per token.</p>
      </section>
      <section class="card">
        <h2>Endpoints</h2>
        <div class="table-wrap"><table>
          <thead><tr><th>Method</th><th>Path</th><th>What it does</th></tr></thead>
          <tbody>
            ${visible.map((r) => html`<tr>
              <td><em class="pill ${r.method === 'GET' ? '' : r.method === 'DELETE' ? 'red' : 'lime'}">${r.method}</em></td>
              <td class="mono nowrap">${r.path}</td>
              <td>${r.description}${r.admin ? html` <em class="pill">admin</em>` : ''}</td>
            </tr>`)}
          </tbody>
        </table></div>
      </section>`;
    send(res, 200, page(req, { title: 'API reference', active: 'account', body, flash }));
  });
}
