use super::{get, Routes};
use crate::html;
use crate::html::{on, Html};
use crate::i18n::tr;
use crate::views::{page_head, t, Head};

// Generated from the API's own route table, so it can't drift from what is served.
pub fn register(r: &mut Routes) {
    get(r, "/api-reference", |rq| {
        let user = rq.user();
        let origin = &rq.cx.app.cfg.origin;
        let base = if origin.is_empty() { "https://panel.example.com" } else { origin };
        let rows: Vec<Html> = rq
            .cx
            .app
            .api
            .routes()
            .filter(|(_, _, route)| user.is_admin || !route.admin)
            .map(|(method, path, route)| {
                html!(
                    r#"<tr>
              <td><em class="pill {}">{}</em></td>
              <td class="mono nowrap">{}</td>
              <td>{}{}</td>
            </tr>"#,
                    match method {
                        "GET" => "",
                        "DELETE" => "red",
                        _ => "lime",
                    },
                    method,
                    path,
                    tr(route.description),
                    on(route.admin, r#" <em class="pill">admin</em>"#)
                )
            })
            .collect();
        let body = html!(
            r#"
      {}
      <section class="card">
        <h2>Example</h2>
        <pre class="code mono">curl {}/api/v1/domains \
  -H "Authorization: Bearer $WEBNOOBS_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: order-1042-domain" \
  -d '{{"name": "example.com", "owner_id": 7}}'</pre>
        <p class="hint">Success: <span class="mono">{{"data": …}}</span>. Errors: <span class="mono">{{"error": {{"status", "code", "message"}}}}</span> with codes like <span class="mono">validation_failed</span>, <span class="mono">not_found</span>, <span class="mono">conflict</span>, <span class="mono">rate_limited</span>. Limit: 300 requests/min per token.</p>
      </section>
      <section class="card">
        <h2>Endpoints</h2>
        <div class="table-wrap"><table>
          <thead><tr><th>Method</th><th>Path</th><th>What it does</th></tr></thead>
          <tbody>
            {}
          </tbody>
        </table></div>
      </section>"#,
            page_head(
                t("API reference"),
                Head {
                    kicker: Some(html!(r#"<a href="/account#api">Account</a> / API"#)),
                    intro: Some(html!(
                        r#"JSON over HTTPS. Authenticate with <span class="mono">Authorization: Bearer wn_…</span> from a token on your Account page. Send <span class="mono">Idempotency-Key</span> on POSTs so retries never create things twice."#
                    )),
                    ..Head::default()
                }
            ),
            base,
            rows
        );
        rq.page("API reference", "account", body)
    });
}
