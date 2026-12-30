use super::{get, Routes};
use crate::db;
use crate::error::Res;
use crate::html::{on, Html};
use crate::sys::format_date;
use crate::views::{page_head, t, text, Head};
use crate::{html, Cx};
use rusqlite::{params, Row};

const PAGE_SIZE: usize = 50;

pub struct AuditRow {
    pub id: i64,
    pub username: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub ip: Option<String>,
    pub source: String,
    pub created_at: i64,
}

fn map(r: &Row) -> rusqlite::Result<AuditRow> {
    Ok(AuditRow { id: r.get("id")?, username: r.get("username")?, action: r.get("action")?, target: r.get("target")?, ip: r.get("ip")?, source: r.get("source")?, created_at: r.get("created_at")? })
}

/// Newest first. `scope` limits the log to one user (customers see only their own).
pub fn recent(cx: Cx, scope: Option<i64>, before: i64, limit: usize) -> Res<Vec<AuditRow>> {
    db::all(cx.db, "SELECT * FROM audit_log WHERE (?1 IS NULL OR user_id = ?1) AND id < ?2 ORDER BY id DESC LIMIT ?3", params![scope, before, limit as i64], map)
}

pub fn activity_table(rows: &[AuditRow], show_user: bool) -> Html {
    if rows.is_empty() {
        return html!(r#"<p class="empty">Nothing logged yet.</p>"#);
    }
    let body: Vec<Html> = rows
        .iter()
        .map(|r| {
            let warn = ["fail", "lock", "rate"].iter().any(|w| r.action.contains(w));
            html!(
                r#"<tr class="{}">
        <td class="mono nowrap">{}</td>
        {}
        <td class="mono">{}</td>
        <td class="mono clip">{}</td>
        <td>{}</td>
        <td class="mono">{}</td>
      </tr>"#,
                if warn { "warn" } else { "" },
                format_date(r.created_at),
                show_user.then(|| html!(r#"<td class="mono">{}</td>"#, r.username.as_deref().unwrap_or("—"))),
                r.action,
                r.target,
                if r.source == "web" { html!(r#"<em class="pill">web</em>"#) } else { html!(r#"<em class="pill lime">{}</em>"#, r.source) },
                r.ip
            )
        })
        .collect();
    html!(
        r#"<div class="table-wrap"><table>
    <thead><tr><th>When</th>{}<th>Action</th><th>Target</th><th>Via</th><th>IP</th></tr></thead>
    <tbody>
      {}
    </tbody>
  </table></div>"#,
        on(show_user, "<th>User</th>"),
        body
    )
}

pub fn register(r: &mut Routes) {
    get(r, "/activity", |rq| {
        let user = rq.user();
        let before = rq.req.query("before").filter(|b| (1..=12).contains(&b.len()) && b.bytes().all(|c| c.is_ascii_digit())).and_then(|b| b.parse().ok()).unwrap_or(i64::MAX);
        let rows = recent(rq.cx, (!user.is_admin).then_some(user.id), before, PAGE_SIZE)?;
        let intro = if user.is_admin {
            "Every sign-in and change on this server, newest first. Failed and blocked sign-ins are highlighted."
        } else {
            "Everything done on your account, newest first."
        };
        let older = rows.last().filter(|_| rows.len() == PAGE_SIZE).map(|last| html!(r#"<div class="actions"><a class="button secondary" href="/activity?before={}">Older entries</a></div>"#, last.id));
        let body = html!(
            r#"
      {}
      <section class="card">{}</section>
      {}
    "#,
            page_head(t("Activity"), Head { intro: text(intro), ..Head::default() }),
            activity_table(&rows, user.is_admin),
            older
        );
        rq.page("Activity", "activity", body)
    });
}
