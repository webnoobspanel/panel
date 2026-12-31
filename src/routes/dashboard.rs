use super::activity::{activity_table, recent};
use super::{get, post, Routes};
use crate::db;
use crate::html;
use crate::html::{on, Html};
use crate::i18n::tr;
use crate::services::domains::domains_for;
use crate::sys::{self, format_bytes, iso_date, now, time_ago};
use crate::views::{page_head, receipt, text, Head, Receipt};

fn uptime(sec: u64) -> String {
    let (d, h) = (sec / 86_400, sec % 86_400 / 3600);
    if d > 0 { format!("{d}d {h}h") } else { format!("{h}h {}m", sec % 3600 / 60) }
}

pub fn register(r: &mut Routes) {
    get(r, "/", |rq| {
        let (cx, user) = (rq.cx, rq.user());
        let scope = (!user.is_admin).then_some(user.id);
        let domains = domains_for(cx, user)?;
        let mailboxes = db::count(cx.db, "SELECT COUNT(*) FROM mailboxes m JOIN domains d ON d.id = m.domain_id WHERE (?1 IS NULL OR d.user_id = ?1)", [scope])?;
        let databases = db::count(cx.db, "SELECT COUNT(*) FROM databases WHERE (?1 IS NULL OR user_id = ?1)", [scope])?;
        let log = recent(cx, scope, i64::MAX, 8)?;
        // The sign-in before this one, so an unexpected login stands out.
        let previous = db::one(
            cx.db,
            "SELECT created_at, ip FROM audit_log WHERE user_id = ? AND action = 'login.success' ORDER BY id DESC LIMIT 1 OFFSET 1",
            [user.id],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?)),
        )?;

        // Customers see how much of their plan is used.
        let plan = crate::services::plan::usage(cx, user.id)?;
        let of = |n: i64, max: Option<i64>| max.map_or(n.to_string(), |max| format!("{n} / {max}"));
        let mut stats = vec![
            ("Domains", of(domains.len() as i64, plan.as_ref().map(|p| p.domains.1)), "/domains"),
            ("Mailboxes", of(mailboxes, plan.as_ref().map(|p| p.mailboxes.1)), "/domains"),
            ("Databases", of(databases, plan.as_ref().map(|p| p.databases.1)), "/databases"),
        ];
        if user.is_admin {
            stats.push(("Customers", db::count(cx.db, "SELECT COUNT(*) FROM users WHERE role = 'customer'", [])?.to_string(), "/users"));
        }
        if let Some(p) = plan.as_ref().filter(|p| p.disk.1 > 0) {
            stats.push(("Web space", format!("{} / {}", format_bytes(p.disk.0), format_bytes((p.disk.1 as u64) << 20)), "/domains"));
        }
        let stats: Vec<Html> = stats.iter().map(|(label, n, href)| html!(r#"<a class="stat" href="{}"><span class="n">{}</span><span class="label">{}</span></a>"#, href, n, tr(label))).collect();

        let two_factor_notice = (!user.totp_enabled).then(|| {
            html!(
                r#"<div class="notice">
        <div><strong>Two-factor sign-in is off.</strong> A password alone is one phishing email away from someone else running your server.</div>
        <a class="button small primary" href="/account#2fa">Turn it on</a>
      </div>"#
            )
        });

        // Admins see whether the agent is alive: without it nothing the panel writes reaches the server.
        let (mut agent_notice, mut services_card) = (None, None);
        let updates_notice = user.is_admin.then(|| crate::services::server_updates(&cx.app.cfg)).flatten().filter(|(n, reboot)| *n > 0 || *reboot).map(|(n, reboot)| {
            html!(
                r#"<div class="notice"><div>{}{}</div></div>"#,
                (n > 0).then(|| html!(r#"<strong>{} system updates are waiting.</strong> Install them on the server, for example with <span class="mono" translate="no">apt upgrade</span>. "#, n.to_string())),
                reboot.then(|| html!("<strong>The server needs a restart</strong> to finish an update."))
            )
        });
        let ssh_notice = (user.is_admin && crate::services::ssh_keys_open(&cx.app.cfg)).then(|| {
            html!(
                r#"<div class="notice"><div><strong>SSH on this server accepts keys from a site’s own folder.</strong> A customer can sign in with a key of their own and forward ports. Add the block <span class="mono" translate="no">Match User wn-*</span> from the agent’s README to the SSH server’s configuration.</div></div>"#
            )
        });
        // Nothing renews a certificate the customer brought, so say so before visitors get the warning.
        let soon = crate::sys::iso_date(crate::sys::now() + 30 * 86_400_000);
        let running_out: Vec<Html> = domains
            .iter()
            .filter_map(|d| {
                let c = crate::services::certs::status(cx, d).filter(|c| c.installed && !c.expires.is_empty() && c.expires < soon)?;
                Some(html!(r#"<li><a href="/domains/{}" translate="no">{}</a> · {}</li>"#, d.id.to_string(), d.name, c.expires))
            })
            .collect();
        let cert_notice = (!running_out.is_empty()).then(|| {
            html!(
                r#"<div class="notice"><div><strong>A certificate you brought runs out within 30 days, or already has.</strong> Nothing renews it: put in a new one, or remove it and the site goes back to Let’s Encrypt.
        <ul>{}</ul></div></div>"#,
                running_out
            )
        });
        let failed = if user.is_admin { crate::services::failed_jobs(&cx.app.cfg) } else { vec![] };
        let failed_notice = (!failed.is_empty()).then(|| {
            let lines: Vec<Html> = failed
                .iter()
                .map(|j| html!(r#"<li><span class="mono" translate="no">{} · {}</span>{}{}</li>"#, j.kind, j.label, (j.at > 0).then(|| html!(" · {}", crate::sys::format_date(j.at))), (!j.reason.is_empty()).then(|| html!(r#": <span translate="no">{}</span>"#, j.reason))))
                .collect();
            html!(
                r#"<div class="notice"><div><strong>The server could not apply {} changes.</strong> They are not retried: fix the cause and make the change again.
        <ul>{}</ul>
        <form method="post" action="/jobs/failed/clear">{}<button class="button small secondary" type="submit">Clear this list</button></form></div></div>"#,
                failed.len().to_string(),
                lines,
                crate::views::csrf_field(rq)
            )
        });
        if user.is_admin {
            let health = crate::services::agent_health(&cx.app.cfg);
            match &health {
                Some((at, _)) if now() - at < 3 * 60_000 => {}
                Some((at, _)) => agent_notice = Some(html!(r#"<div class="notice"><div><strong>The agent stopped reporting.</strong> Last sign of life: {}. Changes made in the panel are not applied to the server until it runs again.</div></div>"#, time_ago(*at))),
                None => agent_notice = Some(html!(r#"<div class="notice"><div><strong>The agent has never reported.</strong> Changes made in the panel are not applied to the server until it runs.</div></div>"#)),
            }
            if let Some((_, services)) = health.filter(|(_, s)| !s.is_empty()) {
                let pills: Vec<Html> = services
                    .iter()
                    .map(|(name, state)| {
                        html!(
                            r#"<div class="line"><em class="pill {}" translate="no">{} · {}</em><i class="lead"></i><form method="post" action="/services/restart" data-confirm="{}">{}<input type="hidden" name="service" value="{}"><button class="button small secondary" type="submit">Restart</button></form></div>"#,
                            if state == "active" { "lime" } else { "red" },
                            name,
                            state,
                            tr("Restart this service? What it serves is interrupted for a moment."),
                            crate::views::csrf_field(rq),
                            name
                        )
                    })
                    .collect();
                services_card = Some(html!(
                    r#"<section class="card">
        <div class="card-head"><h2>Services</h2></div>
        {}
      </section>"#,
                    pills
                ));
            }
        }

        let domain_list = if domains.is_empty() {
            html!(r#"<p class="empty">No domains yet. <a href="/domains/new">Add the first one.</a></p>"#)
        } else {
            let items: Vec<Html> = domains
                .iter()
                .take(6)
                .map(|d| {
                    html!(
                        r#"<li>
              <a href="/domains/{}" class="mono">{}</a>
              <span class="pills">
                {}
                <em class="pill {}">{}</em>
                <em class="pill">php {}</em>
              </span>
            </li>"#,
                        d.id,
                        d.name,
                        on(d.suspended(), r#"<em class="pill red">suspended</em>"#),
                        if d.ssl_enabled { "lime" } else { "" },
                        tr(if d.ssl_enabled { "https" } else { "http only" }),
                        d.php_version
                    )
                })
                .collect();
            html!(
                r#"<ul class="domain-list">
            {}
          </ul>"#,
                items
            )
        };

        let na = || "n/a".to_string();
        let lines = [
            ("Uptime", sys::uptime_seconds().map(uptime).unwrap_or_else(na)),
            ("Load (1/5/15)", sys::load().map(|l| format!("{:.2} {:.2} {:.2}", l[0], l[1], l[2])).unwrap_or_else(na)),
            ("Memory used", sys::memory().filter(|m| m.0 > 0).map(|(total, free)| format!("{}%", (total - free.min(total)) * 100 / total)).unwrap_or_else(na)),
            ("Disk", sys::disk_free(&cx.app.cfg.vhosts_root).map(|b| tr(&format!("{} free", format_bytes(b)))).unwrap_or_else(na)),
            ("Panel", format!("v{}", env!("CARGO_PKG_VERSION"))),
            ("License fees", "0.00".to_string()),
        ];
        let thanks = match previous {
            Some((at, ip)) => format!("Previous sign-in {} from {}.", time_ago(at), ip.unwrap_or_default()),
            None => "First sign-in. Welcome.".into(),
        };

        let body = html!(
            r#"
      {}

      {}
      {}
      {}
      {}
      {}
      {}

      <section class="stats">
        {}
      </section>

      <div class="split">
        <section class="card">
          <div class="card-head"><h2>Domains</h2><a class="more" href="/domains">All domains →</a></div>
          {}
        </section>

        {}
      </div>

      {}

      <section class="card">
        <div class="card-head"><h2>Recent activity</h2><a class="more" href="/activity">Full log →</a></div>
        {}
      </section>
    "#,
            page_head(
                html!(r#"Hey, <span class="lime">{}</span>."#, user.username),
                Head {
                    intro: text(if user.is_admin { "Here is what this server is doing." } else { "Here is everything on your plan." }),
                    actions: Some(html!(r#"<a class="button primary" href="/domains/new">Add a domain</a>"#)),
                    ..Head::default()
                }
            ),
            two_factor_notice,
            agent_notice,
            updates_notice,
            ssh_notice,
            failed_notice,
            cert_notice,
            stats,
            domain_list,
            receipt(Receipt {
                title: &sys::hostname(),
                meta: &format!("Server receipt · {}", iso_date(now())),
                label: "Server status summary",
                lines: &lines,
                total: ("Due", "€ 0.00"),
                slogan: false,
                thanks: &thanks,
                animate: false,
            }),
            services_card,
            activity_table(&log, user.is_admin)
        );
        rq.page("Dashboard", "dashboard", body)
    });

    post(r, "/jobs/failed/clear", |rq| {
        crate::services::clear_failed_jobs(rq.cx, &rq.actor())?;
        rq.set_flash("ok", "List cleared.")?;
        Ok(crate::http::Resp::redirect("/"))
    });

    post(r, "/services/restart", |rq| {
        let service = crate::services::restart_service(rq.cx, &rq.actor(), &rq.f("service"))?;
        rq.set_flash("ok", &format!("Restarting {service}. Its state here updates within a minute."))?;
        Ok(crate::http::Resp::redirect("/"))
    });
}
