// Page layout and the small pieces every page shares.

use crate::html::{on, Html, Render};
use crate::i18n::{self, tr};
use crate::session::{Flash, Session};
use crate::{html, Rq};

pub fn csrf_field(rq: &Rq) -> Html {
    html!(r#"<input type="hidden" name="_csrf" value="{}">"#, rq.session().csrf)
}

/// Options for `post_button`. `..Btn::default()` gives a plain secondary button.
pub struct Btn<'a> {
    pub cls: &'a str,
    pub confirm: &'a str,
    pub fields: &'a [(&'a str, &'a str)],
}

impl Default for Btn<'_> {
    fn default() -> Self {
        Btn { cls: "secondary", confirm: "", fields: &[] }
    }
}

/// A one-button form for state-changing actions. Never a GET link.
pub fn post_button(rq: &Rq, action: &str, label: &str, o: Btn) -> Html {
    let confirm = (!o.confirm.is_empty()).then(|| html!(r#" data-confirm="{}""#, tr(o.confirm)));
    let fields: Vec<Html> = o.fields.iter().map(|(k, v)| html!(r#"<input type="hidden" name="{}" value="{}">"#, k, v)).collect();
    html!(
        r#"<form method="post" action="{}" class="inline"{}>
    {}
    {}
    <button class="button small {}" type="submit">{}</button>
  </form>"#,
        action,
        confirm,
        csrf_field(rq),
        fields,
        o.cls,
        tr(label)
    )
}

fn nav(session: &Session, active: &str) -> Html {
    let mut items = vec![("/", "Dashboard", "dashboard"), ("/domains", "Domains", "domains"), ("/databases", "Databases", "databases"), ("/activity", "Activity", "activity")];
    if session.user.is_admin {
        items.push(("/users", "Users", "users"));
    }
    items.push(("/account", "Account", "account"));
    let links: Vec<Html> = items.iter().map(|(href, label, key)| html!(r#"<a href="{}"{}>{}</a>"#, href, on(*key == active, r#" aria-current="page""#), tr(label))).collect();
    html!(
        r#"<nav class="links" aria-label="Main navigation">
    {}
  </nav>"#,
        links
    )
}

fn flash_banner(flash: Option<&Flash>) -> Option<Html> {
    let flash = flash?;
    let error = flash.kind == "error";
    Some(html!(
        r#"<div class="flash {}" role="{}">
    <div class="wrap">{}</div>
  </div>"#,
        if error { "error" } else { "ok" },
        if error { "alert" } else { "status" },
        tr(&flash.message)
    ))
}

fn document(title: &str, body: Html, body_class: &str) -> Html {
    html!(
        r##"<!doctype html>
<html lang="{}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#0F1012">
  <meta name="robots" content="noindex, nofollow">
  <title>{} · webnoobs</title>
  <link rel="preload" href="/static/fonts/bricolage-grotesque.woff2" as="font" type="font/woff2" crossorigin>
  <link rel="stylesheet" href="/static/app.css">
  <link rel="icon" href="/static/favicon.svg" type="image/svg+xml">
  <script src="/static/app.js" defer></script>
</head>
<body class="{}">
{}
</body>
</html>"##,
        i18n::current(),
        tr(title),
        body_class,
        body
    )
}

/// A page for a signed-in user: navigation, flash message, footer.
pub fn page(session: &Session, flash: Option<&Flash>, title: &str, active: &str, body: Html) -> Html {
    let user = &session.user;
    let inner = html!(
        r##"
  <a class="skip" href="#main">Skip to content</a>
  <header class="topbar">
    <div class="wrap nav">
      <a class="brand" href="/" aria-label="webnoobs dashboard"><span>&gt;_</span>webnoobs</a>
      {}
      <div class="who">
        <span class="mono">{}{}</span>
        <form method="post" action="/logout" class="inline">
          <input type="hidden" name="_csrf" value="{}">
          <button class="button small secondary" type="submit">Log out</button>
        </form>
      </div>
    </div>
  </header>
  {}
  <main id="main" class="wrap main">
    {}
  </main>
  <footer>
    <div class="wrap footer-inner">
      <span class="footer-brand">webnoobs</span>
      <span class="disclaimer">Not affiliated with WebPros. Obviously.</span>
      <span class="mono">session expires after 30 min idle</span>
      {}
    </div>
  </footer>"##,
        nav(session, active),
        user.username,
        on(user.is_admin, r#" <em class="tag">admin</em>"#),
        session.csrf,
        flash_banner(flash),
        body,
        language_switch()
    );
    document(title, inner, "")
}

/// Pages for people who aren't signed in (login, 2FA, errors).
pub fn bare(title: &str, body: Html) -> Html {
    let inner = html!(
        r#"
  <header class="topbar plain">
    <div class="wrap nav">
      <a class="brand" href="/" aria-label="webnoobs"><span>&gt;_</span>webnoobs</a>
    </div>
  </header>
  <main id="main">{}</main>
  <footer>
    <div class="wrap footer-inner">
      <span class="footer-brand">webnoobs</span>
      <span class="disclaimer">Not affiliated with WebPros. Obviously.</span>
      {}
    </div>
  </footer>"#,
        body,
        language_switch()
    );
    document(title, inner, "bare")
}

#[derive(Default)]
pub struct Head {
    pub kicker: Option<Html>,
    pub intro: Option<Html>,
    pub actions: Option<Html>,
}

/// Plain text in the visitor's language, as an (escaped) HTML value.
pub fn t(value: &str) -> Html {
    html!("{}", tr(value))
}

/// `t` for the optional parts of `Head`.
pub fn text(value: &str) -> Option<Html> {
    Some(t(value))
}

/// Links to the other languages. The choice is kept in a cookie.
fn language_switch() -> Html {
    let links: Vec<Html> = i18n::LANGS
        .iter()
        .filter(|l| l.0 != i18n::current())
        .map(|(code, name, _)| html!(r#"<a href="/lang?set={}" lang="{}" hreflang="{}">{}</a>"#, code, code, code, name))
        .collect();
    html!(r#"<span class="langs">{}</span>"#, links)
}

pub fn page_head(title: impl Render, h: Head) -> Html {
    html!(
        r#"<div class="page-head">
    <div>
      {}
      <h1>{}</h1>
      {}
    </div>
    {}
  </div>"#,
        h.kicker.map(|k| html!(r#"<p class="kicker">{}</p>"#, k)),
        title,
        h.intro.map(|i| html!(r#"<p class="intro">{}</p>"#, i)),
        h.actions.map(|a| html!(r#"<div class="actions">{}</div>"#, a))
    )
}

pub fn error_page(session: Option<&Session>, status: u16, message: &str) -> Html {
    let heading = match status {
        404 => "Nothing here.",
        403 => "Not allowed.",
        s if s >= 500 => "Something broke.",
        _ => "That didn’t work.",
    };
    let body = html!(
        r#"<section class="wrap error-page">
    <p class="kicker mono">HTTP {}</p>
    <h1>{}</h1>
    <p class="intro">{}</p>
    <div class="actions"><a class="button primary" href="/">Back to the dashboard</a></div>
  </section>"#,
        status,
        tr(heading),
        tr(message)
    );
    let title = format!("Error {status}");
    match session {
        Some(s) if s.is_full() => page(s, None, &title, "", body),
        _ => bare(&title, body),
    }
}

/// The receipt from the webnoobs.com homepage, reused for the login page and dashboard.
pub struct Receipt<'a> {
    pub title: &'a str,
    pub meta: &'a str,
    pub label: &'a str,
    pub lines: &'a [(&'a str, String)],
    pub total: (&'a str, &'a str),
    pub slogan: bool,
    pub thanks: &'a str,
    pub animate: bool,
}

pub fn receipt(r: Receipt) -> Html {
    let lines: Vec<Html> = r.lines.iter().map(|(k, v)| html!(r#"<div class="line"><span>{}</span><i class="lead"></i><span>{}</span></div>"#, tr(k), v)).collect();
    html!(
        r#"<div class="receipt-wrap">
    <div class="receipt{}" role="img" aria-label="{}">
      <h2>{}</h2>
      <div class="meta">{}</div>
      <hr class="rule">
      {}
      <hr class="rule"><div class="line total"><span>{}</span><i class="lead"></i><span>{}</span></div>
      {}
      <p class="thanks">{}</p>
    </div>
  </div>"#,
        on(r.animate, " print"),
        tr(r.label),
        r.title,
        tr(r.meta),
        lines,
        tr(r.total.0),
        r.total.1,
        on(
            r.slogan,
            r#"<div class="slogan" aria-hidden="true" translate="no">
        <span class="word"><span class="first">P</span>anel</span>
        <span class="word"><span class="first">L</span>icensing</span>
        <span class="word"><span class="first">E</span>liminated.</span>
        <span class="word"><span class="first">S</span>erver</span>
        <span class="word"><span class="first">K</span>ept.</span>
      </div>"#
        ),
        tr(r.thanks)
    )
}
