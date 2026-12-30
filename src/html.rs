// HTML is built with the `html!` macro. Every argument is escaped unless it is
// itself an `Html` value (the output of `html!`, or `raw()`, which should
// almost never be used). Forgetting to escape is therefore not possible: a
// plain string can only ever reach the page escaped.

use std::fmt;

#[derive(Clone, Default, Debug, PartialEq)]
pub struct Html(pub String);

pub fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '`' => out.push_str("&#96;"),
            '=' => out.push_str("&#61;"),
            c => out.push(c),
        }
    }
    out
}

pub fn raw(value: impl Into<String>) -> Html {
    Html(value.into())
}

/// A fixed attribute or snippet from the source code, included only when `cond` holds.
pub fn on(cond: bool, snippet: &'static str) -> Html {
    // Snippets with text in them are translated like templates; a brace means it is not one.
    Html(match cond {
        true if snippet.contains('>') && !snippet.contains(['{', '}']) => crate::i18n::render(snippet, &[]),
        true => snippet.to_string(),
        false => String::new(),
    })
}

pub trait Render {
    fn render(&self, out: &mut String);
}

impl Render for Html {
    fn render(&self, out: &mut String) {
        out.push_str(&self.0);
    }
}
impl Render for str {
    fn render(&self, out: &mut String) {
        out.push_str(&escape(self));
    }
}
impl Render for String {
    fn render(&self, out: &mut String) {
        out.push_str(&escape(self));
    }
}
impl<T: Render + ?Sized> Render for &T {
    fn render(&self, out: &mut String) {
        (**self).render(out);
    }
}
impl<T: Render> Render for Option<T> {
    fn render(&self, out: &mut String) {
        if let Some(v) = self {
            v.render(out);
        }
    }
}
impl<T: Render> Render for Vec<T> {
    fn render(&self, out: &mut String) {
        for v in self {
            v.render(out);
        }
    }
}
macro_rules! render_number {
    ($($t:ty),*) => {$(
        impl Render for $t {
            fn render(&self, out: &mut String) {
                out.push_str(&self.to_string());
            }
        }
    )*};
}
render_number!(i32, i64, u16, u32, u64, usize);

/// Wraps a macro argument so `format!` goes through `Render`.
pub struct R<'a, T: ?Sized>(pub &'a T);

impl<T: Render + ?Sized> fmt::Display for R<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        self.0.render(&mut out);
        f.write_str(&out)
    }
}

/// `html!("<p>{}</p>", user_input)` — positional arguments only, each one escaped.
/// Placeholders and arguments are counted when a template is rendered (debug builds),
/// and the tests render every page. The text of the template is translated into the visitor's language (see i18n.rs).
#[macro_export]
macro_rules! html {
    ($fmt:literal $(, $arg:expr)* $(,)?) => {{
        $crate::html::Html($crate::i18n::render($fmt, &[$(&$arg as &dyn $crate::html::Render),*]))
    }};
}
