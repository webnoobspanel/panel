// Translations. English is the source language: the English text itself is
// the lookup key, so untranslated text falls back to English by itself.
//
// Two things get translated, both automatically:
//   * the text inside `html!` templates (every text node, plus title and
//     aria-label attributes), before the arguments are filled in;
//   * messages built elsewhere (errors, flash messages, button labels) when
//     they are shown, through `tr`. A key such as "{} was removed." also
//     matches the finished message "example.com was removed.".
//
// To add a language: add locales/<code>.json and one line to LANGS.
// `cargo test i18n` lists every string a language is still missing.

use crate::html::Render;
use std::cell::Cell;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Mutex, OnceLock};

/// (code, name shown in the language switch, translations as JSON)
pub const LANGS: [(&str, &str, &str); 2] = [("en", "English", "{}"), ("de", "Deutsch", include_str!("../locales/de.json"))];

thread_local! {
    // A request is handled start to finish on one thread, so the language
    // does not have to be passed through every template call.
    static LANG: Cell<&'static str> = const { Cell::new("en") };
}

pub fn set(lang: &'static str) {
    LANG.with(|l| l.set(lang));
}

pub fn current() -> &'static str {
    LANG.with(|l| l.get())
}

pub fn supported(code: &str) -> Option<&'static str> {
    LANGS.iter().map(|l| l.0).find(|c| *c == code)
}

/// The visitor's own choice (cookie) wins, then the browser's Accept-Language, then English.
pub fn pick(cookie: Option<&str>, accept_language: &str) -> &'static str {
    cookie
        .and_then(supported)
        .or_else(|| accept_language.split(',').filter_map(|part| supported(part.split([';', '-']).next()?.trim().to_lowercase().as_str())).next())
        .unwrap_or("en")
}

struct Dict {
    exact: HashMap<String, String>,
    /// Keys with placeholders, split at "{}", for matching finished messages.
    patterns: Vec<(Vec<String>, String)>,
}

/// The keys with placeholders, most specific first, so "Files · {}" wins over "{} · {}".
fn patterns(exact: &HashMap<String, String>) -> Vec<(Vec<String>, String)> {
    let mut found: Vec<(Vec<String>, String)> = exact.iter().filter(|(k, _)| k.contains("{}")).map(|(k, v)| (k.split("{}").map(str::to_string).collect(), v.clone())).collect();
    found.sort_by_key(|(parts, _)| std::cmp::Reverse(parts.iter().map(String::len).sum::<usize>()));
    found
}

fn dict() -> Option<&'static Dict> {
    static DICTS: OnceLock<HashMap<&'static str, Dict>> = OnceLock::new();
    let dicts = DICTS.get_or_init(|| {
        LANGS
            .iter()
            .skip(1)
            .map(|(code, _, json)| {
                let exact: HashMap<String, String> = serde_json::from_str(json).unwrap_or_else(|e| panic!("locales/{code}.json: {e}"));
                (*code, Dict { patterns: patterns(&exact), exact })
            })
            .collect()
    });
    dicts.get(current())
}

fn missing_set() -> &'static Mutex<BTreeSet<(&'static str, String)>> {
    static MISSING: OnceLock<Mutex<BTreeSet<(&'static str, String)>>> = OnceLock::new();
    MISSING.get_or_init(Default::default)
}

/// Strings that were looked up in `lang` and had no translation. Debug builds only (used by the tests).
pub fn missing(lang: &str) -> Vec<String> {
    missing_set().lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|(l, _)| *l == lang).map(|(_, s)| s.clone()).collect()
}

fn lookup(d: &Dict, key: &str) -> Option<String> {
    let found = d.exact.get(key).cloned();
    if found.is_none() && cfg!(debug_assertions) {
        missing_set().lock().unwrap_or_else(|e| e.into_inner()).insert((current(), key.to_string()));
    }
    found
}

/// Fills "{}" (next argument) and "{0}", "{1}" (by position) placeholders; "{{" and "}}" are literal braces.
fn fill(template: &str, arg: &mut dyn FnMut(usize, &mut String)) -> String {
    let mut out = String::with_capacity(template.len() + 64);
    let mut next = 0;
    let mut rest = template;
    while let Some(i) = rest.find(['{', '}']) {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        if tail.starts_with("{{") || tail.starts_with("}}") {
            out.push_str(&tail[..1]);
            rest = &tail[2..];
        } else if let Some(end) = tail.find('}').filter(|_| tail.starts_with('{')) {
            let index = tail[1..end].parse().unwrap_or(next);
            next = index + 1;
            arg(index, &mut out);
            rest = &tail[end + 1..];
        } else {
            out.push_str(&tail[..1]);
            rest = &tail[1..];
        }
    }
    out.push_str(rest);
    out
}

/// Translates a finished message for display. Unknown text comes back unchanged.
pub fn tr(message: &str) -> String {
    let Some(d) = dict() else { return message.to_string() };
    if let Some(found) = d.exact.get(message) {
        return found.clone();
    }
    for (parts, translation) in &d.patterns {
        if let Some(captures) = capture(parts, message) {
            return fill(translation, &mut |i, out| out.push_str(captures.get(i).copied().unwrap_or("")));
        }
    }
    // Single words are not reported as missing: names and numbers pass through here too.
    if message.contains(' ') {
        lookup(d, message);
    }
    message.to_string()
}

/// Matches "a{}b{}c" (already split into ["a", "b", "c"]) against a message and returns what stands in for each "{}".
fn capture<'a>(parts: &[String], message: &'a str) -> Option<Vec<&'a str>> {
    let (first, last) = (parts.first()?, parts.last()?);
    let mut rest = message.strip_prefix(first.as_str())?.strip_suffix(last.as_str())?;
    if first.len() + last.len() > message.len() {
        return None;
    }
    let mut captures = Vec::new();
    for part in &parts[1..parts.len() - 1] {
        let at = rest.find(part.as_str())?;
        captures.push(&rest[..at]);
        rest = &rest[at + part.len()..];
    }
    captures.push(rest);
    Some(captures)
}

/// True if there is something to translate: a letter that is not part of a placeholder or an entity like &gt;.
fn has_words(text: &str) -> bool {
    let (mut in_placeholder, mut in_entity) = (false, false);
    text.chars().any(|c| {
        match c {
            '{' => in_placeholder = true,
            '}' => in_placeholder = false,
            '&' => in_entity = true,
            ';' | ' ' => in_entity = false,
            _ => {}
        }
        c.is_alphabetic() && !in_placeholder && !in_entity
    })
}

/// Copies `text`, giving every placeholder its absolute position ("{}" → "{3}"), so a translation
/// can reorder its arguments without disturbing the rest of the template. Returns how many it saw.
fn renumber(text: &str, base: usize, out: &mut String) -> usize {
    let (mut next, mut count) = (0, 0);
    let mut rest = text;
    while let Some(i) = rest.find(['{', '}']) {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        if tail.starts_with("{{") || tail.starts_with("}}") {
            out.push_str(&tail[..2]);
            rest = &tail[2..];
        } else if let Some(end) = tail.find('}').filter(|_| tail.starts_with('{')) {
            let index = tail[1..end].parse().unwrap_or(next);
            next = index + 1;
            count += 1;
            out.push_str(&format!("{{{}}}", base + index));
            rest = &tail[end + 1..];
        } else {
            out.push_str(&tail[..1]);
            rest = &tail[1..];
        }
    }
    out.push_str(rest);
    count
}

/// The translated template being built.
struct Out<'a> {
    d: &'a Dict,
    text: String,
    /// Placeholders emitted so far.
    base: usize,
}

impl Out<'_> {
    fn raw(&mut self, original: &str) {
        self.base += renumber(original, self.base, &mut self.text);
    }

    /// Translates `original` as one unit (keeping the whitespace around it), or copies it if there is no translation.
    fn translated(&mut self, original: &str) {
        let core = original.trim();
        let key = core.split_whitespace().collect::<Vec<_>>().join(" ");
        let Some(found) = lookup(self.d, &key) else { return self.raw(original) };
        self.text.push_str(&original[..original.len() - original.trim_start().len()]);
        renumber(&found, self.base, &mut self.text);
        self.base += renumber(core, 0, &mut String::new());
        self.text.push_str(&original[original.trim_end().len()..]);
    }

    /// A tag on its own: only its human-readable attributes are translated.
    fn tag(&mut self, tag: &str) {
        let mut rest = tag;
        // data-copied: what a copy button says after it was pressed (public/app.js).
        let next = |rest: &str| [" title=\"", " aria-label=\"", " alt=\"", " data-copied=\""].iter().filter_map(|a| Some(rest.find(a)? + a.len())).min();
        while let Some(value_from) = next(rest) {
            let len = rest[value_from..].find('"').unwrap_or(rest.len() - value_from);
            self.raw(&rest[..value_from]);
            let value = &rest[value_from..value_from + len];
            if has_words(value) { self.translated(value) } else { self.raw(value) }
            rest = &rest[value_from + len..];
        }
        self.raw(rest);
    }

    fn piece(&mut self, piece: &str, translate: bool) {
        match (piece.starts_with('<'), translate) {
            (true, _) => self.tag(piece),
            (false, true) => self.translated(piece),
            (false, false) => self.raw(piece),
        }
    }

    /// A run of text and inline tags between two block-level tags.
    fn unit(&mut self, pieces: &[&str]) {
        // Per piece: is it text worth translating, and how deep inside inline elements does it start and end.
        let (mut depth, mut code) = (0usize, 0usize);
        let info: Vec<(bool, usize, usize)> = pieces
            .iter()
            .map(|p| {
                let before = depth;
                if let Some(name) = tag_name(p) {
                    let opens = !p.starts_with("</");
                    if name != "br" {
                        depth = if opens { depth + 1 } else { depth.saturating_sub(1) };
                    }
                    if name == "code" {
                        code = if opens { code + 1 } else { code.saturating_sub(1) };
                    }
                    return (false, before, depth);
                }
                (code == 0 && has_words(p), before, depth)
            })
            .collect();
        let worded: Vec<usize> = (0..pieces.len()).filter(|&i| info[i].0).collect();
        let sentence = worded.len() > 1 && worded.iter().any(|&i| info[i].1 == 0);
        if !sentence {
            // Separate labels (or nothing at all): each text is its own key.
            // shortcut: text split by markup *inside* a link or badge becomes fragments; none exist today.
            return pieces.iter().zip(&info).for_each(|(p, i)| self.piece(p, i.0));
        }
        // A sentence with markup in it ("Read <a href="{}">the docs</a> first") is one key, so word order can change.
        let mut from = (0..=worded[0]).rev().find(|&i| info[i].1 == 0).unwrap_or(0);
        let mut to = (worded[worded.len() - 1]..pieces.len()).find(|&i| info[i].2 == 0).unwrap_or(pieces.len() - 1);
        // Punctuation next to it ("<a>…</a>.") belongs to the sentence.
        let punctuation = |p: &str| !p.starts_with('<') && !p.contains('{') && !p.trim().is_empty();
        if from > 0 && punctuation(pieces[from - 1]) {
            from -= 1;
        }
        if to + 1 < pieces.len() && punctuation(pieces[to + 1]) {
            to += 1;
        }
        pieces[..from].iter().for_each(|p| self.piece(p, false));
        self.translated(&pieces[from..=to].concat());
        pieces[to + 1..].iter().for_each(|p| self.piece(p, false));
    }
}

/// The element name if `piece` is a tag.
fn tag_name(piece: &str) -> Option<&str> {
    let name = piece.strip_prefix('<')?.trim_start_matches('/');
    Some(&name[..name.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(name.len())])
}

/// Elements that sit inside a sentence. Everything else separates one piece of text from the next.
const INLINE: [&str; 11] = ["a", "b", "strong", "em", "i", "code", "span", "kbd", "small", "abbr", "br"];
/// Elements whose content is code or user data, never prose.
const VERBATIM: [&str; 4] = ["pre", "textarea", "script", "style"];

/// Translates the prose of an `html!` template, leaving markup alone, and numbers its placeholders.
fn translate_template(d: &Dict, template: &str) -> String {
    let mut out = Out { d, text: String::with_capacity(template.len() + 64), base: 0 };
    // A fragment without any tag that sets an attribute (` data-x="{}"`) is the inside of a tag.
    if !template.contains('<') && template.contains("=\"") {
        out.raw(template);
        return out.text;
    }
    let mut pieces = Vec::new();
    let mut rest = template;
    while let Some(open) = rest.find('<') {
        let close = rest[open..].find('>').map(|i| open + i + 1).unwrap_or(rest.len());
        pieces.extend([&rest[..open], &rest[open..close]]);
        rest = &rest[close..];
    }
    pieces.push(rest);

    let mut unit: Vec<&str> = Vec::new();
    let mut verbatim: Option<&str> = None;
    for piece in pieces.into_iter().filter(|p| !p.is_empty()) {
        let name = tag_name(piece);
        if let Some(element) = verbatim {
            if name == Some(element) && piece.starts_with("</") {
                verbatim = None;
            }
            out.raw(piece);
        } else if name.is_none_or(|n| INLINE.contains(&n)) {
            unit.push(piece);
        } else {
            out.unit(&std::mem::take(&mut unit));
            out.tag(piece);
            // translate="no" is the standard way to mark an element whose text must stay as it is.
            verbatim = match name {
                Some(n) if piece.contains(" translate=\"no\"") => Some(n),
                _ => VERBATIM.into_iter().find(|v| name == Some(v) && !piece.starts_with("</")),
            };
        }
    }
    out.unit(&unit);
    out.text
}

/// What the `html!` macro calls: translate the template, then fill in the (escaped) arguments.
pub fn render(template: &'static str, args: &[&dyn Render]) -> String {
    let mut used = 0;
    let mut put = |i: usize, out: &mut String| {
        used = used.max(i + 1);
        match args.get(i) {
            Some(arg) => arg.render(out),
            None => debug_assert!(false, "template has more placeholders than arguments: {template}"),
        }
    };
    let Some(d) = dict() else {
        let out = fill(template, &mut put);
        debug_assert!(used == args.len(), "template has fewer placeholders than arguments: {template}");
        return out;
    };

    type Cache = Mutex<HashMap<(&'static str, usize, usize), String>>;
    static CACHE: OnceLock<Cache> = OnceLock::new();
    // Templates are string literals, so address and length identify one.
    let key = (current(), template.as_ptr() as usize, template.len());
    let cache = CACHE.get_or_init(Default::default);
    let translated = cache.lock().unwrap_or_else(|e| e.into_inner()).entry(key).or_insert_with(|| translate_template(d, template)).clone();
    fill(&translated, &mut put)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dict() -> Dict {
        let exact: HashMap<String, String> = [("Add a domain", "Domain hinzufügen"), ("{} recovery codes left.", "Noch {} Wiederherstellungscodes."), ("Server status", "Serverstatus"), ("{} is now {}.", "{1}: {0}"), (r#"Ask <a href="{}">{}</a> for <strong>help</strong>."#, r#"Für <strong>Hilfe</strong> <a href="{}">{}</a> fragen."#)]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Dict { patterns: patterns(&exact), exact }
    }

    #[test]
    fn i18n_templates_translate_text_but_never_markup_or_code() {
        let d = test_dict();
        assert_eq!(
            translate_template(&d, r#"<a class="Add a domain" href="{}" aria-label="Server status">  Add a domain </a><p>{} recovery codes left.</p>"#),
            r#"<a class="Add a domain" href="{0}" aria-label="Serverstatus">  Domain hinzufügen </a><p>Noch {1} Wiederherstellungscodes.</p>"#
        );
        assert_eq!(translate_template(&d, "<pre>Add a domain</pre><p><code>Add a domain</code>{}</p>"), "<pre>Add a domain</pre><p><code>Add a domain</code>{0}</p>");
        assert_eq!(translate_template(&d, r#"<div translate="no"><b>Add a domain</b></div><p>Add a domain</p>"#), r#"<div translate="no"><b>Add a domain</b></div><p>Domain hinzufügen</p>"#);
        assert_eq!(translate_template(&d, r#" data-confirm="{}""#), r#" data-confirm="{0}""#);
        assert_eq!(translate_template(&d, "Add a domain"), "Domain hinzufügen");
        assert_eq!(translate_template(&d, r#"<img alt="Add a domain" title="Server status" data-copied="{}">"#), r#"<img alt="Domain hinzufügen" title="Serverstatus" data-copied="{0}">"#);
        assert_eq!(translate_template(&d, "<b>&gt;_ {} · 42</b> {{x}}"), "<b>&gt;_ {0} · 42</b> {{x}}");
        // Neighbouring labels stay separate keys.
        assert_eq!(translate_template(&d, "<a>Add a domain</a> <a>Server status</a>"), "<a>Domain hinzufügen</a> <a>Serverstatus</a>");
    }

    #[test]
    fn i18n_a_sentence_with_markup_is_one_key_and_may_reorder_its_arguments() {
        let d = test_dict();
        assert_eq!(
            translate_template(&d, r#"<td>{}</td><p>  Ask <a href="{}">{}</a> for
                <strong>help</strong>. </p><i>{}</i>"#),
            r#"<td>{0}</td><p>  Für <strong>Hilfe</strong> <a href="{1}">{2}</a> fragen. </p><i>{3}</i>"#
        );
        assert_eq!(translate_template(&d, "<p>{} is now {}.</p>{}"), "<p>{1}: {0}</p>{2}");
    }

    #[test]
    fn i18n_fill_and_capture() {
        let mut args = |i: usize, out: &mut String| out.push_str(["a", "b"][i]);
        assert_eq!(fill("{} {{x}} {} {0}", &mut args), "a {x} b a");
        let parts = |k: &str| k.split("{}").map(str::to_string).collect::<Vec<_>>();
        assert_eq!(capture(&parts("{} is now {}."), "example.com is now active."), Some(vec!["example.com", "active"]));
        assert_eq!(capture(&parts("{} is now {}."), "something else"), None);
        assert_eq!(capture(&parts("ab{}ba"), "aba"), None);
    }

    /// Counts the placeholders of a key or translation ("{{" is a literal brace).
    fn placeholders(text: &str) -> usize {
        renumber(text, 0, &mut String::new())
    }

    #[test]
    fn i18n_locale_files_keep_their_placeholders_and_markup() {
        for (code, _, json) in LANGS {
            let entries: HashMap<String, String> = serde_json::from_str(json).unwrap_or_else(|e| panic!("locales/{code}.json: {e}"));
            for (key, value) in entries {
                assert_eq!(placeholders(&key), placeholders(&value), "{code}: placeholders differ in {key:?}");
                assert_eq!(key.matches('<').count(), value.matches('<').count(), "{code}: markup differs in {key:?}");
                assert!(!value.is_empty(), "{code}: empty translation for {key:?}");
            }
        }
    }

    /// Reads the panel's own source: every template and every message in it must have a translation,
    /// so a new string cannot ship untranslated without this test saying which one.
    #[test]
    fn i18n_every_text_in_the_source_is_translated() {
        fn sources(dir: &std::path::Path, out: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    sources(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") && !path.ends_with("i18n.rs") && !path.ends_with("provision.rs") {
                    out.push(std::fs::read_to_string(path).unwrap());
                }
            }
        }
        let mut files = Vec::new();
        sources(std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src")), &mut files);
        assert!(files.len() > 20);

        for (lang, ..) in LANGS.iter().skip(1) {
            set(lang);
            let d = dict().unwrap();
            for file in &files {
                // Raw strings are the HTML templates.
                let mut plain = String::new();
                let mut rest = file.as_str();
                while let Some(start) = rest.find("r#\"").or_else(|| rest.find("r##\"")) {
                    let hashes = if rest[start..].starts_with("r##") { "\"##" } else { "\"#" };
                    let body = &rest[start + hashes.len() + 1..];
                    let end = body.find(hashes).unwrap();
                    translate_template(d, &body[..end]);
                    plain.push_str(&rest[..start]);
                    rest = &body[end + hashes.len()..];
                }
                plain.push_str(rest);
                // Ordinary strings that read like a sentence are messages shown to people; html!("…") is a template too.
                for (before, literal) in plain.split('"').collect::<Vec<_>>().chunks(2).filter(|c| c.len() == 2).map(|c| (c[0], c[1])) {
                    if before.ends_with("html!(") {
                        translate_template(d, literal);
                    }
                    let sentence = literal.starts_with(|c: char| c.is_uppercase() || c == '{') && literal.contains(' ') && literal.ends_with(['.', '?', '!']);
                    let internal = ["SELECT ", "UPDATE ", "DELETE ", "INSERT ", "{SELECT}", "Refusing to serve", "Set PANEL_ORIGIN"].iter().any(|p| literal.starts_with(p));
                    if sentence && !internal && !literal.contains('\\') {
                        // "{name} was removed." → the key "{} was removed."
                        let mut key = String::new();
                        renumber(literal, 0, &mut key);
                        let key: String = key.split('{').enumerate().map(|(i, part)| if i == 0 { part.to_string() } else { format!("{{}}{}", part.split_once('}').map_or("", |p| p.1)) }).collect();
                        lookup(d, &key);
                    }
                }
            }
            let lacking = missing(lang);
            set("en");
            assert!(lacking.is_empty(), "locales/{lang}.json lacks {} strings:\n{}", lacking.len(), lacking.iter().map(|m| format!("  {m:?}: \"\",")).collect::<Vec<_>>().join("\n"));
        }
    }

    #[test]
    fn i18n_language_choice() {
        assert_eq!(pick(None, "de-DE,de;q=0.9,en;q=0.8"), "de");
        assert_eq!(pick(None, "fr-FR, en;q=0.5"), "en");
        assert_eq!(pick(Some("en"), "de"), "en");
        assert_eq!(pick(Some("xx"), "de"), "de");
        assert_eq!(pick(None, ""), "en");
    }
}
