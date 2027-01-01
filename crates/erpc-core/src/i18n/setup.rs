// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl Catalog {
    /// Reads catalogs from `(path, contents)` pairs, `path` being
    /// `<code>/<area>.toml` under the crate's `locales` directory. Files of
    /// a language erpc does not have, and files that are not TOML, are
    /// left out.
    ///
    /// # Errors
    ///
    /// Returns what is wrong with a file that does not read as a catalog.
    pub fn parse<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>) -> Result<Self, String> {
        let mut catalog = Self::default();
        for (path, contents) in files {
            let path = path.replace('\\', "/");
            let Some((code, file)) = path.split_once('/') else {
                continue;
            };
            let Some(area) = file.strip_suffix(".toml") else {
                continue;
            };
            let Some(lang) = Lang::ALL.into_iter().find(|l| l.code() == code) else {
                continue;
            };
            let table: toml::Table =
                toml::from_str(contents).map_err(|e| format!("{path}: {e}"))?;
            let messages = catalog.langs.entry(lang).or_default();
            flatten(area, &table, messages).map_err(|e| format!("{path}: {e}"))?;
        }
        Ok(catalog)
    }

    /// `key` in `lang`, filled in with `args`; English when `lang` lacks
    /// it, and the key itself when English does too.
    #[must_use]
    pub fn text(&self, lang: Lang, key: &str, args: &[Arg<'_>]) -> String {
        match self.find(lang, key) {
            Some((_, Message::Text(text))) => fill(text, args),
            Some((found, Message::Plural(forms))) => {
                fill(pick(forms, found.plural(0)).unwrap_or(key), args)
            }
            None => key.to_owned(),
        }
    }

    /// `key` in `lang` in the plural form `n` takes, with `n` as `{n}`
    /// besides `args`.
    #[must_use]
    pub fn plural(&self, lang: Lang, key: &str, n: u64, args: &[Arg<'_>]) -> String {
        let mut all: Vec<Arg<'_>> = vec![("n", &n)];
        all.extend_from_slice(args);
        match self.find(lang, key) {
            Some((_, Message::Text(text))) => fill(text, &all),
            Some((found, Message::Plural(forms))) => {
                fill(pick(forms, found.plural(n)).unwrap_or(key), &all)
            }
            None => key.to_owned(),
        }
    }

    /// Whether `key` is a message in English.
    #[must_use]
    pub fn has(&self, key: &str) -> bool {
        self.langs
            .get(&Lang::En)
            .is_some_and(|m| m.contains_key(key))
    }

    /// The English keys.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.langs
            .get(&Lang::En)
            .into_iter()
            .flat_map(|m| m.keys().map(String::as_str))
    }

    /// The message `key` names in `lang` without falling back, for a
    /// caller that has words of its own when a language has none.
    #[must_use]
    pub fn get(&self, lang: Lang, key: &str, args: &[Arg<'_>]) -> Option<String> {
        match self.langs.get(&lang)?.get(key)? {
            Message::Text(text) => Some(fill(text, args)),
            Message::Plural(_) => None,
        }
    }

    /// Everything that keeps the catalogs from being complete: a key a
    /// language lacks or English does not have, placeholders that differ
    /// from English, a plural form a language's rule needs and its message
    /// does not give. Empty when every language says everything.
    #[must_use]
    pub fn problems(&self) -> Vec<String> {
        let empty = BTreeMap::new();
        let english = self.langs.get(&Lang::En).unwrap_or(&empty);
        let mut problems = Vec::new();
        for lang in Lang::ALL {
            let messages = self.langs.get(&lang).unwrap_or(&empty);
            let code = lang.code();
            for (key, source) in english {
                let Some(message) = messages.get(key) else {
                    problems.push(format!("{code}: {key} is missing"));
                    continue;
                };
                let want = placeholders_of(source);
                let got = placeholders_of(message);
                if want != got {
                    problems.push(format!(
                        "{code}: {key} has placeholders {got:?}, English has {want:?}"
                    ));
                }
                match (source, message) {
                    (Message::Text(_), Message::Plural(_)) => {
                        problems.push(format!("{code}: {key} has plural forms, English has none"));
                    }
                    (Message::Plural(_), Message::Text(_)) => {
                        problems.push(format!("{code}: {key} has no plural forms, English has"));
                    }
                    (_, Message::Plural(forms)) => {
                        for form in lang.plural_forms() {
                            if !forms.contains_key(form.name()) && !forms.contains_key("other") {
                                problems.push(format!(
                                    "{code}: {key} lacks the plural form {}",
                                    form.name()
                                ));
                            }
                        }
                    }
                    _ => {}
                }
            }
            for key in messages.keys().filter(|k| !english.contains_key(*k)) {
                problems.push(format!("{code}: {key} is not an English key"));
            }
        }
        problems
    }

    pub(super) fn find(&self, lang: Lang, key: &str) -> Option<(Lang, &Message)> {
        [lang, Lang::En]
            .into_iter()
            .find_map(|l| self.langs.get(&l)?.get(key).map(|m| (l, m)))
    }
}

pub(super) fn pick<'a>(forms: &'a BTreeMap<&'static str, String>, form: Plural) -> Option<&'a str> {
    forms
        .get(form.name())
        .or_else(|| forms.get("other"))
        .or_else(|| forms.values().next())
        .map(String::as_str)
}

pub(super) const FORMS: [Plural; 4] = [Plural::One, Plural::Few, Plural::Many, Plural::Other];

pub(super) fn flatten(
    prefix: &str,
    table: &toml::Table,
    out: &mut BTreeMap<String, Message>,
) -> Result<(), String> {
    for (name, value) in table {
        let key = format!("{prefix}.{name}");
        match value {
            toml::Value::String(text) => {
                out.insert(key, Message::Text(text.clone()));
            }
            toml::Value::Table(inner)
                if !inner.is_empty()
                    && inner.iter().all(|(k, v)| {
                        v.is_str() && FORMS.iter().any(|f| f.name() == k.as_str())
                    }) =>
            {
                let forms = FORMS
                    .iter()
                    .filter_map(|f| {
                        inner
                            .get(f.name())
                            .and_then(toml::Value::as_str)
                            .map(|s| (f.name(), s.to_owned()))
                    })
                    .collect();
                out.insert(key, Message::Plural(forms));
            }
            toml::Value::Table(inner) => flatten(&key, inner, out)?,
            other => return Err(format!("{key} is a {}, not a string", other.type_str())),
        }
    }
    Ok(())
}

/// The placeholders a message uses, across its plural forms.
pub(super) fn placeholders_of(message: &Message) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    match message {
        Message::Text(text) => placeholders(text, &mut names),
        Message::Plural(forms) => {
            for text in forms.values() {
                placeholders(text, &mut names);
            }
            // A form may leave the count out ("one file" for 1).
            names.remove("n");
        }
    }
    names
}

pub(super) fn placeholders(text: &str, names: &mut BTreeSet<String>) {
    let mut rest = text;
    while let Some(at) = rest.find('{') {
        rest = &rest[at + 1..];
        if let Some(after) = rest.strip_prefix('{') {
            rest = after;
            continue;
        }
        if let Some(end) = rest.find('}') {
            names.insert(rest[..end].to_owned());
            rest = &rest[end + 1..];
        }
    }
}

/// `text` with each `{name}` replaced by its argument; a placeholder with
/// no argument is left as it is, where a test sees it.
fn fill(text: &str, args: &[Arg<'_>]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        match c {
            '{' if chars.peek().is_some_and(|(_, n)| *n == '{') => {
                chars.next();
                out.push('{');
            }
            '}' if chars.peek().is_some_and(|(_, n)| *n == '}') => {
                chars.next();
                out.push('}');
            }
            '{' => {
                let rest = &text[at + 1..];
                let Some(end) = rest.find('}') else {
                    out.push('{');
                    continue;
                };
                let name = &rest[..end];
                if let Some((_, value)) = args.iter().find(|(n, _)| *n == name) {
                    let _ = write!(out, "{value}");
                } else {
                    out.push('{');
                    out.push_str(name);
                    out.push('}');
                }
                for _ in 0..=name.chars().count() {
                    chars.next();
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// The placeholders `text` would leave unfilled with `args`, for tests.
#[must_use]
pub fn unfilled(text: &str) -> Vec<String> {
    let mut names = BTreeSet::new();
    placeholders(text, &mut names);
    names.into_iter().collect()
}
