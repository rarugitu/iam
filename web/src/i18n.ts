// The page language (LANG §5.1): English by default, Polish when the
// browser prefers it. The browser's ordered list of preferred languages
// is read once, at load, before the first render, and the first entry
// whose primary subtag iam supports wins ("de-DE, pl-PL" gives Polish,
// "en-US, pl-PL" English). It holds until the next full page load: there
// is no manual switch and no live switch (LANG §3).
//
// Messages live next to their code (LANG §5.3): each module declares
//
//   const t = messages({ en: { title: "Sign in" }, pl: { title: "Zaloguj się" } });
//
// and uses t.title. The pl entry must have exactly the keys and types of
// the en entry, so a missing, extra or mistyped translation fails tsc -b
// (i18n.typecheck.ts proves it). Messages with values are functions;
// markup inside a sentence is a function returning JSX, never an HTML
// string (LANG §6).

export const languages = ["en", "pl"] as const;

export type Language = (typeof languages)[number];

// pickLanguage applies LANG §5.1 to a preference list such as
// navigator.languages: the first tag whose primary subtag, compared
// case-insensitively, is supported; English if none is.
function pickLanguage(preferred: readonly string[]): Language {
  for (const tag of preferred) {
    const primary = tag.split("-")[0]?.toLowerCase();
    const found = languages.find((l) => l === primary);
    if (found) return found;
  }
  return "en";
}

// preferredLanguages is the browser's list, or [navigator.language] where
// the list is missing (LANG §5.1). An empty list means English.
function preferredLanguages(): readonly string[] {
  if (navigator.languages) return navigator.languages;
  return navigator.language ? [navigator.language] : [];
}

// lang is the page's language, fixed for the life of the page.
export const lang: Language = pickLanguage(preferredLanguages());

// messages returns the catalog entry for the page's language. T comes from
// the en entry only (NoInfer), so the pl entry is checked against it:
// missing keys and wrong types are errors, and extra keys are excess
// properties of the object literal.
export function messages<T extends Record<string, unknown>>(catalog: { en: T; pl: NoInfer<T> }): T {
  return catalog[lang];
}

// Dates and times (LANG §5.5) in the page's language and the browser's
// time zone, in the styles v0.2.0 used. Audit entries use longDateTime:
// they need the second and the zone (the slog copy is in UTC).
export const date = new Intl.DateTimeFormat(lang, { dateStyle: "medium" });
export const dateTime = new Intl.DateTimeFormat(lang, { dateStyle: "medium", timeStyle: "short" });
export const longDateTime = new Intl.DateTimeFormat(lang, { dateStyle: "medium", timeStyle: "long" });
