// The UI text that helpers and specs select by, in each page language
// (LANG §5.1). The specs state the text themselves instead of importing
// the UI's catalogs, so a missing or changed translation fails a test.
// Matching by role name or text normalizes whitespace, so a no-break space
// (LANG §5.7) can be written as a space here, except in an <option> label.
import type { Page } from "@playwright/test";

export const words = {
  en: {
    signIn: "Sign in",
    signInButton: "Sign in with a passkey",
    myPasskeys: "My passkeys",
    signedOut: "Signed out",
    cantContinue: "Can't continue",
    notFound: "Page not found",
    signOutOfIam: "Sign out of iam?",
    linkNotUsable: "Link not usable",
    register: "Register a passkey",
    create: "Create a passkey",
    registered: "Passkey registered",
    asksToSignIn: "asks you to sign in",
    addSecond: "Add a second passkey",
    continueToApp: "Continue to app",
    rename: /^Rename/,
    newUsername: "New user's username",
    createUser: "Create user",
    enrollmentLinkFor: (username: string) => `Enrollment link for ${username}`,
    renameRole: (role: string) => new RegExp(`^Rename role ${role}`),
    description: "Description",
    saveDescription: "Save description",
    roleToGrant: "Role to grant",
    roleOn: (role: string, client: string) => `${role} on ${client}`,
    grantRole: "Grant role",
    nowHas: (role: string) => `now has ${role}`,
    olderEntries: "Older entries",
    newestEntries: "Newest entries",
    addPasskey: "Add a passkey",
    passkeyAdded: "Passkey added.",
    remove: /^Remove/,
    cancel: "Cancel",
    newPasskeyName: "Passkey",
  },
  pl: {
    signIn: "Zaloguj się",
    signInButton: "Zaloguj się kluczem dostępu",
    myPasskeys: "Moje klucze dostępu",
    signedOut: "Wylogowano",
    cantContinue: "Nie można kontynuować",
    notFound: "Nie znaleziono strony",
    signOutOfIam: "Wylogować się z iam?",
    linkNotUsable: "Nie można użyć linku",
    register: "Zarejestruj klucz dostępu",
    create: "Utwórz klucz dostępu",
    registered: "Zarejestrowano klucz dostępu",
    asksToSignIn: "prosi o zalogowanie",
    addSecond: "Dodaj drugi klucz dostępu",
    continueToApp: "Przejdź do aplikacji",
    rename: /^Zmień nazwę/,
    newUsername: "Nazwa nowego użytkownika",
    createUser: "Utwórz użytkownika",
    enrollmentLinkFor: (username: string) => `Link rejestracyjny dla użytkownika ${username}`,
    renameRole: (role: string) => new RegExp(`^Zmień nazwę roli ${role}`),
    description: "Opis",
    saveDescription: "Zapisz opis",
    roleToGrant: "Rola do przypisania",
    roleOn: (role: string, client: string) => `${role} w\u00a0kliencie ${client}`,
    grantRole: "Przypisz rolę",
    nowHas: (role: string) => `ma teraz rolę ${role}`,
    olderEntries: "Starsze wpisy",
    newestEntries: "Najnowsze wpisy",
    addPasskey: "Dodaj klucz dostępu",
    passkeyAdded: "Dodano klucz dostępu.",
    remove: /^Usuń/,
    cancel: "Anuluj",
    newPasskeyName: "Klucz dostępu",
  },
};

export type Lang = keyof typeof words;
export type Words = (typeof words)[Lang];

export const locales: Record<Lang, string> = { en: "en-US", pl: "pl-PL" };

// pageWords returns the text table for the language the loaded page is in
// (its <html lang>, which the UI sets before its first render).
export async function pageWords(page: Page): Promise<Words> {
  const lang = await page.evaluate(() => document.documentElement.lang);
  if (lang !== "en" && lang !== "pl") {
    throw new Error(`page language ${JSON.stringify(lang)}`);
  }
  return words[lang];
}

// polishDate matches a date in Polish medium format, such as "5 gru 2026".
export const polishDate = /\d{1,2} (sty|lut|mar|kwi|maj|cze|lip|sie|wrz|paź|lis|gru) \d{4}/;
