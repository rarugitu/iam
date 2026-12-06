// Text for the API's error codes (LANG §5.4). Every /api/* error is
// {"error": "<code>"} (internal/api/codes.go), and this catalog turns the
// code into a sentence in the page's language. The English sentences are
// the ones v0.2.0's server sent. internal/api's TestCodesHaveUIText fails
// if the server can return a code that has no line here, so keep one
// "code:" per line.
import { messages } from "./i18n";

const generic = {
  en: "Something went wrong. Please try again.",
  pl: "Coś poszło nie tak. Spróbuj ponownie.",
};

const text = messages({
  en: {
    sign_in: "Please sign in.",
    login_rejected: "This passkey could not be verified. Use a passkey registered with iam.",
    not_active: "This account is not active. Ask an administrator.",
    invalid_link: "This link is invalid or has expired. Ask an administrator for a new one.",
    start_again: "The passkey request expired. Please try again.",
    busy: "iam is very busy right now, and your passkey request was lost. Please try again right away.",
    registration_rejected: "The passkey could not be registered. Please try again.",
    passkey_exists: "This passkey is already registered.",
    too_many_passkeys: "You already have 10 passkeys, the most iam allows. Remove one first.",
    last_passkey: "This is your only passkey. Add another one before you remove it.",
    invalid_passkey_name: "A passkey name is 1-64 characters, without control or invisible characters.",
    not_admin: "This needs the admin role on iam.",
    not_found: "Not found. It may have been deleted.",
    invalid_username: "A username is 1-64 characters: lowercase letters, digits, dot, underscore and hyphen.",
    username_taken: "That username is taken.",
    wrong_status: "Not possible in the user's current status.",
    last_admin: "The last active admin can't be disabled, deleted or lose the admin role.",
    link_disabled: "Disabled users can't get a link. Re-enable the user first.",
    only_passkey:
      "This is the user's only passkey, so it can't be removed. If they lost it, issue a re-enroll link instead; if it may be stolen, disable the user first.",
    exists: "That already exists.",
    built_in: "The built-in client iam and its admin role can't be changed.",
    invalid_client_id:
      "A client_id is 1-64 characters: lowercase letters, digits, dot, underscore and hyphen; not . or ..",
    invalid_role_name:
      "A role name is 1-64 characters: lowercase letters, digits, dot, underscore and hyphen; not . or ..",
    invalid_uri:
      "A redirect URI must be an absolute https URI with a lowercase host, or http on 127.0.0.1, [::1] or localhost; no user info, fragment, wildcard or spaces.",
    invalid_before: "before must be a positive entry number.",
    // The UI never causes these four; they get the generic text.
    internal: generic.en,
    unsupported_media_type: generic.en,
    body_too_large: generic.en,
    invalid_body: generic.en,
  },
  pl: {
    sign_in: "Zaloguj się.",
    login_rejected: "Nie udało się zweryfikować tego klucza dostępu. Użyj klucza dostępu zarejestrowanego w\u00a0iam.",
    not_active: "To konto nie jest aktywne. Skontaktuj się z\u00a0administratorem.",
    invalid_link: "Ten link jest nieprawidłowy lub wygasł. Poproś administratora o\u00a0nowy.",
    start_again: "Upłynął czas oczekiwania na klucz dostępu. Spróbuj ponownie.",
    busy: "Serwer iam jest teraz bardzo obciążony i\u00a0żądanie klucza dostępu przepadło. Spróbuj ponownie od razu.",
    registration_rejected: "Nie udało się zarejestrować klucza dostępu. Spróbuj ponownie.",
    passkey_exists: "Ten klucz dostępu jest już zarejestrowany.",
    too_many_passkeys: "Masz już 10 kluczy dostępu, a\u00a0iam nie pozwala na więcej. Najpierw usuń jeden z\u00a0nich.",
    last_passkey: "To Twój jedyny klucz dostępu. Zanim go usuniesz, dodaj kolejny.",
    invalid_passkey_name:
      "Nazwa klucza dostępu musi mieć od 1 do 64 znaków i\u00a0nie może zawierać znaków sterujących ani niewidocznych.",
    not_admin: "Do tego potrzebna jest rola admin w\u00a0iam.",
    not_found: "Nie znaleziono. Mogło zostać usunięte.",
    invalid_username:
      "Nazwa użytkownika musi mieć od 1 do 64 znaków: małe litery, cyfry, kropka, podkreślnik i\u00a0łącznik.",
    username_taken: "Ta nazwa użytkownika jest zajęta.",
    wrong_status: "Przy obecnym stanie konta nie można tego zrobić.",
    last_admin: "Ostatniego aktywnego administratora nie można wyłączyć, usunąć ani odebrać mu roli admin.",
    link_disabled: "Dla wyłączonego konta nie można wydać linku. Najpierw włącz je ponownie.",
    only_passkey:
      "To jedyny klucz dostępu tego użytkownika, więc nie można go usunąć. Jeśli klucz zaginął, wydaj link do ponownej rejestracji; jeśli mógł zostać skradziony, najpierw wyłącz konto.",
    exists: "To już istnieje.",
    built_in: "Wbudowanego klienta iam i\u00a0jego roli admin nie można zmienić.",
    invalid_client_id:
      "Wartość client_id musi mieć od 1 do 64 znaków: małe litery, cyfry, kropka, podkreślnik i\u00a0łącznik. Nie może to być „.” ani „..”.",
    invalid_role_name:
      "Nazwa roli musi mieć od 1 do 64 znaków: małe litery, cyfry, kropka, podkreślnik i\u00a0łącznik. Nie może to być „.” ani „..”.",
    invalid_uri:
      "Adres przekierowania musi być bezwzględnym adresem URI https z\u00a0nazwą hosta pisaną małymi literami albo adresem http na 127.0.0.1, [::1] lub localhost; bez danych użytkownika, fragmentu, symboli wieloznacznych ani spacji.",
    invalid_before: "Parametr before musi być dodatnim numerem wpisu.",
    internal: generic.pl,
    unsupported_media_type: generic.pl,
    body_too_large: generic.pl,
    invalid_body: generic.pl,
  },
});

// somethingWentWrong is the text for any failure without a better one.
export const somethingWentWrong = text.internal;

// codeText is the text for an API error code; an unknown code gets the
// generic text, so a page never shows a bare code.
export function codeText(code: string): string {
  return Object.hasOwn(text, code) ? text[code as keyof typeof text] : somethingWentWrong;
}
