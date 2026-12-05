// A type test for messages() (LANG §5.3, §8): tsc -b compiles it with
// every build, and each @ts-expect-error fails the build if the line
// below it stops being an error. Nothing imports this file, so it never
// reaches the bundle.
import { messages } from "./i18n";

// A complete catalog compiles.
messages({
  en: { title: "Sign in", greet: (name: string) => `Hello ${name}` },
  pl: { title: "Zaloguj się", greet: (name) => `Cześć ${name}` },
});

messages({
  en: { title: "Sign in", hint: "Use a passkey." },
  // @ts-expect-error a missing Polish message
  pl: { title: "Zaloguj się" },
});

messages({
  en: { title: "Sign in" },
  // @ts-expect-error an extra Polish message
  pl: { title: "Zaloguj się", extra: "Dodatkowy" },
});

messages({
  en: { greet: (name: string) => `Hello ${name}` },
  // @ts-expect-error a Polish message of another type
  pl: { greet: "Cześć" },
});
