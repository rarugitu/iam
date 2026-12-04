// A prefetched WebAuthn ceremony that stays usable (PRD §5.2). Pages
// fetch the add-passkey (or login) ceremony before the click, so
// navigator.credentials.create runs inside the user gesture (Safari
// requires it). But the server keeps a ceremony only 5 min, and the
// browser has one ceremony cookie, so a login, enroll or add page in
// another tab replaces it. Used after that, the device makes a credential
// whose finish the server refuses: an orphan passkey on the device (a
// login just fails). So:
// - a waiting ceremony is replaced once it is 4 min old (a minute left to
//   answer the prompt);
// - every page that begins a ceremony announces it to the browser's other
//   tabs; they drop theirs at once, so a click there
//   fetches a fresh one first, and fetch a new one when the tab is shown
//   or focused again;
// - the click checks the age too, since a sleeping laptop pauses timers.
// A plain focus (say, the click that brings the window back) keeps a
// fresh, unreplaced ceremony, so the click still uses it in the gesture.
import { useEffect, useState } from "react";

// freshFor is how long a fetched ceremony is used without replacing it,
// below the server's 5-min CeremonyTTL (internal/authn).
export const freshFor = 4 * 60 * 1000;

const channelName = "iam-ceremony";

// announceCeremony tells the browser's other tabs that this one began a
// ceremony, replacing theirs (the server keeps one per browser). A mounted
// page posts on its own channel instead, which doesn't echo to itself.
function announceCeremony() {
  const channel = new BroadcastChannel(channelName);
  channel.postMessage("begun");
  channel.close();
}

class Ceremony<T> {
  // The prefetched ceremony and when it arrived; unset while none waits.
  private ready?: { value: T; at: number };
  // Whether the page wants a ceremony waiting: set once one arrives, and
  // kept when another tab replaces it; cleared once the page uses it.
  private wanted = false;
  // Set when another tab began a ceremony while this one's was fetched:
  // the server may have taken either last.
  private replacedWhileFetching = false;
  // The fetch under way, if any. A click during it waits for it instead
  // of starting a second one whose cookie could land first.
  private pending?: Promise<T>;
  private timer?: number;
  // Set while the page is unmounted: a fetch landing then must not start
  // a timer that would later replace another page's ceremony.
  stopped = false;
  // The page's channel to other tabs, open while mounted. It doesn't
  // deliver the page's own announcements back to it.
  channel?: BroadcastChannel;

  constructor(public fetchOptions: () => Promise<T>) {}

  // begin fetches a fresh ceremony and keeps it ready. The server drops
  // the browser's previous ceremony as soon as the request arrives, so
  // the one held here is dropped too.
  begin(): Promise<T> {
    if (!this.pending) {
      this.drop();
      this.replacedWhileFetching = false;
      const p = this.fetchOptions();
      this.pending = p;
      p.then(
        (value) => {
          this.pending = undefined;
          if (this.stopped || !this.channel) {
            announceCeremony();
            return;
          }
          this.channel.postMessage("begun");
          this.wanted = true;
          if (!this.replacedWhileFetching) {
            this.ready = { value, at: Date.now() };
            this.timer = window.setTimeout(() => this.refresh(true), freshFor);
          }
        },
        () => (this.pending = undefined),
      );
    }
    return this.pending;
  }

  // take returns the prefetched ceremony if it is still fresh, and marks
  // it used: it is single-use, and is no longer replaced. Synchronous, so
  // the caller can pass it to navigator.credentials.create inside the
  // click.
  take(): T | undefined {
    const r = this.ready;
    this.drop();
    this.wanted = false;
    return r && Date.now() - r.at < freshFor ? r.value : undefined;
  }

  // fresh is take's fallback: a newly fetched ceremony, marked used. One
  // that another tab may have replaced while it was fetched is fetched
  // again; a few tries, so two tabs clicking at once can't loop.
  async fresh(): Promise<T> {
    for (let tries = 0; tries < 3; tries++) {
      const value = await this.begin();
      if (!this.replacedWhileFetching) {
        this.drop();
        this.wanted = false;
        return value;
      }
    }
    throw new Error("ceremony replaced by another tab");
  }

  // replaced handles another tab's announcement: the server no longer has
  // this tab's ceremony.
  replaced() {
    if (this.pending) {
      this.replacedWhileFetching = true;
    }
    this.drop();
  }

  // refresh fetches a new ceremony when the page wants one waiting and the
  // one it has is gone (replaced) or old, or when forced (the timer). A
  // ceremony being used, or none wanted (a failed prefetch, which the
  // click retries), is left alone.
  refresh(force = false) {
    if (!this.wanted || this.stopped || this.pending || document.visibilityState !== "visible") {
      return;
    }
    if (!force && this.ready && Date.now() - this.ready.at < freshFor) {
      return;
    }
    this.begin().catch(() => {});
  }

  // drop forgets the waiting ceremony and its timer.
  drop() {
    this.ready = undefined;
    window.clearTimeout(this.timer);
  }
}

// useCeremony keeps one Ceremony for the page. The page calls begin to
// prefetch (and again after every attempt), and passes
// `take() ?? (await fresh())` to registerPasskey.
export function useCeremony<T>(fetchOptions: () => Promise<T>) {
  const [ceremony] = useState(() => new Ceremony(fetchOptions));

  useEffect(() => {
    ceremony.fetchOptions = fetchOptions;
  }, [ceremony, fetchOptions]);

  useEffect(() => {
    ceremony.stopped = false;
    const refresh = () => ceremony.refresh();
    const channel = new BroadcastChannel(channelName);
    channel.onmessage = () => ceremony.replaced();
    ceremony.channel = channel;
    // A page restored from the back/forward cache may have missed
    // announcements while it was frozen.
    const restored = (e: PageTransitionEvent) => {
      if (e.persisted) {
        ceremony.replaced();
        ceremony.refresh();
      }
    };
    window.addEventListener("focus", refresh);
    document.addEventListener("visibilitychange", refresh);
    window.addEventListener("pageshow", restored);
    return () => {
      channel.close();
      ceremony.channel = undefined;
      window.removeEventListener("focus", refresh);
      document.removeEventListener("visibilitychange", refresh);
      window.removeEventListener("pageshow", restored);
      ceremony.stopped = true;
      ceremony.drop();
    };
  }, [ceremony]);

  return ceremony;
}
