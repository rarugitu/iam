// BusyButton is a button that stays focusable while its request runs
// (PRD §7, WCAG 2.2 AA 2.4.3). A disabled button drops keyboard focus to
// the page body, so keyboard and screen reader users lose their place
// each time they press it. While busy, this one is aria-disabled
// instead, and ignores presses: the click is cancelled, which also stops
// a form's implicit submission (Enter in a field clicks the default
// button). disabled stays for buttons that can't be used at all.
import type { ComponentProps } from "react";

type Props = ComponentProps<"button"> & { busy: boolean };

export function BusyButton({ busy, onClick, ...props }: Props) {
  return (
    <button
      {...props}
      aria-disabled={busy || undefined}
      onClick={(e) => {
        if (busy) {
          e.preventDefault();
          return;
        }
        onClick?.(e);
      }}
    />
  );
}
