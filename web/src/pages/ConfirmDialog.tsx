// ConfirmDialog asks before removing something (WCAG 2.2 3.3.4). It is a
// modal <dialog>: focus stays inside while it is open, Esc cancels, and
// closing returns focus to the button that opened it (opener). Browsers
// do that themselves, except where a click doesn't focus the button
// (Safari on macOS), so focus would fall to the body: then the dialog
// moves it to opener. A link that moves focus elsewhere wins. Unlike
// window.confirm it can hold a link (PRD §5.7 admin user page: "End all
// sessions"). Each confirmation is a new mount, so the returnValue of an
// earlier one never carries over.
import { useEffect, useId, useRef, type ReactNode } from "react";

type Props = {
  title: string;
  confirm: string;
  onConfirm: () => void;
  onCancel: () => void;
  // opener is the button that opened the dialog: its click event's
  // currentTarget.
  opener: HTMLElement;
  children: ReactNode;
};

export function ConfirmDialog({ title, confirm, opener, onConfirm, onCancel, children }: Props) {
  const ref = useRef<HTMLDialogElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const id = useId();
  useEffect(() => {
    // StrictMode runs effects twice; showModal on an open dialog throws.
    if (ref.current && !ref.current.open) {
      ref.current.showModal();
      // Cancel, the safe choice, starts focused. React's autoFocus would
      // run before showModal, whose focusing steps then move focus.
      cancel.current?.focus();
    }
  }, []);
  return (
    <dialog
      ref={ref}
      className="confirm"
      aria-labelledby={`${id}-title`}
      aria-describedby={`${id}-body`}
      onClose={() => {
        // The close event comes after the browser restored focus.
        const active = document.activeElement;
        if ((!active || active === document.body) && opener.isConnected) {
          opener.focus();
        }
        if (ref.current?.returnValue === "confirm") {
          onConfirm();
        } else {
          onCancel();
        }
      }}
    >
      <h2 id={`${id}-title`}>{title}</h2>
      <div id={`${id}-body`}>{children}</div>
      <form method="dialog" className="actions">
        <button type="submit" value="confirm" className="secondary danger">
          {confirm}
        </button>
        <button type="submit" value="cancel" className="secondary" ref={cancel}>
          Cancel
        </button>
      </form>
    </dialog>
  );
}

// closeDialog closes the dialog holding el, as Cancel does. A link inside
// the dialog calls it before moving focus elsewhere: the rest of the page
// is inert while the modal dialog is open.
export function closeDialog(el: Element) {
  el.closest("dialog")?.close();
}
