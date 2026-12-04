// ConfirmDialog asks before removing something (WCAG 2.2 3.3.4). It is a
// modal <dialog>: focus stays inside while it is open, Esc cancels, and
// closing returns focus to the button that opened it. Unlike
// window.confirm it can hold a link (PRD §5.7 admin user page: "End all
// sessions"). Each confirmation is a new mount, so the returnValue of an
// earlier one never carries over.
import { useEffect, useId, useRef, type ReactNode } from "react";

type Props = {
  title: string;
  confirm: string;
  onConfirm: () => void;
  onCancel: () => void;
  children: ReactNode;
};

export function ConfirmDialog({ title, confirm, onConfirm, onCancel, children }: Props) {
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
      onClose={() => (ref.current?.returnValue === "confirm" ? onConfirm() : onCancel())}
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
