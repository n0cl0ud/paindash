import { useMutation } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { ApiError } from "../api/client";

/** "Revoke", then an explicit confirm step (Escape or Cancel backs out). */
export function ConfirmAction({
  label,
  confirm,
  pending,
  title,
  action,
  onDone,
}: {
  label: string;
  confirm: string;
  pending: string;
  title: string; // what it does, as a tooltip
  action: () => Promise<unknown>;
  onDone: () => void;
}) {
  const [confirming, setConfirming] = useState(false);
  const firstRef = useRef<HTMLButtonElement>(null);
  const backOut = useRef(false);
  const run = useMutation({ mutationFn: action, onSuccess: onDone });

  // Give focus back to the first button after backing out of the confirm step.
  useEffect(() => {
    if (!confirming && backOut.current) firstRef.current?.focus();
    backOut.current = false;
  }, [confirming]);

  if (!confirming) {
    return (
      <button
        ref={firstRef}
        type="button"
        onClick={() => setConfirming(true)}
        className="text-sm font-medium text-bad-text hover:underline"
      >
        {label}
      </button>
    );
  }
  const cancel = () => {
    backOut.current = true;
    setConfirming(false);
    run.reset();
  };
  const error = run.error instanceof ApiError ? run.error.detail || run.error.message : run.error && "Failed";
  return (
    <span
      className="inline-flex flex-wrap items-center gap-2"
      onKeyDown={(ev) => {
        if (ev.key === "Escape") cancel();
      }}
    >
      <button
        type="button"
        autoFocus
        disabled={run.isPending}
        onClick={() => run.mutate()}
        title={title}
        className="rounded-md bg-bad px-2 py-0.5 text-xs font-semibold whitespace-nowrap text-white hover:opacity-90 disabled:opacity-50"
      >
        {run.isPending ? pending : confirm}
      </button>
      <button type="button" onClick={cancel} className="text-xs text-ink-2 hover:text-ink">
        Cancel
      </button>
      {error && (
        <span role="alert" className="text-xs text-bad-text">
          {error}
        </span>
      )}
    </span>
  );
}
