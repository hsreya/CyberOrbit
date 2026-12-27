import React, { useState } from 'react';
import { lookupThreat, VERDICT_LABEL, VERDICT_STYLE, type LookupReply } from '../lib/threatIntel';

/** Checks one address or domain when the analyst asks for it. */
export const ReputationCheck: React.FC<{ indicator: string }> = ({ indicator }) => {
  const [reply, setReply] = useState<LookupReply | null>(null);
  const [busy, setBusy] = useState(false);

  if (reply?.report) {
    const { verdict, reason } = reply.report;
    return (
      <span className="block font-sans font-normal text-[11px] text-[#253835] max-w-xs">
        <b className={`px-2 py-0.5 rounded-full ${VERDICT_STYLE[verdict]}`}>{VERDICT_LABEL[verdict]}</b>{' '}
        {reason}
      </span>
    );
  }
  return (
    <span className="block font-sans font-normal text-[11px] max-w-xs">
      <button
        type="button"
        disabled={busy}
        aria-label={`Check reputation of ${indicator}`}
        onClick={async () => {
          setBusy(true);
          setReply(await lookupThreat(indicator));
          setBusy(false);
        }}
        className="p-0 border-none bg-transparent underline text-[#1565a8] cursor-pointer disabled:opacity-60"
      >
        {busy ? 'Checking…' : 'Check reputation'}
      </button>
      {reply?.error && <span className="block text-[#6c8582]">{reply.error}</span>}
    </span>
  );
};
