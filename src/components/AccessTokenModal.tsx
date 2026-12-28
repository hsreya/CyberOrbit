import React, { useEffect, useState } from 'react';
import { KeyRound } from 'lucide-react';
import { ACCESS_REQUIRED_EVENT, saveAccessToken } from '../lib/api';

interface AccessRequest {
  code: string;
  error: string;
}

export const AccessTokenModal: React.FC = () => {
  const [request, setRequest] = useState<AccessRequest | null>(null);
  const [token, setToken] = useState('');

  useEffect(() => {
    const onRequired = (e: Event) => setRequest((e as CustomEvent<AccessRequest>).detail);
    window.addEventListener(ACCESS_REQUIRED_EVENT, onRequired);
    return () => window.removeEventListener(ACCESS_REQUIRED_EVENT, onRequired);
  }, []);

  if (!request) return null;
  const notConfigured = request.code === 'API_TOKEN_NOT_CONFIGURED';
  const close = () => {
    setRequest(null);
    setToken('');
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/40 grid place-items-center p-4">
      <form
        role="dialog"
        aria-modal="true"
        aria-labelledby="access-token-title"
        onSubmit={(e) => {
          e.preventDefault();
          if (!token.trim()) return;
          saveAccessToken(token);
          close();
        }}
        className="bg-white rounded-2xl max-w-md w-full p-6 shadow-2xl border border-[#d4deda]"
      >
        <h3
          id="access-token-title"
          className="font-display text-lg font-bold text-[#253835] mb-2 flex items-center gap-2"
        >
          <KeyRound className="w-5 h-5 text-[#d49b28]" />
          <span>{notConfigured ? 'Access token not set up' : 'Access token required'}</span>
        </h3>
        <p className="text-xs text-[#6c8582] mb-4">
          {notConfigured
            ? request.error
            : 'Enter the CYBERORBIT_API_TOKEN value from .env.local. If you were saving something, repeat it afterwards. The token is kept for this tab only.'}
        </p>
        {!notConfigured && (
          <input
            type="password"
            autoFocus
            autoComplete="off"
            aria-label="Access token"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            className="w-full border border-[#d4deda] p-2.5 rounded-xl text-xs mb-4"
          />
        )}
        <div className="flex justify-end gap-3">
          <button
            type="button"
            onClick={close}
            className="bg-[#dce3e0] text-[#253835] font-bold px-4 py-2 rounded-full text-xs border-none cursor-pointer"
          >
            Close
          </button>
          {!notConfigured && (
            <button
              type="submit"
              className="bg-[#d49b28] hover:bg-[#b8821a] text-white font-bold px-5 py-2 rounded-full text-xs border-none cursor-pointer"
            >
              Save token
            </button>
          )}
        </div>
      </form>
    </div>
  );
};
