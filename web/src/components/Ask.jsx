import { useEffect, useRef, useState } from 'react';
import { api } from '../api.js';
import { useAuth } from '../auth.jsx';
import { Answer } from './Bits.jsx';
import Icon from './Icon.jsx';

const EXAMPLES = ['Which devices need attention?', 'Which alerts look resolved?', 'Summarise the open Kaspersky alerts'];

// Ask soc-lens: a panel on the right. The conversation stays while you move between pages.
export default function AskPanel({ open, onClose, state, setState }) {
  const { thread, conversation } = state;
  const [question, setQuestion] = useState('');
  const input = useRef(null);
  const body = useRef(null);
  const busy = thread.some((t) => t.pending);
  const { user } = useAuth();
  const alertHref = (key) => {
    const [kind, id] = key.split('-');
    if (kind === 'INC') return user.pages.includes('incidents') ? `/incidents?status=all&id=${id}` : null;
    return user.pages.includes('alerts') ? `/alerts?status=all&id=${id}` : null;
  };

  useEffect(() => { if (open) setTimeout(() => input.current?.focus(), 30); }, [open]);
  useEffect(() => { body.current?.scrollTo({ top: body.current.scrollHeight, behavior: 'smooth' }); }, [thread]);
  useEffect(() => {
    if (!open) return undefined;
    const esc = (e) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', esc);
    return () => window.removeEventListener('keydown', esc);
  }, [open, onClose]);

  async function ask(q) {
    const text = (q ?? question).trim();
    if (!text || busy) return;
    setQuestion('');
    setState((s) => ({ ...s, thread: [...s.thread, { q: text, pending: true }] }));
    const done = (turn, conv) => setState((s) => ({ conversation: conv ?? s.conversation, thread: s.thread.map((x, i) => (i === s.thread.length - 1 ? turn : x)) }));
    try {
      const r = await api('/ask', { method: 'POST', body: { question: text, conversation_id: conversation } });
      done({ q: text, a: r.answer, tools: r.tools, unchecked: r.unchecked }, r.conversation_id);
    } catch (err) {
      done({ q: text, error: err.message });
    }
  }

  if (!open) return null;
  return (
    <>
      <div className="ask-shade" onClick={onClose} aria-hidden="true" />
      <aside className="ask-panel" role="dialog" aria-modal="true" aria-label="Ask soc-lens">
        <header>
          <h2><Icon name="spark" size={16} />Ask soc-lens</h2>
          {thread.length > 0 && <button type="button" className="btn sm quiet" disabled={busy} onClick={() => { setState({ thread: [], conversation: null }); input.current?.focus(); }}>New conversation</button>}
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close"><Icon name="x" size={15} /></button>
        </header>
        <div className="ask-body" ref={body} aria-live="polite">
          {thread.length === 0 && (
            <div className="ask-intro">
              <p>Ask about devices, alerts or events. The agent looks them up in soc-lens and answers with what it found.</p>
              {EXAMPLES.map((e) => (
                <button key={e} type="button" className="ask-example" onClick={() => ask(e)}>{e}<Icon name="arrow" size={14} /></button>
              ))}
            </div>
          )}
          {thread.map((t, i) => (
            <div key={i} className="ask-turn">
              <div className="ask-q">{t.q}</div>
              {t.pending && <div className="ask-a"><Icon name="spark" size={15} /><span className="thinking"><i /><i /><i />Looking through soc-lens</span></div>}
              {t.error && <div className="notice error">{t.error}</div>}
              {t.a && (
                <div className="ask-a"><Icon name="spark" size={15} />
                  <div className="col gap8 grow">
                    <Answer text={t.a} alertHref={alertHref} onLink={onClose} />
                    {t.unchecked?.length > 0 && <span className="notice warn" style={{ fontSize: 12.5 }}>Could not be checked against soc-lens data: {t.unchecked.join(', ')}.</span>}
                    {t.tools?.length > 0 && <span className="ask-tools">Looked at {[...new Set(t.tools.map((x) => x.name.replace(/_/g, ' ')))].join(', ')}</span>}
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
        <form className="ask-form" onSubmit={(e) => { e.preventDefault(); ask(); }}>
          <div className="ask-box">
            <label htmlFor="ask" className="sr-only">Your question</label>
            <textarea id="ask" ref={input} rows={1} value={question} maxLength={2000} placeholder={thread.length ? 'Ask a follow-up' : 'Ask a question'}
              onChange={(e) => setQuestion(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); ask(); } }} />
            <button type="submit" className="ask-send" aria-label="Send" disabled={busy || !question.trim()}><Icon name="up" size={16} width={2.2} /></button>
          </div>
          <span className="hint" style={{ fontSize: 12 }}>Answers come from soc-lens data and can be wrong. Check the alert or device before acting.</span>
        </form>
      </aside>
    </>
  );
}
