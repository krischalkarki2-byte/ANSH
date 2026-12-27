import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { isSupabaseConfigured, supabase } from './supabase';
import './style.css';

function App() {
  const [session, setSession] = useState(null);
  const [authReady, setAuthReady] = useState(false);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [mode, setMode] = useState('signin');
  const [inviteCode, setInviteCode] = useState('');
  const [newCode, setNewCode] = useState('');
  const [connections, setConnections] = useState([]);
  const [events, setEvents] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    if (!supabase) { setAuthReady(true); return; }
    supabase.auth.getSession().then(({ data }) => {
      setSession(data.session);
      setAuthReady(true);
    });
    const { data } = supabase.auth.onAuthStateChange((_event, nextSession) => setSession(nextSession));
    return () => data.subscription.unsubscribe();
  }, []);

  const loadData = useCallback(async () => {
    if (!session?.user?.id || !supabase) return;
    setError('');
    const [connectionResult, eventResult, alertResult] = await Promise.all([
      supabase.from('family_connections').select('*').order('created_at', { ascending: false }),
      supabase.from('security_events').select('*').order('created_at', { ascending: false }).limit(60),
      supabase.from('family_alerts').select('*').order('created_at', { ascending: false }).limit(80),
    ]);
    const firstError = connectionResult.error || eventResult.error || alertResult.error;
    if (firstError) { setError(firstError.message); return; }
    setConnections(connectionResult.data || []);
    setEvents(eventResult.data || []);
    setAlerts(alertResult.data || []);
  }, [session?.user?.id]);

  useEffect(() => { loadData(); }, [loadData]);

  useEffect(() => {
    if (!session?.user?.id || !supabase) return;
    const channel = supabase.channel(`cybersathi-${session.user.id}`)
      .on('postgres_changes', { event: '*', schema: 'public', table: 'security_events' }, loadData)
      .on('postgres_changes', { event: '*', schema: 'public', table: 'family_alerts' }, loadData)
      .on('postgres_changes', { event: '*', schema: 'public', table: 'family_connections' }, loadData)
      .subscribe();
    return () => { supabase.removeChannel(channel); };
  }, [session?.user?.id, loadData]);

  const withBusy = async (action, successText) => {
    setBusy(true); setError(''); setMessage('');
    try {
      const result = await action();
      setMessage(successText || result || 'Completed.');
      await loadData();
    } catch (e) { setError(e.message || 'Something went wrong.'); }
    finally { setBusy(false); }
  };

  const signIn = (event) => {
    event.preventDefault();
    withBusy(async () => {
      const { error: authError } = await supabase.auth.signInWithPassword({ email, password });
      if (authError) throw authError;
      return 'Signed in.';
    });
  };

  const signUp = (event) => {
    event.preventDefault();
    withBusy(async () => {
      const { data, error: authError } = await supabase.auth.signUp({ email, password });
      if (authError) throw authError;
      return data.session ? 'Account created and signed in.' : 'Account created. Check your email to confirm, then sign in.';
    });
  };

  const createInvite = () => withBusy(async () => {
    const { data, error: fnError } = await supabase.functions.invoke('create-family-invite', { body: {} });
    if (fnError) throw fnError;
    setNewCode(data.code || '');
    return 'Invitation created. Share this one-time code privately; it expires after 15 minutes.';
  });

  const acceptInvite = (event) => {
    event.preventDefault();
    withBusy(async () => {
      const { error: fnError } = await supabase.functions.invoke('accept-family-invite', { body: { code: inviteCode.trim() } });
      if (fnError) throw fnError;
      setInviteCode('');
      return 'Invitation accepted. The person who created it must approve the connection.';
    });
  };

  const approveConnection = (id) => withBusy(async () => {
    const { error: fnError } = await supabase.functions.invoke('approve-family-connection', { body: { connection_id: id } });
    if (fnError) throw fnError;
    return 'Family connection activated.';
  });

  const revokeConnection = (id) => {
    if (!window.confirm('Revoke this family connection? Future family alerts will stop.')) return;
    withBusy(async () => {
      const { error: fnError } = await supabase.functions.invoke('revoke-family-connection', { body: { connection_id: id } });
      if (fnError) throw fnError;
      return 'Family connection revoked.';
    });
  };

  const acknowledge = (eventId) => withBusy(async () => {
    const { error: fnError } = await supabase.functions.invoke('acknowledge-alert', { body: { event_id: eventId } });
    if (fnError) throw fnError;
    return 'Alert acknowledged.';
  });

  const signOut = async () => { await supabase.auth.signOut(); setConnections([]); setEvents([]); setAlerts([]); };
  const myId = session?.user?.id;
  const pendingApprovals = useMemo(() => connections.filter((c) => c.protected_user_id === myId && c.status === 'accepted_by_family'), [connections, myId]);
  const activeConnections = useMemo(() => connections.filter((c) => c.status === 'active'), [connections]);
  const alertMap = useMemo(() => new Map(alerts.map((a) => [a.event_id, a])), [alerts]);

  if (!isSupabaseConfigured) return <ConfigNotice />;
  if (!authReady) return <main className="shell"><p>Loading CyberSathi…</p></main>;
  if (!session) return <main className="shell auth-shell">
    <Brand />
    <section className="panel auth-panel">
      <div className="eyebrow">TRUSTED FAMILY DASHBOARD</div>
      <h1>{mode === 'signin' ? 'Welcome back' : 'Create your account'}</h1>
      <p className="muted">Sign in to receive consent-based CyberSathi security alerts or connect with a trusted family member.</p>
      <form onSubmit={mode === 'signin' ? signIn : signUp} className="form-stack">
        <label>Email<input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" required /></label>
        <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} minLength={8} autoComplete={mode === 'signin' ? 'current-password' : 'new-password'} required /></label>
        <button className="primary" disabled={busy}>{busy ? 'Please wait…' : mode === 'signin' ? 'Sign in' : 'Create account'}</button>
      </form>
      <button className="text-button" onClick={() => setMode(mode === 'signin' ? 'signup' : 'signin')}>
        {mode === 'signin' ? 'New to CyberSathi? Create an account' : 'Already have an account? Sign in'}
      </button>
      <Notice error={error} message={message} />
    </section>
    <Footer />
  </main>;

  return <main className="shell">
    <header className="topbar"><Brand compact /><div className="user-area"><span>{session.user.email}</span><button className="outline small" onClick={signOut}>Sign out</button></div></header>
    <section className="hero">
      <div><div className="eyebrow">CYBERSATHI / FAMILY SAFETY</div><h1>Security alerts, shared with trust.</h1><p>View high-risk SMS alerts shared by connected family members. Message text and OTPs stay on the protected phone.</p></div>
      <div className="hero-icon" aria-hidden="true">⌁</div>
    </section>
    <Notice error={error} message={message} />
    <section className="stats-grid">
      <Stat value={activeConnections.length} label="Active family links" />
      <Stat value={events.length} label="Visible security alerts" />
      <Stat value={pendingApprovals.length} label="Awaiting your approval" />
    </section>
    <div className="content-grid">
      <section className="panel">
        <div className="section-head"><div><div className="eyebrow">PAIRING</div><h2>Connect family</h2></div></div>
        <p className="muted">Create a one-time code for someone you trust, or accept a code they gave you. Both people must accept and the inviter must approve.</p>
        <button className="primary" disabled={busy} onClick={createInvite}>Create invitation code</button>
        {newCode && <div className="invite-code"><span>Share once • expires in 15 minutes</span><strong>{newCode}</strong><button className="outline small" onClick={() => navigator.clipboard?.writeText(newCode)}>Copy code</button></div>}
        <form className="form-stack invite-form" onSubmit={acceptInvite}>
          <label>Have an invitation code?<input value={inviteCode} onChange={(e) => setInviteCode(e.target.value.toUpperCase())} placeholder="Enter one-time code" required /></label>
          <button className="outline" disabled={busy}>Accept invitation</button>
        </form>
      </section>
      <section className="panel">
        <div className="section-head"><div><div className="eyebrow">CONNECTIONS</div><h2>Your family links</h2></div><button className="outline small" onClick={loadData}>Refresh</button></div>
        {connections.length === 0 ? <Empty>No family connections yet.</Empty> : <div className="list-stack">
          {connections.map((c) => <div className="list-row" key={c.id}>
            <div><strong>{c.protected_user_id === myId ? 'You protect this account' : 'You receive alerts'}</strong><small>Created {formatDate(c.created_at)}</small><Status status={c.status} /></div>
            <div className="row-actions">
              {c.protected_user_id === myId && c.status === 'accepted_by_family' && <button className="primary small" disabled={busy} onClick={() => approveConnection(c.id)}>Approve</button>}
              {c.status !== 'revoked' && <button className="danger small" disabled={busy} onClick={() => revokeConnection(c.id)}>Revoke</button>}
            </div>
          </div>)}
        </div>}
      </section>
    </div>
    <section className="panel alerts-panel">
      <div className="section-head"><div><div className="eyebrow">REAL-TIME FEED</div><h2>Security alerts</h2></div><span className="live-pill">● Live updates</span></div>
      <p className="muted">Only category and severity metadata is displayed. This dashboard never receives the original SMS text, OTP, password or full URL.</p>
      {events.length === 0 ? <Empty>No family security alerts yet. A high-risk SMS event will appear here after the protected user enables family sharing and is connected.</Empty> : <div className="event-list">
        {events.map((event) => {
          const alert = alertMap.get(event.id);
          const isRecipient = alert?.recipient_id === myId;
          return <article className="event-row" key={event.id}>
            <div className={`risk-mark ${event.severity === 'known_threat' ? 'critical' : 'high'}`}>!</div>
            <div className="event-main"><div className="event-title">{event.category.replaceAll('_', ' ')} <Status status={event.severity} /></div><p>{event.owner_id === myId ? 'Detected on your protected device' : 'Shared by a connected family member'}</p><small>{formatDate(event.created_at)} · {event.source || 'SMS'}</small></div>
            {isRecipient && alert.status !== 'acknowledged' && <button className="outline small" disabled={busy} onClick={() => acknowledge(event.id)}>Acknowledge</button>}
            {isRecipient && alert.status === 'acknowledged' && <span className="acknowledged">Acknowledged</span>}
          </article>;
        })}
      </div>}
    </section>
    <Footer />
  </main>;
}

function Brand({ compact = false }) { return <div className={`brand ${compact ? 'compact' : ''}`}><div className="brand-mark">C</div><div><strong>CyberSathi</strong>{!compact && <small>SMS protection for Nepali families</small>}</div></div>; }
function Stat({ value, label }) { return <div className="stat"><strong>{value}</strong><span>{label}</span></div>; }
function Empty({ children }) { return <div className="empty">{children}</div>; }
function Notice({ error, message }) { return <>{error && <div className="notice error">{error}</div>}{message && <div className="notice success">{message}</div>}</>; }
function Status({ status }) { return <span className={`status status-${status}`}>{status.replaceAll('_', ' ')}</span>; }
function ConfigNotice() { return <main className="shell auth-shell"><Brand /><section className="panel"><h1>Connect Supabase first</h1><p className="muted">Create <code>dashboard/.env.local</code> from <code>.env.example</code> and add your Supabase project URL and publishable/anon key. Never put the service-role key in this dashboard.</p></section><Footer /></main>; }
function Footer() { return <footer>CyberSathi · Your SMS content stays on your phone · Family sharing is optional and revocable</footer>; }
function formatDate(value) { return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value)); }

createRoot(document.getElementById('root')).render(<React.StrictMode><App /></React.StrictMode>);
