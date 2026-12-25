import { useEffect, useState, type FormEvent } from "react";
import { ArrowRight, LockKeyhole, ShieldCheck } from "lucide-react";
import { useLocation, useNavigate } from "react-router-dom";
import { Mark } from "../components/Mark";
import { Spinner } from "../components/EmptyState";
import { useAuth } from "../state/AuthContext";

interface LoginLocationState {
  from?: string;
}

export function Login() {
  const { loading, setupRequired, user, login, setup } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = (location.state as LoginLocationState | null)?.from || "/";
  const [name, setName] = useState("");
  const [username, setUsername] = useState("");
  const [setupCode, setSetupCode] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!loading && user) navigate(from, { replace: true });
  }, [loading, user, from, navigate]);

  if (loading) {
    return (
      <main className="login-page">
        <div className="login-card panel">
          <p className="muted-note">Checking your session…</p>
        </div>
      </main>
    );
  }

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    setError(null);
    if (setupRequired) {
      if (!setupCode.trim()) {
        setError("Enter the one-time setup code printed in the Sable server console.");
        return;
      }
      if (password.length < 8) {
        setError("Use at least 8 characters for the password.");
        return;
      }
      if (password !== confirm) {
        setError("The two passwords do not match.");
        return;
      }
    }
    setBusy(true);
    try {
      if (setupRequired) await setup(name.trim(), username.trim(), password, setupCode.trim());
      else await login(username.trim(), password);
      navigate(from, { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not sign in. Please try again.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="login-page">
      <div className="login-card panel">
        <div className="login-brand">
          <Mark size={30} className="brand__mark" />
          <span className="brand__word">sable</span>
          <span className="brand__tag">AI SOC</span>
        </div>
        <span className="login-icon" aria-hidden="true">
          {setupRequired ? <ShieldCheck size={20} /> : <LockKeyhole size={20} />}
        </span>
        <h1>{setupRequired ? "Create your analyst account" : "Sign in to Sable"}</h1>
        <p className="login-lead">
          {setupRequired
            ? "This workspace has no accounts yet. Enter the one-time setup code from the Sable server console to create the first admin account; approvals will be recorded under your name."
            : "Sign in with your local Sable account. Approvals and rejections are recorded under your name."}
        </p>
        <form className="login-form" onSubmit={(event) => void onSubmit(event)}>
          {setupRequired ? (
            <label className="login-field">
              <span>Display name</span>
              <input
                type="text"
                value={name}
                onChange={(event) => setName(event.target.value)}
                placeholder="Maya Chen"
                autoComplete="name"
                required
                maxLength={80}
              />
            </label>
          ) : null}
          {setupRequired ? (
            <label className="login-field">
              <span>Setup code</span>
              <input
                type="text"
                value={setupCode}
                onChange={(event) => setSetupCode(event.target.value)}
                placeholder="XXXX-XXXX-XX"
                autoComplete="off"
                autoCapitalize="characters"
                spellCheck={false}
                required
                maxLength={64}
              />
            </label>
          ) : null}
          <label className="login-field">
            <span>Username</span>
            <input
              type="text"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              placeholder="maya"
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              required
              maxLength={40}
            />
          </label>
          <label className="login-field">
            <span>Password</span>
            <input
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              autoComplete={setupRequired ? "new-password" : "current-password"}
              required
              maxLength={200}
            />
          </label>
          {setupRequired ? (
            <label className="login-field">
              <span>Confirm password</span>
              <input
                type="password"
                value={confirm}
                onChange={(event) => setConfirm(event.target.value)}
                autoComplete="new-password"
                required
                maxLength={200}
              />
            </label>
          ) : null}
          {error ? (
            <p className="login-error" role="alert">
              {error}
            </p>
          ) : null}
          <button type="submit" className="btn btn--primary btn--lg login-submit" disabled={busy}>
            {busy ? <Spinner size={15} /> : null}
            {setupRequired ? "Create account" : "Sign in"}
            {!busy ? <ArrowRight size={16} aria-hidden="true" /> : null}
          </button>
        </form>
        <p className="login-footnote">
          Local accounts only. For team or internet access, put Sable behind your SSO or reverse proxy.
        </p>
      </div>
    </main>
  );
}
