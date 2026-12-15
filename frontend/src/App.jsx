import { useState, useEffect } from "react";
import "./App.css";

const API = "http://127.0.0.1:5000";

async function request(path, method = "GET", data, token) {
  const response = await fetch(API + path, {
    method,
    headers: {
      "Content-Type": "application/json",
      ...(token ? {
        Authorization: `Bearer ${token}`
      } : {})
    },
    body: data ? JSON.stringify(data) : undefined
  });

  const result = await response.json();

  if (!response.ok) {
    const error = new Error(result.message);
    error.status = response.status;
    throw error;
  }

  return result;
}

function App() {
  const [page, setPage] = useState("login");
  const [session, setSession] = useState(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [seconds, setSeconds] = useState(300);

  // Task 02 - Inactivity timer
  useEffect(() => {
    if (!session) return;

    const timeout = session.idleSeconds * 1000;
    let lastActivity = Date.now();
    let lastSent = lastActivity;
    let lastCheck = lastActivity;
    let pending = false;
    let active = true;

    function expire() {
      if (!active) return;
      active = false;
      setSession(null);
      setPage("login");
      setMessage("Session expired due to inactivity. Please login again.");
      request("/logout", "POST", null, session.token)
        .catch(() => {});
    }

    function activity() {
      if (!active) return;

      if (Date.now() - lastActivity >= timeout) {
        expire();
        return;
      }

      lastActivity = Date.now();
    }

    const events = [
      "mousemove",
      "mousedown",
      "keydown",
      "scroll",
      "touchstart"
    ];

    events.forEach(event => {
      window.addEventListener(event, activity, true);
    });

    const timer = setInterval(async () => {
      if (!active) return;

      const now = Date.now();
      const remaining = Math.ceil(
        (timeout - (now - lastActivity)) / 1000
      );

      setSeconds(Math.max(0, remaining));

      if (remaining <= 0) {
        expire();
        return;
      }

      if (pending) return;

      try {
        if (
          lastActivity > lastSent &&
          now - lastSent >= 10000
        ) {
          pending = true;

          const sentActivity = lastActivity;

          await request(
            "/activity",
            "POST",
            null,
            session.token
          );

          lastSent = sentActivity;

        } else if (now - lastCheck >= 15000) {
          pending = true;
          lastCheck = now;

          await request(
            "/session",
            "GET",
            null,
            session.token
          );
        }

      } catch (error) {
        if (error.status === 401) expire();
      } finally {
        pending = false;
      }
    }, 1000);

    return () => {
      active = false;
      clearInterval(timer);

      events.forEach(event => {
        window.removeEventListener(
          event, activity, true
        );
      });
    };
  }, [session]);

  // Register and Login
  async function handleAuth(e) {
    e.preventDefault();
    setMessage("");
    setBusy(true);

    const data = Object.fromEntries(
      new FormData(e.currentTarget)
    );

    try {
      if (page === "register") {
        await request("/register", "POST", data);

        setPage("login");
        setMessage("Registration successful. Please login.");

      } else {
        const result = await request(
          "/login", "POST", data
        );

        setSession(result);
        setSeconds(result.idleSeconds);
        setPage("dashboard");
        setMessage("");
      }

    } catch (error) {
      setMessage(error.message);
    } finally {
      setBusy(false);
    }
  }

  // Task 01 - Change Password
  async function changePassword(e) {
    e.preventDefault();
    setMessage("");

    const data = Object.fromEntries(
      new FormData(e.currentTarget)
    );

    if (data.newPassword !== data.confirmPassword) {
      setMessage("Passwords do not match");
      return;
    }

    setBusy(true);

    try {
      const result = await request(
        "/change-password",
        "PUT",
        data,
        session.token
      );

      setSession(null);
      setPage("login");
      setMessage(result.message);

    } catch (error) {
      if (error.status === 401) {
        setSession(null);
        setPage("login");
      }

      setMessage(error.message);
    } finally {
      setBusy(false);
    }
  }

  // Manual Logout
  async function logout() {
    const token = session.token;

    setSession(null);
    setPage("login");
    setMessage("Logged out successfully");

    try {
      await request("/logout", "POST", null, token);
    } catch {
      // Local logout is already complete.
    }
  }

  function navigate(nextPage) {
    setPage(nextPage);
    setMessage("");
  }

  const time = `${Math.floor(seconds / 60)}:${
    String(seconds % 60).padStart(2, "0")
  }`;

  return (
    <div className="container">

      <div className="card">

        <h1>Account Management</h1>

        {!session ? (
          <>
            <h2>
              {page === "register"
                ? "Create Account"
                : "Login"}
            </h2>

            <form key={page} onSubmit={handleAuth}>

              {page === "register" && (
                <input
                  name="name"
                  placeholder="Full Name"
                  required
                />
              )}

              <input
                type="email"
                name="email"
                placeholder="Email Address"
                required
              />

              <input
                type="password"
                name="password"
                placeholder="Password"
                minLength={page === "register" ? 15 : undefined}
                required
              />

              <button disabled={busy}>
                {busy ? "Please wait..." :
                  page === "register" ? "Register" : "Login"}
              </button>

            </form>

            <button
              className="secondary"
              disabled={busy}
              onClick={() => navigate(
                page === "register"
                  ? "login" : "register"
              )}
            >
              {page === "register"
                ? "Already have an account? Login"
                : "Create a new account"}
            </button>
          </>

        ) : (
          <>
            <div className="timer">
              Inactivity Timer: {time}
            </div>

            {page === "dashboard" ? (
              <>
                <h2>Welcome, {session.user.name}</h2>

                <p>{session.user.email}</p>

                <button onClick={() =>
                  navigate("settings")
                }>
                  Account Settings
                </button>

                <button
                  className="danger"
                  onClick={logout}
                >
                  Logout
                </button>
              </>

            ) : (
              <>
                <h2>Change Password</h2>

                <form onSubmit={changePassword}>

                  <input
                    type="password"
                    name="currentPassword"
                    placeholder="Current Password"
                    required
                  />

                  <input
                    type="password"
                    name="newPassword"
                    placeholder="New Password"
                    minLength={15}
                    required
                  />

                  <input
                    type="password"
                    name="confirmPassword"
                    placeholder="Confirm New Password"
                    required
                  />

                  <button disabled={busy}>
                    {busy ? "Updating..." : "Update Password"}
                  </button>

                </form>

                <button
                  className="secondary"
                  disabled={busy}
                  onClick={() => navigate("dashboard")}
                >
                  Back to Dashboard
                </button>
              </>
            )}
          </>
        )}

        {message && (
          <p className="message" role="status">
            {message}
          </p>
        )}

      </div>

    </div>
  );
}

export default App;