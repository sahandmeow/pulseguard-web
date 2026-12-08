import { h, t, api, field, busy, notice, mount, state, applyPrefs, setFieldError, errorText } from "../core.js";
import { navigate, render } from "../main.js";

function authLayout(title, form, footer) {
  return h("div", { class: "auth" },
    h("section", { class: "auth-intro", aria: { label: t("auth.welcome") } },
      h("img", { src: "/static/img/pulseguard-shield.png", alt: "", width: 72, height: 80, class: "auth-shield" }),
      h("p", { class: "auth-lead" }, t("auth.welcome_body")),
      h("p", { class: "auth-medical" }, t("auth.medical"))),
    h("section", { class: "auth-card" }, h("h1", null, title), form, footer));
}

export function loginPage() {
  const username = h("input", { name: "username", autocomplete: "username", autocapitalize: "none", spellcheck: "false", required: true, maxlength: 40 });
  const password = h("input", { name: "password", type: "password", autocomplete: "current-password", required: true, maxlength: 128 });
  const msg = h("div", { class: "form-msg", aria: { live: "polite" } });
  const submit = h("button", { type: "submit", class: "btn btn-primary btn-wide" }, t("auth.login"));
  const form = h("form", { class: "stack", novalidate: true, onsubmit: async (event) => {
    event.preventDefault();
    await busy(submit, msg, async () => {
      const result = await api("/api/login", { method: "POST", body: { username: username.value.trim(), password: password.value } });
      password.value = "";
      if (result.verification_required) {
        sessionStorage.setItem("pg.emailChallenge", result.challenge);
        sessionStorage.setItem("pg.emailHint", result.email_hint);
        navigate("/verify");
        return;
      }
      state.me = null;
      navigate("/");
    });
  } }, field(t("auth.username"), username), field(t("auth.password"), password), msg, submit);
  return authLayout(t("auth.login"), form,
    h("p", { class: "auth-switch" }, t("auth.no_account"), " ", h("a", { href: "/signup" }, t("auth.signup")),
      " · ", h("a", { href: "/forgot-password" }, t("auth.forgot"))));
}

export function signupPage() {
  const name = h("input", { name: "name", autocomplete: "name", required: true, maxlength: 80 });
  const username = h("input", { name: "username", autocomplete: "username", autocapitalize: "none", spellcheck: "false", required: true, maxlength: 40 });
  const password = h("input", { name: "password", type: "password", autocomplete: "new-password", required: true, minlength: 12, maxlength: 128 });
  const email = h("input", { name: "email", type: "email", autocomplete: "email", required: true, maxlength: 254 });
  const consent = h("input", { type: "checkbox", name: "consent", id: "consent", required: true });
  const msg = h("div", { class: "form-msg", aria: { live: "polite" } });
  const submit = h("button", { type: "submit", class: "btn btn-primary btn-wide" }, t("auth.signup"));
  const fieldFor = { name, username, password };
  // Greyed out until consent is given, but still focusable: a click explains why instead of doing nothing.
  const syncConsent = () => {
    submit.setAttribute("aria-disabled", String(!consent.checked));
    if (consent.checked && msg.dataset.consent) { mount(msg); delete msg.dataset.consent; }
  };
  consent.addEventListener("change", syncConsent);
  syncConsent();
  const form = h("form", { class: "stack", novalidate: true, onsubmit: async (event) => {
    event.preventDefault();
    Object.values(fieldFor).forEach((input) => setFieldError(input, ""));
    if (!consent.checked) {
      mount(msg, notice("error", t("err.consent_required")));
      msg.dataset.consent = "1";
      consent.focus();
      return;
    }
    submit.disabled = true;
    mount(msg);
    try {
      const result = await api("/api/signup", { method: "POST", body: {
        name: name.value.trim(), username: username.value.trim(), password: password.value, email: email.value.trim(),
        consent: consent.checked, language: state.lang } });
      password.value = "";
      if (result.verification_required) {
        sessionStorage.setItem("pg.emailChallenge", result.challenge);
        sessionStorage.setItem("pg.emailHint", result.email_hint);
        navigate("/verify");
        return;
      }
      state.me = null;
      navigate("/");
    } catch (error) {
      const code = error.code || "";
      const target = code.startsWith("password") ? password : code.includes("username") ? username : code.includes("name") ? name : null;
      if (target) { setFieldError(target, errorText(error)); target.focus(); } else mount(msg, notice("error", errorText(error)));
    } finally { submit.disabled = false; }
  } },
  field(t("auth.name"), name),
  field(t("email.address"), email),
  field(t("auth.username"), username, { hint: t("auth.username_hint") }),
  field(t("auth.password"), password, { hint: t("account.pw_rules") }),
  h("div", { class: "check" }, consent, h("label", { for: "consent" }, t("auth.consent"), " ", h("a", { href: "/privacy", target: "_blank", rel: "noopener" }, t("auth.consent_link")))),
  msg, submit);
  return authLayout(t("auth.signup"), form,
    h("p", { class: "auth-switch" }, t("auth.have_account"), " ", h("a", { href: "/login" }, t("auth.login"))));
}

export function forcedPasswordPage() {
  const current = h("input", { type: "password", autocomplete: "current-password", required: true });
  const next = h("input", { type: "password", autocomplete: "new-password", required: true, minlength: 12 });
  const msg = h("div", { class: "form-msg", aria: { live: "polite" } });
  const submit = h("button", { type: "submit", class: "btn btn-primary" }, t("account.change"));
  return h("section", { class: "panel narrow" },
    h("h1", null, t("account.password")),
    notice("warn", t("account.must_change")),
    h("form", { class: "stack", onsubmit: async (event) => {
      event.preventDefault();
      const ok = await busy(submit, msg, () => api("/api/account/password", { method: "POST", body: { current: current.value, new: next.value } }));
      if (ok) { state.me = null; render(); }
    } }, field(t("account.current"), current), field(t("account.new"), next, { hint: t("account.pw_rules") }), msg, submit));
}

export { applyPrefs };

export function verifyPage() {
  const challenge = sessionStorage.getItem("pg.emailChallenge");
  if (!challenge) return authLayout(t("email.title"), h("p", null, t("email.restart")),
    h("a", { href: "/login" }, t("auth.login")));
  const code = h("input", { type: "text", inputmode: "numeric", autocomplete: "one-time-code",
    pattern: "[0-9]{6}", minlength: 6, maxlength: 6, required: true });
  const msg = h("div", { class: "form-msg", aria: { live: "polite" } });
  const btn = h("button", { type: "submit", class: "btn btn-primary btn-wide" }, t("email.verify"));
  const form = h("form", { class: "stack", onsubmit: async (e) => {
    e.preventDefault();
    const ok = await busy(btn, msg, () => api("/api/email/verify", { method: "POST",
      body: { challenge, code: code.value.trim() } }), t("account.saved"));
    if (ok) {
      sessionStorage.removeItem("pg.emailChallenge");
      sessionStorage.removeItem("pg.emailHint");
      state.me = null;
      navigate("/");
    }
  } },
    h("p", null, t("email.sent"), " ", sessionStorage.getItem("pg.emailHint") || ""),
    field(t("email.code"), code), msg, btn);
  return authLayout(t("email.title"), form, h("a", { href: "/login" }, t("email.restart")));
}

export function forgotPage() {
  const email = h("input", { type: "email", autocomplete: "email", required: true, maxlength: 254 });
  const msg = h("div", { class: "form-msg", aria: { live: "polite" } });
  const btn = h("button", { type: "submit", class: "btn btn-primary" }, t("auth.send_reset"));
  return authLayout(t("auth.forgot"), h("form", { class: "stack", onsubmit: async (event) => {
    event.preventDefault();
    await busy(btn, msg, async () => {
      const result = await api("/api/password/forgot", { method: "POST", body: { email: email.value.trim() } });
      sessionStorage.setItem("pg.resetChallenge", result.challenge || "");
      navigate("/reset-password");
    });
  } }, field(t("email.address"), email), msg, btn), h("a", { href: "/login" }, t("auth.login")));
}

export function resetPage() {
  const code = h("input", { type: "text", inputmode: "numeric", autocomplete: "one-time-code",
    pattern: "[0-9]{6}", minlength: 6, maxlength: 6, required: true });
  const password = h("input", { type: "password", autocomplete: "new-password",
    minlength: 12, maxlength: 128, required: true });
  const msg = h("div", { class: "form-msg", aria: { live: "polite" } });
  const btn = h("button", { type: "submit", class: "btn btn-primary" }, t("auth.reset"));
  return authLayout(t("auth.reset"), h("form", { class: "stack", onsubmit: async (event) => {
    event.preventDefault();
    await busy(btn, msg, async () => {
      await api("/api/password/reset", { method: "POST", body: {
        challenge: sessionStorage.getItem("pg.resetChallenge"), code: code.value.trim(), password: password.value } });
      sessionStorage.removeItem("pg.resetChallenge");
      navigate("/login");
    });
  } }, h("p", null, t("auth.reset_hint")), field(t("email.code"), code),
  field(t("account.new"), password), msg, btn), h("a", { href: "/forgot-password" }, t("auth.forgot")));
}

export function consentPage() {
  const msg = h("div", { class: "form-msg", aria: { live: "polite" } });
  const btn = h("button", { type: "button", class: "btn btn-primary", onclick: async () => {
    const ok = await busy(btn, msg, () => api("/api/account/consent",
      { method: "POST", body: { accept: true } }));
    if (ok) { state.me.consent = true; render(); }
  } }, t("privacy.accept"));
  return h("section", { class: "panel narrow" }, h("h1", null, t("privacy.title")),
    h("p", null, t("privacy.consent_needed")),
    h("a", { href: "/privacy" }, t("auth.consent_link")), msg, btn);
}
