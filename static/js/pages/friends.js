import { h, t, api, state, notice, mount, errorText } from "../core.js";
import { navigate } from "../main.js";

const nl = () => state.lang === "nl";
function button(label, action, danger = false) {
  return h("button", { type: "button", class: `btn btn-small ${danger ? "btn-danger" : "btn-secondary"}`, onclick: action }, label);
}
export async function friendsPage() {
  const data = await api("/api/friends");
  const msg = h("div", { class: "form-msg", "aria-live": "polite" });
  const code = h("input", { required: true, minlength: 8, maxlength: 20, autocomplete: "off",
    placeholder: nl() ? "Vriendcode" : "Friend code" });
  const send = h("form", { class: "stack", onsubmit: async e => {
    e.preventDefault();
    try {
      await api("/api/friends", { method: "POST", body: { code: code.value.trim() } });
      navigate("/friends", { replace: true });
    } catch (err) { mount(msg, notice("error", errorText(err))); }
  } }, code, button(nl() ? "Verzoek sturen" : "Send request", null), msg);
  // A submit button must actually submit the form.
  send.querySelector("button").type = "submit";
  async function respond(id, accept) {
    try { await api(`/api/friends/${id}/respond`, { method: "POST", body: { accept } }); navigate("/friends", { replace: true }); }
    catch (err) { mount(msg, notice("error", errorText(err))); }
  }
  async function remove(id) {
    if (!window.confirm(nl() ? "Vriend verwijderen?" : "Remove friend?")) return;
    try { await api(`/api/friends/${id}`, { method: "DELETE" }); navigate("/friends", { replace: true }); }
    catch (err) { mount(msg, notice("error", errorText(err))); }
  }
  return h("div", { class: "page" },
    h("header", { class: "page-head" }, h("h1", null, t("nav.friends")),
      h("p", { class: "lead" }, nl() ? "Vrienden zien alleen uw naam en XP; medische gegevens blijven privé." :
        "Friends see only your name and XP. Health records remain private.")),
    h("section", { class: "panel" }, h("h2", null, nl() ? "Uw vriendcode" : "Your friend code"),
      h("p", { class: "code mono" }, data.code), send),
    h("section", { class: "panel" }, h("h2", null, t("nav.friends")),
      data.friends.length ? h("ul", { class: "rows" }, data.friends.map(friend =>
        h("li", { class: "row" },
          h("div", null, h("strong", null, friend.name),
            h("p", { class: "muted small" }, friend.status === "accepted" ?
              `${friend.username} · ${friend.friend_code}` : friend.username),
            friend.status === "accepted" ? h("p", null, `${friend.xp} XP`) :
              h("p", null, friend.incoming ? (nl() ? "Inkomend verzoek" : "Incoming request") :
                (nl() ? "Wacht op antwoord" : "Awaiting reply"))),
          h("div", { class: "row-actions" },
            friend.incoming ? [
              button(nl() ? "Accepteren" : "Accept", () => respond(friend.id, true)),
              button(nl() ? "Weigeren" : "Decline", () => respond(friend.id, false), true)
            ] : friend.status === "accepted" ?
              button(nl() ? "Verwijderen" : "Remove", () => remove(friend.id), true) : null)))) :
        h("p", { class: "muted" }, nl() ? "Nog geen vrienden." : "No friends yet.")));
}
export async function leaderboardsPage() {
  const data = await api("/api/leaderboards");
  const msg = h("div", { class: "form-msg", "aria-live": "polite" });
  const toggle = button(data.opted_in ?
    (nl() ? "Verlaat wereldwijde ranglijst" : "Leave global leaderboard") :
    (nl() ? "Doe mee aan wereldwijde ranglijst" : "Join global leaderboard"), async () => {
      try { await api("/api/leaderboards/opt-in", { method: "POST", body: { enabled: !data.opted_in } });
        navigate("/leaderboards", { replace: true });
      } catch (err) { mount(msg, notice("error", errorText(err))); }
    });
  function board(title, users) {
    return h("section", { class: "panel" }, h("h2", null, title),
      users.length ? h("ol", { class: "rows" }, users.map(u =>
        h("li", { class: "row" }, h("strong", null, u.name),
          h("span", null, `${u.xp} XP`)))) :
        h("p", { class: "muted" }, nl() ? "Nog geen deelnemers." : "No participants yet."));
  }
  return h("div", { class: "page" },
    h("header", { class: "page-head" }, h("h1", null, t("nav.leaderboards")),
      h("p", { class: "lead" }, nl() ? "Alleen namen en XP zijn zichtbaar." : "Only names and XP are visible.")),
    board(nl() ? "Vrienden" : "Friends", data.friends),
    board(nl() ? "Wereldwijd (vrijwillig)" : "Global (opt-in)", data.global_board),
    h("section", { class: "panel" }, toggle, msg));
}
