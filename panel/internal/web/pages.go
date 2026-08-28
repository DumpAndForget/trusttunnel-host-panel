package web

import "html/template"

// Every page the panel serves is self-contained: no CDN, no external fonts, no
// third-party requests of any kind. That is both a censorship
// property — the cover must look like an ordinary search site and leak nothing —
// and what lets the Content-Security-Policy stay strict (default-src 'none').
// Styles are inlined under a per-response nonce; there is no JavaScript at all.
// The admin pages (users, detail, rules, audit, status, one-time secrets) share
// adminHead, so each admin data struct carries Nonce, CSRF, and Nav.
//
// html/template auto-escapes every interpolation, so a role string or a CSRF
// token can never break out into markup.
var (
	coverTmpl       = template.Must(template.New("cover").Parse(coverHTML))
	errorTmpl       = template.Must(template.New("error").Parse(errorHTML))
	usersTmpl       = template.Must(template.New("users").Parse(adminHead + usersHTML))
	userCreatedTmpl = template.Must(template.New("created").Parse(adminHead + userCreatedHTML))
	userDetailTmpl  = template.Must(template.New("detail").Parse(adminHead + userDetailHTML))
	secretTmpl      = template.Must(template.New("secret").Parse(adminHead + secretHTML))
	rulesTmpl       = template.Must(template.New("rules").Parse(adminHead + rulesHTML))
	auditTmpl       = template.Must(template.New("audit").Parse(adminHead + auditHTML))
	statusTmpl      = template.Must(template.New("status").Parse(adminHead + statusHTML))
	settingsTmpl    = template.Must(template.New("settings").Parse(adminHead + settingsHTML))
	userViewTmpl    = template.Must(template.New("userview").Parse(userViewHTML))
	applyWaitTmpl   = template.Must(template.New("applywait").Parse(applyWaitHTML))
)

type coverData struct{ Nonce string }
type errorData struct{ Nonce string }

// Held accompanies Pending on every page that renders applyBanner: it says the
// pending change waits for this button rather than for the debounce.
type usersData struct {
	Nonce   string
	CSRF    string
	Nav     string
	Pending bool
	Held    bool
	Users   []userRow
}

// userCreatedData carries Pending/Held because creating a user IS a restart-class
// change: under shared-ip this very page is where the admin needs to be told that
// the new client is not live yet.
type userCreatedData struct {
	Nonce      string
	CSRF       string
	Nav        string
	Pending    bool
	Held       bool
	Label      string
	Passphrase string
	TTUsername string
	TTPassword string
}

type userDetailData struct {
	Nonce  string
	CSRF   string
	Nav    string
	ID     string
	Label  string
	Role   string
	Status string
	// LastAdmin suppresses the revoke control: this is the only admin that can
	// still log in, and revoking it would lock the operator out.
	LastAdmin bool
}

// secretData renders a generic "shown once" reveal (regenerated passphrase or
// tunnel credentials).
type secretData struct {
	Nonce   string
	CSRF    string
	Nav     string
	Pending bool
	Held    bool
	Title   string
	Warning string
	Items   []secretItem
}
type secretItem struct {
	Label string
	Value string
	Big   bool
}

type rulesData struct {
	Nonce   string
	CSRF    string
	Nav     string
	Pending bool
	Held    bool
	Rules   []ruleRow
	// SharedIP surfaces the warning that these rules also gate the panel: the
	// endpoint evaluates them per connection, before demultiplexing tunnel from
	// panel, so under shared-ip a deny rule can lock an admin out of this page.
	SharedIP bool
}
type ruleRow struct {
	ID     string
	CIDR   string
	Action string
	First  bool
	Last   bool
}

type auditData struct {
	Nonce   string
	CSRF    string
	Nav     string
	Entries []auditRow
}
type auditRow struct {
	At     string
	Actor  string
	Action string
	Detail string
}

type statusData struct {
	Nonce string
	CSRF  string
	Nav   string
	Rows  []statusRow
}
type statusRow struct {
	Label string
	Value string
}

type settingsData struct {
	Nonce      string
	CSRF       string
	Nav        string
	HasPending bool
	Rows       []settingRow
	// Topology is displayed read-only. It is deploy-time state: it decides which
	// addresses compose publishes, so a database row claiming
	// otherwise could not take effect — and under shared-ip, changing it from
	// here is how you would lose the panel you are changing it from.
	Topology     string
	TopologyNote string
}
type settingRow struct {
	Name       string
	Label      string
	Help       string
	Warn       string
	Critical   bool
	Control    string // "bool" | "int" | "enum" | "path" | "list"
	Value      string
	Checked    bool
	Options    []string
	Min, Max   int64
	HasPending bool
	Pending    string
}

type userViewData struct {
	Nonce      string
	CSRF       string
	DeepLink   string       // tt:// text for display / manual copy
	DeepLinkTo template.URL // tt:// as a trusted href (opens the app)
	QR         template.URL // trusted data: image URI
	Address    string
	Username   string
	Password   string
}

// applyWaitData feeds the interim page shown while the endpoint restarts. Next is
// where the page navigates once the countdown ends; it is always one of the fixed
// admin paths the handlers pass in, never anything the request supplied.
type applyWaitData struct {
	Nonce string
	Next  string
}

// coverHTML is the search-engine cover page. The search box submits the
// passphrase by POST — never GET — so it never lands in a URL, an access log, or
// the Referer header. A blank data: favicon keeps even the icon request from
// leaving the page.
const coverHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Bramble</title>
<link rel="icon" href="data:,">
<style nonce="{{.Nonce}}">
  :root{
    color-scheme: light dark;
    --serif:"Iowan Old Style","Palatino Linotype",Palatino,Georgia,serif;
    --sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
    --mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace;
    --ground:#e8e8e4; --panel:#f3f3ef; --ink:#1b1b1e; --muted:#6c6b63;
    --line:rgba(0,0,0,.14); --accent:#0f6d64; --accent-ink:#ffffff;
  }
  @media (prefers-color-scheme: dark){
    :root{
      --ground:#17181c; --panel:#202126; --ink:#e9e7e0; --muted:#9b998f;
      --line:rgba(255,255,255,.15); --accent:#48c6b8; --accent-ink:#0c1211;
    }
  }
  *{box-sizing:border-box}
  body{ margin:0; background:var(--ground); color:var(--ink);
    font-family:var(--sans); line-height:1.6; display:flex; justify-content:center; }
  .wrap{ width:min(92vw,720px); padding:2.6rem 0 4rem; }

  .mast{ display:flex; align-items:baseline; justify-content:space-between; gap:1rem; margin-bottom:1rem; }
  .brand{ font-family:var(--serif); font-size:1.5rem; font-weight:700; letter-spacing:-.01em;
    border-bottom:3px solid var(--accent); padding-bottom:2px; }
  .tag{ font-family:var(--mono); font-size:.72rem; letter-spacing:.1em; text-transform:uppercase; color:var(--muted); }

  .search{ display:flex; gap:.5rem; }
  .search input{ flex:1; min-width:0; padding:.85rem 1rem; font-size:1.05rem; color:inherit;
    background:var(--panel); border:1px solid var(--line); border-radius:6px; font-family:inherit; }
  .search input::placeholder{ color:var(--muted); }
  .search input:focus{ outline:2px solid var(--accent); outline-offset:1px; border-color:transparent; }
  .search button{ padding:.85rem 1.5rem; font-size:1rem; font-weight:600; cursor:pointer;
    background:var(--accent); color:var(--accent-ink); border:none; border-radius:6px; font-family:inherit; }
  .sub{ margin:.85rem 0 0; color:var(--muted); font-size:.95rem; }

  main{ margin-top:2.8rem; max-width:62ch; }
  h1{ font-family:var(--serif); font-weight:700; font-size:2.25rem; line-height:1.16;
    letter-spacing:-.015em; text-wrap:balance; margin:0 0 1.1rem; }
  main p{ margin:0 0 1.1rem; }
  .lead{ font-size:1.12rem; }

  .k{ font-family:var(--mono); font-size:.7rem; letter-spacing:.14em; text-transform:uppercase; color:var(--accent); }
  .notice{ margin:2.2rem 0 1.6rem; border:1px solid var(--line); background:var(--panel); padding:1.05rem 1.2rem; }
  .notice .k{ display:block; margin-bottom:.45rem; }
  .notice p{ margin:0; font-size:.98rem; }
  .coming{ font-size:.98rem; }
  .coming .k{ margin-right:.55rem; }
</style>
</head>
<body>
  <div class="wrap">
    <div class="mast">
      <span class="brand">Bramble</span>
      <span class="tag">v0.3 &middot; alpha</span>
    </div>
    <form class="search" method="post" action="/" autocomplete="off">
      <input type="search" name="q" aria-label="Search the open web" placeholder="Search the open web" autofocus spellcheck="false">
      <button type="submit">Search</button>
    </form>
    <p class="sub">Independent search &mdash; no ads, no auction, no single owner.</p>

    <main>
      <h1>The web shouldn&rsquo;t have a single front door.</h1>
      <p class="lead">A few companies decide what most of the world sees when it looks something
        up, and their rankings answer to advertisers before they answer to you. Bramble is a small,
        independent index &mdash; built in the open and funded by people instead of ad auctions
        &mdash; so that finding things online isn&rsquo;t something one corporation gets to own.</p>
      <p>It grows in the cracks the giants leave: pages they bury, sites too small to bid on a
        keyword, the corners of the web still worth keeping.</p>

      <div class="notice">
        <span class="k">Work in progress</span>
        <p>Bramble is early. The index is still small, so some searches come back thin, out of
          order, or simply empty &mdash; and every so often the whole thing will misbehave.
          That&rsquo;s the price of building it from scratch. Thanks for poking at it while it grows.</p>
      </div>

      <p class="coming"><span class="k">Coming soon</span>An AI research assistant that takes a
        plain-language question and does the digging for you. It isn&rsquo;t wired up yet, but
        it&rsquo;s next on the bench.</p>
    </main>
  </div>
</body>
</html>
`

// errorHTML is the stock error page. It is deliberately generic and identical for
// a wrong passphrase, an unknown path, and an unauthenticated request to any
// interior route — nothing here reveals that a panel exists.
const errorHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>500 Internal Server Error</title>
<link rel="icon" href="data:,">
<style nonce="{{.Nonce}}">
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
         margin: 4rem auto; max-width: 40rem; padding: 0 1rem; color: #333; }
  @media (prefers-color-scheme: dark){ body{ background:#111; color:#ccc; } }
  h1 { font-size: 1.4rem; }
  hr { border: none; border-top: 1px solid #ccc; margin: 1rem 0; }
  .muted { color: #888; font-size: .9rem; }
</style>
</head>
<body>
  <h1>500 Internal Server Error</h1>
  <hr>
  <p>The server encountered an internal error and was unable to complete your request.</p>
  <p class="muted">If the problem persists, please try again later.</p>
</body>
</html>
`

// adminHead is the shared shell for the authenticated admin pages: head, the
// strict-CSP nonce'd stylesheet, and a top bar with a logout form. Concatenated
// ahead of each page body, so every admin data struct carries Nonce and CSRF.
// This is the operator UI behind the cover page, so it is styled as a plain,
// legible tool rather than the decoy — but still self-contained (no scripts, no
// external requests) to keep the CSP intact.
const adminHead = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>TrustTunnel panel</title>
<link rel="icon" href="data:,">
<style nonce="{{.Nonce}}">
  :root{
    color-scheme: light dark;
    --sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
    --mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace;
    --ground:#f4f4f2; --panel:#ffffff; --ink:#1b1b1e; --muted:#6c6b63;
    --line:rgba(0,0,0,.13); --accent:#0f6d64; --accent-ink:#fff;
    --danger:#b3122e; --ok:#1a7a44;
  }
  @media (prefers-color-scheme: dark){
    :root{
      --ground:#14151a; --panel:#1d1e24; --ink:#e9e7e0; --muted:#9b998f;
      --line:rgba(255,255,255,.14); --accent:#48c6b8; --accent-ink:#0c1211;
      --danger:#ff6b7a; --ok:#57c98a;
    }
  }
  *{box-sizing:border-box}
  body{ margin:0; background:var(--ground); color:var(--ink); font-family:var(--sans); line-height:1.5; }
  .topbar{ display:flex; align-items:center; justify-content:space-between;
    padding:.9rem 1.4rem; background:var(--panel); border-bottom:1px solid var(--line); }
  .wordmark{ font-weight:700; letter-spacing:-.01em; }
  .topbar form{ margin:0; }
  .topbar button{ font:inherit; font-size:.85rem; padding:.35rem .8rem; cursor:pointer;
    background:transparent; color:var(--muted); border:1px solid var(--line); border-radius:6px; }
  .topbar button:hover{ color:var(--ink); border-color:var(--muted); }
  .mainnav{ display:flex; gap:.3rem; padding:.4rem 1.1rem; background:var(--panel); border-bottom:1px solid var(--line); }
  .mainnav a{ padding:.45rem .8rem; border-radius:6px; font-size:.9rem; text-decoration:none; color:var(--muted); }
  .mainnav a:hover{ color:var(--ink); }
  .mainnav a.on{ color:var(--ink); background:color-mix(in srgb, var(--accent) 14%, transparent); }
  .banner{ display:flex; align-items:center; justify-content:space-between; gap:1rem;
    margin:0 0 1.5rem; padding:.8rem 1rem; border:1px solid var(--accent);
    background:color-mix(in srgb, var(--accent) 10%, transparent); border-radius:8px; font-size:.92rem; }
  .banner form{ margin:0; }
  .page{ max-width:860px; margin:0 auto; padding:2rem 1.4rem 3rem; }
  h1{ font-size:1.6rem; margin:0 0 1.2rem; }
  h2{ font-size:1.1rem; margin:0 0 .8rem; }
  a{ color:var(--accent); }
  button{ font-family:inherit; }
  .btn{ font-size:.9rem; padding:.5rem 1rem; cursor:pointer; border-radius:6px; border:1px solid transparent; }
  .btn.primary{ background:var(--accent); color:var(--accent-ink); }
  .btn.danger{ background:transparent; color:var(--danger); border-color:var(--danger); }
  .btn.danger:hover{ background:var(--danger); color:#fff; }
  .btn.ghost{ background:transparent; color:var(--muted); border-color:var(--line); padding:.3rem .55rem; }
  .btn.ghost:hover:not([disabled]){ color:var(--ink); border-color:var(--muted); }
  .btn[disabled]{ opacity:.35; cursor:default; }
  form.inline{ display:inline; margin:0; }
  .nowrap{ white-space:nowrap; }
  select{ font:inherit; padding:.55rem .7rem; background:var(--ground); color:inherit; border:1px solid var(--line); border-radius:6px; }
  table{ width:100%; border-collapse:collapse; background:var(--panel);
    border:1px solid var(--line); border-radius:8px; overflow:hidden; }
  th,td{ text-align:left; padding:.7rem .9rem; border-bottom:1px solid var(--line); font-size:.92rem; }
  th{ font-size:.72rem; text-transform:uppercase; letter-spacing:.08em; color:var(--muted); font-weight:600; }
  tbody tr:last-child td{ border-bottom:none; }
  td.right, th.right{ text-align:right; }
  .pill{ font-size:.72rem; font-weight:600; padding:.15rem .55rem; border-radius:999px; }
  .pill.active{ color:var(--ok); background:color-mix(in srgb, var(--ok) 14%, transparent); }
  .pill.revoked{ color:var(--muted); background:color-mix(in srgb, var(--muted) 16%, transparent); }
  .pill.staged{ color:var(--accent); background:color-mix(in srgb, var(--accent) 16%, transparent); }
  .settings .setting{ padding:1rem 0; border-bottom:1px solid var(--line); }
  .setting-head{ display:flex; align-items:center; gap:.6rem; flex-wrap:wrap; }
  .setting-head label{ display:inline; flex-direction:row; font-weight:600; color:var(--ink); font-size:1rem; }
  .setting-ctl{ margin-top:.5rem; }
  .setting-ctl input[type=number]{ width:12rem; }
  .add{ margin-top:2rem; background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:1.2rem 1.3rem; }
  .add form{ display:flex; gap:.6rem; align-items:flex-end; flex-wrap:wrap; }
  label{ display:flex; flex-direction:column; gap:.3rem; font-size:.82rem; color:var(--muted); }
  input[type=text],input:not([type]){ font:inherit; padding:.55rem .7rem; min-width:16rem;
    background:var(--ground); color:inherit; border:1px solid var(--line); border-radius:6px; }
  input:focus{ outline:2px solid var(--accent); outline-offset:1px; }
  .hint{ color:var(--muted); font-size:.85rem; margin:.8rem 0 0; }
  .warn{ color:var(--danger); font-weight:600; }
  .secrets{ background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:1.2rem 1.3rem; }
  .secrets dt{ font-size:.75rem; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); margin-top:1rem; }
  .secrets dt:first-child{ margin-top:0; }
  .secrets dd{ margin:.25rem 0 0; }
  .mono{ font-family:var(--mono); }
  .big{ font-size:1.15rem; }
  .back{ display:inline-block; margin-top:1.5rem; }
  :focus-visible{ outline:2px solid var(--accent); outline-offset:2px; }
</style>
</head>
<body>
  <header class="topbar">
    <span class="wordmark">TrustTunnel panel</span>
    <form method="post" action="/logout">
      <input type="hidden" name="csrf_token" value="{{.CSRF}}">
      <button type="submit">Sign out</button>
    </form>
  </header>
  <nav class="mainnav">
    <a href="/admin/users"{{if eq .Nav "users"}} class="on"{{end}}>Users</a>
    <a href="/admin/rules"{{if eq .Nav "rules"}} class="on"{{end}}>IP rules</a>
    <a href="/admin/settings"{{if eq .Nav "settings"}} class="on"{{end}}>Endpoint</a>
    <a href="/admin/audit"{{if eq .Nav "audit"}} class="on"{{end}}>Audit log</a>
    <a href="/admin/status"{{if eq .Nav "status"}} class="on"{{end}}>Status</a>
  </nav>
  <div class="page">`

// applyBanner is shared by the pages that mutate config; it shows only when a
// reconcile is owed. {{.Pending}}, {{.Held}} and {{.CSRF}} must be present on the
// data.
//
// The two texts are not a nicety. Under shared-ip nothing applies a restart-class
// change but this button, so a banner that says it happens by itself would be a
// lie an admin only discovers when the tunnel does not change.
const applyBanner = `
    {{if .Pending}}
    <div class="banner">
      {{if .Held}}
      <span>Configuration changes are pending. They will <strong>not</strong> apply until you
        press Apply — which restarts the endpoint and disconnects every tunnel, this panel
        session included.</span>
      {{else}}
      <span>Configuration changes are pending. They apply automatically in a moment.</span>
      {{end}}
      <form method="post" action="/admin/apply">
        <input type="hidden" name="csrf_token" value="{{.CSRF}}">
        <input type="hidden" name="from" value="{{.Nav}}">
        <button class="btn primary" type="submit">Apply now</button>
      </form>
    </div>
    {{end}}`

const usersHTML = `
    <h1>Users</h1>` + applyBanner + `
    <table>
      <thead>
        <tr><th>Label</th><th>Role</th><th>Created</th><th>Last seen</th><th>Status</th></tr>
      </thead>
      <tbody>
      {{range .Users}}
        <tr>
          <td><a href="/admin/users/detail?id={{.ID}}">{{.Label}}</a></td>
          <td>{{.Role}}</td>
          <td>{{.Created}}</td>
          <td>{{.LastSeen}}</td>
          <td>{{if .Revoked}}<span class="pill revoked">revoked</span>{{else}}<span class="pill active">active</span>{{end}}</td>
        </tr>
      {{else}}
        <tr><td colspan="5">No users yet.</td></tr>
      {{end}}
      </tbody>
    </table>

    <section class="add">
      <h2>Add user</h2>
      <form method="post" action="/admin/users">
        <input type="hidden" name="csrf_token" value="{{.CSRF}}">
        <label>Label
          <input type="text" name="label" placeholder="e.g. Alice's laptop" autocomplete="off">
        </label>
        <button class="btn primary" type="submit">Create user</button>
      </form>
      <p class="hint">A panel passphrase and tunnel credentials are generated and shown once.</p>
    </section>
  </div>
</body>
</html>`

const userDetailHTML = `
    <p><a href="/admin/users">&larr; Users</a></p>
    <h1>{{.Label}}</h1>
    <p class="hint">{{.Role}} &middot; {{.Status}}</p>

    <section class="add">
      <h2>Regenerate panel passphrase</h2>
      <p class="hint">Issues a new login passphrase and signs this user out of any active session.</p>
      <form method="post" action="/admin/users/regen-passphrase">
        <input type="hidden" name="csrf_token" value="{{.CSRF}}">
        <input type="hidden" name="id" value="{{.ID}}">
        <button class="btn primary" type="submit">Regenerate passphrase</button>
      </form>
    </section>

    <section class="add">
      <h2>Regenerate tunnel credentials</h2>
      <p class="warn">This invalidates the user's existing QR code and deep link. They will need the new ones.</p>
      <form method="post" action="/admin/users/regen-credentials">
        <input type="hidden" name="csrf_token" value="{{.CSRF}}">
        <input type="hidden" name="id" value="{{.ID}}">
        <button class="btn primary" type="submit">Regenerate credentials</button>
      </form>
    </section>

    {{if ne .Status "revoked"}}
    <section class="add">
      <h2>Revoke</h2>
      {{if .LastAdmin}}
      <p class="hint">This is the only admin that can still sign in, so it cannot be revoked —
        doing so would lock you out of this panel. Create another admin first.</p>
      {{else}}
      <p class="warn">Immediately drops the user's tunnel and signs them out. This cannot be undone.</p>
      <form method="post" action="/admin/users/revoke">
        <input type="hidden" name="csrf_token" value="{{.CSRF}}">
        <input type="hidden" name="id" value="{{.ID}}">
        <button class="btn danger" type="submit">Revoke user</button>
      </form>
      {{end}}
    </section>
    {{end}}
  </div>
</body>
</html>`

// secretHTML is the generic shown-once reveal for regenerated secrets.
const secretHTML = `
    <h1>{{.Title}}</h1>` + applyBanner + `
    {{if .Warning}}<p class="warn">{{.Warning}}</p>{{end}}
    <dl class="secrets">
      {{range .Items}}
      <dt>{{.Label}}</dt>
      <dd class="mono{{if .Big}} big{{end}}">{{.Value}}</dd>
      {{end}}
    </dl>
    <a class="back" href="/admin/users">&larr; Back to users</a>
  </div>
</body>
</html>`

const rulesHTML = `
    <h1>IP rules</h1>
    <p class="hint">Evaluated top to bottom; the first match wins. No match permits the connection.</p>
    {{if .SharedIP}}
    <p class="hint"><strong>This deployment serves the panel and the tunnel from one address.</strong>
      The endpoint evaluates these rules on every incoming connection, before it decides whether the
      connection is a tunnel or the panel — so a <code>deny</code> here also blocks the panel, for you
      as much as for anyone. Denying your own network locks you out of this page; the way back in is
      the break-glass listener on the host.</p>
    {{end}}` + applyBanner + `
    <table>
      <thead><tr><th>#</th><th>CIDR</th><th>Action</th><th class="right">Order</th></tr></thead>
      <tbody>
      {{range $i, $r := .Rules}}
        <tr>
          <td>{{$i}}</td>
          <td class="mono">{{$r.CIDR}}</td>
          <td>{{if eq $r.Action "deny"}}<span class="pill revoked">deny</span>{{else}}<span class="pill active">allow</span>{{end}}</td>
          <td class="right nowrap">
            <form method="post" action="/admin/rules/move" class="inline">
              <input type="hidden" name="csrf_token" value="{{$.CSRF}}">
              <input type="hidden" name="id" value="{{$r.ID}}">
              <input type="hidden" name="dir" value="up">
              <button class="btn ghost" type="submit"{{if $r.First}} disabled{{end}}>&uarr;</button>
            </form>
            <form method="post" action="/admin/rules/move" class="inline">
              <input type="hidden" name="csrf_token" value="{{$.CSRF}}">
              <input type="hidden" name="id" value="{{$r.ID}}">
              <input type="hidden" name="dir" value="down">
              <button class="btn ghost" type="submit"{{if $r.Last}} disabled{{end}}>&darr;</button>
            </form>
            <form method="post" action="/admin/rules/delete" class="inline">
              <input type="hidden" name="csrf_token" value="{{$.CSRF}}">
              <input type="hidden" name="id" value="{{$r.ID}}">
              <button class="btn danger" type="submit">Delete</button>
            </form>
          </td>
        </tr>
      {{else}}
        <tr><td colspan="4">No rules. All connections are permitted.</td></tr>
      {{end}}
      </tbody>
    </table>

    <section class="add">
      <h2>Add rule</h2>
      <form method="post" action="/admin/rules">
        <input type="hidden" name="csrf_token" value="{{.CSRF}}">
        <label>CIDR
          <input type="text" name="cidr" placeholder="e.g. 203.0.113.0/24 or 2001:db8::/32" autocomplete="off">
        </label>
        <label>Action
          <select name="action">
            <option value="deny">deny</option>
            <option value="allow">allow</option>
          </select>
        </label>
        <button class="btn primary" type="submit">Add rule</button>
      </form>
    </section>
  </div>
</body>
</html>`

const auditHTML = `
    <h1>Audit log</h1>
    <table>
      <thead><tr><th>When (UTC)</th><th>Actor</th><th>Action</th><th>Detail</th></tr></thead>
      <tbody>
      {{range .Entries}}
        <tr>
          <td class="mono">{{.At}}</td>
          <td class="mono">{{.Actor}}</td>
          <td>{{.Action}}</td>
          <td>{{.Detail}}</td>
        </tr>
      {{else}}
        <tr><td colspan="4">No entries.</td></tr>
      {{end}}
      </tbody>
    </table>
  </div>
</body>
</html>`

const statusHTML = `
    <h1>Status</h1>
    <table>
      <tbody>
      {{range .Rows}}
        <tr><th>{{.Label}}</th><td class="mono">{{.Value}}</td></tr>
      {{end}}
      </tbody>
    </table>
  </div>
</body>
</html>`

const userCreatedHTML = `
    <h1>User created</h1>` + applyBanner + `
    <p class="warn">The passphrase below is shown once and cannot be recovered. Copy it now.</p>
    <dl class="secrets">
      <dt>Label</dt>
      <dd>{{.Label}}</dd>
      <dt>Panel passphrase (the user signs in with this)</dt>
      <dd class="mono big">{{.Passphrase}}</dd>
      <dt>Tunnel username</dt>
      <dd class="mono">{{.TTUsername}}</dd>
      <dt>Tunnel password</dt>
      <dd class="mono">{{.TTPassword}}</dd>
    </dl>
    <a class="back" href="/admin/users">&larr; Back to users</a>
  </div>
</body>
</html>`

// userViewHTML is a non-admin user's own connection page. Self-contained and
// script-free like every other page: the QR is an inline data: image, and the
// tt:// link is a plain anchor that opens the app on tap — which serves the
// "copy" intent better than a clipboard button we could not ship without
// weakening the no-JavaScript CSP. A readonly field is provided for manual copy.
const userViewHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Your connection</title>
<link rel="icon" href="data:,">
<style nonce="{{.Nonce}}">
  :root{
    color-scheme: light dark;
    --sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
    --mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace;
    --ground:#f4f4f2; --panel:#ffffff; --ink:#1b1b1e; --muted:#6c6b63;
    --line:rgba(0,0,0,.13); --accent:#0f6d64; --accent-ink:#fff;
  }
  @media (prefers-color-scheme: dark){
    :root{ --ground:#14151a; --panel:#1d1e24; --ink:#e9e7e0; --muted:#9b998f;
           --line:rgba(255,255,255,.14); --accent:#48c6b8; --accent-ink:#0c1211; }
  }
  *{box-sizing:border-box}
  body{ margin:0; background:var(--ground); color:var(--ink); font-family:var(--sans); line-height:1.5; }
  .topbar{ display:flex; align-items:center; justify-content:space-between;
    padding:.9rem 1.4rem; background:var(--panel); border-bottom:1px solid var(--line); }
  .wordmark{ font-weight:700; }
  .topbar button{ font:inherit; font-size:.85rem; padding:.35rem .8rem; cursor:pointer;
    background:transparent; color:var(--muted); border:1px solid var(--line); border-radius:6px; }
  .wrap{ max-width:520px; margin:0 auto; padding:2rem 1.4rem 3rem; text-align:center; }
  h1{ font-size:1.5rem; margin:0 0 .4rem; }
  p.sub{ color:var(--muted); margin:0 0 1.6rem; }
  .qr{ background:#fff; padding:1rem; border-radius:12px; border:1px solid var(--line); display:inline-block; }
  .qr img{ display:block; width:260px; height:260px; max-width:100%; }
  .open{ display:inline-block; margin:1.4rem 0 .4rem; padding:.8rem 1.6rem; font-size:1rem; font-weight:600;
    background:var(--accent); color:var(--accent-ink); border-radius:8px; text-decoration:none; }
  .link{ margin-top:1.4rem; text-align:left; }
  .link label{ font-size:.72rem; text-transform:uppercase; letter-spacing:.08em; color:var(--muted); }
  .link input{ width:100%; margin-top:.3rem; padding:.6rem .7rem; font-family:var(--mono); font-size:.82rem;
    background:var(--panel); color:inherit; border:1px solid var(--line); border-radius:6px; }
  details{ margin-top:1.4rem; text-align:left; background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:.4rem 1rem; }
  summary{ cursor:pointer; padding:.6rem 0; }
  dl{ margin:.2rem 0 .8rem; }
  dt{ font-size:.72rem; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); margin-top:.7rem; }
  dd{ margin:.15rem 0 0; font-family:var(--mono); font-size:.85rem; word-break:break-all; }
  .apps{ margin-top:1.6rem; font-size:.9rem; }
  a{ color:var(--accent); }
  :focus-visible{ outline:2px solid var(--accent); outline-offset:2px; }
</style>
</head>
<body>
  <header class="topbar">
    <span class="wordmark">Your connection</span>
    <form method="post" action="/logout">
      <input type="hidden" name="csrf_token" value="{{.CSRF}}">
      <button type="submit">Sign out</button>
    </form>
  </header>
  <div class="wrap">
    <h1>Connect to the VPN</h1>
    <p class="sub">Scan this in the TrustTunnel app, or open it on this device.</p>

    <div class="qr"><img src="{{.QR}}" alt="Connection QR code" width="260" height="260"></div>

    <div><a class="open" href="{{.DeepLinkTo}}">Open in the app</a></div>

    <div class="link">
      <label for="dl">Connection link</label>
      <input id="dl" type="text" readonly value="{{.DeepLink}}" aria-label="Connection link">
    </div>

    <details>
      <summary>Manual setup</summary>
      <dl>
        <dt>Server</dt><dd>{{.Address}}</dd>
        <dt>Username</dt><dd>{{.Username}}</dd>
        <dt>Password</dt><dd>{{.Password}}</dd>
      </dl>
    </details>

    <p class="apps">Need the app? Get TrustTunnel for
      <a href="https://trusttunnel.org/">iOS, Android, and desktop</a>.</p>
  </div>
</body>
</html>`

// settingsHTML is the endpoint-settings page (§6.1). One form saves everything;
// 🔴 (restart) changes stage into a pending set applied together via the banner,
// 🟢 (allowed_sni) applies live. Script-free like every page.
const settingsHTML = `
    <h1>Endpoint settings</h1>
    <p class="hint">🟢 <strong>live</strong> settings apply at once (no disconnect). 🔴 <strong>restart</strong>
      settings are staged; applying them together restarts the endpoint and disconnects every user.</p>
    <p class="hint">Topology: <code>{{.Topology}}</code> — set at deploy time and not editable here.
      {{.TopologyNote}}</p>

    {{if .HasPending}}
    <div class="banner">
      <span>Staged changes are waiting. Applying them restarts the endpoint and disconnects all live tunnels.</span>
      <span class="nowrap">
        <form class="inline" method="post" action="/admin/settings/apply">
          <input type="hidden" name="csrf_token" value="{{.CSRF}}">
          <button class="btn danger" type="submit">Apply &amp; restart</button>
        </form>
        <form class="inline" method="post" action="/admin/settings/discard">
          <input type="hidden" name="csrf_token" value="{{.CSRF}}">
          <button class="btn ghost" type="submit">Discard</button>
        </form>
      </span>
    </div>
    {{end}}

    <form method="post" action="/admin/settings" class="settings">
      <input type="hidden" name="csrf_token" value="{{.CSRF}}">
      {{range $row := .Rows}}
      <div class="setting">
        <div class="setting-head">
          <label for="s-{{$row.Name}}">{{$row.Label}}</label>
          {{if $row.Critical}}<span class="pill revoked">restart</span>{{else}}<span class="pill active">live</span>{{end}}
          {{if $row.HasPending}}<span class="pill staged">staged &rarr; {{$row.Pending}}</span>{{end}}
        </div>
        {{if $row.Help}}<p class="hint">{{$row.Help}}</p>{{end}}
        {{if $row.Warn}}<p class="warn">{{$row.Warn}}</p>{{end}}
        <div class="setting-ctl">
          {{if eq $row.Control "bool"}}
            <input type="checkbox" id="s-{{$row.Name}}" name="{{$row.Name}}" value="true"{{if $row.Checked}} checked{{end}}>
          {{else if eq $row.Control "int"}}
            <input type="number" id="s-{{$row.Name}}" name="{{$row.Name}}" value="{{$row.Value}}" min="{{$row.Min}}" max="{{$row.Max}}">
          {{else if eq $row.Control "enum"}}
            <select id="s-{{$row.Name}}" name="{{$row.Name}}">
              {{range $row.Options}}<option{{if eq . $row.Value}} selected{{end}}>{{.}}</option>{{end}}
            </select>
          {{else}}
            <input type="text" id="s-{{$row.Name}}" name="{{$row.Name}}" value="{{$row.Value}}" autocomplete="off"{{if eq $row.Control "list"}} placeholder="comma-separated hostnames"{{end}}>
          {{end}}
        </div>
      </div>
      {{end}}
      <button class="btn primary" type="submit">Save</button>
    </form>
  </div>
</body>
</html>`

// applyWaitHTML is the interim page an apply returns under shared-ip, in place of
// the redirect that a browser cannot follow. The endpoint is the
// panel's front door there, so restarting it makes the very next request fail —
// which Firefox renders as "Hmm. We're having trouble finding that site", i.e. a
// broken panel rather than a change taking effect.
//
// So the page has to survive the outage it describes, on its own:
//
//   - It is written and flushed BEFORE the restart is signalled, complete with a
//     Content-Length, so the document is whole on the wire when the connection
//     dies (see writeApplyWait).
//   - The countdown is pure CSS — a strip of numbers stepped by one animation,
//     and a bar filling alongside it. There is no JavaScript anywhere in this
//     panel and the CSP has no script-src at all (server.go), so an interval
//     timer was never an option; more usefully, an animation the browser is
//     already running needs nothing from a server that is currently down.
//   - <meta http-equiv="refresh"> does the navigation at the same moment the
//     countdown reaches zero. Also client-side, also unaffected by the outage.
//
// The 15 s appears three times (refresh, animation duration, number of steps) and
// the three must agree — applyWaitSeconds carries the same value for the tests
// that assert it. It is deliberately generous: a validate-plus-restart is a few
// seconds, and arriving early means the error page this whole page exists to
// avoid, while arriving late costs an admin nothing.
const applyWaitHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta http-equiv="refresh" content="15;url={{.Next}}">
<title>Applying changes</title>
<link rel="icon" href="data:,">
<style nonce="{{.Nonce}}">
  :root{
    color-scheme: light dark;
    --sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
    --ground:#f4f4f2; --panel:#ffffff; --ink:#1b1b1e; --muted:#6c6b63;
    --line:rgba(0,0,0,.13); --accent:#0f6d64;
  }
  @media (prefers-color-scheme: dark){
    :root{ --ground:#14151a; --panel:#1d1e24; --ink:#e9e7e0; --muted:#9b998f;
           --line:rgba(255,255,255,.14); --accent:#48c6b8; }
  }
  *{box-sizing:border-box}
  body{ margin:0; background:var(--ground); color:var(--ink); font-family:var(--sans);
    line-height:1.5; display:flex; align-items:center; justify-content:center; min-height:100vh; }
  .card{ width:min(92vw,440px); background:var(--panel); border:1px solid var(--line);
    border-radius:12px; padding:2rem 1.8rem; margin:2rem 0; text-align:center; }
  h1{ font-size:1.35rem; margin:0 0 .6rem; }
  p{ margin:0 0 1rem; }
  .sub{ color:var(--muted); font-size:.94rem; }
  .clock{ display:flex; align-items:baseline; justify-content:center; gap:.5rem; margin:1.6rem 0 .9rem; }
  .digits{ height:1.1em; overflow:hidden; font-size:2.6rem; font-weight:700; line-height:1.1;
    font-variant-numeric:tabular-nums; color:var(--accent); }
  .digits ol{ margin:0; padding:0; list-style:none; animation:tick 15s steps(15) forwards; }
  .digits li{ height:1.1em; }
  @keyframes tick{ from{ transform:translateY(0) } to{ transform:translateY(-16.5em) } }
  .unit{ color:var(--muted); font-size:.94rem; }
  .bar{ height:6px; background:color-mix(in srgb, var(--muted) 22%, transparent);
    border-radius:999px; overflow:hidden; }
  .bar i{ display:block; height:100%; width:0; background:var(--accent); animation:fill 15s linear forwards; }
  @keyframes fill{ from{ width:0 } to{ width:100% } }
  .hint{ margin:1.3rem 0 0; color:var(--muted); font-size:.86rem; }
  a{ color:var(--accent); }
  :focus-visible{ outline:2px solid var(--accent); outline-offset:2px; }
</style>
</head>
<body>
  <main class="card">
    <h1>Applying settings&hellip;</h1>
    <p class="sub">The endpoint is restarting to pick up the change. It also serves this panel, so
      this page is the last one it can send until it is back &mdash; every live tunnel drops and
      reconnects.</p>

    <div class="clock">
      <div class="digits" aria-hidden="true">
        <ol>
          <li>15</li><li>14</li><li>13</li><li>12</li><li>11</li><li>10</li>
          <li>9</li><li>8</li><li>7</li><li>6</li><li>5</li>
          <li>4</li><li>3</li><li>2</li><li>1</li><li>0</li>
        </ol>
      </div>
      <span class="unit">seconds</span>
    </div>
    <div class="bar" role="progressbar" aria-label="Applying changes"><i></i></div>

    <p class="hint">This page reloads the panel by itself when the countdown ends. If the browser
      reports it cannot connect, the endpoint is still coming back up &mdash; give it a moment and
      <a href="{{.Next}}">try again</a>.</p>
  </main>
</body>
</html>`
