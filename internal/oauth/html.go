package oauth

import (
	"html/template"
	"net/http"
	"strings"

	"github.com/hengsin/idempiere-mcp-go/internal/rest"
	"github.com/hengsin/idempiere-mcp-go/internal/store"
	"github.com/hengsin/idempiere-mcp-go/internal/target"
)

const baseCSS = `*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f4f6f9;color:#1e293b;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;max-width:460px;width:100%;padding:28px;box-shadow:0 4px 24px rgba(15,23,42,.08)}
h1{margin:0 0 6px;font-size:20px;font-weight:600;color:#0f172a}
.sub{margin:0 0 18px;font-size:13px;color:#475569;line-height:1.5}
.client-box{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:12px 14px;margin-bottom:18px;font-size:13px}
.client-name{font-weight:600;color:#0f172a}
.client-meta{color:#64748b;font-size:12px;word-break:break-all;margin-top:3px}
.target-badge{display:inline-block;margin-top:6px;padding:2px 8px;border-radius:999px;background:#eff6ff;border:1px solid #bfdbfe;color:#1d4ed8;font-size:12px;font-weight:500}
.alert{background:#fef2f2;border:1px solid #fecaca;color:#991b1b;border-radius:8px;padding:10px 12px;font-size:13px;margin-bottom:16px}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;width:100%;padding:10px 14px;border-radius:8px;font-size:14px;font-weight:500;cursor:pointer;border:1px solid transparent;text-decoration:none}
.btn-primary{background:#2563eb;color:#fff}
.btn-primary:hover{background:#1d4ed8}
.btn-secondary{background:#fff;color:#475569;border-color:#cbd5e1}
.btn-secondary:hover{background:#f8fafc}
label{display:block;font-size:13px;font-weight:500;color:#334155;margin:0 0 4px}
input[type=text],input[type=url],input[type=password],select{width:100%;padding:9px 11px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px;background:#fff;color:#0f172a;margin-bottom:12px}
input:focus,select:focus{outline:2px solid #93c5fd;border-color:#2563eb}
.actions{display:flex;gap:10px;margin-top:8px}
.actions .btn{flex:1}
.user-pill{font-size:12px;color:#334155;background:#eff6ff;border:1px solid #bfdbfe;border-radius:6px;padding:6px 10px;margin-bottom:14px}
.hint{font-size:12px;color:#64748b;margin:-6px 0 12px}`

var commonLanguages = []struct {
	Code string
	Name string
}{
	{"en_US", "English (USA)"},
	{"en_GB", "English (UK)"},
	{"de_DE", "Deutsch"},
	{"es_ES", "Español"},
	{"fr_FR", "Français"},
	{"it_IT", "Italiano"},
	{"ja_JP", "日本語"},
	{"ms_MY", "Bahasa Melayu"},
	{"nl_NL", "Nederlands"},
	{"pt_BR", "Português (Brasil)"},
	{"zh_CN", "中文 (简体)"},
	{"zh_TW", "中文 (繁體)"},
}

var loginTmpl = template.Must(template.New("login").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in to iDempiere MCP</title>
<style nonce="{{.Nonce}}">{{.CSS}}</style>
</head>
<body>
<div class="card">
  <h1>Sign in to iDempiere</h1>
  <p class="sub">An MCP client is requesting access to your iDempiere account.</p>
  <div class="client-box">
    <div class="client-name">{{.ClientName}}</div>
    <div class="client-meta">Redirect: {{.RedirectURI}}</div>
    {{if .TargetDisplay}}<div class="target-badge">Server: {{.TargetDisplay}}</div>{{end}}
  </div>
  {{if .Error}}<div class="alert" role="alert">{{.Error}}</div>{{end}}
  <form method="post" action="{{.Prefix}}/oauth/login/password" autocomplete="on">
    <input type="hidden" name="flow_id" value="{{.FlowID}}">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    {{if .AskTarget}}
    <label for="target_url">iDempiere REST URL</label>
    <input id="target_url" name="target_url" type="url" required placeholder="https://erp.example.com/api/v1" value="{{.TargetValue}}">
    <div class="hint">Must be a public HTTPS iDempiere REST API base URL.</div>
    {{end}}
    <label for="username">Username</label>
    <input id="username" name="username" type="text" required autocomplete="username">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" required autocomplete="current-password">
    <div class="actions">
      <button type="submit" class="btn btn-primary">Sign In</button>
    </div>
  </form>
  <form method="post" action="{{.Prefix}}/oauth/consent" class="cancel-form">
    <input type="hidden" name="flow_id" value="{{.FlowID}}">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="decision" value="deny">
    <div class="actions">
      <button type="submit" class="btn btn-secondary">Cancel</button>
    </div>
  </form>
</div>
</body>
</html>`))

var consentTmpl = template.Must(template.New("consent").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize iDempiere MCP Access</title>
<style nonce="{{.Nonce}}">{{.CSS}}</style>
</head>
<body>
<div class="card">
  <h1>Authorize Access</h1>
  <p class="sub">Select the iDempiere context to grant to this MCP client.</p>
  <div class="client-box">
    <div class="client-name">{{.ClientName}}</div>
    <div class="client-meta">Redirect: {{.RedirectURI}}</div>
    {{if .TargetDisplay}}<div class="target-badge">Server: {{.TargetDisplay}}</div>{{end}}
  </div>
  <div class="user-pill">Signed in as: <strong>{{.MaskedUser}}</strong></div>
  {{if .Error}}<div class="alert" role="alert">{{.Error}}</div>{{end}}
  <form id="consent-form" method="post" action="{{.Prefix}}/oauth/consent">
    <input type="hidden" id="flow_id" name="flow_id" value="{{.FlowID}}">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" id="prefix" value="{{.Prefix}}">

    <label for="ad_client_id">Tenant</label>
    <select id="ad_client_id" name="ad_client_id" required>
      {{range .Clients}}<option value="{{.ID}}"{{if eq .ID $.SelectedClient}} selected{{end}}>{{.Name}}</option>{{end}}
    </select>

    <label for="ad_role_id">Role</label>
    <select id="ad_role_id" name="ad_role_id" required>
      {{range .Roles}}<option value="{{.ID}}"{{if eq .ID $.SelectedRole}} selected{{end}}>{{.Name}}</option>{{end}}
    </select>

    <label for="ad_org_id">Organization</label>
    <select id="ad_org_id" name="ad_org_id" required>
      {{range .Orgs}}<option value="{{.ID}}"{{if eq .ID $.SelectedOrg}} selected{{end}}>{{.Name}}</option>{{end}}
    </select>

    <label for="m_warehouse_id">Warehouse</label>
    <select id="m_warehouse_id" name="m_warehouse_id">
      <option value="0">(None)</option>
      {{range .Warehouses}}<option value="{{.ID}}"{{if eq .ID $.SelectedWarehouse}} selected{{end}}>{{.Name}}</option>{{end}}
    </select>

    <label for="ad_language">Language</label>
    <select id="ad_language" name="ad_language">
      {{range .Languages}}<option value="{{.Code}}"{{if eq .Code $.SelectedLanguage}} selected{{end}}>{{.Name}} ({{.Code}})</option>{{end}}
    </select>

    <div class="actions">
      <button type="submit" name="decision" value="deny" class="btn btn-secondary">Deny</button>
      <button type="submit" name="decision" value="approve" class="btn btn-primary">Authorize</button>
    </div>
  </form>
</div>
<script nonce="{{.Nonce}}">
(function(){
  var prefix = document.getElementById('prefix').value || '';
  var flowId = document.getElementById('flow_id').value;
  var cSel = document.getElementById('ad_client_id');
  var rSel = document.getElementById('ad_role_id');
  var oSel = document.getElementById('ad_org_id');
  var wSel = document.getElementById('m_warehouse_id');
  var lSel = document.getElementById('ad_language');

  function populate(sel, items, selectedVal, includeNone) {
    sel.replaceChildren();
    if (includeNone) {
      var none = document.createElement('option');
      none.value = '0';
      none.textContent = '(None)';
      sel.appendChild(none);
    }
    if (!items) return;
    for (var i = 0; i < items.length; i++) {
      var opt = document.createElement('option');
      opt.value = String(items[i].id);
      opt.textContent = items[i].name;
      if (String(items[i].id) === String(selectedVal)) opt.selected = true;
      sel.appendChild(opt);
    }
  }

  function refresh(changed) {
    var qs = new URLSearchParams({ flow_id: flowId });
    if (cSel.value) qs.set('client_id', cSel.value);
    if (changed !== 'client' && rSel.value) qs.set('role_id', rSel.value);
    if (changed !== 'client' && changed !== 'role' && oSel.value) qs.set('org_id', oSel.value);
    fetch(prefix + '/oauth/context?' + qs.toString(), { credentials: 'same-origin' })
      .then(function(r){ return r.ok ? r.json() : null; })
      .then(function(data){
        if (!data) return;
        populate(rSel, data.roles, data.selected_role_id, false);
        populate(oSel, data.orgs, data.selected_org_id, false);
        populate(wSel, data.warehouses, data.selected_warehouse_id, true);
        if (data.default_language) {
          var found = false;
          for (var i = 0; i < lSel.options.length; i++) {
            if (lSel.options[i].value === data.default_language) { found = true; break; }
          }
          if (!found) {
            var opt = document.createElement('option');
            opt.value = data.default_language;
            opt.textContent = data.default_language;
            lSel.appendChild(opt);
          }
          if (changed === 'client') lSel.value = data.default_language;
        }
      })
      .catch(function(){});
  }

  cSel.addEventListener('change', function(){ refresh('client'); });
  rSel.addEventListener('change', function(){ refresh('role'); });
  oSel.addEventListener('change', function(){ refresh('org'); });
})();
</script>
</body>
</html>`))

var errorTmpl = template.Must(template.New("error").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}}</title>
<style nonce="{{.Nonce}}">{{.CSS}}</style>
</head>
<body>
<div class="card">
  <h1>{{.Title}}</h1>
  <div class="alert" role="alert">{{.Message}}</div>
  <p class="sub">You may close this window and retry from your MCP client.</p>
</div>
</body>
</html>`))

func writeHTMLHeaders(w http.ResponseWriter, status int, nonce string) {
	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	w.Header().Set("Content-Security-Policy",
		"default-src 'self'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
}

func renderLoginPage(w http.ResponseWriter, flow *store.PendingAuthFlow, prefix string, askTarget bool, errMsg string) {
	nonce, _ := RandomToken(16)
	targetDisplay := ""
	if flow.TargetBaseURL != "" {
		targetDisplay = target.DisplayHost(flow.TargetBaseURL)
		if flow.TargetAlias != "" {
			targetDisplay = flow.TargetAlias + " (" + targetDisplay + ")"
		}
	}
	writeHTMLHeaders(w, http.StatusOK, nonce)
	_ = loginTmpl.Execute(w, map[string]any{
		"Nonce":         nonce,
		"CSS":           template.CSS(baseCSS),
		"Prefix":        prefix,
		"FlowID":        flow.FlowID,
		"CSRFToken":     flow.CSRFToken,
		"ClientName":    flow.ClientName,
		"RedirectURI":   flow.RedirectURI,
		"TargetDisplay": targetDisplay,
		"AskTarget":     askTarget,
		"TargetValue":   flow.TargetBaseURL,
		"Error":         errMsg,
	})
}

type langOption struct {
	Code string
	Name string
}

func renderConsentPage(w http.ResponseWriter, flow *store.PendingAuthFlow, prefix string,
	clients, roles, orgs, warehouses []rest.Option,
	selClient, selRole, selOrg, selWarehouse int,
	selLang, errMsg string) {
	nonce, _ := RandomToken(16)
	targetDisplay := ""
	if flow.TargetBaseURL != "" {
		targetDisplay = target.DisplayHost(flow.TargetBaseURL)
		if flow.TargetAlias != "" {
			targetDisplay = flow.TargetAlias + " (" + targetDisplay + ")"
		}
	}
	langs := make([]langOption, 0, len(commonLanguages)+1)
	foundLang := selLang == ""
	for _, l := range commonLanguages {
		langs = append(langs, langOption{Code: l.Code, Name: l.Name})
		if l.Code == selLang {
			foundLang = true
		}
	}
	if !foundLang {
		langs = append([]langOption{{Code: selLang, Name: selLang}}, langs...)
	}

	writeHTMLHeaders(w, http.StatusOK, nonce)
	_ = consentTmpl.Execute(w, map[string]any{
		"Nonce":             nonce,
		"CSS":               template.CSS(baseCSS),
		"Prefix":            prefix,
		"FlowID":            flow.FlowID,
		"CSRFToken":         flow.CSRFToken,
		"ClientName":        flow.ClientName,
		"RedirectURI":       flow.RedirectURI,
		"TargetDisplay":     targetDisplay,
		"MaskedUser":        maskIdentity(flow.AuthenticatedUser),
		"Clients":           clients,
		"Roles":             roles,
		"Orgs":              orgs,
		"Warehouses":        warehouses,
		"Languages":         langs,
		"SelectedClient":    selClient,
		"SelectedRole":      selRole,
		"SelectedOrg":       selOrg,
		"SelectedWarehouse": selWarehouse,
		"SelectedLanguage":  selLang,
		"Error":             errMsg,
	})
}

func renderErrorPage(w http.ResponseWriter, status int, title, message string) {
	nonce, _ := RandomToken(16)
	writeHTMLHeaders(w, status, nonce)
	_ = errorTmpl.Execute(w, map[string]any{
		"Nonce":   nonce,
		"CSS":     template.CSS(baseCSS),
		"Title":   title,
		"Message": message,
	})
}

func maskIdentity(user string) string {
	user = strings.TrimSpace(user)
	if user == "" {
		return "Authenticated User"
	}
	if at := strings.IndexByte(user, '@'); at > 1 {
		return user[:1] + "***" + user[at:]
	}
	return user
}
