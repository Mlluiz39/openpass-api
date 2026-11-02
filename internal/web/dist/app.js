const app = document.querySelector("#app");

const state = {
  theme: localStorage.getItem("openpass_theme") || (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"),
  entries: [],
  vaults: [],
  user: null, // { email, role, must_change_password } of the logged-in account
  users: [], // admin-only account list
  usersModalOpen: false,
  newUserPassword: null, // temporary password shown once after creating a user
  activeCategory: "all",
  searchQuery: "",
  revealed: {},
  // Per-entry 2FA codes, keyed by entry id: { code, seconds_remaining, period }.
  totp: {},
  copiedKey: null,
  expanded: {},
  modal: null, // { mode: 'create' | 'edit', item?: Entry, selectedType?: string, form?: object }
  backupModalOpen: false,
  chromeImportModalOpen: false,
  chromeImportResult: null,
  generatorModalOpen: false,
  generatorResult: null,
  generatorOptions: { length: 20, lower: true, upper: true, digits: true, symbols: true, exclude_ambiguous: false },
  securityModalOpen: false,
  recoveryKey: null,
  recoveryView: false,
  apiKeysModalOpen: false,
  apiKeys: [],
  // Token shown once after creating a key (or on "Revelar"); rendered in a
  // prominent card so it can be copied into the extension's options.
  apiKeyCreated: null,
  installPrompt: null,
  canInstall: false,
  installed: false,
  showIosHint: false,
  toast: null,
};

const CATEGORIES = [
  { id: "all", label: "Todos", icon: "✨" },
  { id: "apikey", label: "API Keys", icon: "🔑" },
  { id: "bank", label: "Bancos", icon: "🏦" },
  { id: "email", label: "E-mails", icon: "📧" },
  { id: "login", label: "Logins", icon: "🌐" },
  { id: "note", label: "Notas", icon: "📝" },
];

applyTheme();

function applyTheme() {
  document.documentElement.dataset.theme = state.theme;
  document.documentElement.style.colorScheme = state.theme;
}

function toggleTheme() {
  state.theme = state.theme === "dark" ? "light" : "dark";
  localStorage.setItem("openpass_theme", state.theme);
  applyTheme();
  render();
}

function showToast(message, type = "success") {
  state.toast = { message, type };
  renderToast();
  setTimeout(() => {
    state.toast = null;
    renderToast();
  }, 2500);
}

function renderToast() {
  const existing = document.querySelector("#toastContainer");
  if (!state.toast) {
    if (existing) existing.remove();
    return;
  }
  if (!existing) {
    const el = document.createElement("div");
    el.id = "toastContainer";
    document.body.appendChild(el);
  }
  document.querySelector("#toastContainer").innerHTML = `
    <div class="toast ${state.toast.type}">
      <span>✓</span>
      <span>${escapeHTML(state.toast.message)}</span>
    </div>
  `;
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    credentials: "include",
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
  });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  if (!res.ok) {
    throw new Error((data && data.error) || res.statusText || "Erro na requisição");
  }
  return data;
}

function escapeHTML(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

async function copyText(text, keyId = null, successMsg = "Copiado para a área de transferência!") {
  if (!text) return;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const textarea = document.createElement("textarea");
      textarea.value = text;
      textarea.style.position = "fixed";
      textarea.style.opacity = "0";
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand("copy");
      textarea.remove();
    }
    if (keyId) {
      state.copiedKey = keyId;
      render();
      setTimeout(() => {
        if (state.copiedKey === keyId) {
          state.copiedKey = null;
          render();
        }
      }, 1800);
    }
    showToast(successMsg);
  } catch (err) {
    alert("Não foi possível copiar: " + err.message);
  }
}

function generateStrongPassword(length = 20) {
  const charset = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*+-=";
  const arr = new Uint8Array(length);
  window.crypto.getRandomValues(arr);
  let res = "";
  for (let i = 0; i < length; i++) {
    res += charset[arr[i] % charset.length];
  }
  return res;
}

async function boot() {
  registerServiceWorker();
  initPwaInstall();
  initGlobalShortcuts();
  try {
    const me = await api("/api/admin/me");
    state.user = me;
    await loadData();
    render();
    if (me.must_change_password) {
      // Admin created this account with a temporary password: force the
      // change before anything else happens in the vault.
      state.securityModalOpen = true;
      render();
      showToast("Você está usando uma senha temporária. Defina a sua para continuar.", "info");
    }
  } catch {
    renderLogin();
  }
}

// After login/recovery the session is fresh; refresh the profile so the
// header and the forced-change flow see the current flags.
async function refreshUser() {
  try {
    state.user = await api("/api/admin/me");
  } catch {
    state.user = null;
  }
}

function openNewItemModal() {
  state.modal = {
    mode: "create",
    selectedType: state.activeCategory === "all" ? "login" : state.activeCategory,
    form: null,
  };
  render();
}

// ---------------------------------------------------------------- PWA wiring

function registerServiceWorker() {
  if (!("serviceWorker" in navigator)) return;
  // Service workers require a secure context: https, or localhost for local use.
  if (!window.isSecureContext) {
    console.info("OpenPass: service worker skipped (a secure context is required).");
    return;
  }
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch((err) => {
      console.warn("OpenPass: service worker registration failed", err);
    });
  });
}

function initPwaInstall() {
  // Chromium fires this when the manifest, icons and service worker qualify.
  window.addEventListener("beforeinstallprompt", (event) => {
    event.preventDefault();
    state.installPrompt = event;
    state.canInstall = true;
    if (document.querySelector("#btnInstall")) render();
  });

  window.addEventListener("appinstalled", () => {
    state.installPrompt = null;
    state.canInstall = false;
    state.installed = true;
    showToast("OpenPass instalado como aplicativo!");
    render();
  });

  // Already running as an installed app?
  if (window.matchMedia("(display-mode: standalone)").matches || window.navigator.standalone === true) {
    state.installed = true;
  }

  // iOS never fires beforeinstallprompt, so the button would never appear there.
  const isIos = /iphone|ipad|ipod/i.test(window.navigator.userAgent);
  if (isIos && !state.installed) {
    state.showIosHint = true;
  }
}

async function promptInstall() {
  if (state.installPrompt) {
    state.installPrompt.prompt();
    const choice = await state.installPrompt.userChoice;
    if (choice?.outcome === "accepted") {
      state.installPrompt = null;
      state.canInstall = false;
      render();
    }
    return;
  }
  if (state.showIosHint) {
    alert(
      "Para instalar no iPhone/iPad:\n\n" +
        "1. Toque no botão Compartilhar do Safari\n" +
        "2. Escolha \"Adicionar à Tela de Início\"\n" +
        "3. Confirme em \"Adicionar\""
    );
    return;
  }
  alert(
    "Seu navegador não ofereceu a instalação automática.\n\n" +
      "No Chrome/Edge use o menu ⋮ → \"Instalar OpenPass\".\n" +
      "A instalação exige HTTPS (ou localhost)."
  );
}

async function loadData() {
  try {
    const res = await api("/api/admin/entries");
    state.entries = res.data || [];
  } catch {
    state.entries = [];
  }
  try {
    const res = await api("/api/admin/vaults");
    state.vaults = res.data || [];
  } catch {
    state.vaults = [];
  }
}

function renderLogin(error = "") {
  if (state.recoveryView) {
    app.innerHTML = `
      <main class="login-wrap">
        <section class="login-card">
          <div class="login-brand-icon">🔑</div>
          <div>
            <h1 class="login-title">Recuperar Acesso</h1>
            <p class="login-subtitle">Digite sua Chave de Emergência para criar uma nova senha</p>
          </div>
          ${error ? `<div class="login-error">${escapeHTML(error)}</div>` : ""}
          <form class="login-form" id="recoveryForm">
            <div class="form-group">
              <label class="form-label">E-mail da conta</label>
              <input class="form-input" type="email" name="email" autocomplete="username" placeholder="voce@exemplo.com" required autofocus />
            </div>
            <div class="form-group">
              <label class="form-label">Chave de Recuperação de Emergência</label>
              <input class="form-input mono" name="recovery_key" placeholder="OP-REC-XXXX-XXXX-XXXX-XXXX" required />
            </div>
            <div class="form-group">
              <label class="form-label">Nova Senha Mestra</label>
              <div class="password-input-wrap">
                <input class="form-input" id="recoveryPassInput" type="password" name="new_password" placeholder="Mínimo 6 caracteres" required />
                <div class="password-tools">
                  <button type="button" class="pass-tool-btn" id="btnToggleRecPass" title="Ver / Ocultar">👁️</button>
                  <button type="button" class="pass-tool-btn" id="btnGenRecPass" title="Gerar senha forte">🎲 Gerar</button>
                </div>
              </div>
            </div>
            <div class="form-group">
              <label class="form-label">Confirmar Nova Senha</label>
              <input class="form-input" type="password" name="confirm_password" placeholder="Repita a nova senha" required />
            </div>
            <button class="btn btn-primary" type="submit" style="padding:12px;font-size:16px;">Redefinir Senha e Entrar</button>
            <div style="text-align:center;margin-top:6px;">
              <button type="button" class="link-btn" id="btnBackToLogin">← Voltar para o Login</button>
            </div>
          </form>
        </section>
      </main>
    `;

    document.querySelector("#btnBackToLogin").addEventListener("click", () => {
      state.recoveryView = false;
      renderLogin();
    });

    document.querySelector("#btnToggleRecPass")?.addEventListener("click", () => {
      const el = document.querySelector("#recoveryPassInput");
      if (el) el.type = el.type === "password" ? "text" : "password";
    });

    document.querySelector("#btnGenRecPass")?.addEventListener("click", () => {
      const el = document.querySelector("#recoveryPassInput");
      if (el) {
        el.value = generateStrongPassword(20);
        el.type = "text";
        showToast("Senha forte gerada!");
      }
    });

    document.querySelector("#recoveryForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const data = new FormData(e.currentTarget);
      const email = data.get("email");
      const recoveryKey = data.get("recovery_key");
      const newPass = data.get("new_password");
      const confirmPass = data.get("confirm_password");

      if (newPass !== confirmPass) {
        renderLogin("As senhas digitadas não coincidem.");
        return;
      }

      try {
        const res = await api("/api/admin/recover-password", {
          method: "POST",
          body: JSON.stringify({
            email,
            recovery_key: recoveryKey,
            new_password: newPass,
          }),
        });
        state.recoveryView = false;
        state.recoveryKey = res.new_recovery_key;
        showToast("Senha redefinida com sucesso!");
        await refreshUser();
        await loadData();
        render();
        if (res.new_recovery_key) {
          alert(`Sua senha foi redefinida com sucesso!\n\nUMA NOVA CHAVE DE RECUPERAÇÃO FOI GERADA:\n${res.new_recovery_key}\n\nGuarde esta nova chave em um local seguro.`);
        }
      } catch (err) {
        renderLogin(err.message === "chave_de_recuperacao_invalida" ? "Chave de recuperação incorreta ou inválida." : err.message);
      }
    });
    return;
  }

  app.innerHTML = `
    <main class="login-wrap">
      <section class="login-card">
        <div class="login-brand-icon">🔒</div>
        <div>
          <h1 class="login-title">OpenPass</h1>
          <p class="login-subtitle">Seu cofre pessoal de senhas e credenciais</p>
        </div>
        ${error ? `<div class="login-error">${escapeHTML(error)}</div>` : ""}
        <form class="login-form" id="loginForm">
          <div class="form-group">
            <label class="form-label">E-mail</label>
            <input class="form-input" type="email" name="email" autocomplete="username" placeholder="voce@exemplo.com" required autofocus />
          </div>
          <div class="form-group">
            <label class="form-label">Senha mestra do cofre</label>
            <input class="form-input" type="password" name="password" autocomplete="current-password" placeholder="Digite sua senha de acesso" required />
            <div style="display:flex;justify-content:flex-end;margin-top:4px;">
              <button type="button" class="link-btn" id="linkForgotPassword">Esqueci minha senha</button>
            </div>
          </div>
          <button class="btn btn-primary" type="submit" style="padding:12px;font-size:16px;">Entrar no Cofre</button>
        </form>
      </section>
    </main>
  `;

  document.querySelector("#linkForgotPassword").addEventListener("click", () => {
    state.recoveryView = true;
    renderLogin();
  });

  document.querySelector("#loginForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    try {
      const res = await api("/api/admin/login", {
        method: "POST",
        body: JSON.stringify({ email: data.get("email"), password: data.get("password") }),
      });
      state.user = res;
      await loadData();
      render();
      if (res.must_change_password) {
        state.securityModalOpen = true;
        render();
        showToast("Você está usando uma senha temporária. Defina a sua para continuar.", "info");
      }
    } catch (err) {
      renderLogin(err.message === "unauthorized" ? "E-mail ou senha incorretos." : err.message);
    }
  });
}

// render() replaces the whole shell, which destroys and recreates every input.
// Any value the user is still typing would be lost, so the focused field and
// the open modal's form are captured first and restored afterwards.
function captureFocus() {
  const el = document.activeElement;
  if (!el || !el.id || !app.contains(el)) return null;
  const snapshot = { id: el.id };
  if (typeof el.selectionStart === "number") {
    snapshot.start = el.selectionStart;
    snapshot.end = el.selectionEnd;
  }
  return snapshot;
}

function restoreFocus(snapshot) {
  if (!snapshot) return;
  const el = document.getElementById(snapshot.id);
  if (!el || typeof el.focus !== "function") return;
  el.focus({ preventScroll: true });
  if (typeof snapshot.start === "number" && typeof el.setSelectionRange === "function") {
    try {
      el.setSelectionRange(snapshot.start, snapshot.end);
    } catch {
      /* not a text field */
    }
  }
}

function snapshotItemForm() {
  if (!state.modal) return;
  const form = document.querySelector("#itemForm");
  if (!form) return;
  const values = {};
  new FormData(form).forEach((value, key) => {
    values[key] = value;
  });
  state.modal.form = values;
}

function render() {
  snapshotItemForm();
  const filtered = filterEntries();
  const focusSnapshot = captureFocus();

  app.innerHTML = `
    <header class="header">
      <div class="header-inner">
        <div class="brand" id="brandLogo">
          <div class="brand-icon">OP</div>
          <span class="brand-title">OpenPass</span>
          <span class="brand-badge">Cofre Pessoal</span>
        </div>
        <div class="header-actions">
          <button class="btn btn-primary btn-new-desktop" id="btnNewItem">
            <span>+</span> Novo Registro
          </button>
          ${state.canInstall ? `
            <button class="btn btn-ghost btn-install" id="btnInstall" title="Instalar o OpenPass como aplicativo">
              <span>⬇️</span> <span class="hide-mobile">Instalar app</span>
            </button>
          ` : ""}
          ${state.user?.role === "admin" ? `
            <button class="btn btn-ghost" id="btnUsers" title="Gerenciar contas de usuários">
              <span>👥</span> <span class="hide-mobile">Usuários</span>
            </button>
          ` : ""}
          <button class="btn btn-ghost" id="btnSecurity" title="Alterar senha e chave de recuperação">
            <span>⚙️</span> <span class="hide-mobile">Segurança</span>
          </button>
          <button class="btn btn-ghost" id="btnBackup" title="Backup e restauração">
            <span>💾</span> <span class="hide-mobile">Backup</span>
          </button>
          <button class="btn btn-ghost" id="btnImport" title="Importar senhas do Google Chrome">
            <span>📥</span> <span class="hide-mobile">Importar</span>
          </button>
          <button class="btn btn-ghost" id="btnApiKeys" title="Gerenciar chaves de API (extensão do navegador e integrações)">
            <span>🗝️</span> <span class="hide-mobile">Chaves de API</span>
          </button>
          <button class="btn btn-ghost" id="btnGenerator" title="Gerar uma senha forte">
            <span>🎲</span> <span class="hide-mobile">Gerador</span>
          </button>
          <button class="btn btn-ghost btn-icon" id="btnTheme" title="Alternar tema">
            ${state.theme === "dark" ? "☀️" : "🌙"}
          </button>
          <button class="btn btn-ghost btn-icon" id="btnLogout" title="Sair do cofre (${escapeHTML(state.user?.email || "")})">
            🚪
          </button>
        </div>
      </div>
    </header>

    <div class="search-container">
      <div class="search-bar">
        <span class="search-icon">🔍</span>
        <input 
          class="search-input" 
          id="searchInput" 
          type="search" 
          placeholder="Buscar senhas, bancos, e-mails, chaves API..." 
          value="${escapeHTML(state.searchQuery)}"
        />
        ${state.searchQuery ? `<button class="search-clear" id="searchClear">✕</button>` : ""}
      </div>
    </div>

    <div class="categories-wrap">
      ${CATEGORIES.map((cat) => {
        const count = getCategoryCount(cat.id);
        const isActive = state.activeCategory === cat.id;
        return `
          <button class="category-pill ${isActive ? "active" : ""}" data-category="${cat.id}">
            <span>${cat.icon}</span>
            <span>${cat.label}</span>
            <span class="pill-badge">${count}</span>
          </button>
        `;
      }).join("")}
    </div>

    <main class="main-content" id="resultsContainer">
      ${filtered.length === 0 ? renderEmptyState() : `
        <div class="items-grid">
          ${filtered.map(renderCard).join("")}
        </div>
      `}
    </main>

    <button class="mobile-fab" id="fabNewItem" aria-label="Novo item">
      +
    </button>

    ${state.modal ? renderItemModal() : ""}
    ${state.backupModalOpen ? renderBackupModal() : ""}
    ${state.chromeImportModalOpen ? renderChromeImportModal() : ""}
    ${state.generatorModalOpen ? renderGeneratorModal() : ""}
    ${state.securityModalOpen ? renderSecurityModal() : ""}
    ${state.usersModalOpen ? renderUsersModal() : ""}
    ${state.apiKeysModalOpen ? renderApiKeysModal() : ""}
  `;

  attachEvents();
  restoreFocus(focusSnapshot);
}

// Search and category pills only change the result list. Repainting the whole
// shell on every keystroke used to destroy the open modal and drop focus.
function renderResults() {
  const container = document.querySelector("#resultsContainer");
  if (!container) {
    render();
    return;
  }
  const filtered = filterEntries();
  container.innerHTML = filtered.length === 0
    ? renderEmptyState()
    : `<div class="items-grid">${filtered.map(renderCard).join("")}</div>`;
  attachResultEvents();
  syncSearchClearButton();
  syncCategoryPills();
}

function syncSearchClearButton() {
  const bar = document.querySelector(".search-bar");
  if (!bar) return;
  const existing = document.querySelector("#searchClear");
  if (state.searchQuery && !existing) {
    const btn = document.createElement("button");
    btn.className = "search-clear";
    btn.id = "searchClear";
    btn.type = "button";
    btn.textContent = "✕";
    btn.addEventListener("click", () => {
      state.searchQuery = "";
      const input = document.querySelector("#searchInput");
      if (input) input.value = "";
      renderResults();
      input?.focus();
    });
    bar.appendChild(btn);
  } else if (!state.searchQuery && existing) {
    existing.remove();
  }
}

function syncCategoryPills() {
  document.querySelectorAll("[data-category]").forEach((btn) => {
    const catId = btn.dataset.category;
    btn.classList.toggle("active", catId === state.activeCategory);
    const badge = btn.querySelector(".pill-badge");
    if (badge) badge.textContent = String(getCategoryCount(catId));
  });
}

function getCategoryCount(catId) {
  if (catId === "all") return state.entries.length;
  return state.entries.filter((e) => e.type === catId).length;
}

function filterEntries() {
  let list = [...state.entries];
  if (state.activeCategory !== "all") {
    list = list.filter((e) => e.type === state.activeCategory);
  }
  if (state.searchQuery.trim()) {
    const q = state.searchQuery.toLowerCase().trim();
    list = list.filter((e) => {
      const title = (e.path || "").toLowerCase();
      const meta = Object.values(e.metadata || {}).join(" ").toLowerCase();
      const tags = (e.tags || []).join(" ").toLowerCase();
      return title.includes(q) || meta.includes(q) || tags.includes(q);
    });
  }
  return list;
}

function renderEmptyState() {
  const isSearching = !!state.searchQuery.trim();
  return `
    <div class="empty-state">
      <div class="empty-icon">${isSearching ? "🔍" : "🔐"}</div>
      <h3 class="empty-title">${isSearching ? "Nenhum resultado encontrado" : "Seu cofre está vazio"}</h3>
      <p class="empty-desc">
        ${isSearching 
          ? "Tente buscar por outro termo ou limpe a busca." 
          : "Comece guardando suas senhas de banco, e-mails, logins de sites ou chaves de API com segurança máxima."}
      </p>
      ${!isSearching ? `
        <button class="btn btn-primary" id="emptyBtnNew">
          <span>+</span> Adicionar Primeiro Registro
        </button>
      ` : ""}
    </div>
  `;
}

function renderCard(item) {
  const meta = item.metadata || {};
  const isExpanded = !!state.expanded[item.id];
  const isRevealed = Object.prototype.hasOwnProperty.call(state.revealed, item.id);
  const revealedVal = state.revealed[item.id];
  const typeBadge = getTypeBadge(item.type);

  let primaryCopyLabel = "Copiar Senha";
  let secondaryDetail = "";
  let secondaryCopyText = "";
  let secondaryCopyLabel = "";

  if (item.type === "bank") {
    secondaryDetail = meta.agency && meta.account ? `Ag: ${meta.agency} • Cc: ${meta.account}` : (meta.account || "");
    if (meta.pix) {
      secondaryCopyText = meta.pix;
      secondaryCopyLabel = "Copiar Pix";
    }
  } else if (item.type === "email") {
    secondaryDetail = meta.email || "";
    if (meta.email) {
      secondaryCopyText = meta.email;
      secondaryCopyLabel = "Copiar E-mail";
    }
  } else if (item.type === "login") {
    secondaryDetail = meta.username || meta.email || "";
    if (meta.username || meta.email) {
      secondaryCopyText = meta.username || meta.email;
      secondaryCopyLabel = "Copiar Usuário";
    }
  } else if (item.type === "apikey") {
    primaryCopyLabel = "Copiar Key";
    secondaryDetail = meta.platform ? `Plataforma: ${meta.platform}` : "";
    if (meta.secret) {
      secondaryCopyText = meta.secret;
      secondaryCopyLabel = "Copiar Secret";
    }
  } else if (item.type === "note") {
    primaryCopyLabel = "Copiar Nota";
    secondaryDetail = "Nota confidencial";
  }

  const isCopiedPrimary = state.copiedKey === `pri_${item.id}`;
  const isCopiedSecondary = state.copiedKey === `sec_${item.id}`;

  return `
    <article class="vault-card">
      <div class="card-header">
        <div class="card-identity">
          <div class="card-type-icon type-${item.type}">
            ${typeBadge.icon}
          </div>
          <div class="card-name-group">
            <h4 class="card-title">${escapeHTML(item.path)}</h4>
            <div class="card-subtitle">
              ${meta.url ? `<a href="${escapeHTML(meta.url)}" target="_blank" rel="noopener noreferrer">${escapeHTML(secondaryDetail || meta.url)} ↗</a>` : escapeHTML(secondaryDetail || typeBadge.label)}
            </div>
          </div>
        </div>
        <span class="card-badge type-${item.type}">${typeBadge.label}</span>
      </div>

      <div class="card-fields">
        ${item.type === "bank" && meta.pix ? `
          <div class="card-field-row">
            <span class="card-field-label">Chave Pix</span>
            <span class="card-field-value mono">${escapeHTML(meta.pix)}</span>
          </div>
        ` : ""}

        ${item.type === "bank" && meta.secondary ? `
          <div class="card-field-row">
            <span class="card-field-label">Senha Transação</span>
            <span class="card-field-value mono">••••••</span>
          </div>
        ` : ""}

        <div class="card-secret-row">
          <span class="card-field-label">${item.type === "apikey" ? "API Key" : item.type === "note" ? "Nota" : "Senha"}</span>
          <span class="card-secret-val ${isRevealed ? "" : "mono"}">
            ${isRevealed ? escapeHTML(revealedVal) : "••••••••••••"}
          </span>
          <button class="icon-btn" data-reveal="${item.id}" title="${isRevealed ? "Ocultar" : "Revelar"}">
            ${isRevealed ? "🙈" : "👁️"}
          </button>
        </div>
      </div>

      ${isExpanded ? `
        <div class="card-details-expanded">
          ${meta.recovery ? `
            <div class="card-field-row">
              <span class="card-field-label">Recuperação</span>
              <span class="card-field-value">${escapeHTML(meta.recovery)}</span>
            </div>
          ` : ""}
          ${meta.url ? `
            <div class="card-field-row">
              <span class="card-field-label">Link</span>
              <span class="card-field-value"><a href="${escapeHTML(meta.url)}" target="_blank" rel="noopener">${escapeHTML(meta.url)} ↗</a></span>
            </div>
          ` : ""}
          ${meta.notes ? `
            <div class="notes-box">${escapeHTML(meta.notes)}</div>
          ` : ""}
          ${item.updated_at ? `
            <div class="card-field-row" style="color:var(--text-dim);font-size:11px;">
              <span>Atualizado</span>
              <span>${new Date(item.updated_at).toLocaleDateString("pt-BR")}</span>
            </div>
          ` : ""}
        </div>
      ` : ""}

      ${item.has_totp ? `
        <div class="card-fields">
          <div class="card-secret-row">
            <span class="card-field-label">Código 2FA</span>
            <span class="card-secret-val mono" data-totp-code="${item.id}">
              ${state.totp[item.id] ? escapeHTML(state.totp[item.id].code) : "••••••"}
            </span>
            <span style="color:var(--text-dim);font-size:11px;" data-totp-timer="${item.id}">
              ${state.totp[item.id] ? state.totp[item.id].seconds_remaining + "s" : ""}
            </span>
            <button class="icon-btn" data-totp="${item.id}" title="Gerar código 2FA">🔐</button>
            <button class="icon-btn" data-totp-copy="${item.id}" title="Copiar código">📋</button>
          </div>
        </div>
      ` : ""}

      <div class="card-actions">
        <button class="card-copy-btn ${isCopiedPrimary ? "copied" : ""}" data-copy-secret="${item.id}">
          ${isCopiedPrimary ? "✓ Copiado!" : `📋 ${primaryCopyLabel}`}
        </button>

        ${secondaryCopyText ? `
          <button class="card-copy-btn ${isCopiedSecondary ? "copied" : ""}" data-copy-secondary="${item.id}" data-val="${escapeHTML(secondaryCopyText)}">
            ${isCopiedSecondary ? "✓ Copiado!" : `📋 ${secondaryCopyLabel}`}
          </button>
        ` : ""}

        <button class="icon-btn" data-toggle-expand="${item.id}" title="${isExpanded ? "Recolher" : "Mais detalhes"}">
          ${isExpanded ? "▲" : "▼"}
        </button>
        <button class="icon-btn" data-edit="${item.id}" title="Editar registro">
          ✏️
        </button>
        <button class="icon-btn delete" data-delete="${item.id}" title="Excluir">
          🗑️
        </button>
      </div>
    </article>
  `;
}

function getTypeBadge(type) {
  switch (type) {
    case "apikey": return { label: "API Key", icon: "🔑" };
    case "bank": return { label: "Banco", icon: "🏦" };
    case "email": return { label: "E-mail", icon: "📧" };
    case "login": return { label: "Login", icon: "🌐" };
    case "note": return { label: "Nota", icon: "📝" };
    default: return { label: "Item", icon: "🔐" };
  }
}

function renderItemModal() {
  const { mode, item, selectedType } = state.modal;
  const currentType = selectedType || (item ? item.type : "login");
  const isEdit = mode === "edit";
  const meta = (item && item.metadata) || {};
  // Values the user already typed win over the stored ones, so switching the
  // credential type or any incidental repaint no longer clears the form.
  const typed = state.modal.form || {};
  const field = (name, fallback = "") => {
    if (Object.prototype.hasOwnProperty.call(typed, name)) return typed[name];
    return fallback;
  };

  return `
    <div class="modal-overlay" id="modalBackdrop">
      <div class="modal-content" onclick="event.stopPropagation()">
        <div class="modal-header">
          <h3 class="modal-title">${isEdit ? "Editar Registro" : "Novo Registro"}</h3>
          <button class="icon-btn" id="modalClose">✕</button>
        </div>

        <form id="itemForm" class="modal-body">
          ${!isEdit ? `
            <div class="form-group">
              <label class="form-label">Tipo de credencial</label>
              <div class="type-selector">
                ${CATEGORIES.filter((c) => c.id !== "all").map((cat) => `
                  <button type="button" class="type-btn ${currentType === cat.id ? "active" : ""}" data-modal-type="${cat.id}">
                    <span class="type-btn-icon">${cat.icon}</span>
                    <span>${cat.label}</span>
                  </button>
                `).join("")}
              </div>
            </div>
          ` : ""}

          <input type="hidden" name="type" value="${currentType}" />

          <div class="form-group">
            <label class="form-label">
              ${currentType === "bank" ? "Nome do Banco / Instituição" :
                currentType === "email" ? "Provedor / Nome da Conta" :
                currentType === "apikey" ? "Nome do Serviço / Plataforma" :
                currentType === "note" ? "Título da Nota" : "Nome do Site / Serviço"}
            </label>
            <input class="form-input" name="path" required placeholder="${
              currentType === "bank" ? "Ex: Nubank, Itaú, Inter" :
              currentType === "email" ? "Ex: Gmail Pessoal, Outlook Empresa" :
              currentType === "apikey" ? "Ex: OpenAI GPT, Stripe Prod, AWS" :
              currentType === "note" ? "Ex: Chaves de Recuperação, Frase Secreta" : "Ex: Netflix, Amazon, Mercado Livre"
            }" value="${escapeHTML(field("path", item ? item.path : ""))}" />
          </div>

          ${currentType === "login" ? `
            <div class="form-row">
              <div class="form-group">
                <label class="form-label">Usuário ou Login</label>
                <input class="form-input" name="meta_username" placeholder="seu.usuario" value="${escapeHTML(field("meta_username", meta.username || ""))}" />
              </div>
              <div class="form-group">
                <label class="form-label">E-mail associado</label>
                <input class="form-input" name="meta_email" type="email" placeholder="seu@email.com" value="${escapeHTML(field("meta_email", meta.email || ""))}" />
              </div>
            </div>
            <div class="form-group">
              <label class="form-label">Endereço do Site (URL)</label>
              <input class="form-input" name="meta_url" placeholder="https://exemplo.com/login" value="${escapeHTML(field("meta_url", meta.url || ""))}" />
            </div>
            <div class="form-group">
              <label class="form-label">Segredo 2FA / Autenticador (opcional)</label>
              <input class="form-input mono" name="totp_secret" placeholder="Cole a chave base32 ou o link otpauth://" value="${escapeHTML(field("totp_secret", ""))}" />
              <div style="font-size:11px;color:var(--text-muted);margin-top:4px;">
                ${item && item.has_totp
                  ? "Já existe um segredo salvo. Deixe em branco para manter, ou cole outro para substituir."
                  : "Gera o código de 6 dígitos aqui mesmo, sem app no celular."}
              </div>
            </div>
          ` : ""}

          ${currentType === "bank" ? `
            <div class="form-row">
              <div class="form-group">
                <label class="form-label">Agência</label>
                <input class="form-input" name="meta_agency" placeholder="0001" value="${escapeHTML(field("meta_agency", meta.agency || ""))}" />
              </div>
              <div class="form-group">
                <label class="form-label">Conta com Dígito</label>
                <input class="form-input" name="meta_account" placeholder="123456-7" value="${escapeHTML(field("meta_account", meta.account || ""))}" />
              </div>
            </div>
            <div class="form-row">
              <div class="form-group">
                <label class="form-label">Chave Pix</label>
                <input class="form-input" name="meta_pix" placeholder="CPF, e-mail ou aleatória" value="${escapeHTML(field("meta_pix", meta.pix || ""))}" />
              </div>
              <div class="form-group">
                <label class="form-label">Senha de Transação / Cartão</label>
                <input class="form-input" type="password" name="meta_secondary" placeholder="Opcional" value="${escapeHTML(field("meta_secondary", meta.secondary || ""))}" />
              </div>
            </div>
          ` : ""}

          ${currentType === "email" ? `
            <div class="form-group">
              <label class="form-label">Endereço de E-mail</label>
              <input class="form-input" name="meta_email" type="email" required placeholder="contato@gmail.com" value="${escapeHTML(field("meta_email", meta.email || ""))}" />
            </div>
            <div class="form-group">
              <label class="form-label">E-mail ou Tel. de Recuperação</label>
              <input class="form-input" name="meta_recovery" placeholder="backup@email.com ou (11) 9..." value="${escapeHTML(field("meta_recovery", meta.recovery || ""))}" />
            </div>
          ` : ""}

          ${currentType === "apikey" ? `
            <div class="form-row">
              <div class="form-group">
                <label class="form-label">Plataforma</label>
                <input class="form-input" name="meta_platform" placeholder="OpenAI, Anthropic, GitHub..." value="${escapeHTML(field("meta_platform", meta.platform || ""))}" />
              </div>
              <div class="form-group">
                <label class="form-label">Link Docs / Dashboard</label>
                <input class="form-input" name="meta_url" placeholder="https://platform.openai.com" value="${escapeHTML(field("meta_url", meta.url || ""))}" />
              </div>
            </div>
            <div class="form-group">
              <label class="form-label">Secret / Chave Secundária (opcional)</label>
              <input class="form-input" name="meta_secret" placeholder="API Secret" value="${escapeHTML(field("meta_secret", meta.secret || ""))}" />
            </div>
          ` : ""}

          <div class="form-group">
            <label class="form-label">
              ${currentType === "apikey" ? "API Key / Token" :
                currentType === "note" ? "Conteúdo Secreto da Nota" : "Senha Principal"}
              ${isEdit ? '<span style="font-weight:normal;font-size:12px;color:var(--text-dim)">(vazio para manter)</span>' : ""}
            </label>
            ${currentType === "note" ? `
              <textarea class="form-textarea" name="value" placeholder="Digite sua nota confidencial..." ${isEdit ? "" : "required"}>${escapeHTML(field("value", isEdit && item && state.revealed[item.id] ? state.revealed[item.id] : ""))}</textarea>
            ` : `
              <div class="password-input-wrap">
                <input class="form-input" id="modalPasswordInput" type="password" name="value" placeholder="${isEdit ? "••••••••••••" : "Digite ou gere uma senha forte"}" value="${escapeHTML(field("value", ""))}" ${isEdit ? "" : "required"} />
                <div class="password-tools">
                  <button type="button" class="pass-tool-btn" id="btnTogglePassVisibility" title="Ver / Ocultar">👁️</button>
                  <button type="button" class="pass-tool-btn" id="btnGeneratePass" title="Gerar senha forte">🎲 Gerar</button>
                </div>
              </div>
            `}
          </div>

          <div class="form-group">
            <label class="form-label">Anotações extras (opcional)</label>
            <textarea class="form-textarea" name="meta_notes" placeholder="Informações adicionais, dicas de segurança...">${escapeHTML(field("meta_notes", meta.notes || ""))}</textarea>
          </div>
        </form>

        <div class="modal-footer">
          <button type="button" class="btn btn-ghost" id="modalCancel">Cancelar</button>
          <button type="submit" form="itemForm" class="btn btn-primary">
            ${isEdit ? "Salvar Alterações" : "Salvar no Cofre"}
          </button>
        </div>
      </div>
    </div>
  `;
}

function renderSecurityModal() {
  return `
    <div class="modal-overlay" id="securityModalBackdrop">
      <div class="modal-content" onclick="event.stopPropagation()">
        <div class="modal-header">
          <h3 class="modal-title">Segurança do Cofre</h3>
          <button class="icon-btn" id="securityModalClose">✕</button>
        </div>

        <div class="modal-body">
          <section style="display:flex;flex-direction:column;gap:12px;">
            <h4 style="font-size:15px;font-weight:700;">🔒 Alterar Senha de Acesso</h4>
            <form id="changePasswordForm" style="display:flex;flex-direction:column;gap:12px;">
              <div class="form-group">
                <label class="form-label">Senha Atual</label>
                <input class="form-input" type="password" name="current_password" required placeholder="Digite sua senha atual" />
              </div>
              <div class="form-group">
                <label class="form-label">Nova Senha Mestra</label>
                <div class="password-input-wrap">
                  <input class="form-input" id="newPassInput" type="password" name="new_password" required placeholder="Mínimo 6 caracteres" />
                  <div class="password-tools">
                    <button type="button" class="pass-tool-btn" id="btnToggleNewPass" title="Ver / Ocultar">👁️</button>
                    <button type="button" class="pass-tool-btn" id="btnGenNewPass" title="Gerar senha forte">🎲 Gerar</button>
                  </div>
                </div>
              </div>
              <div class="form-group">
                <label class="form-label">Confirmar Nova Senha</label>
                <input class="form-input" type="password" name="confirm_password" required placeholder="Repita a nova senha" />
              </div>
              <button class="btn btn-primary" type="submit">Salvar Nova Senha</button>
            </form>
          </section>

          <hr style="border:none;border-top:1px solid var(--border-subtle);margin:8px 0;" />

          <section style="display:flex;flex-direction:column;gap:12px;">
            <h4 style="font-size:15px;font-weight:700;">🔑 Chave de Recuperação de Emergência</h4>
            <p style="font-size:13px;color:var(--text-muted);line-height:1.4;">
              Guarde esta chave em um local seguro. Se você esquecer a senha mestra, ela é a <strong>única forma</strong> de redefinir o acesso e recuperar suas senhas.
            </p>
            <div class="recovery-key-card">
              <span class="recovery-key-text" id="displayRecoveryKey">${escapeHTML(state.recoveryKey || "Carregando chave...")}</span>
              <button class="btn btn-ghost btn-icon" id="btnCopyRecoveryKey" title="Copiar Chave de Recuperação">📋</button>
            </div>
            <div>
              <button type="button" class="btn btn-ghost" id="btnRegenerateKey" style="font-size:12px;">
                🔄 Gerar Nova Chave de Emergência
              </button>
            </div>
          </section>
        </div>

        <div class="modal-footer">
          <button type="button" class="btn btn-ghost" id="securityModalCancel">Fechar</button>
        </div>
      </div>
    </div>
  `;
}

// Admin-only account management. Vault data is never shown here: this screen
// only manages identity (create, reset password, disable, delete).
function renderUsersModal() {
  const currentEmail = state.user?.email || "";
  const rows = state.users.map((u) => {
    const isSelf = u.email === currentEmail;
    return `
      <div class="user-row" style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:10px 0;border-bottom:1px solid var(--border-subtle);">
        <div style="flex:1;min-width:180px;">
          <div style="font-weight:600;font-size:14px;">${escapeHTML(u.display_name || u.email)}</div>
          <div style="font-size:12px;color:var(--text-muted);">${escapeHTML(u.email)}</div>
        </div>
        <span class="pill-badge" style="background:${u.role === "admin" ? "var(--accent, #6c5ce7)" : "var(--bg-tertiary, #eee)"};color:${u.role === "admin" ? "#fff" : "var(--text-muted)"};padding:2px 8px;border-radius:99px;font-size:11px;">${u.role === "admin" ? "admin" : "usuário"}</span>
        <span style="font-size:11px;color:${u.status === "active" ? "var(--success, #2ecc71)" : "var(--danger, #e74c3c)"};">${u.status === "active" ? "ativo" : "desativado"}</span>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">
          <button type="button" class="btn btn-ghost" style="font-size:12px;padding:4px 8px;" data-user-role="${u.id}" data-role="${u.role}" ${isSelf ? "disabled title='Não é possível alterar o próprio papel'" : ""}>${u.role === "admin" ? "Remover admin" : "Tornar admin"}</button>
          <button type="button" class="btn btn-ghost" style="font-size:12px;padding:4px 8px;" data-user-status="${u.id}" data-status="${u.status}" ${isSelf ? "disabled title='Não é possível alterar o próprio status'" : ""}>${u.status === "active" ? "Desativar" : "Ativar"}</button>
          <button type="button" class="btn btn-ghost" style="font-size:12px;padding:4px 8px;" data-user-reset="${u.id}" ${isSelf ? "disabled title='Use a tela de Segurança para mudar a própria senha'" : ""}>Nova senha</button>
          <button type="button" class="btn btn-ghost" style="font-size:12px;padding:4px 8px;color:var(--danger);" data-user-delete="${u.id}" ${isSelf ? "disabled title='Não é possível excluir a si mesmo'" : ""}>Excluir</button>
        </div>
      </div>
    `;
  }).join("");

  return `
    <div class="modal-overlay" id="usersModalBackdrop">
      <div class="modal-content" onclick="event.stopPropagation()">
        <div class="modal-header">
          <h3 class="modal-title">Usuários do Cofre</h3>
          <button class="icon-btn" id="usersModalClose">✕</button>
        </div>

        <div class="modal-body">
          ${state.newUserPassword ? `
            <div class="recovery-key-card" style="margin-bottom:12px;">
              <div style="flex:1;">
                <strong style="font-size:13px;">Senha temporária (visível só agora):</strong>
                <div class="recovery-key-text" id="tempPasswordText">${escapeHTML(state.newUserPassword)}</div>
              </div>
              <button class="btn btn-ghost btn-icon" id="btnCopyTempPassword" title="Copiar senha temporária">📋</button>
              <button class="icon-btn" id="btnDismissTempPassword" title="Dispensar">✕</button>
            </div>
          ` : ""}

          <section style="display:flex;flex-direction:column;gap:12px;">
            <h4 style="font-size:15px;font-weight:700;">➕ Convidar novo usuário</h4>
            <form id="createUserForm" style="display:flex;flex-direction:column;gap:10px;">
              <div class="form-group">
                <label class="form-label">E-mail</label>
                <input class="form-input" type="email" name="email" placeholder="voce@exemplo.com" required />
              </div>
              <div class="form-group">
                <label class="form-label">Nome (opcional)</label>
                <input class="form-input" name="display_name" placeholder="Nome de exibição" />
              </div>
              <div class="form-group">
                <label class="form-label">Papel</label>
                <select class="form-input" name="role">
                  <option value="user">Usuário (só vê o próprio cofre)</option>
                  <option value="admin">Admin (gerencia contas)</option>
                </select>
              </div>
              <div class="form-group">
                <label class="form-label">Senha inicial (opcional — vazio gera uma)</label>
                <input class="form-input" name="password" placeholder="Gerada automaticamente" autocomplete="new-password" />
              </div>
              <button class="btn btn-primary" type="submit">Criar usuário</button>
              <p style="font-size:12px;color:var(--text-muted);margin:0;">O usuário será obrigado a trocar a senha no primeiro login. Entregue a senha temporária por um canal seguro.</p>
            </form>
          </section>

          <hr style="border:none;border-top:1px solid var(--border-subtle);margin:8px 0;" />

          <section>
            <h4 style="font-size:15px;font-weight:700;margin-bottom:6px;">📋 Contas (${state.users.length})</h4>
            ${state.users.length === 0 ? `<p style="font-size:13px;color:var(--text-muted);">Nenhuma conta carregada.</p>` : rows}
          </section>
        </div>

        <div class="modal-footer">
          <button type="button" class="btn btn-ghost" id="usersModalCancel">Fechar</button>
        </div>
      </div>
    </div>
  `;
}

// API key management for the browser extension and other integrations. These
// routes are authenticated by the panel session; the plaintext token is shown
// once on create and can be revealed again only by its owner.
function renderApiKeysModal() {
  const created = state.apiKeyCreated;
  const rows = state.apiKeys.map((k) => {
    const perms = Object.entries(k.permissions || {}).filter(([, on]) => on).map(([p]) => p);
    return `
      <div class="user-row" style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:10px 0;border-bottom:1px solid var(--border-subtle);">
        <div style="flex:1;min-width:180px;">
          <div style="font-weight:600;font-size:14px;">${escapeHTML(k.name)}</div>
          ${k.description ? `<div style="font-size:12px;color:var(--text-muted);">${escapeHTML(k.description)}</div>` : ""}
          <div style="font-size:11px;color:var(--text-muted);font-family:monospace;">${escapeHTML(k.key_prefix)}…${escapeHTML(k.key_suffix)}</div>
        </div>
        <div style="display:flex;gap:4px;flex-wrap:wrap;">
          ${perms.map((p) => `<span class="pill-badge" style="padding:2px 8px;border-radius:99px;font-size:11px;background:var(--bg-tertiary,#eee);color:var(--text-muted);">${escapeHTML(p)}</span>`).join("")}
        </div>
        <span style="font-size:11px;color:${k.is_active ? "var(--success,#2ecc71)" : "var(--danger,#e74c3c)"};">${k.is_active ? "ativa" : "revogada"}</span>
        <span style="font-size:11px;color:var(--text-muted);">${k.last_used_at ? `usada em ${new Date(k.last_used_at).toLocaleDateString("pt-BR")}` : "nunca usada"}</span>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">
          <button type="button" class="btn btn-ghost" style="font-size:12px;padding:4px 8px;" data-key-reveal="${k.id}">Revelar</button>
          <button type="button" class="btn btn-ghost" style="font-size:12px;padding:4px 8px;" data-key-revoke="${k.id}" ${k.is_active ? "" : "disabled"}>Revogar</button>
          <button type="button" class="btn btn-ghost" style="font-size:12px;padding:4px 8px;color:var(--danger);" data-key-delete="${k.id}">Excluir</button>
        </div>
      </div>
    `;
  }).join("");

  return `
    <div class="modal-overlay" id="apiKeysModalBackdrop">
      <div class="modal-content" onclick="event.stopPropagation()">
        <div class="modal-header">
          <h3 class="modal-title">Chaves de API</h3>
          <button class="icon-btn" id="apiKeysModalClose">✕</button>
        </div>

        <div class="modal-body">
          ${created ? `
            <div class="recovery-key-card" style="margin-bottom:12px;">
              <div style="flex:1;">
                <strong style="font-size:13px;">Chave "${escapeHTML(created.name)}" (visível só agora):</strong>
                <div class="recovery-key-text">${escapeHTML(created.token)}</div>
              </div>
              <button class="btn btn-ghost btn-icon" data-key-copy-created title="Copiar chave">📋</button>
              <button class="icon-btn" data-key-dismiss-created title="Dispensar">✕</button>
            </div>
          ` : ""}

          <section style="display:flex;flex-direction:column;gap:12px;">
            <h4 style="font-size:15px;font-weight:700;">➕ Nova chave de API</h4>
            <form id="createKeyForm" style="display:flex;flex-direction:column;gap:10px;">
              <div class="form-group">
                <label class="form-label">Nome</label>
                <input class="form-input" name="name" placeholder="Ex.: Extensão do navegador" required />
              </div>
              <div class="form-group">
                <label class="form-label">Descrição (opcional)</label>
                <input class="form-input" name="description" placeholder="Para que esta chave é usada" />
              </div>
              <div class="form-group">
                <label class="form-label">Permissões</label>
                <label style="display:flex;gap:8px;align-items:center;font-size:13px;"><input type="checkbox" name="perm_entries_read" checked /> entries:read — ler os itens do cofre</label>
                <label style="display:flex;gap:8px;align-items:center;font-size:13px;"><input type="checkbox" name="perm_entries_write" checked /> entries:write — salvar e atualizar logins</label>
                <label style="display:flex;gap:8px;align-items:center;font-size:13px;"><input type="checkbox" name="perm_vaults_read" /> vaults:read — listar cofres</label>
              </div>
              <button class="btn btn-primary" type="submit">Criar chave</button>
              <p style="font-size:12px;color:var(--text-muted);margin:0;">Para a extensão do navegador, mantenha as duas primeiras permissões marcadas. Depois de criar, cole a chave nas Opções da extensão.</p>
            </form>
          </section>

          <hr style="border:none;border-top:1px solid var(--border-subtle);margin:8px 0;" />

          <section>
            <h4 style="font-size:15px;font-weight:700;margin-bottom:6px;">🔑 Chaves (${state.apiKeys.length})</h4>
            ${state.apiKeys.length === 0 ? `<p style="font-size:13px;color:var(--text-muted);">Nenhuma chave criada ainda.</p>` : rows}
          </section>
        </div>

        <div class="modal-footer">
          <button type="button" class="btn btn-ghost" id="apiKeysModalCancel">Fechar</button>
        </div>
      </div>
    </div>
  `;
}

// Password generator, mirroring Bitwarden's: length, character classes and an
// "avoid ambiguous characters" switch, with a live entropy estimate.
function renderGeneratorModal() {
  const opts = state.generatorOptions || {};
  const result = state.generatorResult;
  return `
    <div class="modal-overlay" id="generatorBackdrop">
      <div class="modal-content" onclick="event.stopPropagation()">
        <div class="modal-header">
          <h3 class="modal-title">Gerador de Senha</h3>
          <button class="icon-btn" id="generatorClose">✕</button>
        </div>
        <div class="modal-body">
          <section style="display:flex;flex-direction:column;gap:14px;">
            <div style="display:flex;gap:8px;align-items:center;">
              <input class="form-input mono" id="generatorOutput" type="text" readonly
                     value="${result ? escapeHTML(result.password) : ""}"
                     placeholder="Clique em Gerar" style="flex:1;font-size:15px;" />
              <button class="icon-btn" id="generatorCopy" title="Copiar">📋</button>
            </div>
            <p style="font-size:12px;color:var(--text-muted);margin:0;">
              ${result ? `Força estimada: <strong>${result.strength} bits</strong>` : "&nbsp;"}
            </p>

            <div class="form-group">
              <label class="form-label">Comprimento: <span id="generatorLengthLabel">${opts.length || 20}</span></label>
              <input type="range" id="generatorLength" min="8" max="64" value="${opts.length || 20}" style="width:100%;" />
            </div>

            <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;font-size:13px;">
              <label><input type="checkbox" id="gen_lower" ${opts.lower !== false ? "checked" : ""} /> Minúsculas</label>
              <label><input type="checkbox" id="gen_upper" ${opts.upper !== false ? "checked" : ""} /> Maiúsculas</label>
              <label><input type="checkbox" id="gen_digits" ${opts.digits !== false ? "checked" : ""} /> Números</label>
              <label><input type="checkbox" id="gen_symbols" ${opts.symbols !== false ? "checked" : ""} /> Símbolos</label>
            </div>
            <label style="font-size:13px;">
              <input type="checkbox" id="gen_ambiguous" ${opts.exclude_ambiguous ? "checked" : ""} />
              Evitar caracteres ambíguos (l, 1, I, O, 0)
            </label>

            <button class="btn btn-primary" id="generatorGenerate">Gerar senha</button>
          </section>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-ghost" id="generatorCancel">Fechar</button>
        </div>
      </div>
    </div>
  `;
}

// requestTOTP fetches a fresh 2FA code and stores it on the entry, then repaints
// only the affected card bits.
async function requestTOTP(entryId) {
  try {
    const res = await api(`/api/admin/entries/${entryId}/code`);
    state.totp[entryId] = res;
    render();
  } catch (err) {
    alert("Não consegui gerar o código: " + err.message);
  }
}

// --- TOTP ticker: refresh the seconds countdown and roll the code over.
if (!window.__openpassTotpTicker) {
  window.__openpassTotpTicker = setInterval(() => {
    const ids = Object.keys(state.totp || {});
    if (!ids.length) return;
    let needsRender = false;
    ids.forEach((id) => {
      const t = state.totp[id];
      if (!t) return;
      t.seconds_remaining -= 1;
      if (t.seconds_remaining <= 0) {
        needsRender = true;
        api(`/api/admin/entries/${id}/code`)
          .then((res) => { state.totp[id] = res; render(); })
          .catch(() => {});
        return;
      }
      const timer = document.querySelector(`[data-totp-timer="${id}"]`);
      if (timer) timer.textContent = t.seconds_remaining + "s";
    });
    if (needsRender) render();
  }, 1000);
}

function renderBackupModal() {
  return `
    <div class="modal-overlay" id="backupModalBackdrop">
      <div class="modal-content" onclick="event.stopPropagation()">
        <div class="modal-header">
          <h3 class="modal-title">Backup Seguro do Cofre</h3>
          <button class="icon-btn" id="backupModalClose">✕</button>
        </div>

        <div class="modal-body">
          <section style="display:flex;flex-direction:column;gap:12px;">
            <h4 style="font-size:15px;font-weight:700;">📥 Baixar Cópia Criptografada</h4>
            <p style="font-size:13px;color:var(--text-muted);">
              Baixe um arquivo seguro (<strong>.opbackup</strong>) diretamente no seu celular ou computador para ter uma cópia 100% sob seu controle.
            </p>
            <form id="exportForm" style="display:flex;flex-direction:column;gap:10px;">
              <div class="form-group">
                <label class="form-label">Proteção do arquivo</label>
                <label style="display:flex;align-items:center;gap:8px;font-size:13px;color:var(--text-muted);">
                  <input type="checkbox" id="useBackupPassword" />
                  Proteger este arquivo com uma senha
                </label>
                <input class="form-input" type="password" name="backup_password" autocomplete="new-password" autocapitalize="none" spellcheck="false" data-lpignore="true" data-1p-ignore placeholder="Senha do arquivo" disabled />
                <p style="font-size:12px;color:var(--text-muted);margin:6px 0 0;">
                  Sem senha, o arquivo é cifrado com a chave mestra do servidor e só abre nele.
                </p>
              </div>
              <button class="btn btn-primary" type="submit">
                Baixar Arquivo de Backup
              </button>
            </form>
          </section>

          <hr style="border:none;border-top:1px solid var(--border-subtle);margin:8px 0;" />

          <section style="display:flex;flex-direction:column;gap:12px;">
            <h4 style="font-size:15px;font-weight:700;">📤 Restaurar Backup</h4>
            <p style="font-size:13px;color:var(--text-muted);">
              Selecione um arquivo <strong>.opbackup</strong> para restaurar suas credenciais.
            </p>
            <form id="restoreForm" style="display:flex;flex-direction:column;gap:10px;">
              <div class="form-group">
                <label class="form-label">Arquivo de backup</label>
                <input class="form-input" type="file" name="file" accept=".opbackup,application/json" required />
              </div>
              <div class="form-group">
                <label class="form-label">Senha do backup (se houver)</label>
                <input class="form-input" type="password" name="backup_password" autocomplete="off" autocapitalize="none" spellcheck="false" data-lpignore="true" data-1p-ignore placeholder="Senha usada no download" />
                <p style="font-size:12px;color:var(--text-muted);margin:6px 0 0;">
                  Deixe em branco se o download foi feito sem senha.
                </p>
              </div>
              <button class="btn btn-ghost" type="submit" style="color:var(--danger);border-color:var(--danger);">
                Restaurar Dados Agora
              </button>
            </form>
          </section>
        </div>

        <div class="modal-footer">
          <button type="button" class="btn btn-ghost" id="backupModalCancel">Fechar</button>
        </div>
      </div>
    </div>
  `;
}

// Chrome's password manager exports a CSV with these columns; the import runs
// entirely through the session API, so nothing is written to the server's disk.
function renderChromeImportModal() {
  const result = state.chromeImportResult;
  return `
    <div class="modal-overlay" id="chromeImportBackdrop">
      <div class="modal-content" onclick="event.stopPropagation()">
        <div class="modal-header">
          <h3 class="modal-title">Importar do Google Chrome</h3>
          <button class="icon-btn" id="chromeImportClose">✕</button>
        </div>

        <div class="modal-body">
          <section style="display:flex;flex-direction:column;gap:12px;">
            <p style="font-size:13px;color:var(--text-muted);">
              Exporte suas senhas do Chrome em <strong>chrome://password-manager</strong> →
              <em>Configurações</em> → <em>Baixar arquivo</em>, e selecione o
              <strong>.csv</strong> aqui. Cada senha vira um registro do tipo
              <strong>login</strong> no seu cofre. Nada é enviado para fora deste servidor,
              e o arquivo não é gravado em disco.
            </p>
            <form id="chromeImportForm" style="display:flex;flex-direction:column;gap:10px;">
              <div class="form-group">
                <label class="form-label">Arquivo CSV do Chrome</label>
                <input class="form-input" type="file" name="file" accept=".csv,text/csv" required />
              </div>
              <div class="form-group">
                <label class="form-label">Cofre de destino</label>
                <input class="form-input" type="text" name="vault" placeholder="Principal" />
              </div>
              <label style="display:flex;align-items:center;gap:8px;font-size:13px;">
                <input type="checkbox" name="dry_run" />
                Só simular (mostra o que seria importado, sem gravar)
              </label>
              <button class="btn btn-primary" type="submit">Importar agora</button>
            </form>
          </section>

          ${result ? `
            <hr style="border:none;border-top:1px solid var(--border-subtle);margin:8px 0;" />
            <section style="display:flex;flex-direction:column;gap:8px;">
              <h4 style="font-size:15px;font-weight:700;">
                ${result.dry_run ? "Simulação" : "Importação concluída"}
              </h4>
              <p style="font-size:13px;">
                <strong>${result.imported}</strong> ${result.dry_run ? "seriam importados" : "importados"} ·
                <strong>${result.skipped}</strong> pulados ·
                <strong>${result.failed}</strong> com falha
              </p>
              <p style="font-size:12px;color:var(--text-muted);">
                Cofre: <strong>${escapeHTML(result.vault_name)}</strong>
              </p>
              ${result.names && result.names.length ? `
                <div style="max-height:180px;overflow:auto;border:1px solid var(--border-subtle);border-radius:8px;padding:8px;">
                  ${result.names.map((n) => `<div style="font-size:12px;">• ${escapeHTML(n)}</div>`).join("")}
                </div>
              ` : ""}
              ${result.errors && result.errors.length ? `
                <div style="max-height:140px;overflow:auto;color:var(--danger);font-size:12px;">
                  ${result.errors.map((e) => `<div>• ${escapeHTML(e)}</div>`).join("")}
                </div>
              ` : ""}
            </section>
          ` : ""}
        </div>

        <div class="modal-footer">
          <button type="button" class="btn btn-ghost" id="chromeImportCancel">Fechar</button>
        </div>
      </div>
    </div>
  `;
}

// Closing on "click" alone also fires when a text selection starts inside the
// modal and ends over the backdrop, which silently discarded a half-typed
// record. Only a press that both starts and ends on the backdrop closes it.
function bindOverlayClose(selector, onClose) {
  const overlay = document.querySelector(selector);
  if (!overlay) return;
  let armed = false;
  overlay.addEventListener("pointerdown", (e) => {
    armed = e.target === overlay;
  });
  overlay.addEventListener("click", (e) => {
    if (armed && e.target === overlay) onClose();
    armed = false;
  });
}

function closeTopModal() {
  if (state.modal) {
    state.modal = null;
    render();
    return true;
  }
  if (state.securityModalOpen) {
    state.securityModalOpen = false;
    render();
    return true;
  }
  if (state.backupModalOpen) {
    state.backupModalOpen = false;
    render();
    return true;
  }
  if (state.chromeImportModalOpen) {
    state.chromeImportModalOpen = false;
    render();
    return true;
  }
  if (state.generatorModalOpen) {
    state.generatorModalOpen = false;
    render();
    return true;
  }
  if (state.apiKeysModalOpen) {
    state.apiKeysModalOpen = false;
    state.apiKeyCreated = null;
    render();
    return true;
  }
  return false;
}

function initGlobalShortcuts() {
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && closeTopModal()) {
      event.preventDefault();
      return;
    }
    // Ctrl/Cmd+Enter saves the record without reaching for the mouse.
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter" && state.modal) {
      const form = document.querySelector("#itemForm");
      if (form) {
        event.preventDefault();
        form.requestSubmit();
      }
    }
  });
}

function attachResultEvents() {
  document.querySelector("#emptyBtnNew")?.addEventListener("click", openNewItemModal);

  // Quick Copy Secret (Password / Token)
  document.querySelectorAll("[data-copy-secret]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      const id = e.currentTarget.dataset.copySecret;
      let val = state.revealed[id];
      if (!val) {
        try {
          const res = await api(`/api/admin/entries/${id}/reveal`);
          val = res.value;
          state.revealed[id] = val;
        } catch (err) {
          alert("Erro ao revelar: " + err.message);
          return;
        }
      }
      copyText(val, `pri_${id}`, "Senha/Token copiado!");
    });
  });

  // Quick Copy Secondary (User, Pix, Secret)
  document.querySelectorAll("[data-copy-secondary]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      const id = e.currentTarget.dataset.copySecondary;
      const val = e.currentTarget.dataset.val;
      copyText(val, `sec_${id}`);
    });
  });

  // Reveal / Hide
  document.querySelectorAll("[data-reveal]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      const id = e.currentTarget.dataset.reveal;
      if (Object.prototype.hasOwnProperty.call(state.revealed, id)) {
        delete state.revealed[id];
        render();
        return;
      }
      try {
        const res = await api(`/api/admin/entries/${id}/reveal`);
        state.revealed[id] = res.value;
        render();
      } catch (err) {
        alert("Erro ao revelar: " + err.message);
      }
    });
  });

  // Expand / Collapse details
  document.querySelectorAll("[data-toggle-expand]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      const id = e.currentTarget.dataset.toggleExpand;
      state.expanded[id] = !state.expanded[id];
      render();
    });
  });

  // Edit item
  document.querySelectorAll("[data-edit]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      const id = e.currentTarget.dataset.edit;
      const item = state.entries.find((entry) => entry.id === id);
      if (!item) return;
      if (item.type === "note" && !state.revealed[id]) {
        try {
          const res = await api(`/api/admin/entries/${id}/reveal`);
          state.revealed[id] = res.value;
        } catch {}
      }
      state.modal = { mode: "edit", item, selectedType: item.type, form: null };
      render();
    });
  });

  // Delete item
  document.querySelectorAll("[data-delete]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      const id = e.currentTarget.dataset.delete;
      const item = state.entries.find((entry) => entry.id === id);
      if (!confirm(`Excluir permanentemente "${item?.path || "este item"}"?`)) return;
      try {
        await api(`/api/admin/entries/${id}`, { method: "DELETE" });
        showToast("Registro excluído com sucesso.");
        await loadData();
        render();
      } catch (err) {
        alert("Erro ao excluir: " + err.message);
      }
    });
  });
}

function attachEvents() {
  document.querySelector("#btnTheme")?.addEventListener("click", toggleTheme);
  
  document.querySelector("#btnLogout")?.addEventListener("click", async () => {
    await api("/api/admin/logout", { method: "POST", body: "{}" });
    state.user = null;
    state.users = [];
    state.usersModalOpen = false;
    state.apiKeysModalOpen = false;
    state.apiKeys = [];
    state.apiKeyCreated = null;
    state.chromeImportModalOpen = false;
    state.chromeImportResult = null;
    state.totp = {};
    state.generatorModalOpen = false;
    state.generatorResult = null;
    renderLogin();
  });

  document.querySelector("#btnNewItem")?.addEventListener("click", openNewItemModal);
  document.querySelector("#fabNewItem")?.addEventListener("click", openNewItemModal);

  document.querySelector("#btnInstall")?.addEventListener("click", promptInstall);

  document.querySelector("#btnBackup")?.addEventListener("click", () => {
    state.backupModalOpen = true;
    render();
  });

  document.querySelector("#btnGenerator")?.addEventListener("click", () => {
    state.generatorModalOpen = true;
    render();
  });

  document.querySelectorAll("[data-totp]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      requestTOTP(btn.dataset.totp);
    });
  });

  document.querySelectorAll("[data-totp-copy]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      const id = btn.dataset.totpCopy;
      if (!state.totp[id]) await requestTOTP(id);
      const t = state.totp[id];
      if (t) copyText(t.code, `totp_${id}`, "Código 2FA copiado!");
    });
  });

  // Password generator modal
  if (state.generatorModalOpen) {
    const closeGenerator = () => {
      state.generatorModalOpen = false;
      render();
    };
    document.querySelector("#generatorClose")?.addEventListener("click", closeGenerator);
    document.querySelector("#generatorCancel")?.addEventListener("click", closeGenerator);
    bindOverlayClose("#generatorBackdrop", closeGenerator);

    const lengthInput = document.querySelector("#generatorLength");
    lengthInput?.addEventListener("input", () => {
      const label = document.querySelector("#generatorLengthLabel");
      if (label) label.textContent = lengthInput.value;
    });

    const readOptions = () => ({
      length: Number(document.querySelector("#generatorLength")?.value || 20),
      lower: !!document.querySelector("#gen_lower")?.checked,
      upper: !!document.querySelector("#gen_upper")?.checked,
      digits: !!document.querySelector("#gen_digits")?.checked,
      symbols: !!document.querySelector("#gen_symbols")?.checked,
      exclude_ambiguous: !!document.querySelector("#gen_ambiguous")?.checked,
    });

    document.querySelector("#generatorGenerate")?.addEventListener("click", async () => {
      const options = readOptions();
      state.generatorOptions = options;
      const qs = new URLSearchParams({
        length: options.length,
        lower: options.lower,
        upper: options.upper,
        digits: options.digits,
        symbols: options.symbols,
        exclude_ambiguous: options.exclude_ambiguous,
      });
      try {
        state.generatorResult = await api(`/api/admin/password/generate?${qs}`);
        render();
      } catch (err) {
        alert("Não consegui gerar a senha: " + err.message);
      }
    });

    document.querySelector("#generatorCopy")?.addEventListener("click", () => {
      const out = document.querySelector("#generatorOutput");
      if (out && out.value) copyText(out.value, null, "Senha copiada!");
    });
  }

  document.querySelector("#btnImport")?.addEventListener("click", () => {
    state.chromeImportModalOpen = true;
    state.chromeImportResult = null;
    render();
  });

  document.querySelector("#btnUsers")?.addEventListener("click", async () => {
    try {
      const res = await api("/api/admin/users");
      state.users = res.data || [];
    } catch (err) {
      state.users = [];
      alert("Não foi possível carregar os usuários: " + err.message);
    }
    state.usersModalOpen = true;
    render();
  });

  document.querySelector("#btnSecurity")?.addEventListener("click", async () => {
    state.securityModalOpen = true;
    render();
    try {
      const res = await api("/api/admin/recovery-key");
      state.recoveryKey = res.recovery_key;
      const displayEl = document.querySelector("#displayRecoveryKey");
      if (displayEl) displayEl.textContent = state.recoveryKey;
    } catch (err) {
      console.error(err);
    }
  });

  document.querySelector("#btnApiKeys")?.addEventListener("click", async () => {
    try {
      state.apiKeys = (await api("/api/admin/keys")).data || [];
    } catch (err) {
      state.apiKeys = [];
      alert("Não foi possível carregar as chaves de API: " + err.message);
    }
    state.apiKeysModalOpen = true;
    render();
  });

  // Search and category filters repaint only the result list, so the open modal
  // and the caret in this input survive.
  const searchInput = document.querySelector("#searchInput");
  if (searchInput) {
    searchInput.addEventListener("input", (e) => {
      state.searchQuery = e.target.value;
      renderResults();
    });
  }

  document.querySelectorAll("[data-category]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      state.activeCategory = e.currentTarget.dataset.category;
      renderResults();
    });
  });

  attachResultEvents();

  // Item Modal events
  if (state.modal) {
    const closeModal = () => {
      state.modal = null;
      render();
    };
    document.querySelector("#modalClose")?.addEventListener("click", closeModal);
    document.querySelector("#modalCancel")?.addEventListener("click", closeModal);
    bindOverlayClose("#modalBackdrop", closeModal);

    document.querySelectorAll("[data-modal-type]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        state.modal.selectedType = e.currentTarget.dataset.modalType;
        render();
      });
    });

    document.querySelector("#btnGeneratePass")?.addEventListener("click", () => {
      const passInput = document.querySelector("#modalPasswordInput");
      if (passInput) {
        const strongPass = generateStrongPassword(20);
        passInput.value = strongPass;
        passInput.type = "text";
        showToast("Senha forte de 20 caracteres gerada!");
      }
    });

    document.querySelector("#btnTogglePassVisibility")?.addEventListener("click", () => {
      const passInput = document.querySelector("#modalPasswordInput");
      if (passInput) {
        passInput.type = passInput.type === "password" ? "text" : "password";
      }
    });

    document.querySelector("#itemForm")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      const data = new FormData(form);

      const path = data.get("path");
      const type = data.get("type");
      const value = data.get("value") || "";

      const metadata = {};
      for (const [key, val] of data.entries()) {
        if (key.startsWith("meta_") && String(val).trim()) {
          metadata[key.replace("meta_", "")] = String(val).trim();
        }
      }

      // The authenticator secret travels on its own endpoint (and its own
      // column), so it is saved after the entry exists — on create, the entry
      // id only becomes known once the POST above returns.
      const totpSecret = String(data.get("totp_secret") || "").trim();

      try {
        let entryId = state.modal.item?.id;
        if (state.modal.mode === "create") {
          const created = await api("/api/admin/entries", {
            method: "POST",
            body: JSON.stringify({
              path,
              type,
              value,
              metadata,
            }),
          });
          entryId = created?.entry?.id || created?.data?.id || created?.id;
          showToast("Salvo no cofre com sucesso!");
        } else {
          await api(`/api/admin/entries/${state.modal.item.id}`, {
            method: "PUT",
            body: JSON.stringify({
              path,
              type,
              value,
              metadata,
            }),
          });
          showToast("Registro atualizado com sucesso!");
        }

        if (entryId && totpSecret) {
          await api(`/api/admin/entries/${entryId}/totp`, {
            method: "PUT",
            body: JSON.stringify({ secret: totpSecret }),
          });
        }

        state.modal = null;
        await loadData();
        render();
      } catch (err) {
        alert("Erro ao salvar: " + err.message);
      }
    });
  }

  // Security Modal events
  if (state.securityModalOpen) {
    const closeSecurity = () => {
      state.securityModalOpen = false;
      render();
    };
    document.querySelector("#securityModalClose")?.addEventListener("click", closeSecurity);
    document.querySelector("#securityModalCancel")?.addEventListener("click", closeSecurity);
    bindOverlayClose("#securityModalBackdrop", closeSecurity);

    document.querySelector("#btnToggleNewPass")?.addEventListener("click", () => {
      const el = document.querySelector("#newPassInput");
      if (el) el.type = el.type === "password" ? "text" : "password";
    });

    document.querySelector("#btnGenNewPass")?.addEventListener("click", () => {
      const el = document.querySelector("#newPassInput");
      if (el) {
        el.value = generateStrongPassword(20);
        el.type = "text";
        showToast("Senha forte gerada!");
      }
    });

    document.querySelector("#btnCopyRecoveryKey")?.addEventListener("click", () => {
      if (state.recoveryKey) {
        copyText(state.recoveryKey, null, "Chave de Emergência copiada!");
      }
    });

    document.querySelector("#btnRegenerateKey")?.addEventListener("click", async () => {
      const pass = prompt("Para gerar uma nova chave de emergência, digite sua senha mestra atual:");
      if (!pass) return;
      try {
        const res = await api("/api/admin/regenerate-recovery-key", {
          method: "POST",
          body: JSON.stringify({ password: pass }),
        });
        state.recoveryKey = res.recovery_key;
        const displayEl = document.querySelector("#displayRecoveryKey");
        if (displayEl) displayEl.textContent = state.recoveryKey;
        showToast("Nova chave gerada com sucesso!");
      } catch (err) {
        alert("Não foi possível gerar nova chave: " + err.message);
      }
    });

    document.querySelector("#changePasswordForm")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      const data = new FormData(form);
      const currentPass = data.get("current_password");
      const newPass = data.get("new_password");
      const confirmPass = data.get("confirm_password");

      if (newPass !== confirmPass) {
        alert("A nova senha e a confirmação não coincidem.");
        return;
      }

      try {
        await api("/api/admin/change-password", {
          method: "POST",
          body: JSON.stringify({
            current_password: currentPass,
            new_password: newPass,
          }),
        });
        if (state.user) state.user.must_change_password = false;
        showToast("Senha alterada com sucesso!");
        closeSecurity();
      } catch (err) {
        alert("Erro ao alterar senha: " + (err.message === "senha_atual_incorreta" ? "Senha atual incorreta." : err.message));
      }
    });
  }

  // Users Modal events (admin only)
  if (state.usersModalOpen) {
    const closeUsers = () => {
      state.usersModalOpen = false;
      state.newUserPassword = null;
      render();
    };
    document.querySelector("#usersModalClose")?.addEventListener("click", closeUsers);
    document.querySelector("#usersModalCancel")?.addEventListener("click", closeUsers);
    bindOverlayClose("#usersModalBackdrop", closeUsers);

    document.querySelector("#btnCopyTempPassword")?.addEventListener("click", () => {
      if (state.newUserPassword) {
        copyText(state.newUserPassword, null, "Senha temporária copiada!");
      }
    });
    document.querySelector("#btnDismissTempPassword")?.addEventListener("click", () => {
      state.newUserPassword = null;
      render();
    });

    document.querySelector("#createUserForm")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const data = new FormData(e.currentTarget);
      try {
        const res = await api("/api/admin/users", {
          method: "POST",
          body: JSON.stringify({
            email: data.get("email"),
            display_name: data.get("display_name"),
            role: data.get("role"),
            password: data.get("password") || undefined,
          }),
        });
        state.newUserPassword = res.temporary_password || null;
        state.users = (await api("/api/admin/users")).data || [];
        render();
        if (state.newUserPassword) {
          copyText(state.newUserPassword, null, "Senha temporária copiada! Envie para o usuário por um canal seguro.");
        } else {
          showToast("Usuário criado com sucesso!");
        }
      } catch (err) {
        alert("Erro ao criar usuário: " + err.message);
      }
    });

    const patchUser = async (id, body, confirmMsg) => {
      if (confirmMsg && !confirm(confirmMsg)) return false;
      try {
        const res = await api(`/api/admin/users/${id}`, { method: "PATCH", body: JSON.stringify(body) });
        if (res.temporary_password) state.newUserPassword = res.temporary_password;
        state.users = (await api("/api/admin/users")).data || [];
        render();
        if (res.temporary_password) {
          copyText(state.newUserPassword, null, "Nova senha temporária copiada!");
        }
        return true;
      } catch (err) {
        alert("Erro: " + err.message);
        return false;
      }
    };

    document.querySelectorAll("[data-user-role]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        const id = e.currentTarget.dataset.userRole;
        const role = e.currentTarget.dataset.role;
        await patchUser(id, { role: role === "admin" ? "user" : "admin" },
          role === "admin" ? "Remover o papel de admin desta conta?" : "Tornar esta conta um admin?");
      });
    });

    document.querySelectorAll("[data-user-status]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        const id = e.currentTarget.dataset.userStatus;
        const status = e.currentTarget.dataset.status;
        await patchUser(id, { status: status === "active" ? "disabled" : "active" },
          status === "active" ? "Desativar esta conta? Todas as sessões serão encerradas." : "Reativar esta conta?");
      });
    });

    document.querySelectorAll("[data-user-reset]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        const id = e.currentTarget.dataset.userReset;
        await patchUser(id, { reset_password: true },
          "Gerar uma nova senha temporária para esta conta? A atual deixa de funcionar e as sessões serão encerradas.");
      });
    });

    document.querySelectorAll("[data-user-delete]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        const id = e.currentTarget.dataset.userDelete;
        if (!confirm("Excluir esta conta permanentemente? Todos os dados do cofre dela serão apagados.")) return;
        try {
          await api(`/api/admin/users/${id}`, { method: "DELETE" });
          state.users = (await api("/api/admin/users")).data || [];
          render();
          showToast("Conta excluída.");
        } catch (err) {
          alert("Erro ao excluir: " + err.message);
        }
      });
    });
  }

  // API Keys Modal events (per-user keys for the extension and integrations)
  if (state.apiKeysModalOpen) {
    const reloadKeys = async () => {
      try {
        state.apiKeys = (await api("/api/admin/keys")).data || [];
      } catch {
        state.apiKeys = [];
      }
    };
    const closeKeys = () => {
      state.apiKeysModalOpen = false;
      state.apiKeyCreated = null;
      render();
    };
    document.querySelector("#apiKeysModalClose")?.addEventListener("click", closeKeys);
    document.querySelector("#apiKeysModalCancel")?.addEventListener("click", closeKeys);
    bindOverlayClose("#apiKeysModalBackdrop", closeKeys);

    document.querySelector("#createKeyForm")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const data = new FormData(e.currentTarget);
      const permissions = {
        "entries:read": !!data.get("perm_entries_read"),
        "entries:write": !!data.get("perm_entries_write"),
        "vaults:read": !!data.get("perm_vaults_read"),
      };
      try {
        const res = await api("/api/admin/keys", {
          method: "POST",
          body: JSON.stringify({
            name: data.get("name"),
            description: data.get("description") || "",
            permissions,
          }),
        });
        state.apiKeyCreated = res;
        await reloadKeys();
        render();
        copyText(res.token, null, "Chave criada e copiada! Agora cole nas Opções da extensão.");
      } catch (err) {
        alert("Erro ao criar a chave: " + err.message);
      }
    });

    document.querySelector("[data-key-copy-created]")?.addEventListener("click", () => {
      if (state.apiKeyCreated) copyText(state.apiKeyCreated.token, null, "Chave copiada!");
    });
    document.querySelector("[data-key-dismiss-created]")?.addEventListener("click", () => {
      state.apiKeyCreated = null;
      render();
    });

    document.querySelectorAll("[data-key-reveal]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        const id = e.currentTarget.dataset.keyReveal;
        try {
          const res = await api(`/api/admin/keys/${id}/reveal`);
          state.apiKeyCreated = {
            name: state.apiKeys.find((k) => k.id === id)?.name || "chave",
            token: res.token,
          };
          render();
        } catch (err) {
          alert("Erro ao revelar a chave: " + err.message);
        }
      });
    });

    document.querySelectorAll("[data-key-revoke]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        const id = e.currentTarget.dataset.keyRevoke;
        if (!confirm("Revogar esta chave? Quem está usando ela deixa de funcionar imediatamente.")) return;
        try {
          await api(`/api/admin/keys/${id}/revoke`, { method: "PATCH", body: "{}" });
          await reloadKeys();
          render();
          showToast("Chave revogada.");
        } catch (err) {
          alert("Erro ao revogar: " + err.message);
        }
      });
    });

    document.querySelectorAll("[data-key-delete]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        const id = e.currentTarget.dataset.keyDelete;
        if (!confirm("Excluir esta chave permanentemente?")) return;
        try {
          await api(`/api/admin/keys/${id}`, { method: "DELETE" });
          await reloadKeys();
          render();
          showToast("Chave excluída.");
        } catch (err) {
          alert("Erro ao excluir: " + err.message);
        }
      });
    });
  }

  // Backup Modal events
  if (state.backupModalOpen) {
    const closeBackup = () => {
      state.backupModalOpen = false;
      render();
    };
    document.querySelector("#backupModalClose")?.addEventListener("click", closeBackup);
    document.querySelector("#backupModalCancel")?.addEventListener("click", closeBackup);
    bindOverlayClose("#backupModalBackdrop", closeBackup);

    const useBackupPassword = document.querySelector("#useBackupPassword");
    const backupPasswordInput = document.querySelector('#exportForm input[name="backup_password"]');
    if (useBackupPassword && backupPasswordInput) {
      backupPasswordInput.disabled = !useBackupPassword.checked;
      useBackupPassword.addEventListener("change", () => {
        backupPasswordInput.disabled = !useBackupPassword.checked;
        if (!useBackupPassword.checked) {
          backupPasswordInput.value = "";
        } else {
          backupPasswordInput.focus();
        }
      });
    }

    document.querySelector("#exportForm")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const password = useBackupPassword?.checked
        ? new FormData(e.currentTarget).get("backup_password")
        : "";
      try {
        const res = await fetch("/api/admin/backup/export", {
          method: "POST",
          credentials: "include",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ password }),
        });
        if (!res.ok) throw new Error("Falha ao gerar arquivo de backup.");
        const blob = await res.blob();
        const disposition = res.headers.get("Content-Disposition") || "";
        const match = disposition.match(/filename="([^"]+)"/);
        const filename = match ? match[1] : `openpass-backup-${new Date().toISOString().slice(0, 10)}.opbackup`;
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 60000);
        showToast("Backup baixado com sucesso!");
        closeBackup();
      } catch (err) {
        alert("Erro: " + err.message);
      }
    });

    document.querySelector("#restoreForm")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      const data = new FormData(form);
      const file = data.get("file");
      if (!file) return;
      if (!confirm("Restaurar um backup substituirá todos os registros atuais. Deseja continuar?")) return;
      try {
        const backupText = await file.text();
        await api("/api/admin/backup/restore", {
          method: "POST",
          body: JSON.stringify({
            password: data.get("backup_password"),
            backup: backupText,
          }),
        });
        showToast("Backup restaurado com sucesso!");
        closeBackup();
        await loadData();
        render();
      } catch (err) {
        const restoreMessages = {
          backup_password_required: "Este backup foi protegido por senha. Informe a senha usada no download.",
          backup_wrong_password: "Senha do backup incorreta. Confira e tente novamente.",
          backup_key_mismatch: "Este backup foi criado com outra chave mestra (ou tem uma senha). Informe a senha do backup ou restaure no mesmo servidor em que ele foi gerado.",
          backup_invalid: "O arquivo não é um backup válido do OpenPass ou está corrompido.",
          backup_unsupported: "Este backup usa um formato não suportado por esta versão do OpenPass.",
          backup_restore_failed: "Não foi possível restaurar o backup. Nenhum dado foi alterado; tente novamente.",
        };
        alert(restoreMessages[err.message] || ("Erro na restauração: " + err.message));
        if (err.message === "backup_password_required" || err.message === "backup_wrong_password") {
          form.querySelector('input[name="backup_password"]')?.focus();
        }
      }
    });
  }

  // Chrome import modal
  if (state.chromeImportModalOpen) {
    const closeImport = () => {
      state.chromeImportModalOpen = false;
      render();
    };
    document.querySelector("#chromeImportClose")?.addEventListener("click", closeImport);
    document.querySelector("#chromeImportCancel")?.addEventListener("click", closeImport);
    bindOverlayClose("#chromeImportBackdrop", closeImport);

    document.querySelector("#chromeImportForm")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      const data = new FormData(form);
      const file = data.get("file");
      if (!file || !file.size) {
        showToast("Selecione o arquivo CSV exportado do Chrome.", "info");
        return;
      }
      try {
        const csv = await file.text();
        const res = await api("/api/admin/import/chrome", {
          method: "POST",
          body: JSON.stringify({
            csv,
            vault: data.get("vault") || "",
            dry_run: data.get("dry_run") !== null,
          }),
        });
        state.chromeImportResult = res;
        if (res.dry_run) {
          showToast(`${res.imported} registro(s) seriam importados.`);
        } else {
          showToast(`${res.imported} senha(s) importada(s) para o cofre.`);
          await loadData();
        }
        render();
      } catch (err) {
        alert("Erro na importação: " + err.message);
      }
    });
  }
}

boot();