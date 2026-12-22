/* SOC AudiDashboard: theme toggle. Loaded with <script src defer>; no inline script anywhere (CSP). */
(function () {
  "use strict";
  var KEY = "audidash-theme";
  var root = document.documentElement;

  function readStored() {
    try {
      return window.localStorage.getItem(KEY);
    } catch (e) {
      return null;
    }
  }

  function store(value) {
    try {
      window.localStorage.setItem(KEY, value);
    } catch (e) {
      /* storage blocked: the choice simply lasts for this page view */
    }
  }

  function apply(theme, button) {
    root.setAttribute("data-theme", theme);
    if (button) {
      button.setAttribute("aria-pressed", theme === "light" ? "true" : "false");
      button.textContent = theme === "light" ? "Tema escuro" : "Tema claro";
    }
  }

  try {
    /* Pages (findings included) that versions before 0.8 let htmx keep in this browser. */
    window.localStorage.removeItem("htmx-history-cache");
  } catch (e) {
    /* storage blocked: nothing was kept */
  }

  var current = readStored() === "light" ? "light" : "dark";
  apply(current, null);

  document.addEventListener("DOMContentLoaded", function () {
    var button = document.getElementById("theme-toggle");
    if (!button) {
      return;
    }
    apply(current, button);
    button.addEventListener("click", function () {
      current = current === "light" ? "dark" : "light";
      apply(current, button);
      store(current);
    });
  });

  /* HTMX failures that are not swapped (403/404/5xx): show a short, generic status message. */
  var statusBox = null;
  var hideTimer = null;

  function ensureStatusBox() {
    if (statusBox) {
      return statusBox;
    }
    statusBox = document.createElement("div");
    statusBox.className = "toast-status";
    statusBox.setAttribute("role", "status");
    statusBox.setAttribute("aria-live", "polite");
    document.body.appendChild(statusBox);
    return statusBox;
  }

  function messageFor(code) {
    if (code === 403) {
      return "Ação não permitida ou sessão expirada. Recarregue a página.";
    }
    if (code === 404) {
      return "Item não encontrado.";
    }
    if (code >= 500) {
      return "Erro no servidor. Tente novamente em instantes.";
    }
    return "Não foi possível concluir a ação.";
  }

  document.addEventListener("htmx:responseError", function (evt) {
    var xhr = evt.detail && evt.detail.xhr;
    var code = xhr ? xhr.status : 0;
    var box = ensureStatusBox();
    box.textContent = messageFor(code);
    window.clearTimeout(hideTimer);
    hideTimer = window.setTimeout(function () {
      box.textContent = "";
    }, 8000);
  });
})();

/* Password fields: a button to show what was typed and a rough strength hint. Everything stays in
   the page; the server applies the real rules. */
(function () {
  "use strict";
  var LEVELS = ["Muito fraca", "Fraca", "Razoável", "Boa", "Forte"];

  function score(text) {
    var distinct = new Set(text.toLowerCase()).size;
    if (text.length < 12 || distinct < 5) {
      return text.length >= 8 && distinct >= 5 ? 1 : 0;
    }
    if (text.length >= 20 && distinct >= 10) {
      return 4;
    }
    return text.length >= 16 && distinct >= 8 ? 3 : 2;
  }

  function addReveal(input) {
    var button = document.createElement("button");
    button.type = "button";
    button.className = "ghost reveal";
    button.textContent = "Mostrar senha";
    button.setAttribute("aria-pressed", "false");
    button.setAttribute("aria-controls", input.id);
    button.addEventListener("click", function () {
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      button.textContent = show ? "Ocultar senha" : "Mostrar senha";
      button.setAttribute("aria-pressed", show ? "true" : "false");
    });
    input.insertAdjacentElement("afterend", button);
    if (input.form) {
      input.form.addEventListener("submit", function () {
        input.type = "password"; /* never offered back by the browser as plain text */
      });
    }
  }

  function addStrength(input) {
    var hint = document.createElement("p");
    var meter = document.createElement("meter");
    var label = document.createElement("span");
    hint.className = "hint strength";
    meter.max = LEVELS.length - 1;
    meter.setAttribute("aria-hidden", "true");
    label.setAttribute("role", "status");
    hint.append(meter, " ", label);
    input.insertAdjacentElement("afterend", hint);
    function update() {
      var level = score(input.value);
      hint.hidden = input.value === "";
      meter.value = level;
      label.textContent = "Força estimada: " + LEVELS[level];
    }
    input.addEventListener("input", update);
    update();
  }

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll('input[type="password"]').forEach(function (input) {
      if (input.hasAttribute("data-strength")) {
        addStrength(input);
      }
      addReveal(input);
    });
  });
})();
