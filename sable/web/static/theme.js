// 明暗の切替え。描画より先に読み込み、選んだ配色をこのブラウザーに覚える。選ぶまではOSの設定に従う。
(() => {
  const root = document.documentElement, system = matchMedia("(prefers-color-scheme: dark)");
  const stored = () => { try { return localStorage.getItem("theme"); } catch { return null; } };
  let chosen = stored();
  const dark = () => chosen ? chosen === "dark" : system.matches;
  const show = () => {
    if (chosen === "dark" || chosen === "light") root.dataset.theme = chosen;
    else chosen = null;
    document.getElementById("theme")?.setAttribute("aria-checked", dark());
  };
  show();
  system.addEventListener("change", show);
  document.addEventListener("DOMContentLoaded", () => {
    show();
    document.getElementById("theme").addEventListener("click", () => {
      chosen = dark() ? "light" : "dark";
      try { localStorage.setItem("theme", chosen); } catch { /* 保存できなくても、この画面では切り替わる */ }
      show();
    });
  });
})();
