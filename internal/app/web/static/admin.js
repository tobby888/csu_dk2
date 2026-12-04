// 管理后台：带 data-confirm 的表单提交前确认（CSP 不允许内联脚本）。
document.addEventListener("submit", (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement)) return;
  const message = form.dataset.confirm;
  if (message && !window.confirm(message)) event.preventDefault();
});

// 点击注册码复制到剪贴板。
document.addEventListener("click", (event) => {
  const cell = event.target.closest && event.target.closest("td.code");
  if (!cell || !navigator.clipboard) return;
  navigator.clipboard.writeText(cell.textContent.trim()).then(() => {
    cell.classList.add("copied");
    setTimeout(() => cell.classList.remove("copied"), 1200);
  });
});
