const calm = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
const seen = new Map();
let watching = false, queued = false;
export function enter(view) {
  record(view, false);
  if (!watching) {
    watching = true;
    new MutationObserver(() => {
      if (queued) return;
      queued = true;
      requestAnimationFrame(() => { queued = false; record(view, true); });
    }).observe(view, { childList: true, subtree: true });
  }
  if (!calm() && view.animate) view.animate([{ opacity: 0, transform: "translateY(4px)" }, { opacity: 1, transform: "none" }],
    { duration: 150, easing: "cubic-bezier(0,0,.2,1)" });
}
function titleIcon(view) {
  const h1 = view.querySelector(".page-head h1"), icon = document.querySelector('.nav a[aria-current="page"] svg');
  if (!h1 || !icon || h1.previousElementSibling?.classList.contains("page-icon")) return;
  const tile = document.createElement("span");
  tile.className = "page-icon";
  tile.setAttribute("aria-hidden", "true");
  tile.append(icon.cloneNode(true));
  h1.before(tile);
}
function record(view, mark) {
  titleIcon(view);
  for (const kpi of view.querySelectorAll(".kpi")) {
    const label = kpi.querySelector(".label")?.textContent.trim(), value = kpi.querySelector(".value");
    if (!label || !value) continue;
    const key = `${view.dataset.page}|${label}`, text = value.textContent.trim(), before = seen.get(key);
    seen.set(key, text);
    if (mark && before !== undefined && before !== text) {
      value.classList.add("changed");
      value.addEventListener("animationend", () => value.classList.remove("changed"), { once: true });
    }
  }
}
