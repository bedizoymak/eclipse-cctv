// D-pad spatial navigation for the TV remote.
// Default keys (no registration needed): ArrowLeft 37, ArrowUp 38, ArrowRight 39, ArrowDown 40,
// Enter 13, Return/Back 10009. Registered (tv.inputdevice): 0-9 for code entry only.
export const KEY = { LEFT: 37, UP: 38, RIGHT: 39, DOWN: 40, ENTER: 13, BACK: 10009, ESC: 27, BACKSPACE: 8 };

export function registerKeys() {
  try {
    if (window.tizen && tizen.tvinputdevice) {
      for (const k of ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"]) tizen.tvinputdevice.registerKey(k);
    }
  } catch (e) {
    /* running in a desktop browser */
  }
}

function center(r) {
  return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
}

/** Moves focus to the nearest focusable element in the given direction inside root. */
export function move(root, dir) {
  const cur = document.activeElement;
  const items = Array.from(root.querySelectorAll(".focusable")).filter((e) => e.offsetParent !== null);
  if (!items.length) return;
  if (!cur || items.indexOf(cur) < 0) {
    items[0].focus();
    return;
  }
  const c = center(cur.getBoundingClientRect());
  let best = null;
  let bestScore = Infinity;
  for (const el of items) {
    if (el === cur) continue;
    const p = center(el.getBoundingClientRect());
    const dx = p.x - c.x;
    const dy = p.y - c.y;
    let primary;
    let secondary;
    if (dir === KEY.LEFT) {
      primary = -dx;
      secondary = Math.abs(dy);
    } else if (dir === KEY.RIGHT) {
      primary = dx;
      secondary = Math.abs(dy);
    } else if (dir === KEY.UP) {
      primary = -dy;
      secondary = Math.abs(dx);
    } else {
      primary = dy;
      secondary = Math.abs(dx);
    }
    if (primary <= 1) continue;
    const score = primary + secondary * 2;
    if (score < bestScore) {
      bestScore = score;
      best = el;
    }
  }
  if (best) best.focus();
}
