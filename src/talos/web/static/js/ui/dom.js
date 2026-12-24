// Small DOM helpers. Text only ever goes in through textContent or text nodes.

export const byId = (id) => document.getElementById(id);

export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value == null) continue;
    if (key === 'class') node.className = value;
    else if (key === 'text') node.textContent = value;
    else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value);
  }
  node.append(...children.filter((c) => c != null));
  return node;
}

/** Assign only on change, so unchanged rows cost nothing and selections of text survive. */
export function setText(node, text) {
  if (node.textContent !== text) node.textContent = text;
}

/**
 * Make parent's children match items, reusing nodes by key, and keep the row the
 * user was reading where it is. Kept nodes never move, so focus stays on them.
 */
export function reconcile(parent, scroller, items, key, create, update) {
  const top = scroller.scrollTop;
  const anchor = top > 0 ? [...parent.children].find((n) => n.offsetTop + n.offsetHeight > top) : null;
  const gap = anchor ? anchor.offsetTop - top : 0;

  const old = new Map([...parent.children].map((n) => [n.dataset.key, n]));
  const wanted = new Set(items.map((item) => String(key(item))));
  for (const [k, node] of old) if (!wanted.has(k)) node.remove();
  items.forEach((item, i) => {
    const k = String(key(item));
    let node = old.get(k);
    if (!node) {
      node = create(item);
      node.dataset.key = k;
    }
    update(node, item);
    if (parent.children[i] !== node) parent.insertBefore(node, parent.children[i] || null);
  });

  if (anchor?.isConnected) scroller.scrollTop = anchor.offsetTop - gap;
}

/** A polite region of one panel's own, so panels do not overwrite each other's words. */
export function liveRegion() {
  const region = el('p', { class: 'sr-only', 'aria-live': 'polite' });
  byId('app').append(region);
  return region;
}

// The page has one Pause. Whoever offers it sends this; everything that moves obeys.
export const sendPause = (paused) => document.dispatchEvent(new CustomEvent('talos:pause', { detail: { paused } }));
export const onPause = (fn) => document.addEventListener('talos:pause', (event) => fn(!!event.detail?.paused));

/** The person picked something: where Details is not on screen, the shell opens it. */
export const askForDetails = () => document.dispatchEvent(new CustomEvent('talos:details'));

/** Coalesce bursts of store events into one render. */
export function throttle(fn, ms = 200) {
  let pending = false;
  return () => {
    if (pending) return;
    pending = true;
    setTimeout(() => { pending = false; fn(); }, ms);
  };
}
