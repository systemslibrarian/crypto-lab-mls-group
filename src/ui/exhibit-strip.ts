// The exhibit strip: a numbered jump menu to every exhibit panel, in the shared
// crypto-lab layout. renderApp() rebuilds #app on every group operation, so the
// strip is rebuilt with it and the panels it links to carry stable ids
// (exhibit-1, exhibit-2, ...) whether they show as a teaser or in full.
// The cell of the exhibit being read is marked aria-current (the accent underline).

export interface StripEntry { id: string; title: string; }

export function renderExhibitStrip(entries: StripEntry[]): HTMLElement {
  const nav = document.createElement('nav');
  nav.className = 'exhibit-strip';
  nav.setAttribute('aria-label', 'Exhibits');
  const list = document.createElement('ol');
  list.setAttribute('role', 'list');
  entries.forEach(({ id, title }, i) => {
    const item = document.createElement('li');
    const link = document.createElement('a');
    link.className = 'exhibit-strip-item';
    link.href = `#${id}`;
    const num = document.createElement('span');
    num.className = 'exhibit-strip-num';
    num.setAttribute('aria-hidden', 'true');
    num.textContent = String(i + 1).padStart(2, '0');
    link.append(num, ` ${title}`);
    item.appendChild(link);
    list.appendChild(item);
  });
  nav.appendChild(list);
  return nav;
}

let frame = 0;

export function markCurrentExhibit(): void {
  frame = 0;
  // The current exhibit is the last one whose top has reached a line just under
  // the sticky top bar, where a strip link lands it.
  const line = (document.querySelector('.cl-topbar')?.getBoundingClientRect().bottom ?? 0) + 40;
  let current: HTMLAnchorElement | null = null;
  let currentTop = -Infinity;
  for (const link of Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'))) {
    const target = document.getElementById(link.hash.slice(1));
    if (!target) continue;
    const top = Math.round(target.getBoundingClientRect().top);
    if (top > line) continue;
    // Two panels side by side share a top: the one the reader jumped to wins,
    // otherwise the first (left) one.
    if (top > currentTop || (top === currentTop && link.hash === location.hash)) {
      current = link;
      currentTop = top;
    }
  }
  for (const link of Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'))) {
    if (link === current) link.setAttribute('aria-current', 'true');
    else link.removeAttribute('aria-current');
  }
}

function schedule(): void {
  if (!frame) frame = requestAnimationFrame(markCurrentExhibit);
}

let listening = false;

/** Start following the scroll position, and follow a strip link that opened the page. */
export function followExhibitStrip(): void {
  if (listening) return;
  listening = true;
  addEventListener('scroll', schedule, { passive: true });
  addEventListener('resize', schedule);
  // The exhibits are drawn after the document is parsed, so the browser's own
  // jump to a #exhibit-N fragment found nothing to scroll to.
  const opened = /^#exhibit-\d+$/.test(location.hash) ? document.getElementById(location.hash.slice(1)) : null;
  opened?.scrollIntoView({ block: 'start' });
  markCurrentExhibit();
}
