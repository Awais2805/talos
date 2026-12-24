// Panel collapsing, narrow-screen tabs, and how much of the view the panels cover.

import { byId } from './dom.js';

export function createShell({ onInsets }) {
  const app = byId('app');
  const narrow = matchMedia('(max-width: 900px)');

  for (const button of document.querySelectorAll('button[data-collapse]')) {
    button.addEventListener('click', () => {
      const open = button.getAttribute('aria-expanded') !== 'true';
      button.setAttribute('aria-expanded', String(open));
      button.closest('section').classList.toggle('collapsed', !open);
      insets();
    });
  }

  const tabs = [...document.querySelectorAll('#tabs button')];
  // on a narrow screen the tabs open and close panels, so a panel heading is only a
  // heading there: a button that does nothing must not take focus or claim a state
  function headings() {
    for (const button of document.querySelectorAll('button[data-collapse]')) {
      button.disabled = narrow.matches;
      if (narrow.matches) button.removeAttribute('aria-expanded');
      else button.setAttribute('aria-expanded', String(!button.closest('section').classList.contains('collapsed')));
    }
  }
  narrow.addEventListener('change', () => { headings(); insets(); });

  function showTab(name) {
    app.dataset.tab = name || '';
    for (const t of tabs) t.setAttribute('aria-expanded', String(t.dataset.tab === name));
  }
  for (const t of tabs) {
    t.addEventListener('click', () => showTab(app.dataset.tab === t.dataset.tab ? '' : t.dataset.tab));
  }

  /** Make a section visible whatever the layout is. */
  function reveal(sectionId) {
    const section = byId(sectionId);
    if (narrow.matches) showTab(section.dataset.tab);
    const button = section.querySelector('button[data-collapse]');
    if (button?.getAttribute('aria-expanded') === 'false') button.click();
  }

  // on a narrow screen Details is behind a tab, so a pick there has to open it
  document.addEventListener('talos:details', () => {
    if (!narrow.matches) return;
    const from = document.activeElement;
    const hidden = from?.closest?.('#panel-flows, #panel-alerts, #panel-sensors');
    reveal('panel-inspector');
    if (!hidden) return;
    const body = byId('inspector-body'); // focus would otherwise fall to <body> with its panel
    body.setAttribute('tabindex', '-1');
    body.focus();
  });

  function insets() {
    if (narrow.matches) return onInsets({ left: 0, right: 0, top: 0, bottom: 0 });
    const covered = (id) => {
      const open = byId(id).querySelector(':scope section:not(.collapsed)');
      return open ? byId(id).offsetWidth : 0;
    };
    return onInsets({
      left: covered('left'),
      right: covered('right'),
      top: byId('topbar').offsetHeight,
      bottom: byId('panel-flows').offsetHeight,
    });
  }
  // collapsed panels report to CSS too, so the legend follows them
  const observer = new ResizeObserver(() => {
    app.style.setProperty('--flows-h', `${byId('panel-flows').offsetHeight}px`);
    app.style.setProperty('--top-h', `${byId('topbar').offsetHeight}px`);
    insets();
  });
  observer.observe(byId('panel-flows'));
  observer.observe(byId('topbar'));
  observer.observe(byId('view'));
  headings();

  return { reveal, showTab, insets, narrow };
}
