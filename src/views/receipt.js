import { html } from '../lib/html.js';

// The receipt from the webnoobs.com homepage, reused for the login page and dashboard.
export function receipt({ title, meta, lines, total, slogan = true, thanks, label, animate = true }) {
  return html`<div class="receipt-wrap">
    <div class="receipt${animate ? ' print' : ''}" role="img" aria-label="${label}">
      <h2>${title}</h2>
      <div class="meta">${meta}</div>
      <hr class="rule">
      ${lines.map(([k, v]) => html`<div class="line"><span>${k}</span><i class="lead"></i><span>${v}</span></div>`)}
      ${total ? html`<hr class="rule"><div class="line total"><span>${total[0]}</span><i class="lead"></i><span>${total[1]}</span></div>` : ''}
      ${slogan ? html`<div class="slogan" aria-hidden="true">
        <span class="word"><span class="first">P</span>anel</span>
        <span class="word"><span class="first">L</span>icensing</span>
        <span class="word"><span class="first">E</span>liminated.</span>
        <span class="word"><span class="first">S</span>erver</span>
        <span class="word"><span class="first">K</span>ept.</span>
      </div>` : ''}
      ${thanks ? html`<p class="thanks">${thanks}</p>` : ''}
    </div>
  </div>`;
}
