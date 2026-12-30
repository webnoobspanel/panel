// Progressive enhancement only — every page works without this file.
// Loaded as an external script so the CSP can forbid inline JavaScript entirely.

document.addEventListener('submit', (event) => {
  const form = event.target.closest('form[data-confirm]');
  if (form && !window.confirm(form.dataset.confirm)) event.preventDefault();
});

document.addEventListener('click', async (event) => {
  const button = event.target.closest('[data-copy]');
  if (!button) return;
  const source = document.getElementById(button.dataset.copy);
  if (!source) return;
  const text = source.tagName === 'UL'
    ? [...source.querySelectorAll('li')].map((li) => li.textContent.trim()).join('\n')
    : source.textContent.replace(/\s+/g, source.id === 'totp-secret' ? '' : ' ').trim();
  try {
    await navigator.clipboard.writeText(text);
    const label = button.textContent;
    button.textContent = button.dataset.copied || 'Copied';
    setTimeout(() => { button.textContent = label; }, 1600);
  } catch {
    const range = document.createRange();
    range.selectNodeContents(source);
    getSelection().removeAllRanges();
    getSelection().addRange(range);
  }
});

// Close an open popover when clicking elsewhere.
document.addEventListener('click', (event) => {
  for (const d of document.querySelectorAll('details.pop[open]')) if (!d.contains(event.target)) d.open = false;
});
