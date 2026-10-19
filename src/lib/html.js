// Every interpolation in an html`` template is escaped unless it is itself
// the output of html`` (or raw(), which should almost never be used).

const ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;', '=': '&#61;' };

class SafeHtml {
  constructor(value) { this.value = value; }
  toString() { return this.value; }
}

export function escapeHtml(value) {
  return String(value).replace(/[&<>"'`=]/g, (c) => ESCAPES[c]);
}

function render(value) {
  if (value === null || value === undefined || value === false) return '';
  if (value instanceof SafeHtml) return value.value;
  if (Array.isArray(value)) return value.map(render).join('');
  return escapeHtml(value);
}

export function html(strings, ...values) {
  let out = strings[0];
  for (let i = 0; i < values.length; i++) out += render(values[i]) + strings[i + 1];
  return new SafeHtml(out);
}

export function raw(value) {
  return new SafeHtml(String(value));
}

export function isSafeHtml(value) {
  return value instanceof SafeHtml;
}
