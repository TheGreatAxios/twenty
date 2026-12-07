/**
 * twenty.sh Studio Kit: Theme-Adaptive Stroke SVG Icons
 * Zero dependencies. Zero emoji. Optically balanced on a 16x16 grid.
 * Stroke weight, linecap, and linejoin adapt automatically via DTCG CSS custom properties.
 */

const DEFAULT_SIZE = 15;

function svg(paths, size = DEFAULT_SIZE) {
  return `<svg width="${size}" height="${size}" viewBox="0 0 16 16" fill="none" stroke="currentColor" style="stroke-width:var(--icon-stroke,1.5);stroke-linecap:var(--icon-cap,round);stroke-linejoin:var(--icon-join,round)" aria-hidden="true">${paths}</svg>`;
}

export function search(size = DEFAULT_SIZE) {
  return svg(
    '<circle cx="7.25" cy="7.25" r="4.75"/><path d="M10.75 10.75 13.75 13.75"/>',
    size,
  );
}

export function send(size = DEFAULT_SIZE) {
  return svg(
    '<path d="M13.75 2.25 7.25 8.75"/><path d="M13.75 2.25 9.5 13.75 7.25 8.75 2.25 6.5 13.75 2.25Z"/>',
    size,
  );
}

export function paperclip(size = DEFAULT_SIZE) {
  return svg(
    '<path d="M12.5 7.5 7.1 12.9a3 3 0 0 1-4.25-4.25l5.9-5.9a2 2 0 0 1 2.83 2.83l-5.66 5.66a1 1 0 0 1-1.42-1.42L9.75 4.58"/>',
    size,
  );
}

export function reply(size = DEFAULT_SIZE) {
  return svg(
    '<path d="M6.25 4.25 2.5 8l3.75 3.75"/><path d="M2.5 8h7a4 4 0 0 1 4 4v.5"/>',
    size,
  );
}

export function edit(size = DEFAULT_SIZE) {
  return svg(
    '<path d="M11.25 2.75a1.5 1.5 0 0 1 2.12 2.12L5.75 12.5 2.5 13.5l1-3.25 7.75-7.5Z"/>',
    size,
  );
}

export function copy(size = DEFAULT_SIZE) {
  return svg(
    '<rect x="5.5" y="5.5" width="8" height="8" rx="1.5"/><path d="M3.5 10.5H3a1.25 1.25 0 0 1-1.25-1.25V3A1.25 1.25 0 0 1 3 1.75h6.25A1.25 1.25 0 0 1 10.5 3v.5"/>',
    size,
  );
}

export function check(size = DEFAULT_SIZE) {
  return svg('<path d="M3 8.5 6.25 11.75 13 4.5"/>', size);
}

export function trash(size = DEFAULT_SIZE) {
  return svg(
    '<path d="M2.75 4.5h10.5"/><path d="M6 4.5V3.25a1 1 0 0 1 1-1h2a1 1 0 0 1 1 1V4.5"/><path d="M4.25 4.5l.6 8.25a1.25 1.25 0 0 0 1.25 1.15h3.8a1.25 1.25 0 0 0 1.25-1.15l.6-8.25"/>',
    size,
  );
}

export function x(size = DEFAULT_SIZE) {
  return svg('<path d="M4 4l8 8M12 4l-8 8"/>', size);
}

export function plus(size = DEFAULT_SIZE) {
  return svg('<path d="M8 3v10M3 8h10"/>', size);
}

export function chevronUp(size = DEFAULT_SIZE) {
  return svg('<path d="M4 10l4-4 4 4"/>', size);
}

export function chevronDown(size = DEFAULT_SIZE) {
  return svg('<path d="M4 6l4 4 4-4"/>', size);
}

export function chevronRight(size = DEFAULT_SIZE) {
  return svg('<path d="M6 4l4 4-4 4"/>', size);
}

export function columns(size = DEFAULT_SIZE) {
  return svg(
    '<rect x="2.25" y="2.75" width="11.5" height="10.5" rx="1.5"/><path d="M6.25 2.75v10.5M10 2.75v10.5"/>',
    size,
  );
}

export function file(size = DEFAULT_SIZE) {
  return svg(
    '<path d="M9.25 2.25H4.5a1.25 1.25 0 0 0-1.25 1.25v9a1.25 1.25 0 0 0 1.25 1.25h7a1.25 1.25 0 0 0 1.25-1.25V5.75l-3.5-3.5Z"/><path d="M9.25 2.25v3.5h3.5"/>',
    size,
  );
}

export function download(size = DEFAULT_SIZE) {
  return svg(
    '<path d="M8 2.5v7.25"/><path d="M5 7l3 3 3-3"/><path d="M2.75 11.75v1a1 1 0 0 0 1 1h8.5a1 1 0 0 0 1-1v-1"/>',
    size,
  );
}

export function image(size = DEFAULT_SIZE) {
  return svg(
    '<rect x="2.25" y="2.75" width="11.5" height="10.5" rx="1.5"/><circle cx="5.75" cy="6.25" r="1"/><path d="M13.5 10.5 10.25 7.5 4.25 13.25"/>',
    size,
  );
}

export function command(size = DEFAULT_SIZE) {
  return svg(
    '<path d="M5.75 5.75V4.25a1.5 1.5 0 1 0-1.5 1.5h7.5a1.5 1.5 0 1 0-1.5-1.5v7.5a1.5 1.5 0 1 0 1.5-1.5h-7.5a1.5 1.5 0 1 0 1.5 1.5V5.75Z"/>',
    size,
  );
}

export function undo(size = DEFAULT_SIZE) {
  return svg(
    '<path d="M5.25 4.25 2.5 7l2.75 2.75"/><path d="M2.5 7h6.75a3.5 3.5 0 1 1 0 7H6.5"/>',
    size,
  );
}

export function grip(size = DEFAULT_SIZE) {
  return svg(
    '<circle cx="6" cy="4.25" r=".75" fill="currentColor" stroke="none"/><circle cx="10" cy="4.25" r=".75" fill="currentColor" stroke="none"/><circle cx="6" cy="8" r=".75" fill="currentColor" stroke="none"/><circle cx="10" cy="8" r=".75" fill="currentColor" stroke="none"/><circle cx="6" cy="11.75" r=".75" fill="currentColor" stroke="none"/><circle cx="10" cy="11.75" r=".75" fill="currentColor" stroke="none"/>',
    size,
  );
}

export function sparkle(size = DEFAULT_SIZE) {
  return svg(
    '<path d="M8 2.25 9.35 6.65 13.75 8 9.35 9.35 8 13.75 6.65 9.35 2.25 8 6.65 6.65 8 2.25Z"/>',
    size,
  );
}

export function arrowDown(size = DEFAULT_SIZE) {
  return svg('<path d="M8 3v10"/><path d="M4.25 9.25 8 13l3.75-3.75"/>', size);
}

export function users(size = DEFAULT_SIZE) {
  return svg(
    '<circle cx="6" cy="5.5" r="2.25"/><path d="M2 13a4 4 0 0 1 8 0"/><circle cx="11.25" cy="6" r="1.75"/><path d="M11 10a3 3 0 0 1 3 3"/>',
    size,
  );
}

export function sliders(size = DEFAULT_SIZE) {
  return svg(
    '<path d="M2.5 4.5h3.5M9 4.5h4.5"/><circle cx="7.5" cy="4.5" r="1.5"/><path d="M2.5 11.5h7M12.5 11.5h1"/><circle cx="11" cy="11.5" r="1.5"/>',
    size,
  );
}

export const icons = Object.freeze({
  arrowDown,
  check,
  chevronDown,
  chevronRight,
  chevronUp,
  columns,
  command,
  copy,
  download,
  edit,
  file,
  grip,
  image,
  paperclip,
  plus,
  reply,
  search,
  send,
  sliders,
  sparkle,
  trash,
  undo,
  users,
  x,
});
