// Mirrors the tokens in css/app.css. Change both together.
export const PALETTE = Object.freeze({
  bg: 0x0b0e11, panel: 0x12171c, line: 0x242c34, text: 0xe6ebef, muted: 0x93a1ad,
  unscored: 0x8aa0b4, attack: 0xff5c39, benign: 0x3fb59f, sensor: 0xf0c64a,
});

/** One of: unscored | attack | benign. The only place a verdict becomes a tone. */
export function toneOf(verdict) {
  if (!verdict || verdict.status === 'unscored') return 'unscored';
  if (verdict.status === 'alert') return 'attack';
  return verdict.klass === 'benign' ? 'benign' : 'attack';
}
