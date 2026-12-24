// Screen-sized text sprites for the sensor layer. Canvas fillText only: names come from the network.
import { CanvasTexture, LinearFilter, Sprite, SpriteMaterial, SRGBColorSpace, Vector2, Vector3 } from 'three';

const FONT = 'system-ui, sans-serif';
const PAD_X = 9, PAD_Y = 6, GAP = 3;
const css = (hex) => `#${hex.toString(16).padStart(6, '0')}`;

/**
 * Screen-space stacking so captions never cover each other. Boxes are in CSS px: `x` the centre,
 * `top`, `width`, `height`, `up` the way to move out of the way. Earlier boxes stay put.
 * Returns each box's {dx, dy} (dy > 0 is down); dx keeps a box inside `viewWidth`. A box pushed
 * past the top or bottom of the view goes the other way instead, if there is room there.
 */
export function stack(boxes, viewWidth = Infinity, viewHeight = Infinity) {
  const placed = [];
  return boxes.map((box) => {
    const half = box.width / 2;
    const x = Math.max(half, Math.min(viewWidth - half, box.x));
    const clear = (up) => {
      let { top } = box;
      for (;;) {
        const hit = placed.find((p) => Math.abs(p.x - x) * 2 < p.width + box.width
          && top < p.top + p.height && p.top < top + box.height);
        if (!hit) return top;
        top = up ? hit.top - box.height - 2 : hit.top + hit.height + 2;
      }
    };
    const inView = (top) => top >= 0 && top + box.height <= viewHeight;
    let top = clear(box.up);
    if (top !== box.top && !inView(top)) {
      const other = clear(!box.up);
      if (inView(other)) top = other;
    }
    placed.push({ x, top, width: box.width, height: box.height });
    return { dx: x - box.x, dy: top - box.top };
  });
}

/**
 * anchor: sprite.center, the point of the label pinned to sprite.position.
 * set(lines, box, compact?, tiny?): lines [{text, size, color, bold}], box {fill, border, dashed},
 * compact {lines, room} for when the full form is too wide, tiny (lines) for a plate that is
 * small on screen. `lens` receives the camera and canvas size whenever a label is drawn.
 */
export function createLabel(anchor, lens = { size: new Vector2() }) {
  const canvas = document.createElement('canvas');
  const texture = new CanvasTexture(canvas);
  texture.colorSpace = SRGBColorSpace;
  texture.minFilter = LinearFilter;
  texture.generateMipmaps = false;
  const material = new SpriteMaterial({
    map: texture, transparent: true, depthTest: false, depthWrite: false, sizeAttenuation: false,
  });
  const sprite = new Sprite(material);
  sprite.center.set(...anchor);
  sprite.renderOrder = 10;

  let width = 1, height = 1, drawn = '';
  let full = null, short = null, tiny = null, style = null, room = Infinity, fullWidth = 0;
  let form = 'full'; // which of the three is showing
  const point = new Vector3();
  const font = (l) => `${l.bold ? 600 : 400} ${l.size}px ${FONT}`;

  const current = () => (form === 'tiny' && tiny) || (form === 'short' && short) || full;
  const padding = (lines) => (lines === tiny ? [5, 3] : [PAD_X, PAD_Y]);

  function measure(lines) {
    const ctx = canvas.getContext('2d');
    return Math.ceil(Math.max(...lines.map((l) => { ctx.font = font(l); return ctx.measureText(l.text).width; }))) + padding(lines)[0] * 2;
  }

  function draw(lines) {
    const key = JSON.stringify([lines, style, padding(lines)]);
    if (key === drawn) return;
    drawn = key;
    const w = measure(lines);
    const padY = padding(lines)[1];
    const h = lines.reduce((sum, l) => sum + l.size + GAP, padY * 2 - GAP);
    const ratio = Math.min(3, Math.max(2, globalThis.devicePixelRatio || 1));
    // WebGL2 texture storage cannot be resized in place.
    if (canvas.width !== w * ratio || canvas.height !== h * ratio) texture.dispose();
    canvas.width = w * ratio;
    canvas.height = h * ratio;
    width = w;
    height = h;
    const ctx = canvas.getContext('2d');
    ctx.scale(ratio, ratio);
    ctx.fillStyle = css(style.fill);
    ctx.globalAlpha = 0.9;
    ctx.fillRect(0, 0, w, h);
    ctx.globalAlpha = 1;
    ctx.strokeStyle = css(style.border);
    ctx.lineWidth = 1.5;
    ctx.setLineDash(style.dashed ? [5, 4] : []);
    ctx.strokeRect(0.75, 0.75, w - 1.5, h - 1.5);
    ctx.textBaseline = 'middle';
    ctx.textAlign = 'center';
    let y = padY;
    for (const l of lines) {
      ctx.font = font(l);
      ctx.fillStyle = css(l.color);
      ctx.fillText(l.text, w / 2, y + l.size / 2);
      y += l.size + GAP;
    }
    texture.needsUpdate = true;
  }

  sprite.onBeforeRender = (renderer, scene, camera) => {
    lens.camera = camera;
    renderer.getSize(lens.size);
  };

  /**
   * Constant pixel size, so state words stay readable. When zoomed out past the room this label
   * has (world units), it takes the short form, and with `small` the tiny one. Returns where it
   * lands on screen, before any shift, or null behind the camera.
   */
  function fit(camera, size, small = false) {
    // With a view offset (panels over the canvas) fov spans the offset's full height, not the canvas.
    const tall = camera.view?.enabled ? camera.view.fullHeight : size.y;
    const unit = 2 * Math.tan((camera.fov * Math.PI) / 360) / tall;
    sprite.updateWorldMatrix(true, false); // a label made this frame has not been drawn yet
    const depth = -point.setFromMatrixPosition(sprite.matrixWorld).applyMatrix4(camera.matrixWorldInverse).z;
    if (!(depth > 0) || !(unit > 0)) return null;
    const space = room / (unit * depth);
    // a little slack on the way back, so a slow zoom cannot flicker between forms
    const wide = fullWidth > space * (form === 'full' ? 1 : 0.95);
    form = small && tiny ? 'tiny' : short && wide ? 'short' : 'full';
    draw(current());
    const shrink = form === 'tiny' ? 1 : Math.min(1, Math.max(0.75, space / width));
    sprite.scale.set(width * unit * shrink, height * unit * shrink, 1);
    point.applyMatrix4(camera.projectionMatrix);
    const w = width * shrink, h = height * shrink;
    return { x: ((point.x + 1) / 2) * size.x + (0.5 - anchor[0]) * w,
      top: ((1 - point.y) / 2) * size.y - (1 - anchor[1]) * h, width: w, height: h };
  }

  /** Move by screen pixels from where fit() said it lands. */
  function shift(dx, dy, box) {
    sprite.center.set(anchor[0] - dx / box.width, anchor[1] + dy / box.height);
  }

  function set(lines, box, compact, least) {
    full = lines;
    tiny = least || null;
    style = box;
    short = compact?.lines ?? null;
    room = compact?.room ?? Infinity;
    fullWidth = measure(lines);
    draw(current());
  }

  return {
    sprite,
    set,
    fit,
    shift,
    dispose() {
      sprite.removeFromParent();
      texture.dispose();
      material.dispose(); // the sprite quad is shared by three, so it stays
    },
  };
}
