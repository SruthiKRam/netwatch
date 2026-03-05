/**
 * charts.js
 * NetWatch — Bandwidth timeline chart renderer using Canvas API.
 */

export class BandwidthChart {
  /**
   * @param {HTMLCanvasElement} canvas
   * @param {number} historyLength  Number of data points (default 30)
   */
  constructor(canvas, historyLength = 30) {
    this.canvas  = canvas;
    this.ctx     = canvas.getContext('2d');
    this.history = Array(historyLength).fill(0);
    this.length  = historyLength;
  }

  // ─── PUBLIC API ────────────────────────────────────────────────────────────

  /**
   * Push a new byte-count sample and shift the history window.
   * @param {number} bytes  Bytes transferred in this interval
   */
  push(bytes) {
    this.history.shift();
    this.history.push(bytes);
  }

  /**
   * Re-render the chart. Call after push() or on window resize.
   */
  draw() {
    const { canvas, ctx, history } = this;
    const W = canvas.offsetWidth || 400;
    const H = 70;
    canvas.width  = W;
    canvas.height = H;

    ctx.clearRect(0, 0, W, H);

    const max  = Math.max(...history, 1);
    const step = W / (history.length - 1);

    // ── grid lines ──
    ctx.strokeStyle = 'rgba(30,45,61,0.8)';
    ctx.lineWidth   = 1;
    for (let i = 0; i < 4; i++) {
      const y = H - (i / 3) * H;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(W, y);
      ctx.stroke();
    }

    // ── gradient fill ──
    const grad = ctx.createLinearGradient(0, 0, 0, H);
    grad.addColorStop(0, 'rgba(0,212,255,0.30)');
    grad.addColorStop(1, 'rgba(0,212,255,0.00)');
    ctx.fillStyle = grad;
    ctx.beginPath();
    ctx.moveTo(0, H);
    history.forEach((v, i) => {
      const x = i * step;
      const y = H - (v / max) * H * 0.9;
      i === 0 ? ctx.lineTo(x, y) : ctx.lineTo(x, y);
    });
    ctx.lineTo(W, H);
    ctx.closePath();
    ctx.fill();

    // ── line ──
    ctx.strokeStyle = 'rgba(0,212,255,0.9)';
    ctx.lineWidth   = 2;
    ctx.shadowColor = 'rgba(0,212,255,0.6)';
    ctx.shadowBlur  = 6;
    ctx.beginPath();
    history.forEach((v, i) => {
      const x = i * step;
      const y = H - (v / max) * H * 0.9;
      i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
    });
    ctx.stroke();
    ctx.shadowBlur = 0;

    // ── latest value label ──
    const latest = history[history.length - 1];
    if (latest > 0) {
      ctx.fillStyle = 'rgba(0,212,255,0.7)';
      ctx.font      = '10px "Share Tech Mono", monospace';
      ctx.fillText(this._fmt(latest) + '/s', W - 64, 12);
    }
  }

  // ─── PRIVATE ───────────────────────────────────────────────────────────────

  _fmt(bytes) {
    if (bytes >= 1_048_576) return (bytes / 1_048_576).toFixed(1) + ' MB';
    if (bytes >= 1_024)     return (bytes / 1_024).toFixed(0)     + ' KB';
    return bytes + ' B';
  }
}
