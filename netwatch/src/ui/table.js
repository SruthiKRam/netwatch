/**
 * table.js
 * NetWatch — Packet table renderer with live filter and row selection.
 */

import { CONFIG } from '../utils/constants.js';

export class PacketTable {
  /**
   * @param {HTMLElement} tbody   The <tbody> to render into
   * @param {HTMLInputElement} filterInput
   */
  constructor(tbody, filterInput) {
    this.tbody       = tbody;
    this.filterInput = filterInput;
    this.selected    = null;
    this.filterQuery = '';

    filterInput.addEventListener('input', () => {
      this.filterQuery = filterInput.value.toLowerCase();
      this._applyFilter();
    });
  }

  // ─── PUBLIC API ────────────────────────────────────────────────────────────

  /**
   * Prepend a new packet row to the table.
   * @param {object} packet
   */
  addRow(packet) {
    const tr = this._buildRow(packet);
    this.tbody.insertBefore(tr, this.tbody.firstChild);

    // Keep DOM rows bounded
    while (this.tbody.rows.length > CONFIG.MAX_PACKETS_IN_TABLE) {
      this.tbody.deleteRow(this.tbody.rows.length - 1);
    }

    // Hide row immediately if active filter doesn't match
    if (this.filterQuery && !this._rowMatchesFilter(tr)) {
      tr.style.display = 'none';
    }
  }

  clear() {
    this.tbody.innerHTML = '';
  }

  // ─── PRIVATE ───────────────────────────────────────────────────────────────

  _buildRow(pkt) {
    const tr  = document.createElement('tr');
    const bar = Math.max(4, Math.min(40, pkt.size / 40));

    if (pkt.threat) tr.classList.add('threat');

    tr.innerHTML = `
      <td style="color:var(--muted)">${pkt.id}</td>
      <td style="color:var(--muted)">${pkt.time.slice(0, 8)}</td>
      <td>${pkt.src}</td>
      <td style="color:var(--muted)">${pkt.dst}</td>
      <td><span class="proto-badge proto-${pkt.proto}">${pkt.proto}</span></td>
      <td style="color:var(--muted)">:${pkt.port}</td>
      <td>${pkt.size}B<span class="size-bar" style="width:${bar}px"></span></td>
      <td style="color:${pkt.threat ? 'var(--accent2)' : 'var(--muted)'}">
        ${pkt.flag || (pkt.threat ? '⚠ THREAT' : '—')}
      </td>
    `;

    tr.addEventListener('click', () => this._select(tr));
    return tr;
  }

  _select(tr) {
    if (this.selected) this.selected.classList.remove('selected');
    tr.classList.add('selected');
    this.selected = tr;
  }

  _applyFilter() {
    const q = this.filterQuery;
    for (const tr of this.tbody.rows) {
      tr.style.display = (!q || this._rowMatchesFilter(tr)) ? '' : 'none';
    }
  }

  _rowMatchesFilter(tr) {
    return tr.textContent.toLowerCase().includes(this.filterQuery);
  }
}
