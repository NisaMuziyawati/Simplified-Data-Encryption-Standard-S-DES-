// ============================================================
// S-DES (Simplified Data Encryption Standard) Implementation
// ============================================================

// --- Permutation Tables ---
const P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6];
const P8  = [6, 3, 7, 4, 8, 5, 10, 9];
const IP  = [2, 6, 3, 1, 4, 8, 5, 7];
const IP_INV = [4, 1, 3, 5, 7, 2, 8, 6];
const EP  = [4, 1, 2, 3, 2, 3, 4, 1];
const P4  = [2, 4, 3, 1];

// S-Boxes
const S0 = [
  [1, 0, 3, 2],
  [3, 2, 1, 0],
  [0, 2, 1, 3],
  [3, 1, 3, 2]
];
const S1 = [
  [0, 1, 2, 3],
  [2, 0, 1, 3],
  [3, 0, 1, 0],
  [2, 1, 0, 3]
];

// --- Utility Functions ---
function permute(bits, table) {
  return table.map(i => bits[i - 1]);
}

function xor(a, b) {
  return a.map((bit, i) => bit ^ b[i]);
}

function leftShift(bits, n) {
  return [...bits.slice(n), ...bits.slice(0, n)];
}

function sboxLookup(bits4, sbox) {
  const row = (bits4[0] << 1) | bits4[3];
  const col = (bits4[1] << 1) | bits4[2];
  const val = sbox[row][col];
  return [(val >> 1) & 1, val & 1];
}

function bitsToString(bits) {
  return bits.join('');
}

function stringToBits(str) {
  return str.split('').map(Number);
}

// --- Key Generation ---
function generateKeys(keyStr) {
  const key = stringToBits(keyStr);
  const steps = {};

  // P10
  const p10Result = permute(key, P10);
  steps.p10 = { input: key, output: p10Result, table: P10 };

  // Split
  const left = p10Result.slice(0, 5);
  const right = p10Result.slice(5, 10);
  steps.split = { left, right };

  // LS-1
  const ls1Left = leftShift(left, 1);
  const ls1Right = leftShift(right, 1);
  steps.ls1 = { left: ls1Left, right: ls1Right };

  // P8 → K1
  const combined1 = [...ls1Left, ...ls1Right];
  const k1 = permute(combined1, P8);
  steps.k1 = { combined: combined1, key: k1 };

  // LS-2
  const ls2Left = leftShift(ls1Left, 2);
  const ls2Right = leftShift(ls1Right, 2);
  steps.ls2 = { left: ls2Left, right: ls2Right };

  // P8 → K2
  const combined2 = [...ls2Left, ...ls2Right];
  const k2 = permute(combined2, P8);
  steps.k2 = { combined: combined2, key: k2 };

  return { k1, k2, steps };
}

// --- F Function (Round Function) ---
function fFunction(right4, subkey) {
  const steps = {};

  // EP
  const ep = permute(right4, EP);
  steps.ep = { input: right4, output: ep };

  // XOR with subkey
  const xorResult = xor(ep, subkey);
  steps.xorResult = xorResult;

  // Split XOR result
  const left4 = xorResult.slice(0, 4);
  const right4b = xorResult.slice(4, 8);
  steps.xorSplit = { left: left4, right: right4b };

  // S-Box substitution
  const s0out = sboxLookup(left4, S0);
  const s1out = sboxLookup(right4b, S1);
  steps.sbox = {
    s0: { input: left4, row: (left4[0] << 1) | left4[3], col: (left4[1] << 1) | left4[2], output: s0out },
    s1: { input: right4b, row: (right4b[0] << 1) | right4b[3], col: (right4b[1] << 1) | right4b[2], output: s1out }
  };

  // P4
  const p4Input = [...s0out, ...s1out];
  const p4Result = permute(p4Input, P4);
  steps.p4 = { input: p4Input, output: p4Result };

  return { result: p4Result, steps };
}

// --- Encryption / Decryption ---
function sdesProcess(plaintextStr, keyStr, mode) {
  const input = stringToBits(plaintextStr);
  const { k1, k2, steps: keySteps } = generateKeys(keyStr);

  const useK1first = mode === 'encrypt';
  const roundKey1 = useK1first ? k1 : k2;
  const roundKey2 = useK1first ? k2 : k1;

  const roundSteps = {};

  // IP
  const ipResult = permute(input, IP);
  roundSteps.ip = { input, output: ipResult };

  // Split IP
  let L = ipResult.slice(0, 4);
  let R = ipResult.slice(4, 8);
  roundSteps.ipSplit = { L, R };

  // Round 1
  const f1 = fFunction(R, roundKey1);
  const xorL1 = xor(L, f1.result);
  roundSteps.round1 = {
    fSteps: f1.steps,
    fOutput: f1.result,
    xorLeft: xorL1,
    usedKey: roundKey1,
    keyLabel: useK1first ? 'K1' : 'K2'
  };

  // Swap
  const swapL = R;
  const swapR = xorL1;
  roundSteps.swap = { L: swapL, R: swapR };

  // Round 2
  const f2 = fFunction(swapR, roundKey2);
  const xorL2 = xor(swapL, f2.result);
  roundSteps.round2 = {
    fSteps: f2.steps,
    fOutput: f2.result,
    xorLeft: xorL2,
    usedKey: roundKey2,
    keyLabel: useK1first ? 'K2' : 'K1'
  };

  // Pre-IP-1 result
  const preIPInv = [...xorL2, ...swapR];
  roundSteps.preIPInv = preIPInv;

  // IP-1
  const output = permute(preIPInv, IP_INV);
  roundSteps.ipInv = { input: preIPInv, output };

  return {
    input,
    output,
    keySteps,
    roundSteps,
    k1, k2,
    mode
  };
}

// ============================================================
// UI Rendering
// ============================================================

function renderBits(bits, highlight = [], className = 'bit-cell') {
  return bits.map((b, i) =>
    `<span class="${className}${highlight.includes(i) ? ' highlight' : ''}">${b}</span>`
  ).join('');
}

function renderBitsLabeled(bits, startIndex = 1) {
  return `<div class="bits-row">
    <div class="bits-indices">${bits.map((_, i) => `<span class="bit-index">${startIndex + i}</span>`).join('')}</div>
    <div class="bits-values">${bits.map(b => `<span class="bit-cell">${b}</span>`).join('')}</div>
  </div>`;
}

function renderTableRow(label, bits) {
  return `<div class="step-row">
    <span class="step-label">${label}</span>
    <div class="step-bits">${bits.map(b => `<span class="bit-cell">${b}</span>`).join('')}</div>
    <span class="step-str">${bitsToString(bits)}</span>
  </div>`;
}

function renderSboxTable(sbox, highlightRow, highlightCol, name) {
  let html = `<table class="sbox-table"><caption>${name}</caption><thead><tr><th>Row\\Col</th><th>00</th><th>01</th><th>10</th><th>11</th></tr></thead><tbody>`;
  sbox.forEach((row, r) => {
    html += `<tr>`;
    html += `<td class="sbox-rowlabel">${r.toString(2).padStart(2,'0')}</td>`;
    row.forEach((val, c) => {
      const isHL = r === highlightRow && c === highlightCol;
      html += `<td class="${isHL ? 'sbox-highlight' : ''}">${val}</td>`;
    });
    html += `</tr>`;
  });
  html += `</tbody></table>`;
  return html;
}

function buildKeyGenHTML(keySteps, k1, k2) {
  const s = keySteps;
  return `
  <div class="phase-block">
    <div class="phase-title"><span class="phase-icon">🔑</span> Key Generation</div>

    <div class="step-card">
      <div class="step-num">1</div>
      <div class="step-content">
        <div class="step-heading">Permutasi P10</div>
        <div class="permute-visual">
          ${renderTableRow('Kunci Awal (10-bit)', s.p10.input)}
          <div class="permute-arrow">
            <div class="permute-table-label">Tabel P10: [${P10.join(', ')}]</div>
            <div class="arrow-down">↓</div>
          </div>
          ${renderTableRow('Hasil P10', s.p10.output)}
        </div>
      </div>
    </div>

    <div class="step-card">
      <div class="step-num">2</div>
      <div class="step-content">
        <div class="step-heading">Pembagian & Left Shift-1 (LS-1)</div>
        <div class="split-visual">
          <div class="split-part">
            <div class="split-label">Kiri (5-bit)</div>
            ${renderTableRow('Sebelum LS-1', s.split.left)}
            ${renderTableRow('Setelah LS-1', s.ls1.left)}
          </div>
          <div class="split-divider"></div>
          <div class="split-part">
            <div class="split-label">Kanan (5-bit)</div>
            ${renderTableRow('Sebelum LS-1', s.split.right)}
            ${renderTableRow('Setelah LS-1', s.ls1.right)}
          </div>
        </div>
      </div>
    </div>

    <div class="step-card accent-k1">
      <div class="step-num">3</div>
      <div class="step-content">
        <div class="step-heading">Permutasi P8 → K1</div>
        ${renderTableRow('Gabungan (LS-1 Kiri + Kanan)', s.k1.combined)}
        <div class="permute-table-label">Tabel P8: [${P8.join(', ')}]</div>
        ${renderTableRow('🔐 K1', s.k1.key)}
      </div>
    </div>

    <div class="step-card">
      <div class="step-num">4</div>
      <div class="step-content">
        <div class="step-heading">Left Shift-2 (LS-2)</div>
        <div class="split-visual">
          <div class="split-part">
            <div class="split-label">Kiri (5-bit)</div>
            ${renderTableRow('Sebelum LS-2', s.ls1.left)}
            ${renderTableRow('Setelah LS-2', s.ls2.left)}
          </div>
          <div class="split-divider"></div>
          <div class="split-part">
            <div class="split-label">Kanan (5-bit)</div>
            ${renderTableRow('Sebelum LS-2', s.ls1.right)}
            ${renderTableRow('Setelah LS-2', s.ls2.right)}
          </div>
        </div>
      </div>
    </div>

    <div class="step-card accent-k2">
      <div class="step-num">5</div>
      <div class="step-content">
        <div class="step-heading">Permutasi P8 → K2</div>
        ${renderTableRow('Gabungan (LS-2 Kiri + Kanan)', s.k2.combined)}
        <div class="permute-table-label">Tabel P8: [${P8.join(', ')}]</div>
        ${renderTableRow('🔐 K2', s.k2.key)}
      </div>
    </div>

    <div class="key-summary">
      <div class="key-badge k1-badge"><span>K1</span><code>${bitsToString(k1)}</code></div>
      <div class="key-badge k2-badge"><span>K2</span><code>${bitsToString(k2)}</code></div>
    </div>
  </div>`;
}

function buildRoundHTML(roundSteps, mode) {
  const s = roundSteps;
  const useK1first = mode === 'encrypt';
  const r1label = s.round1.keyLabel;
  const r2label = s.round2.keyLabel;

  function renderFSteps(fSteps, usedKey, keyLabel) {
    const s0row = fSteps.sbox.s0.row;
    const s0col = fSteps.sbox.s0.col;
    const s1row = fSteps.sbox.s1.row;
    const s1col = fSteps.sbox.s1.col;
    return `
      <div class="f-function-block">
        <div class="f-inner-step">
          <div class="f-label">Expansion Permutation (EP) → 8-bit</div>
          ${renderTableRow('Input (4-bit kanan)', fSteps.ep.input)}
          <div class="permute-table-label">Tabel EP: [${EP.join(', ')}]</div>
          ${renderTableRow('Hasil EP (8-bit)', fSteps.ep.output)}
        </div>
        <div class="f-inner-step">
          <div class="f-label">XOR dengan ${keyLabel}</div>
          ${renderTableRow('Hasil EP', fSteps.ep.output)}
          ${renderTableRow(keyLabel, usedKey)}
          <div class="xor-line">⊕ XOR</div>
          ${renderTableRow('Hasil XOR', fSteps.xorResult)}
        </div>
        <div class="f-inner-step">
          <div class="f-label">S-Box Substitusi</div>
          <div class="sbox-wrapper">
            <div class="sbox-side">
              <div class="sbox-input-label">Input S0: <strong>${bitsToString(fSteps.sbox.s0.input)}</strong> → Baris ${s0row} (${s0row.toString(2).padStart(2,'0')}), Kolom ${s0col} (${s0col.toString(2).padStart(2,'0')})</div>
              ${renderSboxTable(S0, s0row, s0col, 'S0')}
              <div class="sbox-output">Output S0: <span class="bit-inline">${bitsToString(fSteps.sbox.s0.output)}</span></div>
            </div>
            <div class="sbox-side">
              <div class="sbox-input-label">Input S1: <strong>${bitsToString(fSteps.sbox.s1.input)}</strong> → Baris ${s1row} (${s1row.toString(2).padStart(2,'0')}), Kolom ${s1col} (${s1col.toString(2).padStart(2,'0')})</div>
              ${renderSboxTable(S1, s1row, s1col, 'S1')}
              <div class="sbox-output">Output S1: <span class="bit-inline">${bitsToString(fSteps.sbox.s1.output)}</span></div>
            </div>
          </div>
        </div>
        <div class="f-inner-step">
          <div class="f-label">Permutasi P4</div>
          ${renderTableRow('Gabungan S0+S1', fSteps.p4.input)}
          <div class="permute-table-label">Tabel P4: [${P4.join(', ')}]</div>
          ${renderTableRow('Hasil P4', fSteps.p4.output)}
        </div>
      </div>`;
  }

  return `
  <div class="phase-block">
    <div class="phase-title"><span class="phase-icon">${mode === 'encrypt' ? '🔒' : '🔓'}</span> Proses ${mode === 'encrypt' ? 'Enkripsi' : 'Dekripsi'}</div>

    <div class="step-card">
      <div class="step-num">1</div>
      <div class="step-content">
        <div class="step-heading">Initial Permutation (IP)</div>
        ${renderTableRow('Input (8-bit)', s.ip.input)}
        <div class="permute-table-label">Tabel IP: [${IP.join(', ')}]</div>
        ${renderTableRow('Hasil IP', s.ip.output)}
        <div class="split-row-inline">
          <span>L = <strong>${bitsToString(s.ipSplit.L)}</strong></span>
          <span>R = <strong>${bitsToString(s.ipSplit.R)}</strong></span>
        </div>
      </div>
    </div>

    <div class="step-card round-card">
      <div class="step-num round-num">R1</div>
      <div class="step-content">
        <div class="step-heading">Round Function 1 (menggunakan ${r1label})</div>
        ${renderFSteps(s.round1.fSteps, s.round1.usedKey, r1label)}
        <div class="f-inner-step xor-final">
          <div class="f-label">XOR F(R) dengan L</div>
          ${renderTableRow('F(R)', s.round1.fOutput)}
          ${renderTableRow('L', s.ipSplit.L)}
          <div class="xor-line">⊕ XOR</div>
          ${renderTableRow('Hasil = L baru', s.round1.xorLeft)}
        </div>
      </div>
    </div>

    <div class="step-card swap-card">
      <div class="step-num">SW</div>
      <div class="step-content">
        <div class="step-heading">Swap (SW)</div>
        <div class="swap-visual">
          <div class="swap-before">
            <span class="swap-tag">Sebelum</span>
            <div class="swap-bits"><strong>L:</strong> ${renderBits(s.round1.xorLeft)}</div>
            <div class="swap-bits"><strong>R:</strong> ${renderBits(s.ipSplit.R)}</div>
          </div>
          <div class="swap-arrow">⇌</div>
          <div class="swap-after">
            <span class="swap-tag">Setelah</span>
            <div class="swap-bits"><strong>L:</strong> ${renderBits(s.swap.L)}</div>
            <div class="swap-bits"><strong>R:</strong> ${renderBits(s.swap.R)}</div>
          </div>
        </div>
      </div>
    </div>

    <div class="step-card round-card">
      <div class="step-num round-num">R2</div>
      <div class="step-content">
        <div class="step-heading">Round Function 2 (menggunakan ${r2label})</div>
        ${renderFSteps(s.round2.fSteps, s.round2.usedKey, r2label)}
        <div class="f-inner-step xor-final">
          <div class="f-label">XOR F(R) dengan L</div>
          ${renderTableRow('F(R)', s.round2.fOutput)}
          ${renderTableRow('L (setelah swap)', s.swap.L)}
          <div class="xor-line">⊕ XOR</div>
          ${renderTableRow('Hasil = L baru', s.round2.xorLeft)}
        </div>
        <div class="note-box">ℹ️ Tidak ada swap setelah Round 2</div>
      </div>
    </div>

    <div class="step-card">
      <div class="step-num">IP⁻¹</div>
      <div class="step-content">
        <div class="step-heading">Inverse Initial Permutation (IP⁻¹)</div>
        ${renderTableRow('Gabungan (L+R setelah Round 2)', s.preIPInv)}
        <div class="permute-table-label">Tabel IP⁻¹: [${IP_INV.join(', ')}]</div>
        ${renderTableRow('Hasil IP⁻¹ (Output Final)', s.ipInv.output)}
      </div>
    </div>
  </div>`;
}

// ============================================================
// Main Controller
// ============================================================

function validateInput() {
  const pt = document.getElementById('plaintext').value.trim();
  const key = document.getElementById('key').value.trim();
  const ptErr = document.getElementById('pt-error');
  const keyErr = document.getElementById('key-error');
  let valid = true;

  if (!/^[01]{8}$/.test(pt)) {
    ptErr.textContent = 'Harus 8-bit biner (contoh: 10101010)';
    ptErr.style.display = 'block';
    document.getElementById('plaintext').classList.add('input-error');
    valid = false;
  } else {
    ptErr.style.display = 'none';
    document.getElementById('plaintext').classList.remove('input-error');
  }

  if (!/^[01]{10}$/.test(key)) {
    keyErr.textContent = 'Harus 10-bit biner (contoh: 1010000010)';
    keyErr.style.display = 'block';
    document.getElementById('key').classList.add('input-error');
    valid = false;
  } else {
    keyErr.style.display = 'none';
    document.getElementById('key').classList.remove('input-error');
  }

  return valid;
}

function processSDES() {
  if (!validateInput()) return;

  const pt = document.getElementById('plaintext').value.trim();
  const key = document.getElementById('key').value.trim();
  const mode = document.getElementById('mode').value;

  const result = sdesProcess(pt, key, mode);

  // Show result section
  const resultSection = document.getElementById('result-section');
  resultSection.classList.add('visible');
  resultSection.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

  // Render output bits
  const outputBits = document.getElementById('output-bits');
  outputBits.innerHTML = result.output.map(b =>
    `<span class="output-bit">${b}</span>`
  ).join('');

  document.getElementById('output-str').textContent = bitsToString(result.output);
  document.getElementById('result-mode-label').textContent =
    mode === 'encrypt' ? 'Ciphertext' : 'Plaintext';
  document.getElementById('result-mode-icon').textContent =
    mode === 'encrypt' ? '🔒' : '🔓';

  // Build solution steps
  const solutionContainer = document.getElementById('solution-container');
  solutionContainer.innerHTML =
    buildKeyGenHTML(result.keySteps, result.k1, result.k2) +
    buildRoundHTML(result.roundSteps, mode);

  // Fix XOR display in round steps (need to pass correct xorResult)
  fixXorDisplay(result);
}

function fixXorDisplay(result) {
  // The xorResult in fFunction inner steps is recalculated via DOM - re-render properly
  // This is handled by passing correct data in buildRoundHTML
  // Additional fix if needed can go here
}

function toggleSolution() {
  const sol = document.getElementById('solution-wrapper');
  const btn = document.getElementById('toggle-btn');
  const icon = document.getElementById('toggle-icon');
  if (sol.classList.contains('hidden')) {
    sol.classList.remove('hidden');
    btn.textContent = '▲ Sembunyikan Solusi';
    icon.textContent = '▲';
  } else {
    sol.classList.add('hidden');
    btn.innerHTML = '<span id="toggle-icon">▼</span> Tampilkan Solusi Penyelesaian';
  }
}

function resetForm() {
  document.getElementById('plaintext').value = '';
  document.getElementById('key').value = '';
  document.getElementById('mode').value = 'encrypt';
  document.getElementById('pt-error').style.display = 'none';
  document.getElementById('key-error').style.display = 'none';
  document.getElementById('plaintext').classList.remove('input-error');
  document.getElementById('key').classList.remove('input-error');
  document.getElementById('result-section').classList.remove('visible');
  document.getElementById('solution-wrapper').classList.add('hidden');
  document.getElementById('toggle-btn').innerHTML = '<span id="toggle-icon">▼</span> Tampilkan Solusi Penyelesaian';
  document.getElementById('solution-container').innerHTML = '';
}

// Input formatting: auto-limit length
document.addEventListener('DOMContentLoaded', () => {
  const ptInput = document.getElementById('plaintext');
  const keyInput = document.getElementById('key');

  ptInput.addEventListener('input', () => {
    ptInput.value = ptInput.value.replace(/[^01]/g, '').slice(0, 8);
    updateCounter('pt-counter', ptInput.value.length, 8);
  });

  keyInput.addEventListener('input', () => {
    keyInput.value = keyInput.value.replace(/[^01]/g, '').slice(0, 10);
    updateCounter('key-counter', keyInput.value.length, 10);
  });

  // Example buttons
  document.querySelectorAll('.example-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      ptInput.value = btn.dataset.pt;
      keyInput.value = btn.dataset.key;
      document.getElementById('mode').value = btn.dataset.mode;
      updateCounter('pt-counter', ptInput.value.length, 8);
      updateCounter('key-counter', keyInput.value.length, 10);
    });
  });

  // Animated particles
  createParticles();
});

function updateCounter(id, current, max) {
  const el = document.getElementById(id);
  if (el) {
    el.textContent = `${current}/${max}`;
    el.style.color = current === max ? 'var(--clr-accent)' : 'var(--clr-muted)';
  }
}

function createParticles() {
  const canvas = document.getElementById('particles');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  canvas.width = window.innerWidth;
  canvas.height = window.innerHeight;

  const particles = Array.from({ length: 40 }, () => ({
    x: Math.random() * canvas.width,
    y: Math.random() * canvas.height,
    size: Math.random() * 2 + 0.5,
    speedX: (Math.random() - 0.5) * 0.4,
    speedY: (Math.random() - 0.5) * 0.4,
    opacity: Math.random() * 0.4 + 0.1,
    char: Math.random() > 0.5 ? '1' : '0'
  }));

  function animate() {
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.font = '12px monospace';
    particles.forEach(p => {
      ctx.globalAlpha = p.opacity;
      ctx.fillStyle = '#00f5d4';
      ctx.fillText(p.char, p.x, p.y);
      p.x += p.speedX;
      p.y += p.speedY;
      if (p.x < 0) p.x = canvas.width;
      if (p.x > canvas.width) p.x = 0;
      if (p.y < 0) p.y = canvas.height;
      if (p.y > canvas.height) p.y = 0;
    });
    ctx.globalAlpha = 1;
    requestAnimationFrame(animate);
  }
  animate();

  window.addEventListener('resize', () => {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
  });
}
