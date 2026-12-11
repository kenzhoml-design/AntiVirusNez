'use strict';

const form = document.querySelector('#scan-form');
const urlInput = document.querySelector('#url-input');
const consentCheck = document.querySelector('#consent-check');
const scanButton = document.querySelector('#scan-button');
const buttonText = scanButton.querySelector('.button-text');
const resultSection = document.querySelector('#result-section');
const resultCard = document.querySelector('#result-card');
const resultIcon = document.querySelector('#result-icon');
const resultLabel = document.querySelector('#result-label');
const resultTitle = document.querySelector('#result-title');
const resultDescription = document.querySelector('#result-description');
const scannedUrl = document.querySelector('#scanned-url');
const resultTime = document.querySelector('#result-time');
const analysisState = document.querySelector('#analysis-state');
const checkList = document.querySelector('#check-list');
const detectionsPanel = document.querySelector('#detections-panel');
const detectionsBody = document.querySelector('#detections-body');
const detectionCount = document.querySelector('#detection-count');
const pendingPanel = document.querySelector('#pending-panel');
const refreshButton = document.querySelector('#refresh-button');

let currentAnalysisId = null;
let currentUrl = '';

function normalizeInput(value) {
  const trimmed = value.trim();
  if (!trimmed) return '';
  return /^[a-zA-Z][a-zA-Z\d+.-]*:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`;
}

function setBusy(busy, label = 'SCAN LINK') {
  scanButton.disabled = busy;
  buttonText.textContent = busy ? label : 'SCAN LINK';
}

function showError(message) {
  resultSection.hidden = false;
  resultCard.className = 'result-card danger';
  resultIcon.textContent = '!';
  resultLabel.textContent = 'SCAN TIDAK DAPAT DILANJUTKAN';
  resultTitle.textContent = 'Pemeriksaan gagal';
  resultDescription.textContent = message;
  scannedUrl.textContent = currentUrl;
  resultTime.textContent = new Date().toLocaleString('id-ID');
  document.querySelector('#stats-grid').hidden = true;
  document.querySelector('.checks-panel').hidden = true;
  detectionsPanel.hidden = true;
  pendingPanel.hidden = true;
  resultSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

async function postJson(endpoint, payload) {
  const response = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  let data = {};
  try { data = await response.json(); } catch { /* handled below */ }
  if (!response.ok && response.status !== 202) {
    const error = new Error(data.error || `Permintaan gagal (HTTP ${response.status}).`);
    error.status = response.status;
    throw error;
  }
  return data;
}

function addCheck(text, state, statusText) {
  const item = document.createElement('div');
  item.className = 'check-item';
  const symbol = document.createElement('span');
  symbol.className = `check-symbol${state === 'bad' ? ' bad' : state === 'warn' ? ' warn' : ''}`;
  symbol.textContent = state === 'bad' ? '!' : state === 'warn' ? '!' : '✓';
  const label = document.createElement('span');
  label.textContent = text;
  const status = document.createElement('span');
  status.className = 'check-status';
  status.textContent = statusText;
  item.append(symbol, label, status);
  checkList.append(item);
}

function renderDetections(items) {
  detectionsBody.replaceChildren();
  const safeItems = Array.isArray(items) ? items : [];
  if (!safeItems.length) {
    detectionsPanel.hidden = true;
    return;
  }
  detectionsPanel.hidden = false;
  detectionCount.textContent = `${safeItems.length} HASIL`;
  for (const detection of safeItems) {
    const row = document.createElement('tr');
    const engineCell = document.createElement('td');
    engineCell.textContent = detection.engine || 'Mesin tidak diketahui';
    const categoryCell = document.createElement('td');
    const tag = document.createElement('span');
    tag.className = `category-tag${detection.category === 'suspicious' ? ' suspicious' : ''}`;
    tag.textContent = detection.category === 'suspicious' ? 'SUSPICIOUS' : 'MALICIOUS';
    categoryCell.append(tag);
    const resultCell = document.createElement('td');
    resultCell.textContent = detection.result || '—';
    row.append(engineCell, categoryCell, resultCell);
    detectionsBody.append(row);
  }
}

function renderPending(data) {
  resultSection.hidden = false;
  resultCard.className = 'result-card warning';
  resultIcon.textContent = '…';
  resultLabel.textContent = 'ANALISIS BERJALAN';
  resultTitle.textContent = 'Tautan sedang diperiksa';
  resultDescription.textContent = data.message || 'VirusTotal sedang memproses tautan ini. Hasil akhir belum tersedia.';
  scannedUrl.textContent = currentUrl;
  resultTime.textContent = new Date().toLocaleString('id-ID');
  document.querySelector('#stats-grid').hidden = true;
  document.querySelector('.checks-panel').hidden = false;
  analysisState.textContent = 'DIPROSES';
  checkList.replaceChildren();
  addCheck('Format URL valid', 'ok', 'VALID');
  addCheck('Tautan diterima VirusTotal', 'ok', 'TERKIRIM');
  addCheck('Analisis keamanan', 'warn', 'MENUNGGU');
  detectionsPanel.hidden = true;
  pendingPanel.hidden = false;
  refreshButton.disabled = false;
  resultSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function renderCompleted(data) {
  const stats = data.stats || {};
  const malicious = Number(stats.malicious || 0);
  const suspicious = Number(stats.suspicious || 0);
  const isMalicious = malicious > 0;
  const isSuspicious = !isMalicious && suspicious > 0;

  resultSection.hidden = false;
  resultCard.className = `result-card${isMalicious ? ' danger' : isSuspicious ? ' warning' : ''}`;
  resultIcon.textContent = isMalicious ? '!' : isSuspicious ? '!' : '✓';
  resultLabel.textContent = isMalicious ? 'PERINGATAN KEAMANAN' : isSuspicious ? 'PERLU DIWASPADAI' : 'PEMERIKSAAN SELESAI';
  resultTitle.textContent = isMalicious ? 'Terdeteksi berbahaya' : isSuspicious ? 'Ada indikasi mencurigakan' : 'Tidak ditemukan deteksi berbahaya';
  resultDescription.textContent = isMalicious
    ? `${malicious} mesin keamanan menandai URL ini sebagai malicious. Sebaiknya jangan buka tautan ini.`
    : isSuspicious
      ? `${suspicious} mesin keamanan menandai URL ini sebagai suspicious. Berhati-hatilah dan jangan masukkan data pribadi.`
      : 'Mesin yang memberikan verdict tidak menemukan deteksi malicious atau suspicious. Ini bukan jaminan bahwa situs 100% aman.';
  scannedUrl.textContent = currentUrl;
  resultTime.textContent = new Date().toLocaleString('id-ID');

  document.querySelector('#stats-grid').hidden = false;
  document.querySelector('#stat-malicious').textContent = malicious;
  document.querySelector('#stat-suspicious').textContent = suspicious;
  document.querySelector('#stat-undetected').textContent = Number(stats.undetected || 0);
  document.querySelector('#stat-harmless').textContent = Number(stats.harmless || 0);

  document.querySelector('.checks-panel').hidden = false;
  analysisState.textContent = 'SELESAI';
  checkList.replaceChildren();
  addCheck('Format URL valid', 'ok', 'VALID');
  addCheck('Analisis VirusTotal selesai', 'ok', 'SELESAI');
  if (isMalicious) addCheck('Tidak ada deteksi berbahaya', 'bad', `${malicious} DETEKSI`);
  else if (isSuspicious) addCheck('Tidak ada indikasi mencurigakan', 'warn', `${suspicious} DETEKSI`);
  else addCheck('Tidak ada deteksi malicious / suspicious', 'ok', 'TIDAK TERDETEKSI');

  renderDetections(data.detections);
  pendingPanel.hidden = true;
  resultSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  const url = normalizeInput(urlInput.value);
  if (!url) {
    urlInput.focus();
    showError('Masukkan URL terlebih dahulu.');
    return;
  }
  if (!consentCheck.checked) {
    showError('Centang persetujuan privasi terlebih dahulu. URL yang dikirim akan dibagikan kepada VirusTotal.');
    consentCheck.focus();
    return;
  }

  currentUrl = url;
  currentAnalysisId = null;
  pendingPanel.hidden = true;
  detectionsPanel.hidden = true;
  resultSection.hidden = false;
  document.querySelector('#stats-grid').hidden = true;
  document.querySelector('.checks-panel').hidden = true;
  resultCard.className = 'result-card warning';
  resultIcon.textContent = '…';
  resultLabel.textContent = 'MENGHUBUNGI MESIN SCAN';
  resultTitle.textContent = 'Sedang memeriksa tautan';
  resultDescription.textContent = 'Tautan dikirim ke VirusTotal. Proses analisis dapat memerlukan beberapa saat.';
  scannedUrl.textContent = currentUrl;
  resultSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
  setBusy(true, 'SCANNING...');

  try {
    const data = await postJson('/api/scan', { url });
    currentAnalysisId = data.analysisId || null;
    if (data.status !== 'completed') renderPending(data);
    else renderCompleted(data);
  } catch (error) {
    showError(error.message);
  } finally {
    setBusy(false);
  }
});

refreshButton.addEventListener('click', async () => {
  if (!currentAnalysisId) return;
  refreshButton.disabled = true;
  refreshButton.textContent = 'MEMERIKSA...';
  try {
    const data = await postJson('/api/status', { analysisId: currentAnalysisId });
    if (data.status === 'completed') renderCompleted(data);
    else renderPending(data);
  } catch (error) {
    const message = error.message;
    renderPending({ message });
  } finally {
    refreshButton.disabled = false;
    refreshButton.innerHTML = 'PERIKSA STATUS <span>↻</span>';
  }
});
