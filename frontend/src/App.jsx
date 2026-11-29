import React, { useEffect, useMemo, useRef, useState } from 'react'

const HOLDER_DEFAULTS = ['Ketua', 'Anggota 1', 'Anggota 2', 'Cadangan Luring', 'Brankas']
const prettySize = (bytes = 0) => bytes < 1024 * 1024 ? `${(bytes / 1024).toFixed(1)} KB` : `${(bytes / 1024 / 1024).toFixed(2)} MB`

export default function App() {
  const [file, setFile] = useState(null)
  const [dragging, setDragging] = useState(false)
  const [encrypting, setEncrypting] = useState(false)
  const [result, setResult] = useState(null)
  const [documents, setDocuments] = useState([])
  const [selectedDocId, setSelectedDocId] = useState('')
  const [shares, setShares] = useState([])
  const [holderLabels, setHolderLabels] = useState(HOLDER_DEFAULTS)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [verification, setVerification] = useState(null)
  const [apiToken, setApiToken] = useState('')
  const [tokenDraft, setTokenDraft] = useState('')
  const [authRequired, setAuthRequired] = useState(false)
  const [authError, setAuthError] = useState('')
  const shareInput = useRef(null)
  const quorum = useMemo(() => new Set(shares.map(s => s.share_index)).size, [shares])

  const apiFetch = async (path, options = {}) => {
    const headers = new Headers(options.headers || {})
    if (apiToken) headers.set('Authorization', `Bearer ${apiToken}`)
    const response = await fetch(path, { ...options, headers })
    if (response.status === 401) setAuthRequired(true)
    return response
  }
  const fetchDocuments = async () => {
    try { const response = await apiFetch('/api/v1/documents'); if (response.ok) setDocuments((await response.json()).documents || []) } catch { /* API belum aktif */ }
  }
  useEffect(() => { fetchDocuments() }, [])

  const connectWithToken = async (event) => {
    event.preventDefault(); setAuthError('')
    try {
      const response = await fetch('/api/v1/documents', { headers: { Authorization: `Bearer ${tokenDraft}` } })
      if (!response.ok) throw new Error('Token ditolak. Periksa kredensial dengan administrator.')
      const data = await response.json()
      setApiToken(tokenDraft); setDocuments(data.documents || []); setAuthRequired(false); setTokenDraft('')
    } catch (err) { setAuthError(err.message) }
  }

  const encrypt = async (event) => {
    event.preventDefault()
    if (!file) return
    setEncrypting(true); setError(''); setResult(null); setVerification(null)
    try {
      const form = new FormData(); form.append('file', file)
      const response = await apiFetch('/api/v1/encrypt', { method: 'POST', body: form })
      const data = await response.json()
      if (!response.ok) throw new Error(data.detail || 'Enkripsi gagal.')
      setResult(data); setSelectedDocId(data.doc_id); await fetchDocuments()
    } catch (err) { setError(err.message) } finally { setEncrypting(false) }
  }

  const download = (name, blob) => {
    const url = URL.createObjectURL(blob); const anchor = document.createElement('a')
    anchor.href = url; anchor.download = name; anchor.click(); setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  const downloadShare = (share) => {
    const labeled = { ...share, holder_label: holderLabels[share.share_index - 1] }
    download(`amanah_${share.doc_id.slice(0, 8)}_share_${share.share_index}.share`, new Blob([JSON.stringify(labeled, null, 2)], { type: 'application/json' }))
  }
  const loadShares = async (files) => {
    setError(''); setVerification(null)
    const parsed = []
    for (const item of Array.from(files || [])) {
      try { parsed.push(JSON.parse(await item.text())) } catch { setError(`Berkas ${item.name} bukan format .share yang valid.`) }
    }
    setShares(parsed)
  }
  const recover = async (event) => {
    event?.preventDefault(); setBusy(true); setError(''); setVerification({ state: 'checking' })
    try {
      const response = await apiFetch('/api/v1/recover', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ doc_id: selectedDocId, shares }) })
      if (!response.ok) {
        const body = await response.json(); const detail = body.detail || 'Pemulihan gagal.'
        setVerification({ state: 'rejected', message: detail, invalidTag: detail.includes('InvalidTag') })
        throw new Error(detail)
      }
      const originalHash = response.headers.get('X-SHA256-Original')
      const recoveredHash = response.headers.get('X-SHA256-Recovered')
      const disposition = response.headers.get('Content-Disposition') || ''
      const match = disposition.match(/filename\*=UTF-8''([^;]+)/)
      const filename = match ? decodeURIComponent(match[1]) : 'dokumen_pulih'
      download(filename, await response.blob())
      setVerification({ state: 'verified', filename, nonce: result?.nonce_hex || documents.find(d => d.doc_id === selectedDocId)?.nonce_hex,
        tag: result?.auth_tag_hex || documents.find(d => d.doc_id === selectedDocId)?.auth_tag_hex,
        originalHash, recoveredHash, elapsed: response.headers.get('X-Process-Time-Ms') })
    } catch (err) { setError(err.message) } finally { setBusy(false) }
  }
  const simulateTamper = async () => {
    if (!selectedDocId || quorum < 3) return
    setBusy(true); setError('')
    try {
      const response = await apiFetch(`/api/v1/demo/tamper/${selectedDocId}`, { method: 'POST' })
      if (!response.ok) throw new Error((await response.json()).detail || 'Simulasi tampering gagal.')
      setVerification({ state: 'tampered', message: '1 byte ciphertext diubah. Memeriksa penolakan AES-GCM…' })
      try { await recover() } finally {
        const restored = await apiFetch(`/api/v1/demo/restore/${selectedDocId}`, { method: 'POST' })
        if (!restored.ok) throw new Error('Ciphertext gagal dipulihkan setelah simulasi demo.')
      }
    } catch (err) { setError(err.message) } finally { setBusy(false) }
  }

  return <div className="app-shell">
    {authRequired && <div className="auth-overlay"><form className="auth-card" onSubmit={connectWithToken}><span className="auth-mark">⌑</span><span className="eyebrow">AMANAH VAULT · AKSES TERLINDUNGI</span><h2>Verifikasi akses</h2><p>Masukkan token akses yang diberikan administrator. Token hanya disimpan di memori tab ini.</p><label htmlFor="api-token">TOKEN AKSES</label><input id="api-token" type="password" autoComplete="off" value={tokenDraft} onChange={e => setTokenDraft(e.target.value)} required/><button className="primary-button" type="submit">Hubungkan ke vault <span>→</span></button>{authError && <div className="error-banner">{authError}</div>}</form></div>}
    <header className="topbar"><a className="brand" href="#top"><span className="brand-mark">A</span><span>AMANAH<span className="brand-light"> Vault</span><small>DOCUMENT SECURITY</small></span></a><div className="top-meta"><span className="live-dot"/> Sistem siap <span className="top-separator">•</span> AES-256-GCM <span className="top-separator">•</span> Shamir 3-of-5</div></header>
    <main id="top" className="page-wrap">
      <section className="hero"><div><span className="eyebrow">CAPSTONE UM 2026 · SECURE DOCUMENT WORKSPACE</span><h1>Keamanan dokumen,<br/><em>di tangan yang tepat.</em></h1><p>Enkripsi dokumen dengan AES-256-GCM. Bagikan pemulihan kunci melalui skema Shamir 3-dari-5.</p></div><div className="hero-seal"><span>256</span><small>BIT ENCRYPTION</small><div className="seal-lock">⌑</div></div></section>
      <div className="workspace-heading"><div><span className="eyebrow">RUANG KERJA</span><h2>Perlindungan &amp; pemulihan</h2></div><span className="secure-chip"><span className="live-dot"/> TERLINDUNGI</span></div>
      <div className="workspace-grid">
        <section className="panel protection"><div className="panel-heading"><span className="step-number">01</span><div><h3>Lindungi dokumen</h3><p>Enkripsi dan distribusikan 5 share pemulihan.</p></div><span className="panel-icon">↥</span></div>
          <form onSubmit={encrypt}><label className={`dropzone ${dragging ? 'is-dragging' : ''}`} onDragOver={e => { e.preventDefault(); setDragging(true) }} onDragLeave={() => setDragging(false)} onDrop={e => { e.preventDefault(); setDragging(false); setFile(e.dataTransfer.files?.[0] || null) }}>
            <input type="file" accept=".pdf,.docx,.xlsx,.txt,.jpg,.jpeg,.png" onChange={e => setFile(e.target.files?.[0] || null)}/><span className="upload-icon">↑</span><strong>{file ? file.name : 'Tarik dokumen ke sini'}</strong><span>{file ? `${prettySize(file.size)} · siap dienkripsi` : 'atau klik untuk memilih berkas'}</span><small>PDF · DOCX · XLSX · TXT · JPG · PNG <b>MAKS. 50 MB</b></small>
          </label><div className="crypto-strip"><div><span className="strip-symbol">◈</span><span><b>AES-256-GCM</b><small>Authenticated encryption</small></span></div><span className="strip-divider"/><div><span className="strip-symbol">⊞</span><span><b>SHAMIR 3-OF-5</b><small>Threshold key recovery</small></span></div></div>
            <button className="primary-button" disabled={!file || encrypting}>{encrypting ? 'Mengenkripsi…' : 'Enkripsi & buat 5 share'}<span>→</span></button></form>
          {error && <div className="error-banner">{error}</div>}
          {result && <div className="share-result"><div className="result-title"><span className="check-icon">✓</span><div><b>Dokumen berhasil diamankan</b><small>ID {result.doc_id} · {prettySize(result.file_size)}</small></div></div><div className="eval-metrics"><div><span>UKURAN ASLI</span><b>{result.file_size.toLocaleString('id-ID')} byte</b></div><div><span>CIPHERTEXT (.ENC)</span><b>{result.ciphertext_size.toLocaleString('id-ID')} byte (selisih {result.ciphertext_size - result.file_size} B)</b></div><div><span>WAKTU ENKRIPSI</span><b>{result.encrypt_time_ms ?? '—'} ms</b></div></div><p className="distribution-note">Unduh dan serahkan setiap share hanya kepada pemegang yang ditentukan.</p><div className="share-labels">{result.shares.map(s => <div className="share-row" key={s.share_index}><div className="share-badge">{s.share_index}</div><div className="share-who"><b>Share #{s.share_index}</b><select aria-label={`Pemegang Share ${s.share_index}`} value={holderLabels[s.share_index - 1]} onChange={e => setHolderLabels(holderLabels.map((v, i) => i === s.share_index - 1 ? e.target.value : v))}>{HOLDER_DEFAULTS.map(label => <option key={label}>{label}</option>)}</select></div><button type="button" className="icon-button" title="Unduh share" onClick={() => downloadShare(s)}>↓</button></div>)}</div></div>}
        </section>

        <section className="panel recovery"><div className="panel-heading"><span className="step-number">02</span><div><h3>Pulihkan dokumen</h3><p>Masukkan minimal 3 share valid untuk membuka.</p></div><span className="panel-icon">⌑</span></div>
          <label className="field-label">DOKUMEN TERENKRIPSI</label><div className="document-select"><span>▤</span><select value={selectedDocId} onChange={e => { setSelectedDocId(e.target.value); setVerification(null) }}><option value="">Pilih dokumen dari vault</option>{documents.map(doc => <option key={doc.doc_id} value={doc.doc_id}>{doc.original_filename} · {prettySize(doc.file_size)}</option>)}</select><button type="button" className="refresh-button" title="Muat ulang daftar" onClick={fetchDocuments}>↻</button></div>
          <div className="document-list"><div className="list-caption">DOKUMEN DALAM VAULT <span>{documents.length.toString().padStart(2, '0')}</span></div>{documents.length ? documents.slice(0, 4).map(doc => <button type="button" className={`document-row ${selectedDocId === doc.doc_id ? 'selected' : ''}`} key={doc.doc_id} onClick={() => { setSelectedDocId(doc.doc_id); setVerification(null) }}><span className="file-icon">▤</span><span className="file-info"><b>{doc.original_filename}</b><small>{prettySize(doc.file_size)} <i>·</i> {new Date(doc.created_at).toLocaleDateString('id-ID')}</small></span><span className="vault-lock">⌑</span></button>) : <div className="empty-state">Belum ada dokumen terenkripsi.</div>}</div>
          <label className="field-label share-label-caption">BERKAS SHARE PEMULIHAN <span>.SHARE / JSON</span></label><input ref={shareInput} className="hidden-input" type="file" multiple accept=".share,.json" onChange={e => loadShares(e.target.files)}/><button type="button" className="share-drop" onClick={() => shareInput.current?.click()}><span className="share-upload-icon">＋</span><span><b>{shares.length ? `${shares.length} share dimuat` : 'Pilih berkas share'}</b><small>Anda juga dapat memilih beberapa berkas sekaligus</small></span><span className="browse-link">TELUSURI</span></button>
          <div className="quorum"><div><span>STATUS KUORUM</span><b className={quorum >= 3 ? 'quorum-ready' : ''}>{quorum} <small>/ 3 share minimum</small></b></div><div className="quorum-dots">{[0,1,2,3,4].map(i => <span key={i} className={i < quorum ? 'filled' : ''}/>)}</div><small>{quorum >= 3 ? 'Kuorum terpenuhi · siap dipulihkan' : `Tambahkan ${Math.max(0, 3 - quorum)} share lagi untuk membuka`}</small></div>
          <button className="primary-button recover-button" type="button" onClick={recover} disabled={!selectedDocId || busy}>{busy ? 'Memverifikasi…' : 'Verifikasi & pulihkan'}<span>→</span></button>
          <button className="tamper-button" type="button" disabled={!selectedDocId || quorum < 3 || busy} onClick={simulateTamper}><span>⚡</span> Simulasi Tampering 1 Byte (.enc)</button>
        </section>
      </div>
      <section className="verification-panel"><div className="verification-head"><div><span className="eyebrow">INTEGRITY MONITOR</span><h3>Log verifikasi kriptografi</h3></div><span className={`monitor-state ${verification?.state === 'rejected' ? 'state-error' : verification?.state === 'verified' ? 'state-ok' : ''}`}><i/>{verification?.state === 'rejected' ? (verification?.invalidTag ? 'TAMPERING TERDETEKSI' : 'PEMULIHAN DITOLAK') : verification?.state === 'verified' ? 'INTEGRITAS TERVERIFIKASI' : 'MENUNGGU VERIFIKASI'}</span></div>
        <div className="log-grid"><div className="log-item"><span>NONCE <small>96-BIT</small></span><code>{verification?.nonce || result?.nonce_hex || '—'}</code></div><div className="log-item"><span>AUTH TAG <small>128-BIT</small></span><code>{verification?.tag || result?.auth_tag_hex || '—'}</code></div><div className="log-item digest-item"><span>SHA-256 ASLI</span><code>{verification?.originalHash || result?.sha256_original || 'Menunggu hasil enkripsi'}</code></div><div className="log-item digest-item"><span>SHA-256 HASIL PEMULIHAN</span><code>{verification?.recoveredHash || (verification?.state === 'rejected' ? 'Tidak tersedia · dekripsi ditolak' : 'Menunggu pemulihan')}</code></div></div>
        <div className={`log-message ${verification?.state === 'rejected' ? 'log-error' : verification?.state === 'verified' ? 'log-success' : ''}`}><span>{verification?.state === 'rejected' ? '×' : verification?.state === 'verified' ? '✓' : '◷'}</span>{verification?.state === 'rejected' ? <>{verification.invalidTag ? 'InvalidTag — AES-256-GCM menolak ciphertext yang dimodifikasi.' : verification.message}</> : verification?.state === 'verified' ? <>Auth Tag valid · digest SHA-256 {verification.originalHash === verification.recoveredHash ? 'cocok' : 'tidak cocok'} · selesai {verification.elapsed} ms</> : verification?.state === 'tampered' ? verification.message : 'Belum ada aktivitas. Hasil enkripsi dan pemulihan akan tercatat di sini.'}</div>
      </section>
      <footer><span>AMANAH VAULT <i>·</i> CAPSTONE UM 2026</span><span>DATA ANDA DILINDUNGI DENGAN ENKRIPSI TERUJI</span></footer>
    </main>
  </div>
}
