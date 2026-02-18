import { useState, useEffect } from 'react'
import _sodium from 'libsodium-wrappers-sumo'

const API = import.meta.env.VITE_API_URL ?? 'http://localhost:8000'

// ---------------------------------------------------------------------------
// base64url helpers (no padding, URL-safe alphabet — matches Python b64e/b64d)
// ---------------------------------------------------------------------------
function b64encode(bytes) {
  let binary = ''
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '')
}

function b64decode(str) {
  const padded = str + '='.repeat((4 - (str.length % 4)) % 4)
  const binary = atob(padded.replace(/-/g, '+').replace(/_/g, '/'))
  return Uint8Array.from(binary, c => c.charCodeAt(0))
}

function shortFingerprint(bytes) {
  // First 6 chars of base64url encoding — for display only
  return b64encode(bytes).slice(0, 6)
}

// ---------------------------------------------------------------------------
// Main component
// ---------------------------------------------------------------------------
export default function App() {
  const [sodium, setSodium]   = useState(null)
  const [keyPair, setKeyPair] = useState(null)   // { pk: Uint8Array, sk: Uint8Array }
  const [password, setPassword] = useState('')
  const [records, setRecords]   = useState([])
  // phase: 'init' | 'needs_password' | 'loading' | 'ready' | 'error'
  const [phase, setPhase] = useState('init')
  const [error, setError] = useState(null)
  const [serverLostKey, setServerLostKey] = useState(false)

  // 1. Load libsodium WASM
  useEffect(() => {
    _sodium.ready.then(() => setSodium(_sodium))
  }, [])

  // 2. Once sodium is ready, check localStorage for a stored keypair
  useEffect(() => {
    if (!sodium) return
    const skStr = localStorage.getItem('demo_sk')
    const pkStr = localStorage.getItem('demo_pk')
    if (skStr && pkStr) {
      const kp = { sk: b64decode(skStr), pk: b64decode(pkStr) }
      setKeyPair(kp)
      fetchAndDecrypt(kp, sodium)
    } else {
      setPhase('needs_password')
    }
  }, [sodium]) // eslint-disable-line react-hooks/exhaustive-deps

  // ---------------------------------------------------------------------------
  // Fetch encrypted data from backend, then decrypt client-side
  // ---------------------------------------------------------------------------
  async function fetchAndDecrypt(kp, sod) {
    setPhase('loading')
    setError(null)
    try {
      const res  = await fetch(`${API}/api/data`)
      const data = await res.json()

      if (data.status === 'no_key') {
        // Server restarted and lost the stored public key — need to re-register
        setServerLostKey(true)
        setPhase('needs_password')
        return
      }

      const decrypted = data.items.map(item => {
        try {
          const ct = b64decode(item.encrypted_value)
          // SealedBox.open requires both pk and sk
          const pt = sod.crypto_box_seal_open(ct, kp.pk, kp.sk)
          return { id: item.id, label: item.label, value: sod.to_string(pt) }
        } catch {
          return { id: item.id, label: item.label, value: '[decryption failed]' }
        }
      })

      setRecords(decrypted)
      setServerLostKey(false)
      setPhase('ready')
    } catch (e) {
      setError('Network error: ' + e.message)
      setPhase('error')
    }
  }

  // ---------------------------------------------------------------------------
  // Handle password form submission
  // ---------------------------------------------------------------------------
  async function handleSubmit(e) {
    e.preventDefault()
    if (!password || !sodium) return

    setPhase('loading')
    setError(null)

    try {
      // Let React render the loading state before the blocking Argon2id call
      await new Promise(resolve => setTimeout(resolve, 30))

      // Step 1 — fetch the server-generated seed (used as Argon2id salt)
      const seedRes      = await fetch(`${API}/api/seed`)
      const { seed: seedB64 } = await seedRes.json()
      const seed         = b64decode(seedB64)           // 16 bytes — exactly crypto_pwhash_SALTBYTES

      // Step 2 — derive 32-byte NaCl seed via Argon2id (same params as Python)
      // This is the CPU-heavy step (~1-2 s with MODERATE settings)
      const naclSeed = sodium.crypto_pwhash(
        32,                                       // output length
        sodium.from_string(password),             // password bytes
        seed,                                     // salt (16 B)
        sodium.crypto_pwhash_OPSLIMIT_MODERATE,   // = 3  (matches PyNaCl)
        sodium.crypto_pwhash_MEMLIMIT_MODERATE,   // = 256 MB (matches PyNaCl)
        sodium.crypto_pwhash_ALG_ARGON2ID13,
      )

      // Step 3 — derive Curve25519 keypair deterministically from nacl seed
      const { publicKey: pk, privateKey: sk } = sodium.crypto_box_seed_keypair(naclSeed)

      // Step 4 — register public key with backend (backend will encrypt data with it)
      const pkRes = await fetch(`${API}/api/public-key`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ public_key: b64encode(pk) }),
      })
      if (!pkRes.ok) throw new Error('Failed to register public key with server')

      // Step 5 — persist keys locally (private key never leaves the browser)
      localStorage.setItem('demo_sk', b64encode(sk))
      localStorage.setItem('demo_pk', b64encode(pk))

      const kp = { pk, sk }
      setKeyPair(kp)
      setPassword('')

      // Step 6 — fetch and decrypt
      await fetchAndDecrypt(kp, sodium)

    } catch (e) {
      setError(e.message)
      setPhase('needs_password')
    }
  }

  // ---------------------------------------------------------------------------
  // Reset — clear local keys and server-side public key
  // ---------------------------------------------------------------------------
  function handleReset() {
    localStorage.removeItem('demo_sk')
    localStorage.removeItem('demo_pk')
    setKeyPair(null)
    setRecords([])
    setServerLostKey(false)
    fetch(`${API}/api/public-key`, { method: 'DELETE' }).catch(() => {})
    setPhase('needs_password')
  }

  // ---------------------------------------------------------------------------
  // Render
  // ---------------------------------------------------------------------------
  return (
    <div style={s.page}>
      <div style={s.container}>

        {/* Header */}
        <div style={s.header}>
          <h1 style={s.h1}>LibSodium E2E Demo</h1>
          <p style={s.lead}>
            Sensitive records are encrypted server-side using your Curve25519 public key
            (SealedBox / X25519 + XSalsa20-Poly1305). Your private key is derived
            deterministically from your password + a server seed via Argon2id and
            <strong> never leaves your browser</strong>.
          </p>
        </div>

        {/* Error banner */}
        {error && <div style={s.errorBox}>{error}</div>}

        {/* Loading libsodium */}
        {phase === 'init' && (
          <div style={s.card}>
            <Spinner />
            <span style={s.muted}>Loading libsodium WASM…</span>
          </div>
        )}

        {/* Password form */}
        {phase === 'needs_password' && (
          <div style={s.card}>
            <h2 style={s.h2}>Unlock Encrypted Data</h2>
            <p style={s.muted}>
              {serverLostKey
                ? 'The server was restarted and lost your public key. Re-enter your password to re-register.'
                : 'Enter a password. Your Curve25519 keypair will be derived deterministically via Argon2id. The private key stays in the browser.'}
            </p>
            <form onSubmit={handleSubmit} style={s.form}>
              <input
                type="password"
                value={password}
                onChange={e => setPassword(e.target.value)}
                placeholder="Password"
                style={s.input}
                autoFocus
              />
              <button type="submit" style={s.btn} disabled={!password}>
                Generate Keys &amp; Decrypt
              </button>
            </form>
          </div>
        )}

        {/* Deriving / decrypting spinner */}
        {phase === 'loading' && (
          <div style={{ ...s.card, display: 'flex', alignItems: 'center', gap: 12 }}>
            <Spinner />
            <span style={s.muted}>
              {keyPair ? 'Decrypting data…' : 'Deriving keys with Argon2id (may take a moment)…'}
            </span>
          </div>
        )}

        {/* Data view */}
        {phase === 'ready' && keyPair && (
          <>
            <div style={s.keyBar}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={s.dot} />
                <span>
                  Private key in browser &nbsp;·&nbsp;
                  Public key fingerprint:&nbsp;
                  <code style={s.code}>{shortFingerprint(keyPair.pk)}…</code>
                </span>
              </div>
              <button onClick={handleReset} style={s.resetBtn}>Reset</button>
            </div>

            <div style={s.grid}>
              {records.map(r => (
                <div key={r.id} style={s.row}>
                  <div style={s.rowLabel}>{r.label}</div>
                  <code style={s.rowValue}>{r.value}</code>
                </div>
              ))}
            </div>

            <KeyMatchTest sodium={sodium} />

            <div style={s.footer}>
              <FlowDiagram />
            </div>
          </>
        )}

        {/* Error state with retry */}
        {phase === 'error' && (
          <div style={s.card}>
            <p style={{ color: '#b91c1c', marginBottom: 12 }}>Could not load data.</p>
            <button onClick={() => keyPair && fetchAndDecrypt(keyPair, sodium)} style={s.btn}>
              Retry
            </button>
          </div>
        )}

      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// Key derivation cross-check panel
// ---------------------------------------------------------------------------
function KeyMatchTest({ sodium }) {
  const [password, setPassword] = useState('')
  const [seedInput, setSeedInput] = useState('')
  const [result, setResult]   = useState(null)   // null | { frontendPk, backendPk, match } | { error }
  const [loading, setLoading] = useState(false)

  async function fillSessionSeed() {
    const res = await fetch(`${API}/api/seed`)
    const { seed } = await res.json()
    setSeedInput(seed)
  }

  async function handleTest() {
    if (!password || !seedInput) return
    setLoading(true)
    setResult(null)
    try {
      // Give React a tick to paint the loading state before blocking Argon2id
      await new Promise(r => setTimeout(r, 30))

      const seed = b64decode(seedInput)

      // --- Frontend derivation ---
      const naclSeed = sodium.crypto_pwhash(
        32,
        sodium.from_string(password),
        seed,
        sodium.crypto_pwhash_OPSLIMIT_MODERATE,
        sodium.crypto_pwhash_MEMLIMIT_MODERATE,
        sodium.crypto_pwhash_ALG_ARGON2ID13,
      )
      const { publicKey: pk } = sodium.crypto_box_seed_keypair(naclSeed)
      const frontendPk = b64encode(pk)

      // --- Backend derivation (same algorithm, Python/PyNaCl) ---
      const res = await fetch(`${API}/api/test/keygen`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password, seed: seedInput }),
      })
      if (!res.ok) throw new Error(`Backend error: ${res.status}`)
      const data = await res.json()

      setResult({ frontendPk, backendPk: data.public_key, match: frontendPk === data.public_key })
    } catch (e) {
      setResult({ error: e.message })
    } finally {
      setLoading(false)
    }
  }

  const canRun = password && seedInput && !loading

  return (
    <div style={s.testCard}>
      <h3 style={s.h3}>Key Derivation Cross-Check</h3>
      <p style={s.muted}>
        Derive the same Curve25519 keypair independently on both sides
        (libsodium-wrappers in the browser, PyNaCl on the server) and compare
        the public keys byte-for-byte.
      </p>

      <div style={s.testRow}>
        <input
          type="text"
          value={password}
          onChange={e => setPassword(e.target.value)}
          placeholder="Password"
          style={{ ...s.input, flex: 1 }}
        />
        <input
          type="text"
          value={seedInput}
          onChange={e => setSeedInput(e.target.value)}
          placeholder="Seed (base64url, 16 B)"
          style={{ ...s.input, flex: 2, fontFamily: 'monospace', fontSize: 13 }}
        />
        <button onClick={fillSessionSeed} style={s.ghostBtn} title="Fill with current session seed">
          Use session seed
        </button>
        <button onClick={handleTest} style={s.btn} disabled={!canRun}>
          {loading ? 'Running…' : 'Run Test'}
        </button>
      </div>

      {result && (
        result.error
          ? <div style={s.errorBox}>{result.error}</div>
          : <div style={result.match ? s.matchBox : s.mismatchBox}>
              <div style={s.matchHeader}>
                {result.match ? '✓ Keys match' : '✗ Keys do not match'}
              </div>
              <div style={s.pkRow}>
                <span style={s.pkLabel}>Frontend (libsodium-wrappers)</span>
                <code style={s.pkValue}>{result.frontendPk}</code>
              </div>
              <div style={s.pkRow}>
                <span style={s.pkLabel}>Backend (PyNaCl)</span>
                <code style={s.pkValue}>{result.backendPk}</code>
              </div>
            </div>
      )}
    </div>
  )
}

// ---------------------------------------------------------------------------
// Small sub-components
// ---------------------------------------------------------------------------
function Spinner() {
  return (
    <div style={{
      width: 20, height: 20, border: '2px solid #e5e7eb',
      borderTopColor: '#1d4ed8', borderRadius: '50%',
      animation: 'spin 0.7s linear infinite',
      flexShrink: 0,
    }} />
  )
}

function FlowDiagram() {
  const box = (label, sub, color) => (
    <div style={{
      background: color, borderRadius: 8, padding: '10px 14px',
      fontSize: 12, textAlign: 'center', minWidth: 120,
    }}>
      <div style={{ fontWeight: 700 }}>{label}</div>
      {sub && <div style={{ color: '#555', marginTop: 2 }}>{sub}</div>}
    </div>
  )
  const arrow = () => <div style={{ fontSize: 18, color: '#9ca3af', lineHeight: 1 }}>→</div>

  return (
    <div>
      <div style={{ fontSize: 12, color: '#9ca3af', marginBottom: 8, textTransform: 'uppercase', letterSpacing: '0.05em' }}>
        Encryption flow
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
        {box('Password', 'browser', '#dbeafe')}
        {arrow()}
        {box('Argon2id', 'seed from server', '#ede9fe')}
        {arrow()}
        {box('keypair', 'Curve25519', '#fef9c3')}
        {arrow()}
        {box('public key', '→ backend', '#dcfce7')}
        {arrow()}
        {box('SealedBox', 'backend encrypts', '#ffedd5')}
        {arrow()}
        {box('decrypt', 'private key only', '#f0fdf4')}
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// Styles
// ---------------------------------------------------------------------------
const s = {
  page:      { minHeight: '100vh', padding: '40px 20px' },
  container: { maxWidth: 740, margin: '0 auto', fontFamily: 'system-ui, -apple-system, sans-serif' },
  header:    { marginBottom: 32 },
  h1:        { fontSize: 26, fontWeight: 700, marginBottom: 10, color: '#111827' },
  h2:        { fontSize: 18, fontWeight: 600, marginBottom: 8, color: '#111827' },
  lead:      { color: '#6b7280', lineHeight: 1.6, fontSize: 15 },
  muted:     { color: '#6b7280', fontSize: 14, lineHeight: 1.5 },
  errorBox:  {
    background: '#fef2f2', color: '#b91c1c',
    border: '1px solid #fecaca', borderRadius: 8,
    padding: '12px 16px', marginBottom: 16, fontSize: 14,
  },
  card: {
    background: '#fff', border: '1px solid #e5e7eb',
    borderRadius: 12, padding: '28px 32px', marginBottom: 20,
    display: 'flex', flexDirection: 'column', gap: 12,
  },
  form:  { display: 'flex', gap: 10, marginTop: 4 },
  input: {
    flex: 1, padding: '10px 14px', border: '1px solid #d1d5db',
    borderRadius: 8, fontSize: 15, outline: 'none',
  },
  btn: {
    padding: '10px 20px', background: '#1d4ed8', color: '#fff',
    border: 'none', borderRadius: 8, fontSize: 15, cursor: 'pointer',
    whiteSpace: 'nowrap',
  },
  keyBar: {
    display: 'flex', justifyContent: 'space-between', alignItems: 'center',
    background: '#f0fdf4', border: '1px solid #bbf7d0',
    borderRadius: 8, padding: '10px 16px', marginBottom: 16,
    fontSize: 13, color: '#15803d',
  },
  dot: {
    display: 'inline-block', width: 8, height: 8,
    borderRadius: '50%', background: '#16a34a',
  },
  code:  { fontFamily: 'monospace', fontSize: 13 },
  resetBtn: {
    padding: '4px 12px', background: 'transparent', color: '#6b7280',
    border: '1px solid #d1d5db', borderRadius: 6, cursor: 'pointer', fontSize: 13,
  },
  grid:  { display: 'flex', flexDirection: 'column', gap: 10, marginBottom: 24 },
  row: {
    background: '#fff', border: '1px solid #e5e7eb',
    borderRadius: 8, padding: '14px 20px',
  },
  rowLabel: {
    fontSize: 11, fontWeight: 700, color: '#9ca3af',
    textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: 5,
  },
  rowValue: { fontSize: 14, color: '#111827', fontFamily: 'monospace' },
  footer: {
    background: '#fff', border: '1px solid #e5e7eb',
    borderRadius: 8, padding: '16px 20px',
  },
  testCard: {
    background: '#fff', border: '1px solid #e5e7eb',
    borderRadius: 12, padding: '24px 28px', marginBottom: 20,
    display: 'flex', flexDirection: 'column', gap: 14,
  },
  h3:      { fontSize: 15, fontWeight: 600, color: '#111827', margin: 0 },
  testRow: { display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' },
  ghostBtn: {
    padding: '10px 14px', background: 'transparent', color: '#374151',
    border: '1px solid #d1d5db', borderRadius: 8, fontSize: 14,
    cursor: 'pointer', whiteSpace: 'nowrap',
  },
  matchBox: {
    background: '#f0fdf4', border: '1px solid #bbf7d0',
    borderRadius: 8, padding: '14px 18px', display: 'flex', flexDirection: 'column', gap: 10,
  },
  mismatchBox: {
    background: '#fef2f2', border: '1px solid #fecaca',
    borderRadius: 8, padding: '14px 18px', display: 'flex', flexDirection: 'column', gap: 10,
  },
  matchHeader: { fontWeight: 700, fontSize: 15 },
  pkRow:   { display: 'flex', flexDirection: 'column', gap: 3 },
  pkLabel: { fontSize: 11, fontWeight: 700, color: '#9ca3af', textTransform: 'uppercase', letterSpacing: '0.06em' },
  pkValue: { fontSize: 12, fontFamily: 'monospace', color: '#111827', wordBreak: 'break-all' },
}

// Inject spinner keyframes
const style = document.createElement('style')
style.textContent = '@keyframes spin { to { transform: rotate(360deg) } }'
document.head.appendChild(style)
