// shared.js — the parts of the browser surface that MORE THAN ONE page needs.
//
// Two pages now read HashMark records in a browser:
//
//   /inspect/ — the developer inspector. Classifies anything you paste, renders
//               every field a Glyph script can carry, and shows a mark's verdict
//               inside that.
//   /verify/  — the public one. One input, four questions, plain language, for a
//               stranger who was handed a transaction id and no context.
//
// They render COMPLETELY differently and that is the point: one is a diagnostic,
// the other is an evidence page. What they must NOT differ on is anything a reader
// could check one against the other — so everything in that category lives here,
// once, and both pages read it:
//
//   * the RUNTIME boot — manifest, SHA-256 pinning, Pyodide, the pyrxd wheel, glue.py;
//   * the ELECTRUMX wire — the socket loop and every guard on it;
//   * `stripControlChars` — the sanitiser for strings that never cross the Python bridge;
//   * `verdictClass` — the status word → colour mapping, which is the only place
//     either page decides what colour a verdict is painted;
//   * `hashFileWithRecordAlgorithm` — hashing a chosen file with the algorithm the
//     RECORD names, and handing the comparison to Python.
//
// NOTHING HERE DECIDES WHAT A VERDICT MEANS. Every sentence a reader acts on comes
// out of `pyrxd.glyph._inspect_core` through `glue.py` — the same code `pyrxd glyph
// inspect` and `pyrxd verify` print from. This file carries values and paints them.
//
// LOADING CONTRACT — read before moving anything in this file.
//
// This is a CLASSIC script, not a module, and every top-level `function` and `const`
// below is therefore reachable by name from the page script that loads after it (and
// from the Node `vm` harnesses in tests/web/, which load this file and then the page's
// file into one context). Both index.html files load it FIRST, with a plain
// `<script src="…/shared.js"></script>`; a classic script runs before any deferred
// module, so the bindings exist by the time a page script's top level runs.
//
// If this ever becomes an ES module, every harness under tests/web/ that loads this
// file breaks at once, and each says so in its own named error rather than silently
// testing nothing. Deliberately not a COUNT here: a number in a comment is recomputed
// by nobody, and the one this sentence used to carry was already wrong one commit
// after it was written. `grep -l shared.js tests/web/*.mjs` is the answer.

"use strict";

// ---------------------------------------------------------------------
// Constants shared by both pages
// ---------------------------------------------------------------------

// ElectrumX WebSocket endpoint. Hard-coded to the one URL both pages' CSP
// whitelists in ``connect-src``. Changing this also requires updating the
// CSP meta-tag in BOTH index.html files — and, because a HashMark v2
// signature covers the chain's genesis hash, `glue.py`'s `_PAGE_NETWORK`
// with it. The same bytes on another chain verify against a different key,
// so an endpoint change without a network change makes every page here
// report attestations against the wrong chain.
//
// electrumx2 is radiant4people's other hostname (pyrxd.network.registry lists both under
// one operator). As measured on 2026-12-24, electrumx.radiant4people.com presents a
// certificate (valid from 2026-12-16) that covers only electrumx2.radiant4people.com and
// *.electrumx2.radiant4people.com, so a browser refuses the old host.
const ELECTRUMX_WSS_URL = "wss://electrumx2.radiant4people.com:50022";

// Per-fetch timeout. Real ElectrumX servers respond in <1s; 10 seconds
// is generous and bounds the worst case where the connection succeeds
// but the server hangs without responding.
const FETCH_TIMEOUT_MS = 10_000;

// Hard cap on a fetched transaction's hex length. Mirrors the cap
// glue.py applies on the Python side (8 MB hex = 4 MB binary, the
// Radiant policy maximum). Clipping in JS too means a hostile server
// can't make us spend memory holding a multi-gigabyte response while
// the Python guard rejects it.
const MAX_FETCHED_TX_HEX_LEN = 8_000_000;

// Refuse to read a file bigger than this into memory. `crypto.subtle.digest` has no
// streaming form, so the whole file has to be resident; a multi-gigabyte pick would
// take the tab down instead of answering.
const MAX_FILE_CHECK_BYTES = 256 * 1024 * 1024;

// Pyodide's CDN base. It must name the SAME version as the SRI-pinned <script> tags
// in both index.html files, or a page fetches a matching pyodide.js and then pulls its
// WASM and stdlib from a different release. `scripts/refresh-pyodide.sh` updates all
// three and refuses to write a file its pattern did not match;
// `test_facade_smoke.py` derives the set of files that pin a version and checks both
// that the script covers every one and that they currently agree.
const PYODIDE_INDEX_URL = "https://cdn.jsdelivr.net/pyodide/v0.26.4/full/";

// ---------------------------------------------------------------------
// Manifest / integrity
// ---------------------------------------------------------------------

// Validate a filename field from manifest.json is a bare basename
// — not an absolute URL, not a path traversal, not a scheme. Defends
// against an attacker-poisoned manifest redirecting wheel installs
// to a CSP-allowed origin (e.g. PyPI hosts) where they've staged a
// hostile wheel.
//
// LOAD-BEARING INVARIANT: this function's regex is also the only
// guard between manifest.{wheel,cbor2_wheel} and:
//   - ``new URL(value, wheelsBase)``  — absolute-URL escape
//   - ``"/tmp/" + value``             — Pyodide FS path-traversal escape
//   - ``"emfs:/tmp/" + value``        — Python-string interpolation
//     into ``runPythonAsync(`...`)``
// If the alphabet is ever widened to include ``/`` ``\`` ``:`` ``"`` ``\``
// ``$``, EACH of those sinks becomes a vulnerability simultaneously.
// Audit findings HIGH-1, NEW-1, NEW-2, NEW-5.
function _assertSafeBasename(value, fieldName) {
  if (typeof value !== "string" || !value) {
    throw new Error(`manifest.${fieldName} missing or empty`);
  }
  // Reject any character that could change URL resolution or escape
  // a string-concatenated path: ``/`` and ``\\`` for path traversal,
  // ``:`` to defeat scheme prefixes (``data:``, ``https:``), ``?``
  // and ``#`` for query / fragment tricks, ``"`` and ``\\`` to escape
  // Python-string interpolation. Allowed alphabet matches the
  // wheel-filename convention: ``pyrxd-0.3.0-py3-none-any.whl``.
  if (!/^[A-Za-z0-9._-]+$/.test(value)) {
    throw new Error(
      `manifest.${fieldName}=${JSON.stringify(value)} is not a bare ` +
      `filename (allowed: alphanumerics, '.', '-', '_'). This is a ` +
      `defence against a poisoned manifest redirecting installs ` +
      `off-origin.`
    );
  }
  // Explicit reject of dot-only names: ``.`` resolves to the current
  // directory under ``new URL`` and ``..`` to the parent. Fail-closed
  // here rather than relying on the downstream SHA-256 check to catch
  // a directory-listing fetch — defence in depth, audit finding NEW-1.
  if (/^\.+$/.test(value)) {
    throw new Error(
      `manifest.${fieldName}=${JSON.stringify(value)} is a dot-only ` +
      `path; rejecting to prevent directory traversal.`
    );
  }
}

// Validate a SHA-256 field from manifest.json is exactly 64 lowercase
// hex characters. Anything else is a deploy bug — better to fail loud
// than silently accept and skip the verify step downstream.
function _assertHexSha256(value, fieldName) {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) {
    throw new Error(
      `manifest.${fieldName} must be 64 lowercase hex chars (SHA-256), ` +
      `got ${JSON.stringify(value)}`
    );
  }
}

async function loadManifest(manifestUrl) {
  let manifest;
  try {
    const resp = await fetch(manifestUrl, { cache: "no-cache" });
    if (!resp.ok) {
      throw new Error(`manifest HTTP ${resp.status}`);
    }
    manifest = await resp.json();
  } catch (err) {
    throw new Error(
      `Could not load wheel manifest from ${manifestUrl}: ${err.message}. ` +
      `This usually means the docs CI step that builds the wheel failed.`
    );
  }
  // Validate the manifest fields the boot path will trust. If the
  // deploy ever produces a malformed or hostile manifest, fail closed
  // here rather than at the Python install step (where the failure
  // mode is harder to diagnose).
  _assertSafeBasename(manifest.wheel, "wheel");
  _assertHexSha256(manifest.wheel_sha256, "wheel_sha256");
  _assertSafeBasename(manifest.cbor2_wheel, "cbor2_wheel");
  _assertHexSha256(manifest.cbor2_sha256, "cbor2_sha256");
  _assertHexSha256(manifest.glue_sha256, "glue_sha256");
  // THE CURVE DIGESTS ARE VALIDATED HERE, LOUDLY, and not left to fail inside
  // `installSignatureBackend`. That function swallows everything by design so a
  // missing curve can never produce a verdict — which means a manifest with no
  // digest for the curve would silently turn signature checking off for every
  // visitor and look completely normal. A broken docs build gets a page that
  // refuses to start and is fixed the same day; a page quietly reporting "not
  // checked" on every mark is the failure that sits for a year.
  _assertHexSha256(manifest.curve_sha256, "curve_sha256");
  _assertHexSha256(manifest.curve_bridge_sha256, "curve_bridge_sha256");
  return manifest;
}

// Fetch a same-origin URL, verify its SHA-256 against the expected
// hex digest, return the bytes. The caller must USE THE RETURNED BYTES:
// the check says something only about this one buffer, and fetching the
// same URL again — by another `fetch`, a `<script src>` or an `import()` —
// is a second download the check never saw.
//
// WHAT A MATCH GUARANTEES, and no more. The expected digest comes from
// `manifest.json`, which is served from the same deploy as the bytes and
// is not itself hashed. So a match means "these bytes are the ones the CI
// run that wrote this manifest built" — it catches a partial, stale or
// corrupted deploy and a cached file out of step with its manifest. It
// does NOT hold against a compromised GitHub Pages deploy: whoever can
// rewrite the deploy can rewrite the manifest, and this file, in the same
// act. See "What the manifest check does and does not defend against" in
// docs/concepts/glyph-inspect-tool.md.
async function fetchAndVerify(url, expectedSha256, label) {
  const resp = await fetch(url, { cache: "no-cache" });
  if (!resp.ok) {
    throw new Error(`${label} HTTP ${resp.status}`);
  }
  const buffer = await resp.arrayBuffer();
  const hashBuffer = await crypto.subtle.digest("SHA-256", buffer);
  // Convert to lowercase hex.
  const hashArr = new Uint8Array(hashBuffer);
  let hashHex = "";
  for (const b of hashArr) {
    hashHex += b.toString(16).padStart(2, "0");
  }
  if (hashHex !== expectedSha256) {
    throw new Error(
      `${label} SHA-256 mismatch — expected ${expectedSha256}, ` +
      `got ${hashHex}. The deployed bytes don't match the manifest. ` +
      `This is the integrity check refusing to proceed; do NOT ` +
      `install the wheel by other means.`
    );
  }
  return buffer;
}

// ---------------------------------------------------------------------
// secp256k1 — the one thing pyrxd cannot do in this tab
// ---------------------------------------------------------------------

// Give the Python side a curve, so the signature check can actually run.
//
// WHAT WAS BROKEN. pyrxd installs here with `deps=False` (see the install block
// below for why), and `coincurve` is one of the five dependencies that skips.
// `verify_attestation` therefore returned UNVERIFIABLE for EVERY record, and both
// pages told every reader the signature "was NOT checked here". On /inspect/ that is
// a developer shrugging; on /verify/, whose entire purpose is letting a stranger
// check somebody's claim, it is the product not working.
//
// WHAT CROSSES INTO JAVASCRIPT, and it is deliberately one operation: recover a
// public key from (message hash, r, s, recovery id). The canonical statement's
// byte-exact JSON, the varint framing, the double-SHA256, low-S, hash160 and the
// comparison against the committed signer all stay in the one Python implementation
// `pyrxd verify` uses. See `secp256k1-bridge.js` for why that split is the whole
// point rather than a shortcut.
//
// FAILURE IS SILENT AND SAFE, BY CONSTRUCTION. Anything that goes wrong here —
// a SHA mismatch, a missing file, an old browser without dynamic `import()`, a
// Content-Security-Policy that will not run a `blob:` module — means no backend is
// registered, and `verify_attestation` returns the UNVERIFIABLE it
// returned before by exactly the path it already had. There is no branch in which a
// curve that failed to load can produce a FAILING verdict, because the code that
// would have to decide that never runs. Painting an honest signer's mark red because
// of a script missing from the READER's machine is the worst thing either page could
// do, and this is what makes it unrepresentable rather than merely avoided.
//
// WHAT THE SHA-256 CHECK GUARANTEES, stated exactly, because it used to be stated
// more broadly than it held. Each of the two files is downloaded ONCE, its SHA-256
// is compared against the manifest, and the module loader is then handed THOSE
// BYTES through a `blob:` URL — never the file's own URL. So:
//
//   * the vendored library that executes is byte-for-byte the buffer whose digest
//     matched `manifest.curve_sha256`;
//   * the bridge that executes is byte-for-byte the buffer whose digest matched
//     `manifest.curve_bridge_sha256`, with ONE substitution: its single import
//     specifier, `"./vendor/noble-secp256k1.js"`, is replaced by the `blob:` URL of
//     the verified library bytes. That is the only edit, it is made to a string that
//     must occur exactly once, and it points at bytes that were themselves checked;
//   * nothing else is loaded. A `blob:` module cannot resolve a relative import, so
//     if the bridge ever grew a second one, loading it would FAIL — and a failed load
//     is the NOT CHECKED path below, never a verdict.
//
// WHY THE BLOB AND NOT `import(bridgeUrl)`, which is what this did until a reviewer
// broke it. That verified one download and executed another: `import()` fetched the
// bridge again, and the bridge fetched the library again, and neither second
// download was checked. Headless Chromium against a server answering the SECOND
// request for the bridge with a tampered file — `Cache-Control: no-store` — ran the
// tampered code, and a forged mark rendered a green VERIFIED. It held on the live
// site only because GitHub Pages sends `max-age=600` and the browser happened to
// answer the `import()` from its cache. `tests/web/test_curve_executes_what_it_verified.py`
// replays that attack.
//
// WHAT IT IS NOT. The manifest the digests come from is served by the same deploy
// as the files (see `fetchAndVerify`), so this is a deploy-integrity check: it
// catches a curve out of step with its manifest, and a second download that differs
// from the first. It does NOT hold against a compromised Pages deploy, which can
// rewrite the manifest and this file together. Nor is it a sandbox: `script-src`
// bounds what can run here at all, and it lists `blob:` for exactly this import —
// see the CSP comment in both `index.html` files. The provenance of the vendored
// bytes — which upstream release they are and how that was established — lives in
// `tests/fixtures/noble_secp256k1_upstream_pin.json` and is asserted in CI by
// `tests/test_noble_secp256k1_pin.py`, not at runtime.
//
// Returns { installed: bool, reason: string|null }. Never throws.

// The bridge's one import specifier — the string rewritten to point at the verified
// library bytes, and the path, relative to the bridge, the library is fetched from.
const CURVE_LIBRARY_SPECIFIER = "./vendor/noble-secp256k1.js";

// A module URL for bytes already in hand. The type is what lets the loader accept it
// as JavaScript at all; a blob with no type fails the module MIME check.
function moduleUrlForVerifiedBytes(bytes) {
  return URL.createObjectURL(new Blob([bytes], { type: "text/javascript" }));
}

async function installCurveBackend(bridges, manifest, curveUrl) {
  if (!curveUrl) {
    return { installed: false, reason: "this page did not point at a curve bridge" };
  }
  const moduleUrls = [];
  try {
    const bridgeUrl = new URL(curveUrl, document.baseURI);
    const libraryUrl = new URL(CURVE_LIBRARY_SPECIFIER, bridgeUrl);
    // ONE download of each, verified, and these buffers are what executes.
    const bridgeBytes = await fetchAndVerify(bridgeUrl.toString(), manifest.curve_bridge_sha256, "secp256k1 bridge");
    const libraryBytes = await fetchAndVerify(libraryUrl.toString(), manifest.curve_sha256, "vendored secp256k1");

    const libraryModuleUrl = moduleUrlForVerifiedBytes(libraryBytes);
    moduleUrls.push(libraryModuleUrl);
    // `fatal`: bytes that are not UTF-8 are refused rather than decoded lossily, so the
    // text that is re-encoded below is exactly the text that was hashed.
    const bridgeSource = new TextDecoder("utf-8", { fatal: true }).decode(bridgeBytes);
    const quoted = JSON.stringify(CURVE_LIBRARY_SPECIFIER);
    const pieces = bridgeSource.split(quoted);
    if (pieces.length !== 2) {
      return {
        installed: false,
        reason: `the curve bridge names ${quoted} ${pieces.length - 1} times; exactly once is required`,
      };
    }
    const bridgeModuleUrl = moduleUrlForVerifiedBytes(pieces.join(JSON.stringify(libraryModuleUrl)));
    moduleUrls.push(bridgeModuleUrl);

    const module = await import(bridgeModuleUrl);
    if (typeof module.recoverPublicKeySec1 !== "function") {
      return { installed: false, reason: "the curve bridge exported no recoverPublicKeySec1" };
    }
    // `install_signature_backend` returns False rather than raising if anything on
    // the Python side goes wrong, for the same reason this function does.
    const ok = bridges.installSignatureBackend(module.recoverPublicKeySec1);
    return ok
      ? { installed: true, reason: null }
      : { installed: false, reason: "pyrxd would not register the curve backend" };
  } catch (err) {
    return { installed: false, reason: String((err && err.message) || err) };
  } finally {
    // The module graph is fully loaded once `import()` settles, so the URLs are no
    // longer needed; revoking them means nothing else on the page can import them.
    // Guarded: this function never throws, and a `finally` that threw would.
    for (const url of moduleUrls) {
      try {
        URL.revokeObjectURL(url);
      } catch (_) {
        // Nothing to do: an unrevoked blob URL only keeps some memory alive.
      }
    }
  }
}

// ---------------------------------------------------------------------
// Boot — Pyodide, the pyrxd wheel, and the glue module's entry points
// ---------------------------------------------------------------------

// What the console says about this tab's signature check, or null for nothing. A page
// whose verdicts never use the JS curve passes `signatureCheck: "not-used"` and gets no
// warning: the playground checks its sandbox's signatures in Python, and "signature
// checking is off" in its console was false there. Every other page that ends up with
// no curve, including one that forgot `curveUrl`, is still warned about.
function signatureCheckWarning(signatureCheck, opts) {
  if (signatureCheck.installed || (opts && opts.signatureCheck === "not-used")) return null;
  return `signature checking is off in this tab: ${signatureCheck.reason}`;
}

// Bring up pyrxd inside this tab and return the bridge functions.
//
// Takes NO DOM handles and writes nothing to the page: progress is reported
// through `onProgress(pct)` and failure is an Error the caller renders however
// its own page renders errors. That split is why one boot can serve two pages
// whose loading screens look nothing alike.
//
// `wheelsBase`, `glueUrl` and `curveUrl` are absolute URLs the caller resolves
// against its own `document.baseURI`. /verify/ points ALL THREE at /inspect/'s
// copies on purpose: the wheel, the manifest, glue.py and the curve bridge are
// built and SHA-pinned once by the docs CI step, and a second copy would be a
// second thing to keep in step — and the one most likely to go stale is the one
// nobody is looking at. Here that would mean a public page checking strangers'
// signatures with a curve the developer tool had already replaced.
async function bootPyrxdRuntime(options) {
  const opts = options || {};
  const wheelsBase = opts.wheelsBase;
  const glueUrl = opts.glueUrl;
  const onProgress = typeof opts.onProgress === "function" ? opts.onProgress : () => {};

  if (typeof loadPyodide !== "function") {
    throw new Error(
      "Pyodide failed to load. This is most often a Subresource Integrity " +
      "mismatch (the CDN served bytes that don't match the pinned SHA-384 " +
      "hash in index.html). Open the browser console for the underlying error."
    );
  }

  onProgress(5);
  const manifest = await loadManifest(new URL("./manifest.json", wheelsBase).toString());

  onProgress(15);
  let pyodide;
  try {
    pyodide = await loadPyodide({ indexURL: PYODIDE_INDEX_URL });
  } catch (err) {
    throw new Error(`Pyodide runtime failed to initialise: ${err.message}`);
  }

  onProgress(60);
  try {
    // Load Pyodide-bundled support packages first.
    //   - ``micropip`` — for installing the vendored wheels from FS.
    //   - ``pycryptodome`` — pyrxd imports ``Cryptodome.Cipher.AES`` in
    //     the encrypted-wallet path. Neither page reaches it, but the
    //     lazy ``__getattr__``s in pyrxd's package ``__init__``s might
    //     if a downstream caller touches it. Cheap to load preemptively
    //     (the glue.py shim aliases ``Cryptodome`` → ``Crypto``).
    //
    // NOT ``hashlib`` (Pyodide's OpenSSL-backed ``_hashlib`` and its
    // ``openssl`` dependency), deliberately — #757. Pyodide 0.26.4's built-in
    // ``hashlib`` has no SHA-512/256, the Radiant block hash that binds a
    // mark's height to its header, and #756 loaded that package to get it.
    // But once loaded, OpenSSL 1.1.1n (end-of-life) computed EVERY hash
    // ``hashlib`` hands out — measured in headless Chromium, the SHA-256 and
    // RIPEMD-160 behind the SIGNATURE verdict included — and it was about
    // 3.7 MB more code (1,665,188 B + 2,025,903 B), checked only against a
    // ``pyodide-lock.json`` fetched, unverified, from the same CDN.
    // ``pyrxd.hash`` now computes SHA-512/256 in pure Python wherever
    // ``hashlib`` cannot, so the block hash needs no package. Measured in
    // headless Chromium with this boot: ``hashlib.sha256`` is CPython's
    // built-in ``_sha2`` one, ``pyrxd.hash`` picks its pure-Python RIPEMD-160,
    // and /verify/ still binds a mark to its block and VERIFIES its signature.
    // This is the package set the boot loaded before #756.
    //
    // WHAT KEEPS IT OUT, and what does not. Two layers, each claiming only its
    // own (tests/web/test_the_boot_loads_no_openssl.py):
    //   * STATIC CHECKS OF THE KNOWN LOAD PATHS. This function is run under Node
    //     against a stand-in Pyodide that records every call: `loadPyodide` may
    //     be passed only allowlisted options (`fullStdLib` is refused),
    //     `loadPackage` must ask for exactly micropip and pycryptodome,
    //     `loadPackagesFromImports` must not be called, and the Python it runs
    //     may micropip-install only the two SHA-checked wheels, the pyrxd one
    //     with deps=False. These catch the spellings someone thought of, not
    //     every way a package can get into a Pyodide runtime.
    //   * WHAT RAN, AT RUNTIME. `glue.hashing_backend` reports, in the running tab,
    //     which code computes the block hash, SHA-256 and RIPEMD-160, and whether
    //     `_hashlib` or `_ssl` is importable, and both pages print that in their
    //     footer ("hashing: …"). It does not look for other copies of OpenSSL
    //     (the `cryptography` package's, say), so it never says "no OpenSSL".
    //     Reported, never refused: OpenSSL here is more code from the CDN, not a
    //     wrong answer.
    // See the no-SRI row in docs/concepts/glyph-inspect-tool.md.
    await pyodide.loadPackage(["micropip", "pycryptodome"]);

    // Both wheels are vendored same-origin (under /inspect/wheels/)
    // and SHA-256 pinned in manifest.json. Fetch each, verify the
    // hash with crypto.subtle.digest, write the bytes to Pyodide FS,
    // and install from there. This:
    //   - Closes the supply-chain gap from PyPI fetches (audit
    //     finding HIGH-1, MEDIUM-2, MEDIUM-3): no off-origin install
    //     paths remain, and CSP can drop ``pypi.org`` /
    //     ``files.pythonhosted.org``.
    //   - Defends against a poisoned manifest redirecting wheel
    //     installs to attacker-staged URLs: ``loadManifest`` already
    //     validates ``wheel`` / ``cbor2_wheel`` are bare basenames.
    //   - Catches a partial, stale or corrupted deploy: even same-origin
    //     bytes are SHA-checked before micropip sees them, and micropip
    //     installs the checked buffer, not a second download. It does
    //     NOT defend against a compromised GitHub Pages deploy, which
    //     rewrites manifest.json in the same act (see `fetchAndVerify`).
    //
    // We use ``deps=False`` for the pyrxd wheel because its METADATA
    // declares five runtime deps (aiohttp, coincurve, base58,
    // pycryptodomex, websockets) for the full SDK surface; most have
    // no pure-Python wheels. Neither page needs them — see
    // ``tests/web/test_inspect_imports_pyodide_clean.py``.
    //
    // coincurve is one of the five, so there is no secp256k1 in the
    // Python interpreter here and `verify_attestation` would return
    // UNVERIFIABLE for every record. `installSignatureBackend` above
    // supplies the one curve operation it needs from vendored
    // JavaScript, which is why a signature check now runs in this tab.
    // When that install fails, UNVERIFIABLE is still what comes back
    // and it still means "not checked here".
    //
    // Re-assert the basename invariant at the install site. ``loadManifest``
    // already validates these, but the FS path concat (``/tmp/${name}``)
    // and Python-string interpolation (``emfs:/tmp/${name}``) below are
    // load-bearing on the regex's alphabet — explicit defence in depth
    // against a future refactor that bypasses ``loadManifest``.
    _assertSafeBasename(manifest.cbor2_wheel, "cbor2_wheel");
    _assertSafeBasename(manifest.wheel, "wheel");

    const cbor2URL = new URL(manifest.cbor2_wheel, wheelsBase).toString();
    const cbor2Bytes = await fetchAndVerify(cbor2URL, manifest.cbor2_sha256, "cbor2 wheel");
    pyodide.FS.writeFile("/tmp/" + manifest.cbor2_wheel, new Uint8Array(cbor2Bytes));

    const pyrxdURL = new URL(manifest.wheel, wheelsBase).toString();
    const pyrxdBytes = await fetchAndVerify(pyrxdURL, manifest.wheel_sha256, "pyrxd wheel");
    pyodide.FS.writeFile("/tmp/" + manifest.wheel, new Uint8Array(pyrxdBytes));

    await pyodide.runPythonAsync(`
import micropip
await micropip.install("emfs:/tmp/${manifest.cbor2_wheel}")
await micropip.install("emfs:/tmp/${manifest.wheel}", deps=False)
`);
  } catch (err) {
    throw new Error(`Could not install pyrxd: ${err.message}`);
  }

  onProgress(85);

  // Load the Pyodide-side glue. The glue module installs the
  // Cryptodome→Crypto shim at import time and then imports pyrxd, so
  // pyrxd's import chain (which references Cryptodome.Cipher.AES via
  // aes_cbc) resolves cleanly. Every entry point comes back as a PyProxy.
  let bridges;
  let versionText;
  let signatureCheck = { installed: false, reason: "the runtime did not finish loading" };
  try {
    const glueBuffer = await fetchAndVerify(glueUrl, manifest.glue_sha256, "glue.py");
    const glueSrc = new TextDecoder("utf-8").decode(glueBuffer);
    pyodide.FS.writeFile("/home/pyodide/glue.py", glueSrc);
    pyodide.runPython(`
import sys
sys.path.insert(0, "/home/pyodide")
import glue as _pyrxd_glue
import pyrxd
_pyrxd_version_blob = (
    f"pyrxd {getattr(pyrxd, '__version__', 'unknown')} "
    f"loaded under Python {sys.version.split()[0]}"
)
`);
    const glue = pyodide.globals.get("_pyrxd_glue");
    bridges = {
      run: glue.run,
      inspectTxidWithRaw: glue.inspect_txid_with_raw,
      spentOutputBinding: glue.spent_output_binding,
      spentOutputBindings: glue.spent_output_bindings,
      markAnchor: glue.mark_anchor,
      verifyMarkBlock: glue.verify_mark_block,
      rememberBlockHashes: glue.remember_block_hashes,
      fileCheckPlan: glue.file_check_plan,
      judgeFileDigest: glue.judge_file_digest,
      // Not a per-check bridge: called once, just below, to hand the Python side
      // a curve. It is bound here anyway so it is reached the same way every
      // other entry point is — `tests/web/test_mark_anchor_bridge.py` derives its
      // universe from glue.py's public functions, and a boot that called this one
      // off the module object would be the one glue function nothing could see.
      installSignatureBackend: glue.install_signature_backend,
      // Not a per-check bridge either: read once, below, for the footer.
      hashingBackend: glue.hashing_backend,
    };
    versionText = String(pyodide.globals.get("_pyrxd_version_blob"));
    // AFTER the glue is importable and BEFORE the page is told it is ready, so the
    // first mark a reader checks already has a curve behind it. Not inside the try's
    // failure path: a curve that will not load must not stop the page loading.
    signatureCheck = await installCurveBackend(bridges, manifest, opts.curveUrl);
  } catch (err) {
    throw new Error(`Could not load inspect glue: ${err.message}`);
  }

  // Console only. The READER is told by the verdict itself, which says NOT CHECKED
  // and why, in words that come out of `_inspect_core` — a second explanation
  // written here could drift from it, and a banner about a library is not what
  // someone who was handed a transaction number came to read.
  const warning = signatureCheckWarning(signatureCheck, opts);
  if (warning) console.warn(warning);

  onProgress(100);
  const hashing = readHashingBackend(bridges);
  return { pyodide, bridges, versionText, gitSha: manifest.git_sha, signatureCheck, hashing };
}

// WHICH CODE COMPUTES THIS TAB'S HASHES, as the runtime itself reports it (#757): the block
// hash, SHA-256 and RIPEMD-160, and whether `_hashlib` or `_ssl` is importable. Both pages print
// its `summary` in their footer. It does not look for every copy of OpenSSL, and says only what
// it looked at. Reported, never refused: OpenSSL here is more code from the CDN, not a wrong
// answer. Never throws — a diagnostic must not stop the page loading.
function readHashingBackend(bridges) {
  try {
    const report = fromPy(bridges.hashingBackend());
    if (report && typeof report.summary === "string") return report;
  } catch (_) {
    // Fall through: say the report is missing, and claim nothing about what is loaded.
  }
  return { summary: "hashing: this tab's hashing report could not be read" };
}

// The footer's build line: the deployed commit, then which code computes this tab's hashes.
// Text only; the caller sets it with `textContent`.
function buildLine(runtime) {
  const parts = [];
  if (runtime.gitSha) parts.push(`build: ${runtime.gitSha}`);
  if (runtime.hashing && runtime.hashing.summary) parts.push(runtime.hashing.summary);
  return parts.join(" · ");
}

// Convert a Pyodide return value to a plain JS object and release the proxy.
// Every bridge call goes through it so a forgotten `destroy()` cannot leak.
function fromPy(value) {
  if (!value || typeof value.toJs !== "function") return value;
  const plain = value.toJs({ dict_converter: Object.fromEntries });
  value.destroy();
  return plain;
}

// ---------------------------------------------------------------------
// WebSocket fetch — pulls data for a txid from the configured ElectrumX
// server. Returns a Promise of the JSON-RPC result or rejects with an
// Error on any failure mode.
//
// Wire protocol: ElectrumX uses JSON-RPC 2.0 over WebSocket with
// newline-delimited frames. We send one request, await the matching
// response by id, and close. No long-lived connection — this is a
// "fetch and forget" pattern, simpler than maintaining the kind of
// reader loop the Python ElectrumXClient uses.
// ---------------------------------------------------------------------

// WHY EVERY REJECTION CARRIES A `kind`.
//
// "The server has no such transaction" and "the server could not be reached" are
// DIFFERENT FACTS, and only one of them is about the transaction you asked for. They
// arrive here as the same rejected promise, and a caller that renders both the same
// way tells a reader to "try again in a moment" when the real answer is "that number
// is not a transaction" — the fallback-collapse this project has shipped before,
// where "no matches" and "the upstream is gone" were the same empty array.
//
// So the wire classifies what happened and the CALLER decides what to say:
//
//   "refused"     — the server answered, and its answer was an error. It is up and
//                   talking; it did not give back what was asked for.
//   "unreachable" — no answer at all: no socket, a timeout, or a close before a reply.
//   "malformed"   — an answer arrived and is not usable (non-JSON, over the cap, not hex).
//   "mismatch"    — an answer arrived as whole bytes of hex, and they are not the transaction
//                   asked for: they hash to a different txid. Not "malformed", which is kept for
//                   a reply that is not even that, and not "unreachable" — the server is up and
//                   talking. It is the one kind that says the server's answer was WRONG rather
//                   than missing or unreadable. (Whether the bytes are some other transaction
//                   is not checked: nothing here parses them, because nothing needs to.)
//
// The message text is unchanged, so anything matching on it still works; `kind` is
// additive and a caller that ignores it behaves exactly as before.
function wireError(kind, message) {
  const err = new Error(message);
  err.kind = kind;
  return err;
}

// WHAT A "refused" ANSWER SAYS ABOUT THE TRANSACTION, where the frame says it.
//
// `refused` is EVERY JSON-RPC error frame, and they are not all about the transaction asked for.
// ElectrumX servers answer through aiorpcX, which (0.25.0, `aiorpcx/session.py`
// `_throttled_request`; codes in `aiorpcx/jsonrpc.py`) sends the same frame shape when the server
// is too busy to finish — "server busy - request timed out", -102 — when this connection has
// used too much — "excessive resource usage", -101 — and when its own handler failed — "internal
// server error", -32603. None of those is an answer about the transaction, and each can go away.
// A transaction the server's node does not have comes back as ElectrumX's DAEMON_ERROR, code 2,
// wrapping the node's own code -5: measured against the endpoint above,
// `daemon error: DaemonError({'code': -5, 'message': 'No such mempool or blockchain transaction.
// Use gettransaction for wallet transactions.'})`. A parameter that is not a transaction hash
// is refused with ElectrumX's BAD_REQUEST, code 1.
//
//   "absent"  — code 2 wrapping the node's -5: no such transaction in that node's chain or
//               mempool. About the transaction, AS THAT NODE SEES IT NOW: one broadcast moments
//               ago may not have reached it.
//   "server"  — -101, -102 or -32603: the server declined for a reason of its own, and nothing
//               was learned about the transaction.
//   "request" — code 1: the request itself was refused, and asking again in the same form gets
//               the same answer.
//   "unknown" — any other frame. The words cannot tell which of the above it is, so advice
//               written for it must hold whether the transaction is missing or the server is not.
function refusalReason(err) {
  const code = err && Number.isInteger(err.code) ? err.code : null;
  const said = String((err && err.message) || "");
  if (code === -101 || code === -102 || code === -32603) return "server";
  if (code === 2 && /DaemonError\(\{'code': -5[,}]/.test(said)) return "absent";
  if (code === 1) return "request";
  return "unknown";
}

// ONE request, ONE socket, ONE set of guards.
//
// The wire handling and the transaction-specific checks are deliberately NOT
// fused: the verdict view needs three calls over this loop
// (`blockchain.transaction.get` raw and verbose, and `blockchain.headers.subscribe`)
// and the public page needs the same three again. Copying the socket loop is how
// one copy ends up without the frame cap or without the id match, so the wire half
// is here and the per-method checks stay with their callers.
//
// Guards, all of them load-bearing: a frame-size cap applied BEFORE JSON.parse, a
// mismatched-id frame discarded WITHOUT disarming the timeout, the server's error
// text stripped of control characters before it can reach the DOM, and a hard
// timeout.
function electrumxRpc(method, params) {
  return new Promise((resolve, reject) => {
    let ws;
    try {
      ws = new WebSocket(ELECTRUMX_WSS_URL);
    } catch (err) {
      reject(wireError("unreachable", `could not open WebSocket: ${err.message || err}`));
      return;
    }

    let settled = false;
    let timer = null;
    const settle = (fn, value) => {
      if (settled) return;
      settled = true;
      if (timer !== null) clearTimeout(timer);
      try { ws.close(); } catch { /* already closed */ }
      fn(value);
    };

    timer = setTimeout(() => {
      settle(reject, wireError("unreachable", `timed out after ${FETCH_TIMEOUT_MS}ms`));
    }, FETCH_TIMEOUT_MS);

    ws.addEventListener("open", () => {
      const req = JSON.stringify({ id: 1, method, params });
      // ElectrumX expects newline-terminated frames.
      ws.send(req + "\n");
    });

    ws.addEventListener("message", (ev) => {
      // Cap raw frame size BEFORE JSON.parse so a hostile server
      // can't make us allocate a multi-GB string in the parser. The
      // hex cap below is a downstream sanity check on the parsed
      // result; this one is the actual memory guard.
      const data = typeof ev.data === "string" ? ev.data : "";
      if (data.length > MAX_FETCHED_TX_HEX_LEN + 4096) {
        settle(reject, wireError(
          "malformed",
          `frame is ${data.length.toLocaleString()} chars; over the hex cap`
        ));
        return;
      }

      // NOTE: do not clearTimeout here. Mismatched-id frames are
      // silently discarded (see below), so we must keep the timer
      // armed until we actually settle. settle() clears the timer.
      let frame;
      try {
        frame = JSON.parse(data);
      } catch (err) {
        // err.message is a V8 SyntaxError that echoes a slice of the
        // unparsed frame verbatim — attacker-controlled up to ~20 chars.
        // Sanitise it the same way frame.error below is sanitised: this
        // path has strictly fewer preconditions to reach (no id===1
        // match needed), so it must not be the unguarded sibling.
        settle(reject, wireError(
          "malformed",
          `server returned non-JSON: ${stripControlChars(err.message)}`
        ));
        return;
      }
      if (frame.id !== 1) {
        // Unexpected id — discard and keep waiting (cheap defence
        // against a server that buffers other clients' responses).
        // The 10s timer keeps running, so an attacker drip-feeding
        // mismatched-id frames cannot hold the connection forever.
        return;
      }
      if (frame.error) {
        const rawMsg = (frame.error && frame.error.message) || JSON.stringify(frame.error);
        const refused = wireError("refused", `server error: ${stripControlChars(rawMsg)}`);
        // The JSON-RPC error code, when the frame carries a whole number: `refusalReason` below
        // tells a refusal about the transaction from one about the server by it.
        if (Number.isInteger(frame.error.code)) refused.code = frame.error.code;
        settle(reject, refused);
        return;
      }
      settle(resolve, frame.result);
    });

    ws.addEventListener("error", () => {
      settle(reject, wireError("unreachable", "WebSocket error connecting to ElectrumX"));
    });

    ws.addEventListener("close", () => {
      settle(reject, wireError("unreachable", "WebSocket closed before any response"));
    });
  });
}

// The txid of a raw transaction: sha256(sha256(bytes)), byte-reversed, as hex.
//
// Throws — it never returns a guess — when this browser offers no WebCrypto digest. That
// is a non-secure context (plain http:// from anywhere but localhost), and a page there
// cannot boot at all: `fetchAndVerify` needs the same digest to check the wheels.
async function txidOfRawHex(rawHex) {
  if (!(typeof crypto !== "undefined" && crypto.subtle && typeof crypto.subtle.digest === "function")) {
    throw new Error(
      "this browser offers no WebCrypto digest here, so the server's answer could not be " +
      "checked against the transaction number it was asked for, and it was not used"
    );
  }
  // By character code rather than `parseInt(substr)`: on a 4 MB transaction the latter took
  // 0.7–1.5 s under Node, on the main thread, for every fetch. The caller has already
  // refused anything that is not an even number of hex digits.
  const nibble = (c) => (c <= 57 ? c - 48 : (c | 32) - 87);
  const bytes = new Uint8Array(rawHex.length >>> 1);
  for (let i = 0, j = 0; i < bytes.length; i += 1, j += 2) {
    bytes[i] = (nibble(rawHex.charCodeAt(j)) << 4) | nibble(rawHex.charCodeAt(j + 1));
  }
  const once = await crypto.subtle.digest("SHA-256", bytes);
  const twice = new Uint8Array(await crypto.subtle.digest("SHA-256", once));
  let hex = "";
  for (let i = twice.length - 1; i >= 0; i -= 1) hex += twice[i].toString(16).padStart(2, "0");
  return hex;
}

// The raw transaction, hex, with the checks that are about THIS method's result
// rather than about the wire.
//
// THE ANSWER IS CHECKED AGAINST THE QUESTION, HERE, FOR EVERY FETCH. A txid is the hash
// of the transaction's own bytes, so a server that answers with any other transaction is
// caught by hashing what it sent. The first fetch on each page was already checked — in
// Python, by `classify_raw_tx` — but /inspect/'s SECOND fetch, of the commit a reveal
// spent, was checked by nothing: a server could answer with a transaction of its own
// carrying a commit to the envelope on screen, and the page printed "bound" for a payload
// the real commit never committed to. This is the one function every raw-transaction fetch
// on both pages goes through, so the check lives in it rather than beside one caller —
// a second fetch added later gets it without anyone remembering to ask. (`glue.py` checks
// the spent transaction again before reading it, for a caller that is not this page.)
async function fetchRawTxFromElectrumx(txid) {
  const result = await electrumxRpc("blockchain.transaction.get", [txid, false]);
  if (typeof result !== "string") {
    throw wireError("malformed", "server returned non-string result");
  }
  if (result.length > MAX_FETCHED_TX_HEX_LEN) {
    throw wireError(
      "malformed",
      `response is ${result.length.toLocaleString()} chars; cap is ` +
      `${MAX_FETCHED_TX_HEX_LEN.toLocaleString()}`
    );
  }
  // Light hex sanity check — Python side does the real validation.
  if (!/^[0-9a-fA-F]*$/.test(result)) {
    throw wireError("malformed", "server returned a non-hex string");
  }
  if (result.length === 0) {
    throw wireError("malformed", "server returned an empty string, not a transaction");
  }
  if (result.length % 2 !== 0) {
    throw wireError("malformed", "server returned an odd number of hex digits, which is not whole bytes");
  }
  const got = await txidOfRawHex(result);
  if (got !== String(txid).toLowerCase()) {
    throw wireError("mismatch", `the server's answer is not the transaction asked for: it hashes to ${got}`);
  }
  return result;
}

// A Radiant block header is 80 bytes, which ElectrumX sends as 160 hex characters.
const BLOCK_HEADER_HEX_LEN = 160;

// A safety stop on the header loop below, NOT the rule. Which heights are looked at, and in
// what order, is `resolve_mark_anchor`'s to decide (at most one per candidate height,
// `MAX_INDEX_LAG_BLOCKS` either side of the formula). This only ends a loop that would
// otherwise keep asking; `tests/web/test_mark_anchor_bridge.py` checks it is never smaller
// than what the rule can ask for.
const MAX_HEADER_REQUESTS = 8;

// One block header, as hex, with the checks that are about THIS method's result.
//
// EVERY HEADER IS UNTRUSTED SERVER INPUT. Bounded before anything else is done with it: a
// header is exactly 160 hex characters, so anything else — a longer string, a non-string, a
// string that is not hex — is refused here and becomes an error for that height, never a
// header. `glue.py` checks the same again where the hex becomes bytes.
async function fetchBlockHeaderHex(height) {
  const result = await electrumxRpc("blockchain.block.header", [height]);
  if (typeof result !== "string") {
    throw wireError("malformed", "the server's header answer is not a string");
  }
  if (result.length !== BLOCK_HEADER_HEX_LEN) {
    throw wireError("malformed", `the server's header is ${result.length} characters, not ${BLOCK_HEADER_HEX_LEN}`);
  }
  if (!/^[0-9a-fA-F]+$/.test(result)) {
    throw wireError("malformed", "the server's header is not hex");
  }
  return result.toLowerCase();
}

// The BLOCK a mark sits in, BOUND to the server's own header — only worth asking for when a
// mark is present.
//
// The depth and the tip are FETCHED here and JUDGED in Python: `resolve_mark_anchor`
// binds the echoed txid (so a server cannot answer about a different transaction),
// refuses an unreadable confirmation count instead of reading it as zero, and — the part
// this loop exists for — BINDS the height to a header. `tip - confirmations + 1` alone is one
// block LOW whenever the server's index trails its node, on every server at once (the 0.25.0
// panel measured it), so the height is the one whose header hashes to the block the node
// names. Python chooses which heights to look at, one at a time, in its own order
// (`needs_headers`); this loop only fetches what it is asked for and hands every answer back.
// It never decides a height itself.
//
// `superseded` (optional) is the caller's "has the reader moved on?" test. It is checked after
// every wait here, so a lookup the reader has abandoned stops fetching headers; the caller
// still checks again before drawing anything.
//
// Never throws. Losing the block must not lose the record, so a failure comes back
// as a `resolved: false` shape with its reason and the page renders that — and no failure
// here carries a block number.
async function resolveMarkAnchor(markAnchorBridge, txid, superseded) {
  const stale = typeof superseded === "function" ? superseded : () => false;
  if (!markAnchorBridge) {
    return { resolved: false, reason: "the pyrxd runtime is not ready on this page yet" };
  }
  try {
    const [verbose, tipFrame] = await Promise.all([
      electrumxRpc("blockchain.transaction.get", [txid, true]),
      electrumxRpc("blockchain.headers.subscribe", []),
    ]);
    if (stale()) return null;
    const tip = tipFrame && typeof tipFrame === "object" ? tipFrame.height : null;
    const verboseJson = JSON.stringify(verbose);
    const fetched = { headers: {}, errors: {} };
    for (let asked = 0; ; asked += 1) {
      const answer = fromPy(
        markAnchorBridge(txid, verboseJson, tip === undefined ? null : tip, JSON.stringify(fetched)),
      );
      const wanted = answer && Array.isArray(answer.needs_headers) ? answer.needs_headers : null;
      if (!wanted || wanted.length === 0) return answer;
      const height = wanted[0];
      const key = String(height);
      if (
        !Number.isInteger(height) || height < 0 || asked >= MAX_HEADER_REQUESTS ||
        Object.prototype.hasOwnProperty.call(fetched.headers, key) ||
        Object.prototype.hasOwnProperty.call(fetched.errors, key)
      ) {
        // Asked for something it cannot want, or for the same header twice: stop rather than
        // loop, and say so. No block number either way.
        return {
          resolved: false,
          reason: "the block's height could not be checked against the server's headers, so no block number is shown",
        };
      }
      try {
        fetched.headers[key] = await fetchBlockHeaderHex(height);
      } catch (err) {
        fetched.errors[key] = stripControlChars(String((err && err.message) || err)).slice(0, 160);
      }
      if (stale()) return null;
    }
  } catch (err) {
    return {
      resolved: false,
      reason: `could not read the block: ${stripControlChars(String((err && err.message) || err))}`,
    };
  }
}

// ---------------------------------------------------------------------
// The mark's block, VERIFIED — after it is drawn, never before
// ---------------------------------------------------------------------

// A safety stop on the proof loop below, NOT the rule. Which requests are made, in what order, is
// `pyrxd.glyph.mark_block.verify_with_fetched`'s to decide (through `glue.verify_mark_block`): the
// transaction's merkle branch, the block's coinbase branch, then at most three header ranges at
// this page's floor and target depth. This only ends a loop that would otherwise keep asking;
// `tests/web/test_block_proof_on_the_pages.py` checks it is never smaller than what the rule can ask.
const MAX_BLOCK_PROOF_REQUESTS = 8;

// ElectrumX's `blockchain.block.headers` serves at most this many per call.
const MAX_HEADERS_PER_REQUEST = 2016;

// The only requests the proof loop will send, whatever the bridge asks for.
const BLOCK_PROOF_METHODS = new Set([
  "blockchain.transaction.get_merkle",
  "blockchain.transaction.id_from_pos",
  "blockchain.block.headers",
]);

// WHAT OF A PROOF REPLY CROSSES INTO PYTHON: the fields `glue.verify_mark_block` reads, and nothing
// else. Python reads them with the readers `pyrxd verify`'s client uses (`pyrxd.spv.radiant`
// `*_from_reply`), so EVERY refusal of a reply's shape — a branch that is not a list, a header
// count that is not the one asked for, hex that is not hex — is Python's, in the words the CLI
// prints for the same reply. This page judges no shape itself: it only drops fields nothing reads
// (a server can pad a reply with anything), empties nesting deeper than any reader looks
// (`PROOF_REPLY_MAX_NESTING`), and caps the size of what is left.
const PROOF_REPLY_FIELDS = {
  "blockchain.transaction.get_merkle": ["block_height", "merkle", "pos"],
  "blockchain.transaction.id_from_pos": ["tx_hash", "merkle"],
  "blockchain.block.headers": ["count", "hex"],
};

// The size cap on one reply, after the unread fields are dropped: a merkle or coinbase branch is
// at most 32 hashes of 64 characters (about 2,200 characters of JSON), and a header range at most
// 160 hex characters per header ASKED FOR. Each leaves room for the JSON around it. Together they
// bound what `proveMarkBlock` hands Python under glue's own cap (`_MAX_PROOF_JSON_CHARS`), for the
// longest plan, which `tests/web/test_block_proof_on_the_pages.py` checks. A reply over its cap is
// the ONE refusal written here, and it is about size, not shape.
const MAX_PROOF_BRANCH_REPLY_CHARS = 16_384;
const PROOF_REPLY_SLACK_CHARS = 1024;

function proofReplyCap(method, params) {
  if (method === "blockchain.block.headers") return BLOCK_HEADER_HEX_LEN * params[1] + PROOF_REPLY_SLACK_CHARS;
  return MAX_PROOF_BRANCH_REPLY_CHARS;
}

// How deep a reply is copied. Python's readers look three levels in at most (the reply, a field,
// a branch entry) and refuse anything that is a container at the third, so a copy that keeps every
// level to this depth, and empties each container below it, is refused by them in exactly the
// words the whole reply would be. Without it a reply nested some thousands deep — well under the
// size cap — makes `JSON.stringify` throw ("Maximum call stack size exceeded"), and that
// JavaScript message, not Python's, would become the reason on screen.
const PROOF_REPLY_MAX_NESTING = 8;

function nestingBounded(value, depth) {
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) {
    return depth >= PROOF_REPLY_MAX_NESTING ? [] : value.map((v) => nestingBounded(v, depth + 1));
  }
  const out = {};
  if (depth < PROOF_REPLY_MAX_NESTING) {
    for (const name of Object.keys(value)) {
      // defineProperty, not assignment: a key named "__proto__" stays a key.
      Object.defineProperty(out, name, {
        value: nestingBounded(value[name], depth + 1), enumerable: true, writable: true, configurable: true,
      });
    }
  }
  return out;
}

// The reply as Python will read it: an object keeps only the fields named above, anything else
// (an array, a string, null) goes as it is for Python to refuse; a missing `result` is null.
// Nesting past `PROOF_REPLY_MAX_NESTING` is emptied (above). Throws a "malformed" wire error only
// for a reply over its size cap.
function proofReplyForPython(method, params, result) {
  let kept = result === undefined ? null : result;
  if (kept !== null && typeof kept === "object" && !Array.isArray(kept)) {
    const fields = {};
    for (const name of PROOF_REPLY_FIELDS[method]) {
      if (Object.prototype.hasOwnProperty.call(kept, name)) fields[name] = kept[name];
    }
    kept = fields;
  }
  kept = nestingBounded(kept, 0);
  const size = JSON.stringify(kept).length;
  const cap = proofReplyCap(method, params);
  if (size > cap) {
    throw wireError(
      "malformed",
      `the server's reply is ${size.toLocaleString("en-US")} characters, over the ` +
      `${cap.toLocaleString("en-US")} this page accepts for it`,
    );
  }
  return kept;
}

// How long Python may hash headers before the browser gets the thread back, and how many headers one
// call hashes. The last `verify_mark_block` call needs the hash of every header in the walk, and
// Pyodide computes each in pure Python (`pyrxd.hash._sha512_256`), so hashing them all there blocked
// this thread for the whole walk: no scrolling, no click, for more than a second on a long one (#808).
//
// A TIME, not a number of headers: how long a header takes differs between devices, and a browser
// delays repeated nested `setTimeout(0)`s by 4 ms or more each, so a count small enough for a slow
// phone would spend a fast desktop's time waiting on timers. The clock is read between calls, so a
// stretch can run past the budget by up to one call: that is why a call hashes few headers.
const HASH_BUDGET_MS = 25;
const HEADERS_PER_HASH_CALL = 8;

const hashClockMs = () => (typeof performance === "undefined" ? Date.now() : performance.now());

// Hand one header range to `glue.remember_block_hashes`, a few headers per call, letting the browser
// run each time HASH_BUDGET_MS is spent; `verify_mark_block` then looks those hashes up. Answers false
// when the reader moved on (`stale`), and hashes nothing more.
//
// Each call gets only its own headers' text: Pyodide copies a string argument into Python on every
// call, and the whole reply can be 322,560 characters.
//
// WHAT IS DECIDED DOES NOT CHANGE: the bridge is given headers and keeps what Python computed from
// them, and `verify_mark_block` hashes any header it was not given. Nothing here judges the reply (a
// malformed one is still Python's to refuse, in the CLI's words), so a reply Python goes on to refuse
// is hashed first, up to the headers asked for and the bridge's own cap. A bridge that throws only
// costs the pause this avoids.
async function rememberHeaderHashes(rememberBridge, reply, asked, stale) {
  const hex = reply && reply.hex;
  if (!rememberBridge || typeof hex !== "string") return true;
  const headers = Math.min(Math.floor(hex.length / BLOCK_HEADER_HEX_LEN), asked);
  let resumed = hashClockMs();
  for (let first = 0; first < headers; first += HEADERS_PER_HASH_CALL) {
    const end = Math.min(first + HEADERS_PER_HASH_CALL, headers);
    try {
      rememberBridge(hex.slice(first * BLOCK_HEADER_HEX_LEN, end * BLOCK_HEADER_HEX_LEN));
    } catch (_) {
      return true;
    }
    if (hashClockMs() - resumed < HASH_BUDGET_MS) continue;
    // A timer, not a resolved promise: a microtask runs before the browser draws or handles a click.
    await new Promise((r) => setTimeout(r, 0));
    if (stale()) return false;
    resumed = hashClockMs();
  }
  return true;
}

// One proof request, by LITERAL method name: every request either page sends names its method in
// the source, so what the pages can ask a server is readable there (and checked, in
// `tests/web/test_the_marker_banner_agrees_with_the_token_row.py`).
function sendProofRequest(method, params) {
  if (method === "blockchain.transaction.get_merkle") return electrumxRpc("blockchain.transaction.get_merkle", params);
  if (method === "blockchain.transaction.id_from_pos") return electrumxRpc("blockchain.transaction.id_from_pos", params);
  if (method === "blockchain.block.headers") return electrumxRpc("blockchain.block.headers", params);
  return Promise.reject(wireError("malformed", `this page does not send ${stripControlChars(String(method))}`));
}

// Verify the block `resolveMarkAnchor` placed the mark in — the check `pyrxd verify` runs.
//
// PYTHON CHOOSES, THIS LOOP ONLY FETCHES. `glue.verify_mark_block` answers `{needs: {key, method,
// params}}` — the next ElectrumX request `verify_with_fetched` needs, in its order — until it has
// everything, then `{needs: null, anchor}`: the anchor as `mark_anchor` gave it, with the
// verification applied, every sentence of it from Python. `rawHex` is the transaction the page
// already fetched and hash-checked (`fetchRawTxFromElectrumx`); it is passed, not fetched again.
//
// APPENDED, NEVER BLOCKING: a page draws the block first, and calls this after. Returns null when
// there is nothing to verify (no bridge, no block) or the reader moved on (`superseded`) — the page
// then keeps what it drew. Never throws: a failure is `{needs: null, anchor: null, reason}`, and
// the page adds the reason to what it drew.
//
// `rememberBridge` (`glue.remember_block_hashes`) is optional: with it, each header range is hashed
// in short stretches as it arrives (`rememberHeaderHashes`), so the last call does not hold the
// page's thread to hash them all. Without it the answer is the same.
async function proveMarkBlock(verifyBridge, txid, rawHex, anchor, superseded, rememberBridge) {
  const stale = typeof superseded === "function" ? superseded : () => false;
  if (!verifyBridge || !anchor || !anchor.resolved || anchor.height === null || anchor.height === undefined) {
    return null;
  }
  // The page's own "still checking" marker is not part of the answer it hands back.
  const given = Object.assign({}, anchor);
  delete given.block_proof_pending;
  const anchorJson = JSON.stringify(given);
  const fetched = { replies: {}, errors: {} };
  const has = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
  try {
    for (let asked = 0; ; asked += 1) {
      const answer = fromPy(verifyBridge(txid, rawHex, anchorJson, JSON.stringify(fetched)));
      const need = answer ? answer.needs : null;
      if (!need) return answer || { needs: null, anchor: null, reason: "the block could not be verified here" };
      const { key, method, params } = need;
      if (
        asked >= MAX_BLOCK_PROOF_REQUESTS ||
        typeof key !== "string" || !BLOCK_PROOF_METHODS.has(method) || !Array.isArray(params) ||
        has(fetched.replies, key) || has(fetched.errors, key) ||
        (method === "blockchain.block.headers" &&
          !(Number.isInteger(params[1]) && params[1] >= 1 && params[1] <= MAX_HEADERS_PER_REQUEST))
      ) {
        // Asked for something it cannot want, the same thing twice, or more than the rule can ask:
        // stop rather than loop, and say so. The block stays as drawn.
        return {
          needs: null,
          anchor: null,
          reason: `this page stopped after ${asked} block-proof request(s) without an answer, so the block was not verified here`,
        };
      }
      try {
        const result = await sendProofRequest(method, params);
        fetched.replies[key] = proofReplyForPython(method, params, result);
      } catch (err) {
        fetched.errors[key] = stripControlChars(String((err && err.message) || err)).slice(0, 160);
      }
      if (stale()) return null;
      if (method === "blockchain.block.headers" && has(fetched.replies, key)) {
        if (!(await rememberHeaderHashes(rememberBridge, fetched.replies[key], params[1], stale))) return null;
      }
    }
  } catch (err) {
    return {
      needs: null,
      anchor: null,
      reason: `the block could not be verified here: ${stripControlChars(String((err && err.message) || err))}`,
    };
  }
}

// Strip control / format codepoints from server-supplied strings
// before they reach the DOM. textContent makes XSS impossible, but
// a hostile ElectrumX server could still embed bidi overrides or
// zero-width characters into an error message that would render
// visually misleading text inside the error card. Mirrors the
// Python side's _sanitize_display_string for messages that don't
// cross the bridge.
function stripControlChars(s) {
  if (typeof s !== "string") return String(s);
  // \p{C} = control + format + surrogate + private + unassigned.
  // \p{M} = combining marks. Both trimmed for parity with the
  // Python side's category list.
  return s.replace(/[\p{C}\p{M}]/gu, "?");
}

// ---------------------------------------------------------------------
// The verdict's COLOUR — the only place either page decides one
// ---------------------------------------------------------------------

// Presentational ONLY: status word -> CSS class. It maps to a colour, never to a
// sentence, which is why an unrecognised status lands on the neutral class rather
// than on either verdict — a new outcome rendered green is a forgery shown as
// genuine, and one rendered red is an honest mark shown as a lie.
//
// `verdict-unchecked` IS STILL THE IMPORTANT ONE, even though it is no longer the
// browser's normal case. `verify_attestation` returns UNVERIFIABLE when it has no
// secp256k1, and pyrxd installs here with `deps=False` so coincurve is absent —
// `installSignatureBackend` supplies a vendored curve instead, and when it does the
// verdict is a real VERIFIED or DOES NOT VERIFY. When it does NOT (a SHA mismatch,
// a blocked file, a browser with no dynamic import), UNVERIFIABLE comes back and
// must stay NEUTRAL: painting an honest signer's mark with the error colour because
// the READER's machine could not load a library is the single worst thing either of
// these pages could do, so "not checked" says whose limitation it is and judges
// nobody.
function verdictClass(status) {
  if (status === "VERIFIED" || status === "MATCHES") return "verdict-ok";
  // A MALFORMED RECORD IS NOT A NEUTRAL ONE. `/verify/` calls it RECORD DOES NOT DECODE
  // (the word `pyrxd verify` uses, and fails its verdict on); `/inspect/` shows the
  // decoder's own outcome name, INVALID. Both were grey, the colour of "not checked", so
  // one extra defect in a forged record's bytes moved it from the error colour here to
  // the neutral one. An unknown VERSION or ALGORITHM stays grey: that record is from the
  // future, not broken.
  if (
    status === "DOES NOT VERIFY" ||
    status === "DOES NOT MATCH" ||
    status === "RECORD DOES NOT DECODE" ||
    status === "INVALID"
  ) {
    return "verdict-bad";
  }
  return "verdict-unchecked";
}

// ---------------------------------------------------------------------
// The two sentences that are CLAIMS, kept in one copy
// ---------------------------------------------------------------------

// THE RISKIEST TEXT ON EITHER PAGE. It sits under a verified result and says what
// that result MEANS, so it inherits the authority of the verdict above it while
// asserting something no code checked. Both pages print it, and printing it twice
// from two string literals is how one of them eventually says something stronger
// than the other about the same record.
//
// It is deliberately the weaker sentence. A signature reaches this: the holder of that
// key made this statement, by the block that carries it. NOT that they put it in that
// block — the statement does not bind the transaction, so a genuine record can be
// copied into anyone's. Not authorship, not ownership, not originality, not location,
// and nothing at all about whether the marked content is true.
const WHAT_A_MARK_PROVES =
  "What a mark proves: someone knew this digest no later than the block that " +
  "confirms it. A verified signature adds that the key had signed it by then — not " +
  "that the key's holder put it in that block: a signed record can be copied into " +
  "anyone's transaction. It is not authorship, not ownership, not originality, not " +
  "location, and says nothing about whether the contents are true.";

// A PROMISE, which is the other kind of prose that must not drift between surfaces:
// it is the sentence a reader relies on when deciding whether to point this page at
// a private file. Both pages make it, from here.
const FILE_NEVER_LEAVES_THIS_MACHINE =
  "The file is read inside your browser and never leaves this machine: nothing is " +
  "uploaded, and nothing about it is sent to the network.";

// ---------------------------------------------------------------------
// The file check — hashed HERE, in this tab, with the algorithm the
// RECORD names, and JUDGED in Python
// ---------------------------------------------------------------------

// A shell command that does the same job when this page cannot. Derived from the
// record's own algorithm name, because `sha256sum` is only right for records that
// say sha256.
function fileCheckFallback(algorithm) {
  return `Run \`${algorithm}sum <file>\` in a shell and compare the digest above by eye.`;
}

// Hash `file` and return the verdict, or a degrade with a reason.
//
// Two things this deliberately does NOT do, and both are the point:
//
//   * IT DOES NOT PICK A HASH. `file_check_plan` reads the record's own
//     `algorithm_id` through `pyrxd.script.hashmark.algorithm_for`. A surface that
//     hardcoded "sha256" would produce a well-formed, confident, wrong answer for
//     any other algorithm, and nothing downstream could detect it.
//   * IT DOES NOT DECIDE WHAT A MATCH MEANS. `judge_file_digest` returns the same
//     `status`/`meaning` shape the attestation verdict uses, from the same module,
//     so the two verdicts on one screen come out of one vocabulary. One line of
//     `===` here would have been a third opinion on what "this is the file" is
//     allowed to mean — including the width case, where two digests of different
//     lengths are NOT a mismatch and saying so would tell someone their file is
//     wrong when what actually happened is that the wrong hash ran.
//
// Returns either:
//   { ok: false, reason, algorithm }                   — nothing was hashed, and why
//   { ok: true, algorithm, computed, expected, verdict } — verdict is Python's dict
async function hashFileWithRecordAlgorithm(file, hm, bridges) {
  const nominal = (hm && hm.algorithm) || "the record's algorithm";
  if (!bridges || !bridges.fileCheckPlan || !bridges.judgeFileDigest) {
    return { ok: false, reason: "the pyrxd runtime is not ready on this page yet", algorithm: nominal };
  }

  let plan;
  try {
    plan = fromPy(bridges.fileCheckPlan(hm.algorithm_id));
  } catch (err) {
    return {
      ok: false,
      reason: `bridge error: ${stripControlChars(String((err && err.message) || err))}`,
      algorithm: nominal,
    };
  }
  if (!plan || !plan.ok) {
    return {
      ok: false,
      reason: (plan && plan.reason) || "this record's algorithm is unavailable here",
      algorithm: nominal,
    };
  }

  if (!(typeof crypto !== "undefined" && crypto.subtle && typeof crypto.subtle.digest === "function")) {
    // A page served over plain http:// from anything but localhost is not a secure
    // context and gets no WebCrypto at all. Saying so beats a silent dead control.
    return {
      ok: false,
      reason:
        "this browser exposes no WebCrypto digest here, which usually means the page is " +
        "not in a secure context (plain http:// from somewhere other than localhost)",
      algorithm: plan.algorithm,
    };
  }
  if (file.size > MAX_FILE_CHECK_BYTES) {
    return {
      ok: false,
      reason:
        `${file.size.toLocaleString()} bytes is more than this page reads into memory ` +
        `(${MAX_FILE_CHECK_BYTES.toLocaleString()}) — there is no streaming digest in the browser`,
      algorithm: plan.algorithm,
    };
  }

  let computed;
  try {
    const buffer = await file.arrayBuffer();
    const digest = new Uint8Array(await crypto.subtle.digest(plan.webcrypto_name, buffer));
    let hex = "";
    for (const b of digest) hex += b.toString(16).padStart(2, "0");
    computed = hex;
  } catch (err) {
    return {
      ok: false,
      reason: `could not read or hash the file: ${stripControlChars(String((err && err.message) || err))}`,
      algorithm: plan.algorithm,
    };
  }

  let verdict;
  try {
    verdict = fromPy(bridges.judgeFileDigest(hm.digest, computed, plan.algorithm));
  } catch (err) {
    return {
      ok: false,
      reason: `bridge error: ${stripControlChars(String((err && err.message) || err))}`,
      algorithm: plan.algorithm,
    };
  }
  return { ok: true, algorithm: plan.algorithm, computed, expected: hm.digest, verdict };
}

// Does this classification carry a HashMark anywhere? Both shapes: a pasted script
// puts one at the top level, a fetched transaction one per output.
function carriesAMark(result) {
  const payload = result && result.payload;
  if (!payload) return false;
  if (payload.hashmark) return true;
  return Array.isArray(payload.outputs) && payload.outputs.some((row) => row && row.hashmark);
}

// Every HashMark record in a classification, in BOTH shapes it comes in.
//
// The JS twin of `pyrxd.cli.glyph_inspect.hashmark_records`, and it exists for the
// same reason that one does: three callers had open-coded the same two lines and one
// of them attached nothing at all and never said why. Kept in step by
// `tests/web/test_verify_page.py::TestTheTwoShapeWalkersAgree`, which runs both over
// the same payloads.
function hashmarkRecords(payload) {
  if (!payload) return [];
  if (payload.hashmark) return [{ vout: null, hashmark: payload.hashmark }];
  if (!Array.isArray(payload.outputs)) return [];
  return payload.outputs
    .filter((row) => row && row.hashmark)
    .map((row) => ({ vout: row.vout, hashmark: row.hashmark }));
}
