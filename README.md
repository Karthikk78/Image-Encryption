# Lockframe – image encryption

A browser app built from the *Image Encryption: Securing Visual Data in the Digital Realm* PRD (v1.0).
UI is modeled on VirusTotal. Everything runs locally in the browser; nothing is uploaded.

## Run in VS Code
1. Open this folder in VS Code (`File > Open Folder`).
2. Install the **Live Server** extension (VS Code suggests it automatically).
3. Right-click `index.html` and choose **Open with Live Server**.
   (Double-clicking `index.html` also works, since there are no ES modules.)

Or from a terminal: `npm start` (serves on http://localhost:5500).

## Run the tests
`npm test` (Node 18+). Covers round trip, wrong key, tampering, truncation, reordering, version checks, and timing.

## Structure
```
index.html        page markup
css/style.css     styles (light/dark, responsive)
js/crypto.js      AES-256-GCM + PBKDF2 core (browser and Node)
js/app.js         UI: validation, tabs, drag and drop, results, tamper test
test/crypto.test.js
```

## File format (.imgenc, version 1)
`"LFIE"(4) | version(1) | salt(16) | nonce(12) | AES-GCM ciphertext+tag`
The 33-byte header is passed as authenticated data. The encrypted payload holds
`[2-byte meta length][JSON {name,type}][image bytes]`, so the file name and type are hidden.
Key derivation: PBKDF2-SHA-256, 210,000 iterations, 256-bit AES key.

## PRD coverage
| PRD | Status |
|---|---|
| FR-01 input validation | Done: type, size (25 MB), decode check |
| FR-02/03/04 encrypt, key required, tamper detection | Done, tested |
| FR-08 never overwrite source | Done: new files only |
| FR-09 no sensitive logs | Done: nothing logged or sent |
| FR-10 versioned format | Done |
| FR-05 metadata policy | Done: name/type encrypted; size visible |
| FR-07 cancel / progress | Progress bar only; no cancel |
| FR-06 batch, RSA/ECC key sharing | Not built (open decisions in PRD) |
| FR-11 algorithm comparison record | Not built (documentation task) |

Have a security specialist review the construction before real sensitive-data use.
=======
# Image-Encryption
>>>>>>> aad1b8375bbd7bb0adcadbc3bb89538fca865286
