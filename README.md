# wsage

**wsage** = **w**eb **s**age: encrypt and decrypt files and text with [age](https://age-encryption.org) in your browser, at **https://wsage.pages.dev**.

- **Nothing is uploaded.** wsage is a static page. Files, passphrases and keys stay in the browser tab. The page's Content Security Policy (`connect-src 'none'`) blocks background requests, uploads and trackers.
- **Real age files.** Output opens with the `age` command-line tool, [sage](https://github.com/t0ma5/sage), [page](https://github.com/t0ma5/page) and any other age implementation, and the other way round (checked by the tests against the official `age.exe`). Encryption is done by [typage](https://github.com/FiloSottile/typage), the TypeScript age library by age's author.
- **Works on phones and desktops**, in any current browser. No install, no account.

wsage is unofficial and not affiliated with age's authors.

## Use it

1. Drop files on the page (or **choose files**), or switch to **Text** to type or paste a message.
2. wsage looks at the content: age files (binary or armored) are **decrypted**, anything else is **encrypted**. Each age file shows what it was encrypted to (passphrase, number of keys, post-quantum).
3. Pick **Passphrase** or **Keys** and fill it in. For age files wsage picks the right one for you.
4. Press the button. Each file gets a **Download** button; text gets **Copy**.

### Passphrase

Encrypting asks for the passphrase twice. **Generate passphrase** makes a random one (30 characters, about 148 bits) and offers to copy it. Passphrase encryption uses age's standard scrypt setting, so it takes a second per file; the page stays responsive because all crypto runs in a Web Worker. A wrong passphrase stops a batch at the first file instead of trying every file.

### Keys

- **Public keys** (encrypting): `age1...` and post-quantum `age1pq1...` keys, one per line, `#` for comments, or **Load file**. Every line is checked as you type, with the line number of any problem: a secret key pasted by mistake, an SSH key, a plugin key, or a mistyped key. Post-quantum and classic keys can't be mixed in one file (age refuses that too: the classic key would make the file breakable by a quantum computer). The list is remembered in this browser; secret keys never are.
- **Secret keys** (decrypting): paste `AGE-SECRET-KEY-1...` / `AGE-SECRET-KEY-PQ-1...` lines or **Load key file** (an `age-keygen` file). Shown as dots until you press **Show keys**. Never saved.
- **New key pair** makes a classic or post-quantum pair, lets you copy the public key, download the secret key as `age-key.txt` (same format as `age-keygen`), or use either right away.

Not supported in the browser: SSH keys, age plugins (e.g. YubiKey), and passphrase-protected key files.

### Output

- Encrypt adds `.age`, decrypt removes it.
- Files are processed as a stream. In **Chrome and Edge**, turn on **Save to a folder** to write the output directly to disk: best for large files, and existing files are never overwritten (`name (1).ext`; the browser API has no atomic "create new", so another program creating the same name at the same instant is the one exception). Other browsers keep the output in memory until you download it, so very large files (several GB) need Chrome or Edge, or the desktop apps.
- A damaged, truncated or tampered file fails with a clear message and produces no output.
- **Save as text** (ASCII armor) writes text instead of binary, for e-mail or chat (files up to 64 MB). Armored files saved as UTF-16 (PowerShell 5.1's `>`) are read too.
- Decrypting a message in the **Text** tab that turns out to be a file (not text) offers it as a download instead of showing garbled text.

## Trust

A web page is only as trustworthy as the code it is served, and the server could change it at any time. wsage reduces that risk: no third-party scripts, analytics or fonts, a strict Content Security Policy that blocks background requests, and a small, readable code base. (No policy can stop page code that has been tampered with from navigating away with data, which is why the code itself must be trusted.) If that is still not enough for your files, use the desktop apps [sage](https://github.com/t0ma5/sage) or [page](https://github.com/t0ma5/page), or the `age` CLI.

## Develop

Requirements: [Node.js](https://nodejs.org) 22.19+.

```text
npm install
npm run dev        # local dev server
npm test           # unit, round-trip and interop tests
npm run build      # static site in dist/
```

The interop tests run the official `age` CLI (with `age-plugin-batchpass` and `age-keygen` next to it) found on PATH or at `WSAGE_TEST_AGE`. They are skipped when it is missing, unless `WSAGE_REQUIRE_INTEROP=1` is set.

`public/_headers` sets the Content Security Policy and other security headers on Cloudflare Pages. To serve the build locally with those headers: `npx wrangler pages dev dist`.

## Project layout

| Path | What |
| --- | --- |
| `src/age-util.ts` | File sniffing, header inspection, key list checks, names, messages. No DOM. |
| `src/jobs.ts` | Encrypt and decrypt on top of typage (streams, armor). |
| `src/worker.ts` | Web Worker that runs every job, streaming into a Blob or a chosen folder. |
| `src/main.ts` | The page. |
| `src/look.ts` | Messages with Undo, and the menu. |
| `public/theme.js` | Sets the light theme before the page is drawn. |
| `public/_headers` | Security headers for Cloudflare Pages. |
| `public/404.html` | Not-found page. Without it, Cloudflare Pages answers every unknown address with the app. |
| `tests/` | Tests (vitest). |

## Credits

- [age](https://age-encryption.org) by Filippo Valsorda and Ben Cartwright-Cox, and [typage](https://github.com/FiloSottile/typage), its TypeScript implementation (BSD-3-Clause).
- [Montserrat](https://github.com/JulietaUla/Montserrat), the typeface, under the SIL Open Font License (`public/fonts/OFL.txt`).

## License

BSD-3-Clause, see [LICENSE](LICENSE).
